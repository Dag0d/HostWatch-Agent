"""Destructive installation smoke test for disposable GitHub-hosted Ubuntu VMs only."""
import json
import os
from pathlib import Path
import runpy
import secrets
import subprocess
import tempfile
from unittest.mock import patch


def run(*args):
    subprocess.run(args, check=True)


def main():
    if os.getenv("HOSTWATCH_DISPOSABLE_CI") != "yes" or os.getuid() != 0:
        raise SystemExit("Only run on a disposable GitHub Actions VM")
    for path in ("/opt/hostwatch", "/etc/hostwatch", "/var/lib/hostwatch",
                 "/usr/local/bin/hostwatch-agent", "/etc/systemd/system/hostwatch-agent.service"):
        if Path(path).exists():
            raise SystemExit("HostWatch installation already exists")
    with tempfile.TemporaryDirectory() as work:
        legacy = Path(work)
        for name in ("hostwatch_agent.py", "install.sh", "release_signing_public.pem"):
            content = subprocess.check_output(["git", "-c", f"safe.directory={Path.cwd()}", "show",
                f"467f71136eb41f5d637f216b43db90f74a969ea8:agent/{name}"])
            (legacy / name).write_bytes(content)
        run("bash", legacy / "install.sh", "--update", "--no-enable")
        data = {"nodeName": "ci", "nodeUid": "ci", "nodeId": "ci", "nodeSecret": secrets.token_hex(32)}
        for key in ("heartbeat", "metrics", "commandPoll", "commandResult"):
            data[key + "WebhookUrl"] = "http://127.0.0.1:1/api/webhook/" + secrets.token_hex(16)
        config = Path("/etc/hostwatch/agent.json")
        config.write_text(json.dumps(data))
        config.chmod(0o600)
        service = "hostwatch-agent.service"
        run("systemctl", "start", service)
        module = runpy.run_path("scripts/bridge.py", init_globals=runpy.run_path("agent/hw_update.py"))
        switch = module["switch"]
        destination = Path("/opt/hostwatch")
        old = (destination / "hostwatch_agent.py").read_bytes()
        original = switch.__globals__["run"]
        def fail_check(*args, **kwargs):
            if args[:2] == ("systemctl", "is-active"):
                raise RuntimeError("Simulated readiness failure")
            original(*args, **kwargs)
        with tempfile.TemporaryDirectory() as first, patch.dict(switch.__globals__, run=fail_check):
            try:
                switch(Path("agent").resolve(), destination, Path(first))
            except RuntimeError as exc:
                assert str(exc) == "Simulated readiness failure"
            else:
                raise AssertionError("Expected rollback")
        assert (destination / "hostwatch_agent.py").read_bytes() == old
        run("systemctl", "is-active", "--quiet", service)
        switch(Path("agent").resolve(), destination, legacy)
        assert json.loads(config.read_text())["nodeSecret"] == data["nodeSecret"]
        run("systemctl", "is-active", "--quiet", service)
        run("runuser", "-u", "hostwatch", "--", "/usr/bin/python3", "-I", "-c",
            "import sys; sys.path.insert(0,'/opt/hostwatch'); import hw_helper; "
            "assert 'Unsupported operation' in hw_helper.call('invalid')['message']")


if __name__ == "__main__":
    main()
