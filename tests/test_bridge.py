"""Run the generated bridge with temporary files and simulated systemd."""
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch


class BridgeTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = root = Path(work.name)
        subprocess.run([sys.executable, "scripts/build_agent_release.py", "--version", "2026.12.3",
                        "--repo", "example/agent", "--output-dir", work.name], check=True)
        manifest = json.loads(next(root.glob("*.json")).read_text())
        self.assertEqual(manifest["minimum_agent_version"], "2026.4.1")
        with tarfile.open(next(root.glob("*.tar.gz"))) as archive:
            self.assertEqual(set(archive.getnames()), {"hostwatch_agent.py", "install.sh", "release_signing_public.pem"})
            script = root / "hostwatch_agent.py"
            script.write_bytes(archive.extractfile("hostwatch_agent.py").read())
        self.bridge = runpy.run_path(str(script))["switch"].__globals__

    def test_restore_on_failure(self):
        root = self.root
        state = root / "hostwatch"
        state.mkdir()
        (state / "metrics").write_text("previous")
        config = root / "etc" / "agent.json"
        config.parent.mkdir()
        files = [config, root / "unit", root / "wrapper"] + [root / n for n in self.bridge["LEGACY"]]
        for path in files:
            path.write_text("before")
        calls = []

        def run(*args, **kwargs):
            calls.append(args)
            if args[0] == "bash":
                for path in files:
                    path.write_text("after")
                (state / "metrics").write_text("new")
                raise RuntimeError("installation failed")

        with patch.dict(self.bridge, STATE=state, UNIT=files[1], WRAPPER=files[2], CONFIG=config,
                        HELPERS=(), GATE=root / "gate", run=run), patch("os.chown"), self.assertLogs():
            with self.assertRaises(RuntimeError):
                self.bridge["switch"](root, root, root)
        self.assertEqual((state / "metrics").read_text(), "previous")
        self.assertTrue(all(path.read_text() == "before" for path in files))
        self.assertEqual(calls[-1], ("systemctl", "start", "hostwatch-agent.service"))
        self.assertFalse((root / "gate").exists())

    def test_package_only_if_missing(self):
        for missing in (0, 1):
            with patch.dict(self.bridge) as module:
                calls = []
                def run(*args, **kwargs):
                    calls.append(args)
                    return subprocess.CompletedProcess(args, missing if len(calls) == 2 else 0)
                module["run"] = run
                module["prerequisites"]()
                self.assertEqual(sum(cmd[-1] == "python3-cryptography" for cmd in calls), missing)
