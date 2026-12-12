"""Exercise the privilege boundary and signed update installation without root."""

import io
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from agent import hostwatch_agent as agent, hw_helper, hw_update


class ArchitectureTests(unittest.TestCase):
    def test_fixed_actions(self):
        config = agent.AgentConfig("node", "uid")
        for name in ("shell", "vpn_stop", "endpoint", "apt-get", "restart"):
            with self.assertRaises(ValueError):
                hw_helper.command_for(name, config)
        config = agent.replace_config(config, connection_style="vpn", vpn_name="wg0",
                                      vpn_type="wireguard", vpn_health_host="192.0.2.1")
        self.assertEqual(hw_helper.command_for("vpn_stop", config),
                         ["systemctl", "stop", "wg-quick@wg0.service"])
        self.assertEqual(hw_helper.command_for("endpoint", config), ["wg", "show", "wg0", "endpoints"])
        self.assertEqual(hw_helper.command_for("apt_upgrade", config), ["apt-get", "upgrade", "-y"])

    def test_socket(self):
        with socket.socket(socket.AF_UNIX) as server, tempfile.TemporaryDirectory(dir="/tmp") as work:
            path = work + "/socket"
            server.bind(path)
            server.listen()
            server.settimeout(3)
            received = []

            def handle():
                with server.accept()[0] as peer:
                    received.append(json.loads(peer.recv(512)))
                    peer.sendall(b'{"chunk":"progress"}\n{"returncode":0}\n')

            worker = threading.Thread(target=handle)
            worker.start()
            output = []
            with patch.object(hw_helper, "SOCKET", path):
                result = hw_helper.call("apt_refresh", output=output.append)
            worker.join()
            self.assertEqual(result["returncode"], 0)
            self.assertEqual(received, [["apt_refresh", ""]])
            self.assertEqual(output, ["progress"])

    def test_failure_restores_all_files(self):
        with tempfile.TemporaryDirectory() as work:
            dest = Path(work)
            stage = dest / "stage"
            stage.mkdir()
            for name in hw_update.RELEASE_REQUIRED_FILES:
                (dest / name).write_text("old")
                (stage / name).write_text("new")
            with (patch.object(hw_update, "get_agent_install_dir", return_value=dest),
                  patch.object(hw_update, "RELEASE_BACKUP_DIR", dest / "backup"),
                  patch.object(hw_update, "restart", side_effect=[TimeoutError(), None]) as restart,
                  patch.object(subprocess, "run"), self.assertRaises(TimeoutError)):
                hw_update.activate(stage, "example.service")
            self.assertEqual(restart.call_count, 2)
            for name in hw_update.RELEASE_REQUIRED_FILES:
                self.assertEqual((dest / name).read_text(), "old")

    def test_release_archive(self):
        with tempfile.TemporaryDirectory() as work:
            version = agent.AGENT_VERSION
            subprocess.run([sys.executable, "scripts/build_agent_release.py", "--version", version,
                            "--repo", "example/agent", "--output-dir", work], check=True)
            stage = Path(work) / "stage"
            hw_update.extract_release_archive(next(Path(work).glob("*.tar.gz")), stage)
            subprocess.run([sys.executable, "-I", str(stage / "hostwatch_agent.py"),
                            "check", "--expected-version", version], check=True)
