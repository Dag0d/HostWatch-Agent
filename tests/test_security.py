"""Local-only regression tests for agent trust boundaries."""

import io
import socket
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.error import URLError

from agent import hostwatch_agent as agent


class SecurityTests(unittest.TestCase):
    def test_run_files(self):
        with tempfile.TemporaryDirectory() as work, patch.object(
            agent, "DEFAULT_STATE_PATH", Path(work) / "state.json"
        ):
            store = agent.CommandOutputStore()
            outside = Path(work) / "other.log"
            outside.write_text("unchanged")
            valid = "a" * 32
            (store.path / f"{valid}.log").symlink_to(outside)
            for key in ("../other", str(outside.with_suffix("")), valid):
                self.assertIsNone(store.read(key))
            store.append({"type": "x", "run_id": "../other"}, "invalid")
            with self.assertRaises(OSError):
                store.append({"type": "x", "run_id": valid}, "invalid")
            self.assertEqual(outside.read_text(), "unchanged")
            for key in "bcd":
                store.append({"type": "x", "run_id": key * 32, "requested_at": key}, key)
            self.assertIsNone(store.read("b" * 32))
            self.assertEqual(store.read("d" * 32), "d")

    def test_expired_command(self):
        config = agent.AgentConfig("node", "id")
        command = {"type": "fetch_command_output", "target_run_id": "f" * 32}
        with patch.object(agent, "send_json", return_value={"command": command}), patch.object(
            agent, "CommandOutputStore"
        ) as history, patch.object(agent, "send_command_event"):
            for deadline in ("2000-01-01T10:00:00+00:00", "invalid", None):
                command["expires_at"] = deadline
                agent.poll_commands(config, None)
            history.assert_not_called()
            del command["expires_at"]
            agent.poll_commands(config, None)
            history.assert_not_called()

    def test_webhook_errors(self):
        url = "https://example.org/api/webhook/private"
        message = agent.hw_transport.format_url_error(url, URLError(socket.gaierror(-2, "private")))
        self.assertIn("example.org", message)
        self.assertNotIn("private", message)
        with patch.object(agent.request, "urlopen") as mock:
            response = mock.return_value.__enter__.return_value
            response.read.return_value = b"private"
            with self.assertRaises(agent.HostWatchRequestError) as err:
                agent.hw_transport._post_json(url, {})
            self.assertNotIn("private", str(err.exception))

    def test_reject_unverified_firmware(self):
        entries = [
            {"mode": "100644", "path": f"firmware-2711/{track}/{name}", "sha": "0"*40}
            for track in ("latest", "default")
            for name in ("recovery.bin", "pieeprom-2026-01-01.bin")
        ]
        for kind in (tarfile.REGTYPE, tarfile.SYMTYPE):
            stream = io.BytesIO()
            with tarfile.open(fileobj=stream, mode="w:gz") as archive:
                item = tarfile.TarInfo("rpi-eeprom-master/" + entries[0]["path"])
                item.type = kind
                item.size = 1
                archive.addfile(item, io.BytesIO(b"x"))
            stream.seek(0)
            with tempfile.TemporaryDirectory() as work, self.assertRaises(ValueError):
                agent.stage_firmware(stream, entries, "2711", Path(work))
