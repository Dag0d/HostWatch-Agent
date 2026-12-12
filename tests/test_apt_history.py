"""APT history and metrics regression tests using only temporary files."""

import gzip
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from agent import hostwatch_agent as agent


def transaction(day, command="apt upgrade", action="Upgrade: pkg:amd64 (1, 2)"):
    return (
        f"Start-Date: 2026-01-{day:02}  10:00:00\nCommandline: {command}\n"
        f"{action}\nEnd-Date: 2026-01-{day:02}  10:01:00\n\n"
    )


def stamp(day):
    return agent.parse_apt_history_timestamp(f"2026-01-{day:02} 10:01:00")


class AptHistoryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.log = root / "history.log"
        overrides = patch.multiple(agent, APT_HISTORY_DIR=root, DEFAULT_STATE_PATH=root / "state.json")
        overrides.start()
        self.addCleanup(overrides.stop)

    def test_only_completed_upgrades(self):
        self.assertIsNone(agent.read_last_apt_upgrade_at())
        self.log.write_text(
            transaction(2) + transaction(3, action="Install: pkg (1)")
            + transaction(4, action="Upgrade: pkg (1, 2)\nError: failed")
            + transaction(5, action="Upgrade: ")
            + "Start-Date: 2026-01-06 10:00:00\nUpgrade: pkg (2, 3)\n"
        )
        self.assertEqual(agent.read_last_apt_upgrade_at(), stamp(2))

    def test_rotation_and_corrupt_archive(self):
        self.log.write_text(transaction(1))
        for suffix, day in [(1, 10), (9, 2), (10, 1)]:
            self.log.with_suffix(f".log.{suffix}.gz").write_bytes(gzip.compress(transaction(day).encode()))
        self.log.with_suffix(".log.2.gz").write_bytes(b"broken")
        self.assertEqual(agent.read_last_apt_upgrade_at(), stamp(10))

    @patch.object(agent, "is_apt_check_due", return_value=False)
    @patch.object(agent, "simulate_apt_upgrade", return_value=((3, 10), ""))
    def test_external_upgrades_and_missing_history(self, count, due):
        collector = agent.SystemMetricsCollector.__new__(agent.SystemMetricsCollector)
        collector._state = agent.AgentStateStore()
        collector._state.set("apt", {"checked_at": stamp(1), "last_upgraded_at": stamp(1)})
        self.log.write_text(transaction(2))
        def collect():
            data = collector._collect_updates(True)
            self.assertEqual(data["apt"]["upgradable_count"], 3)
            self.assertEqual(data["apt"]["not_upgraded_count"], 10)
            self.assertEqual(data["apt"]["last_upgraded_at"], data["apt_update"]["last_upgraded_at"])
            return data["apt"]["last_upgraded_at"]

        expected = stamp(2)
        self.assertEqual(collect(), expected)
        with patch.object(agent, "parse_apt_history_timestamp", side_effect=AssertionError):
            self.assertEqual(collect(), expected)
        count.assert_called_once()
        with self.log.open("a") as out:
            out.write(transaction(3, "unattended-upgrade"))
        self.assertEqual(collect(), stamp(3))
        self.log.unlink()
        self.assertIsNone(collect())

    @patch.object(agent.subprocess, "run")
    def test_simulation(self, run):
        run.return_value.returncode = 0
        for ready, deferred in [(17, 10), (0, 10), (0, 0)]:
            summary = f"{ready} upgraded, 0 newly installed, 0 to remove and {deferred} not upgraded."
            run.return_value.stdout = summary + "\nInst example [1] (2)\n"
            self.assertEqual(agent.simulate_apt_upgrade(), ((ready, deferred), summary))
            self.assertEqual(run.call_args.args[0], ["apt-get", "-s", "upgrade"])
            self.assertEqual(run.call_args.kwargs["env"]["LC_ALL"], "C")
        run.return_value.returncode = 100
        self.assertIsNone(agent.simulate_apt_upgrade()[0])
        self.assertIsNone(agent.parse_apt_counts("Could not resolve dependencies"))

    @patch.object(agent, "send_command_event")
    @patch.object(agent, "run_streamed_command", return_value={"returncode": 0})
    @patch.object(agent, "run_capture_command")
    def test_explicit_preview(self, capture, stream, send):
        collector = agent.SystemMetricsCollector.__new__(agent.SystemMetricsCollector)
        collector._state = agent.AgentStateStore()
        capture.return_value = {
            "status": "error", "returncode": 1,
            "stdout": "17 upgraded, 0 newly installed, 0 to remove and 10 not upgraded.\n"
                      "Need to get 147 MB of archives.\nAbort.",
        }
        result = agent.run_prepare_apt_update(Mock(), {}, collector)
        self.assertEqual(result["status"], "completed")
        apt = collector._state.get("apt")
        snapshot = collector._state.get("apt_update")
        self.assertEqual((apt["upgradable_count"], apt["not_upgraded_count"]), (17, 10))
        self.assertEqual(snapshot["upgradable_count"], 17)
        self.assertIn("147 MB", snapshot["preview"])
        self.assertNotIn("Abort.", snapshot["preview"])
