"""APT history and metrics regression tests using only temporary files."""

import gzip
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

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
    @patch.object(agent, "count_upgradable_packages", return_value=3)
    def test_external_upgrades_and_missing_history(self, count, due):
        collector = agent.SystemMetricsCollector.__new__(agent.SystemMetricsCollector)
        collector._state = agent.AgentStateStore()
        collector._apt_cache_checked_at = 0
        collector._state.set("apt", {"checked_at": stamp(1), "last_upgraded_at": stamp(1)})
        self.log.write_text(transaction(2))
        def collect():
            data = collector._collect_updates(True)
            self.assertEqual(data["apt"]["upgradable_count"], 3)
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
