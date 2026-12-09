"""Verify VPN recovery without network or privileged commands."""

import json
import subprocess
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch
from urllib.error import URLError

from agent import hostwatch_agent as agent


def vpn_config(**changes):
    return agent.AgentConfig(
        "example-node", "example-id", **{
            "connection_style": "vpn",
            "vpn_type": "wireguard",
            "vpn_name": "wg-test",
            "vpn_health_host": "192.0.2.1",
            "internet_health_host": "198.51.100.1",
            **changes,
        },
    )


def result(status="completed"):
    return {"status": status, "message": status, "returncode": 0 if status == "completed" else 1}


def diagnostic(uplink=True, start="completed"):
    return {
        "tunnel_stop_result": "completed",
        "tunnel_start_result": start,
        "internet_ok_without_vpn": uplink,
    }


class VpnWatchdogTests(unittest.TestCase):
    def setUp(self):
        resources = ExitStack()
        self.addCleanup(resources.close)
        state_dir = resources.enter_context(tempfile.TemporaryDirectory())
        self.state_path = Path(state_dir) / "state.json"
        resources.enter_context(patch.object(agent, "DEFAULT_STATE_PATH", self.state_path))
        self.clock = resources.enter_context(patch.object(agent.time, "monotonic", return_value=1000))
        resources.enter_context(patch.object(agent.shutil, "which", return_value="/usr/bin/ping"))
        agent.SHUTDOWN_EVENT.clear()
        self.addCleanup(agent.SHUTDOWN_EVENT.clear)
        self.state = agent.AgentStateStore()

    def test_startup_delay_and_ha_success_do_not_affect_recovery(self):
        config = vpn_config()
        manager = agent.VpnRecoveryManager(config, self.state)
        with (
            patch.object(agent, "ping_host", side_effect=[False, False, False, True]) as ping,
            patch.object(agent, "test_internet_without_vpn", return_value=diagnostic()) as cycle,
            patch.object(agent, "send_json", return_value={}),
        ):
            for timestamp in (1000, 1059):
                self.clock.return_value = timestamp
                manager.check_due()
            ping.assert_not_called()
            for timestamp in (1060, 1090):
                self.clock.return_value = timestamp
                manager.check_due()
                agent.send_heartbeat(config)
                agent.poll_commands(config, None)
            cycle.assert_not_called()
            self.clock.return_value = 1120
            manager.check_due()
            cycle.assert_called_once_with(config)
            self.assertEqual(ping.call_count, 4)
            ping.assert_called_with(config.vpn_health_host, interface=config.vpn_name)
        latest = self.state.get("vpn_recovery_history")[-1]
        self.assertEqual(latest["trigger"], "vpn_health_probe")
        self.assertTrue(latest["vpn_health_ok_after"])
        self.assertIn("vpn_recovered_at", latest)
        self.assertEqual(manager.metrics_payload()["reconnects_today"], 1)

    def test_ha_outage_does_not_trigger_recovery_with_healthy_tunnel(self):
        config = vpn_config(vpn_startup_grace_seconds=0)
        manager = agent.VpnRecoveryManager(config, self.state)
        with (
            patch.object(agent, "ping_host", return_value=True),
            patch.object(agent, "test_internet_without_vpn") as cycle,
            patch.object(agent, "send_json", side_effect=URLError("temporary failure")),
            patch.object(agent, "report_request_failure") as failure,
        ):
            for timestamp in (1000, 1030, 1060, 1090):
                self.clock.return_value = timestamp
                agent.send_heartbeat(config)
                manager.check_due()
            self.assertEqual(failure.call_count, 4)
            cycle.assert_not_called()
        self.assertIsNone(self.state.get("vpn_recovery_history"))

    def test_no_uplink_uses_backoff_and_never_reboots(self):
        config = vpn_config(vpn_startup_grace_seconds=0, vpn_failure_threshold=1, vpn_retries_before_reboot=1)
        manager = agent.VpnRecoveryManager(config, self.state)
        with (
            patch.object(agent, "ping_host", return_value=False),
            patch.object(agent, "test_internet_without_vpn", return_value=diagnostic(False)) as cycle,
            patch.object(agent, "run_power_command") as reboot,
        ):
            for timestamp in (1000, 1030, 1060, 1300):
                self.clock.return_value = timestamp
                manager.check_due()
            self.assertEqual(cycle.call_count, 2)
            reboot.assert_not_called()
        self.assertEqual(manager.metrics_payload()["reconnects_today"], 0)
        self.assertNotIn("vpn_recovered_at", self.state.get("vpn_recovery_history")[-1])

    def test_later_tunnel_reply_marks_recovery_not_ha_reply(self):
        config = vpn_config(vpn_startup_grace_seconds=0, vpn_failure_threshold=1)
        manager = agent.VpnRecoveryManager(config, self.state)
        with (
            patch.object(agent, "ping_host", side_effect=[False, True]),
            patch.object(agent, "test_internet_without_vpn", return_value=diagnostic(start="error")),
            patch.object(agent, "send_json", return_value={}),
        ):
            manager.check_due()
            agent.send_heartbeat(config)
            self.assertNotIn("vpn_recovered_at", self.state.get("vpn_recovery_history")[-1])
            self.clock.return_value = 1030
            manager.check_due()
        self.assertIn("vpn_recovered_at", self.state.get("vpn_recovery_history")[-1])

    def test_opt_in_reboot_requires_prior_failed_reconnect_and_uplink(self):
        config = vpn_config(vpn_startup_grace_seconds=0, vpn_failure_threshold=1, vpn_retries_before_reboot=1)
        manager = agent.VpnRecoveryManager(config, self.state)
        with (
            patch.object(agent, "ping_host", return_value=False),
            patch.object(agent, "test_internet_without_vpn", return_value=diagnostic()),
            patch.object(agent, "run_power_command", return_value=result()) as reboot,
        ):
            manager.check_due()
            reboot.assert_not_called()
            self.clock.return_value = 1060
            manager.check_due()
            reboot.assert_called_once()
        self.assertEqual(self.state.get("vpn_recovery_history")[-1]["reboot_result"], "completed")

    def test_local_and_unconfigured_openvpn_never_probe(self):
        for config in (vpn_config(connection_style="local"), vpn_config(vpn_type="openvpn")):
            with self.subTest(vpn_type=config.vpn_type, style=config.connection_style):
                manager = agent.VpnRecoveryManager(config, self.state)
                self.clock.return_value += 60
                with patch.object(agent, "ping_host") as ping:
                    manager.check_due()
                    ping.assert_not_called()

    def test_openvpn_uses_configured_device_not_service_instance(self):
        config = vpn_config(vpn_type="openvpn", vpn_name="example-profile", vpn_health_interface="tun-test",
                            vpn_startup_grace_seconds=0)
        with patch.object(agent, "ping_host", return_value=True) as ping:
            agent.VpnRecoveryManager(config, self.state).check_due()
            ping.assert_called_once_with(config.vpn_health_host, interface="tun-test")

    def test_uplink_test_always_restores_tunnel_even_when_ping_fails(self):
        config = vpn_config()
        with (
            patch.object(agent.SHUTDOWN_EVENT, "wait", return_value=False),
            patch.object(agent, "read_wireguard_endpoint", side_effect=[None, "203.0.113.1:51820"]),
            patch.object(agent, "run_power_command", side_effect=[result(), result()]) as command,
            patch.object(agent, "ping_host", return_value=False) as ping,
        ):
            data = agent.test_internet_without_vpn(config)
            ping.assert_called_once_with(config.internet_health_host)
            self.assertEqual([call.args[0][-2] for call in command.call_args_list], ["stop", "start"])
            self.assertFalse(data["internet_ok_without_vpn"])
            self.assertIsNone(data["wireguard_endpoint_changed"])
        self.assertIn("WireGuard endpoint changed: unknown", agent.format_vpn_recovery_history([data]))

    def test_stop_error_still_attempts_restart_without_claiming_unreachable_uplink(self):
        with (
            patch.object(agent, "read_wireguard_endpoint", return_value=None),
            patch.object(agent, "run_power_command", side_effect=[result("error"), result()]),
            patch.object(agent, "ping_host") as ping,
        ):
            data = agent.test_internet_without_vpn(vpn_config())
        ping.assert_not_called()
        self.assertEqual(data["tunnel_start_result"], "completed")
        self.assertIsNone(data["internet_ok_without_vpn"])

    def test_missing_uplink_target_skips_probe_and_blocks_reboot(self):
        config = vpn_config(internet_health_host=None, vpn_retries_before_reboot=1)
        with (
            patch.object(agent, "read_wireguard_endpoint", return_value=None),
            patch.object(agent, "run_power_command", side_effect=[result(), result()]) as command,
            patch.object(agent, "ping_host") as ping,
        ):
            data = agent.test_internet_without_vpn(config)
        ping.assert_not_called()
        self.assertEqual(command.call_count, 2)
        self.assertIsNone(data["internet_ok_without_vpn"])
        with patch.object(agent, "DEFAULT_INTERNET_HEALTH_HOST", None):
            self.assertIn("internet_health_host", dict(agent.validate_agent_config_details(config)))

    def test_shutdown_mid_diagnosis_still_starts_tunnel(self):
        def stop_or_start(command, _message, **_kwargs):
            if command[-2] == "stop":
                agent.SHUTDOWN_EVENT.set()
            return result()

        with (
            patch.object(agent, "read_wireguard_endpoint", return_value=None),
            patch.object(agent, "run_power_command", side_effect=stop_or_start) as command,
            patch.object(agent, "ping_host") as ping,
        ):
            data = agent.test_internet_without_vpn(vpn_config())
        ping.assert_not_called()
        self.assertEqual([call.args[0][-2] for call in command.call_args_list], ["stop", "start"])
        self.assertEqual(data["tunnel_start_result"], "completed")

    def test_interface_bound_ping_uses_literal_arguments(self):
        with patch.object(agent.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)) as run:
            self.assertTrue(agent.ping_host("192.0.2.1", interface="wg-test"))
        self.assertEqual(run.call_args.args[0][-4:], ["-I", "wg-test", "--", "192.0.2.1"])

    def test_existing_config_is_normalized_and_advanced_values_round_trip(self):
        path = self.state_path.with_name("agent.json")
        path.write_text(json.dumps({
            "nodeName": "example-node", "nodeUid": "example-id", "connectionStyle": "vpn",
            "vpnType": "wireguard", "vpnName": "wg-test", "vpnHealthHost": "192.0.2.1",
        }), encoding="utf-8")
        with patch.object(agent, "DEFAULT_CONFIG_PATH", path), patch.object(agent, "DEFAULT_INTERNET_HEALTH_HOST", "8.8.8.8"):
            config = agent.load_config()
            self.assertEqual(config.vpn_probe_interval_seconds, 30)
            self.assertEqual(config.vpn_startup_grace_seconds, 60)
            self.assertEqual(config.vpn_failure_threshold, 3)
            self.assertEqual(config.internet_health_host, "8.8.8.8")
            config, _ = agent.apply_config_field_value(config, "vpn_probe_interval_seconds", 15)
            agent.save_config(config)
            self.assertEqual(agent.load_config().vpn_probe_interval_seconds, 15)

    def test_empty_uplink_target_falls_back_but_explicit_target_is_preserved(self):
        with patch.object(agent, "DEFAULT_INTERNET_HEALTH_HOST", "8.8.8.8"):
            for value, expected in ((None, "8.8.8.8"), ("", "8.8.8.8"), ("198.51.100.1", "198.51.100.1")):
                with self.subTest(value=value):
                    config = agent.normalize_agent_config(vpn_config(internet_health_host=value))
                    self.assertEqual(config.internet_health_host, expected)

    def test_old_history_hides_webhook_and_does_not_claim_endpoint_change(self):
        rendered = agent.format_vpn_recovery_history([{
            "request_error": "timeout: https://ha.example.invalid/api/webhook/test-token",
            "wireguard_endpoint_after": "203.0.113.1:51820",
            "wireguard_endpoint_changed": True,
        }])
        self.assertNotIn("test-token", rendered)
        self.assertIn("WireGuard endpoint changed: unknown", rendered)
