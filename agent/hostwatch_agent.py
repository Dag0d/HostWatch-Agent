#!/usr/bin/env python3
"""HostWatch monitoring and command client for Linux hosts."""

from __future__ import annotations

import argparse
import concurrent.futures
import calendar
import hmac
import curses
import curses.textpad
import fcntl
import gzip
import hashlib
import json
import logging
import os
import re
import secrets
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import tarfile
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

# Installed entry points use isolated Python; import only root-owned siblings.
if __package__:
    from . import hw_helper, hw_transport, hw_update
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import hw_helper, hw_transport, hw_update

HostWatchRequestError = hw_transport.HostWatchRequestError
send_json = hw_transport.send_json
HELPER_OUTPUT = None
MANAGED = os.environ.get("HOSTWATCH_MANAGED") == "1"
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib import error, request
from urllib.parse import urlparse

AGENT_VERSION = "2026.12.4"
DEFAULT_CONFIG_PATH = Path(os.environ.get("HOSTWATCH_CONFIG_PATH", "/etc/hostwatch/agent.json"))
DEFAULT_STATE_PATH = Path(os.environ.get("HOSTWATCH_STATE_PATH", str(DEFAULT_CONFIG_PATH.with_suffix(".state.json"))))
DEFAULT_SERVICE_NAME = os.environ.get("HOSTWATCH_SERVICE_NAME", "hostwatch-agent.service")
DEFAULT_PAIRING_PORT = int(os.environ.get("HOSTWATCH_PAIRING_PORT", "48221"))
HEARTBEAT_INTERVAL_SECONDS = int(os.environ.get("HOSTWATCH_HEARTBEAT_INTERVAL_SECONDS", "30"))
METRICS_INTERVAL_SECONDS = int(os.environ.get("HOSTWATCH_METRICS_INTERVAL_SECONDS", "60"))
COMMAND_POLL_INTERVAL_SECONDS = int(os.environ.get("HOSTWATCH_COMMAND_POLL_INTERVAL_SECONDS", "15"))
PAIRING_TIMEOUT_SECONDS = 300
BOOTLOADER_CHECK_INTERVAL_SECONDS = 7 * 24 * 60 * 60
APT_UPDATE_FRESH_SECONDS = 30 * 60
VPN_PROBE_INTERVAL_SECONDS = 30
VPN_STARTUP_GRACE_SECONDS = 60
VPN_RECOVERY_FAILURE_THRESHOLD = max(1, int(os.environ.get("HOSTWATCH_VPN_RECOVERY_FAILURE_THRESHOLD", "3")))
VPN_RECOVERY_COOLDOWN_SECONDS = int(os.environ.get("HOSTWATCH_VPN_RECOVERY_COOLDOWN_SECONDS", "45"))
VPN_INTERNET_DOWN_RECHECK_SECONDS = int(os.environ.get("HOSTWATCH_VPN_INTERNET_DOWN_RECHECK_SECONDS", "300"))
VPN_RECOVERY_HISTORY_LIMIT = int(os.environ.get("HOSTWATCH_VPN_RECOVERY_HISTORY_LIMIT", "3"))
DEFAULT_INTERNET_HEALTH_HOST = os.environ.get("HOSTWATCH_INTERNET_HEALTH_HOST", "8.8.8.8") or None
RPI_NOTES_URL_TEMPLATE = "https://raw.githubusercontent.com/raspberrypi/rpi-eeprom/refs/heads/master/firmware-{chip}/release-notes.md"
RPI_EEPROM_TARBALL_URL = "https://github.com/raspberrypi/rpi-eeprom/archive/refs/heads/master.tar.gz"
RPI_EEPROM_DEST_ROOT = Path("/lib/firmware/raspberrypi")
RPI_EEPROM_TRACKS = ("latest", "default")
RPI_EEPROM_CONFIG_PATH = Path("/etc/default/rpi-eeprom-update")
RPI_EEPROM_TRACK_VAR = "FIRMWARE_RELEASE_STATUS"
RPI_EEPROM_TRACK_ALIASES = ("FIRMWARE_RELEASE",)
RPI_EEPROM_FLASHROM_VAR = "RPI_EEPROM_USE_FLASHROM"

LOG_FORMAT = "%(asctime)s %(levelname)s [hostwatch-agent] %(message)s"

logging.basicConfig(level=os.environ.get("HOSTWATCH_LOG_LEVEL", "INFO").upper(), format=LOG_FORMAT)
LOGGER = logging.getLogger("hostwatch-agent")
SHUTDOWN_EVENT = threading.Event()


@dataclass
class AgentConfig:
    node_name: str
    node_uid: str
    ha_url: str | None = None
    ha_url_mode: str = "local"
    heartbeat_webhook_url: str | None = None
    metrics_webhook_url: str | None = None
    command_result_webhook_url: str | None = None
    command_poll_webhook_url: str | None = None
    node_id: str | None = None
    node_secret: str | None = None
    allowed_ha_name: str | None = None
    hardware_profile: str = "auto"
    raspberry_model_override: str | None = None
    temperature_source: str = "auto"
    temperature_path: str | None = None
    primary_interface: str = "auto"
    extra_interfaces: list[str] | None = None
    connection_style: str = "local"
    vpn_type: str | None = None
    vpn_name: str | None = None
    vpn_health_host: str | None = None
    vpn_health_interface: str | None = None
    vpn_probe_interval_seconds: int = VPN_PROBE_INTERVAL_SECONDS
    vpn_startup_grace_seconds: int = VPN_STARTUP_GRACE_SECONDS
    vpn_failure_threshold: int = VPN_RECOVERY_FAILURE_THRESHOLD
    internet_health_host: str | None = DEFAULT_INTERNET_HEALTH_HOST
    vpn_retries_before_reboot: int = 0
    vpn_max_reboots_per_day: int = 1


@dataclass(frozen=True)
class ConfigField:
    key: str
    label: str
    kind: str = "text"
    choices: tuple[str, ...] | None = None


class ConfigValidationError(ValueError):
    def __init__(self, errors: list[str]) -> None:
        super().__init__("\n".join(errors))
        self.errors = errors


@dataclass
class PairingSession:
    code: str
    expires_at: float
    approved: bool = False
    request_id: str | None = None
    requested_ha_name: str | None = None
    requested_ha_url: str | None = None
    requester_ip: str | None = None


class AgentStateStore:
    def __init__(self) -> None:
        self.path = DEFAULT_STATE_PATH
        self._lock = threading.Lock()
        self._data = self._load()

    def _load(self) -> dict[str, Any]:
        if not self.path.exists():
            return {}
        try:
            return json.loads(self.path.read_text(encoding="utf8"))
        except (OSError, ValueError):
            return {}

    def get(self, key: str, default: Any = None) -> Any:
        with self._lock:
            return self._data.get(key, default)

    def set(self, key: str, value: Any) -> None:
        with self._lock:
            self._data[key] = value
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(dir=self.path.parent, delete=False) as handle:
                handle.write(json.dumps(self._data, indent=2).encode())
            os.replace(handle.name, self.path)


def valid_run_id(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{32}", value) is not None


def open_run_file(path: Path, mode: str):
    def opener(name, flags):
        return os.open(name, flags | os.O_NOFOLLOW, 0o600)
    return open(path, mode, encoding="utf8", errors="replace", opener=opener)


class CommandOutputStore:
    """Store recent command output locally on the node."""

    def __init__(self) -> None:
        self.path = DEFAULT_STATE_PATH.parent / "command-runs"
        self.path.mkdir(mode=0o700, parents=True, exist_ok=True)
        if self.path.is_symlink():
            raise OSError("Invalid command history directory")
        os.chmod(self.path, 0o700)

    def append(self, command: dict[str, Any], output: str) -> None:
        run_id = command.get("run_id")
        command_type = command.get("type")
        if not valid_run_id(run_id) or not isinstance(command_type, str):
            return
        log_path = self.path / f"{run_id}.log"
        meta_path = self.path / f"{run_id}.json"
        with open_run_file(log_path, "a") as handle:
            handle.write(output)
            os.fchmod(handle.fileno(), 0o600)
        if not meta_path.exists():
            meta = {
                "run_id": run_id,
                "command_type": command_type,
                "created_at": command.get("requested_at") or iso_timestamp(time.time()),
            }
            with open_run_file(meta_path, "x") as handle:
                json.dump(meta, handle)
        self._prune(command_type)

    def read(self, run_id: Any) -> str | None:
        if not valid_run_id(run_id):
            return None
        try:
            with open_run_file(self.path / f"{run_id}.log", "r") as handle:
                return handle.read(131072)
        except OSError:
            return None

    def _prune(self, command_type: str) -> None:
        items: list[dict[str, Any]] = []
        for meta_path in self.path.glob("*.json"):
            try:
                if not valid_run_id(meta_path.stem):
                    continue
                with open_run_file(meta_path, "r") as handle:
                    meta = json.load(handle)
            except (OSError, ValueError):
                continue
            if meta.get("command_type") == command_type:
                meta["_meta_path"] = meta_path
                items.append(meta)
        items.sort(key=lambda item: item.get("created_at", ""), reverse=True)
        for item in items[2:]:
            meta_path = item["_meta_path"]
            run_id = item.get("run_id")
            if valid_run_id(run_id) and run_id == meta_path.stem:
                (self.path / f"{run_id}.log").unlink(missing_ok=True)
            meta_path.unlink(missing_ok=True)


class VpnRecoveryManager:
    """Monitor the configured VPN path independently of HA connectivity."""

    def __init__(self, config: AgentConfig, state: AgentStateStore) -> None:
        self.config = config
        self._state = state
        self._consecutive_failures = 0
        self._reconnect_attempts_since_success = 0
        self._next_probe_at = time.monotonic() + config.vpn_startup_grace_seconds
        self._next_recovery_at = 0.0

    @property
    def enabled(self) -> bool:
        return (
            self.config.connection_style == "vpn"
            and bool(self.config.vpn_type)
            and bool(self.config.vpn_name)
            and bool(self.config.vpn_health_host)
        )

    def _record_healthy(self) -> None:
        self._consecutive_failures = 0
        self._reconnect_attempts_since_success = 0
        self._mark_last_pending_entry_recovered()

    def check_due(self) -> None:
        if not self.enabled or SHUTDOWN_EVENT.is_set():
            return
        now = time.monotonic()
        if now < self._next_probe_at:
            return
        if not shutil.which("ping"):
            LOGGER.warning("VPN watchdog cannot run: ping is not installed")
            self._next_probe_at = now + max(self.config.vpn_probe_interval_seconds, 300)
            return
        interface = self.config.vpn_name if self.config.vpn_type == "wireguard" else self.config.vpn_health_interface
        if not interface:
            LOGGER.warning("VPN watchdog requires vpnHealthInterface for OpenVPN")
            self._next_probe_at = now + max(self.config.vpn_probe_interval_seconds, 300)
            return
        self._next_probe_at = now + self.config.vpn_probe_interval_seconds
        if ping_host(self.config.vpn_health_host, interface=interface):
            self._record_healthy()
            return
        self._consecutive_failures += 1
        if self._consecutive_failures < self.config.vpn_failure_threshold or now < self._next_recovery_at:
            return
        if SHUTDOWN_EVENT.is_set():
            return
        self._consecutive_failures = 0
        delay = self._attempt_recovery(interface)
        now = time.monotonic()
        self._next_recovery_at = now + delay
        self._next_probe_at = now + self.config.vpn_probe_interval_seconds

    def run(self) -> None:
        """Check the tunnel even while the agent is busy with HA or maintenance."""
        while not SHUTDOWN_EVENT.is_set():
            try:
                self.check_due()
            except OSError:
                LOGGER.exception("VPN watchdog check failed")
                self._next_probe_at = time.monotonic() + self.config.vpn_probe_interval_seconds
            SHUTDOWN_EVENT.wait(max(0.1, self._next_probe_at - time.monotonic()))

    def metrics_payload(self) -> dict[str, Any] | None:
        if not self.enabled:
            return None
        payload = self._current_payload(time.time())
        return {
            "reconnects_today": payload.get("reconnects_today", 0),
            "last_reconnect_at": payload.get("last_reconnect_at"),
        }

    def _attempt_recovery(self, interface: str) -> int:
        now = time.time()
        payload = self._current_payload(now)
        payload["last_diagnosis_at"] = iso_timestamp(now)
        history_entry: dict[str, Any] = {
            "started_at": iso_timestamp(now),
            "trigger": "vpn_health_probe",
            "vpn_type": self.config.vpn_type,
            "vpn_name": self.config.vpn_name,
            "vpn_health_interface": interface,
            "vpn_health_host": self.config.vpn_health_host,
            "vpn_health_ok": False,
            "internet_health_host": self.config.internet_health_host,
        }
        diagnostic = test_internet_without_vpn(self.config)
        history_entry.update(diagnostic)
        started = diagnostic["tunnel_start_result"] == "completed"
        healthy = started and ping_host(self.config.vpn_health_host, interface=interface)
        history_entry["vpn_health_ok_after"] = healthy if started else None
        uplink = diagnostic["internet_ok_without_vpn"]
        cycled = diagnostic["tunnel_stop_result"] == "completed"
        if cycled and (uplink is True or healthy):
            payload["last_reconnect_at"] = iso_timestamp(now)
            payload["reconnects_today"] = int(payload.get("reconnects_today", 0)) + 1
        if healthy:
            self._record_healthy()
            history_entry["vpn_recovered_at"] = iso_timestamp(time.time())
        payload["connectivity_state"] = "vpn_healthy" if healthy else "vpn_unreachable"
        self._state.set("vpn_recovery", payload)
        if not cycled and healthy:
            history_entry["action"] = "tunnel_started"
        elif not cycled:
            history_entry["action"] = "tunnel_stop_failed"
        elif not started:
            history_entry["action"] = "tunnel_start_failed"
        else:
            history_entry["action"] = "tunnel_down_up"
        if cycled and uplink is True and not healthy:
            retries = self.config.vpn_retries_before_reboot
            if retries > 0 and self._reconnect_attempts_since_success >= retries and not SHUTDOWN_EVENT.is_set():
                self._maybe_reboot_after_failed_retries(history_entry)
            self._reconnect_attempts_since_success += 1
        history_entry["ended_at"] = iso_timestamp(time.time())
        self._append_history_entry(history_entry, pending_recovery=not healthy)
        LOGGER.log(logging.INFO if healthy else logging.WARNING,
                   "VPN watchdog: action=%s, uplink=%s, tunnel reachable after=%s",
                   history_entry["action"], format_bool(uplink), format_bool(history_entry["vpn_health_ok_after"]))
        return VPN_RECOVERY_COOLDOWN_SECONDS if healthy or uplink is True else VPN_INTERNET_DOWN_RECHECK_SECONDS

    def _maybe_reboot_after_failed_retries(self, history_entry: dict[str, Any]) -> None:
        now = time.time()
        payload = self._current_payload(now)
        if self.config.vpn_max_reboots_per_day > 0 and int(payload.get("auto_reboots_today", 0)) >= self.config.vpn_max_reboots_per_day:
            history_entry["reboot_result"] = "daily_limit_reached"
            LOGGER.warning("VPN still unreachable, but the daily auto-reboot limit has been reached")
            return
        LOGGER.warning("VPN still unreachable after repeated reconnect attempts; rebooting the node")
        result = run_power_command(["systemctl", "reboot", "--no-block"], "Automatic reboot triggered")
        history_entry["reboot_result"] = result["status"]
        history_entry["reboot_message"] = result["message"].strip()
        if result["status"] == "completed":
            payload["last_auto_reboot_at"] = iso_timestamp(now)
            payload["auto_reboots_today"] = int(payload.get("auto_reboots_today", 0)) + 1
            self._state.set("vpn_recovery", payload)
            SHUTDOWN_EVENT.set()
        else:
            LOGGER.warning("Automatic reboot failed: %s", result["message"].strip())

    def _current_payload(self, now: float) -> dict[str, Any]:
        existing = self._state.get("vpn_recovery", {})
        payload = dict(existing) if isinstance(existing, dict) else {}
        today = time.strftime("%Y-%m-%d", time.localtime(now))
        if payload.get("day") != today:
            payload["day"] = today
            payload["reconnects_today"] = 0
            payload["auto_reboots_today"] = 0
        return payload

    def _append_history_entry(self, entry: dict[str, Any], *, pending_recovery: bool = False) -> None:
        history = self._state.get("vpn_recovery_history", [])
        items = list(history) if isinstance(history, list) else []
        entry_id = uuid.uuid4().hex
        items.append({"id": entry_id, **entry})
        self._state.set("vpn_recovery_history", items[-VPN_RECOVERY_HISTORY_LIMIT:])
        if pending_recovery:
            self._state.set("vpn_recovery_pending_id", entry_id)
        else:
            self._state.set("vpn_recovery_pending_id", None)

    def _mark_last_pending_entry_recovered(self) -> None:
        pending_id = self._state.get("vpn_recovery_pending_id")
        if not isinstance(pending_id, str) or not pending_id:
            return
        history = self._state.get("vpn_recovery_history", [])
        if not isinstance(history, list):
            self._state.set("vpn_recovery_pending_id", None)
            return
        updated = False
        recovered_at = iso_timestamp(time.time())
        for item in history:
            if not isinstance(item, dict) or item.get("id") != pending_id or item.get("trigger") != "vpn_health_probe":
                continue
            history = [
                {**entry, "vpn_recovered_at": recovered_at} if entry is item else entry
                for entry in history
            ]
            updated = True
            break
        if updated:
            self._state.set("vpn_recovery_history", history[-VPN_RECOVERY_HISTORY_LIMIT:])
        self._state.set("vpn_recovery_pending_id", None)


class DiscoveryHandle:
    def __init__(self, process: subprocess.Popen[str] | None, service_name: str | None) -> None:
        self._process = process
        self.service_name = service_name

    def stop(self) -> None:
        if self._process and self._process.poll() is None:
            self._process.terminate()
            try:
                self._process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self._process.kill()





class SystemMetricsCollector:
    def __init__(self, config: AgentConfig) -> None:
        self.config = config
        self._state = AgentStateStore()
        self._vpn_recovery = VpnRecoveryManager(config, self._state)
        self._previous_cpu: tuple[int, int] | None = None
        self._apt_cache_checked_at = 0.0
        self._apt_cache_count: int | None = None
        self._boot_time = self._read_boot_time()

    def collect(self) -> dict[str, Any]:
        platform = detect_platform(self.config)
        metrics = {
            "cpu": self._collect_cpu(),
            "memory": self._collect_memory(),
            "filesystem": self._collect_filesystem(),
            "temperature": self._collect_temperature(),
            "updates": self._collect_updates(platform["capabilities"]["apt"]),
            "boot_time": self._boot_time,
            "bootloader": self._collect_bootloader(platform["capabilities"]["raspberryPiBootloader"]),
        }
        vpn_recovery = self._vpn_recovery.metrics_payload()
        if vpn_recovery:
            metrics["vpn_recovery"] = vpn_recovery
        return {"metrics": metrics, "platform": platform["platform"]}

    def _collect_cpu(self) -> dict[str, Any]:
        with Path("/proc/stat").open("r", encoding="utf8") as handle:
            first = handle.readline().strip().split()
        values = [int(value) for value in first[1:]]
        idle = values[3] + values[4]
        total = sum(values)
        usage_percent = 0.0
        if self._previous_cpu:
            total_diff = total - self._previous_cpu[1]
            idle_diff = idle - self._previous_cpu[0]
            if total_diff > 0:
                usage_percent = round(((total_diff - idle_diff) / total_diff) * 100, 2)
        self._previous_cpu = (idle, total)
        load1, load5, load15 = os.getloadavg()
        return {
            "usage_percent": usage_percent,
            "load_1m": round(load1, 2),
            "load_5m": round(load5, 2),
            "load_15m": round(load15, 2),
            "cores": os.cpu_count() or 1,
        }

    @staticmethod
    def _read_boot_time() -> str | None:
        """Read the kernel's boot timestamp once per agent process."""
        try:
            with Path("/proc/stat").open("r", encoding="utf8") as handle:
                for line in handle:
                    if line.startswith("btime "):
                        return iso_timestamp(int(line.removeprefix("btime ")))
        except (OSError, ValueError):
            return None
        return None

    def _collect_memory(self) -> dict[str, Any]:
        meminfo: dict[str, int] = {}
        with Path("/proc/meminfo").open("r", encoding="utf8") as handle:
            for line in handle:
                key, raw_value = line.split(":", 1)
                meminfo[key] = int(raw_value.strip().split()[0]) * 1024
        total = meminfo.get("MemTotal", 0)
        available = meminfo.get("MemAvailable", meminfo.get("MemFree", 0))
        used = max(total - available, 0)
        return {
            "total_bytes": total,
            "used_bytes": used,
            "available_bytes": available,
            "used_percent": round((used / total) * 100, 2) if total else 0,
        }

    def _collect_filesystem(self) -> dict[str, Any]:
        usage = shutil.disk_usage("/")
        return {
            "root": {
                "total_bytes": usage.total,
                "used_bytes": usage.used,
                "available_bytes": usage.free,
                "used_percent": round((usage.used / usage.total) * 100, 2) if usage.total else 0,
            }
        }

    def _collect_temperature(self) -> dict[str, Any]:
        cpu_celsius = read_cpu_temperature_celsius(self.config)
        return {"cpu_celsius": cpu_celsius}

    def _collect_updates(self, apt_supported: bool) -> dict[str, Any]:
        if not apt_supported:
            return {
                "apt": {
                    "supported": False,
                    "upgradable_count": None,
                    "checked_at": None,
                    "last_upgraded_at": None,
                },
                "apt_update": {
                    "supported": False,
                    "checked_at": None,
                    "last_upgraded_at": None,
                    "upgradable_count": None,
                    "updates_available": False,
                    "preview": None,
                },
            }
        cached = self._state.get("apt", {})
        cached_checked_at = cached.get("checked_at")
        last_upgraded_at = cached.get("last_upgraded_at")
        if not isinstance(last_upgraded_at, str):
            last_upgraded_at = read_last_apt_upgrade_at()
        checked_epoch = parse_iso_timestamp(cached_checked_at) if isinstance(cached_checked_at, str) else 0.0
        if cached and checked_epoch:
            self._apt_cache_checked_at = checked_epoch
            self._apt_cache_count = cached.get("upgradable_count")
        if cached and not is_apt_check_due(cached_checked_at):
            if cached.get("last_upgraded_at") != last_upgraded_at:
                cached = dict(cached)
                cached["last_upgraded_at"] = last_upgraded_at
                self._state.set("apt", cached)
            return {
                "apt": cached,
                "apt_update": self._collect_apt_update_snapshot(last_upgraded_at),
            }
        now = time.time()
        if self._apt_cache_checked_at and not is_apt_check_due(iso_timestamp(self._apt_cache_checked_at)):
            return {
                "apt": {
                    "supported": True,
                    "upgradable_count": self._apt_cache_count,
                    "checked_at": iso_timestamp(self._apt_cache_checked_at),
                    "last_upgraded_at": last_upgraded_at,
                }
                ,
                "apt_update": self._collect_apt_update_snapshot(last_upgraded_at),
            }
        try:
            result = subprocess.run(
                ["apt", "list", "--upgradable"],
                check=False,
                capture_output=True,
                text=True,
                timeout=10,
            )
            lines = [
                line.strip()
                for line in result.stdout.splitlines()
                if line.strip() and not line.startswith("Listing...")
            ]
            self._apt_cache_count = len(lines)
        except (subprocess.SubprocessError, FileNotFoundError):
            self._apt_cache_count = None
        self._apt_cache_checked_at = now
        payload = {
            "supported": True,
            "upgradable_count": self._apt_cache_count,
            "checked_at": iso_timestamp(self._apt_cache_checked_at),
            "last_upgraded_at": last_upgraded_at,
        }
        self._state.set("apt", payload)
        LOGGER.info("APT check completed: %s upgradable package(s)", self._apt_cache_count)
        return {
            "apt": payload,
            "apt_update": self._collect_apt_update_snapshot(last_upgraded_at),
        }

    def _collect_apt_update_snapshot(self, last_upgraded_at: str | None) -> dict[str, Any]:
        """Return the explicit APT update snapshot used by the HA update entity."""
        cached = self._state.get("apt_update", {})
        payload = dict(cached) if isinstance(cached, dict) else {}
        payload["supported"] = True
        payload["last_upgraded_at"] = last_upgraded_at
        checked_at = payload.get("checked_at")
        if not isinstance(checked_at, str) or not checked_at:
            payload["checked_at"] = last_upgraded_at
            payload["updates_available"] = False
            payload["upgradable_count"] = 0
            payload["preview"] = None
            self._state.set("apt_update", payload)
            return payload
        if (
            payload.get("updates_available") is True
            and isinstance(last_upgraded_at, str)
            and parse_iso_timestamp(last_upgraded_at) >= parse_iso_timestamp(checked_at)
        ):
            payload["checked_at"] = last_upgraded_at
            payload["updates_available"] = False
            payload["upgradable_count"] = 0
            payload["preview"] = "No packages are currently pending upgrade.\n"
            self._state.set("apt_update", payload)
        return payload

    def _collect_bootloader(self, bootloader_supported: bool) -> dict[str, Any]:
        if not bootloader_supported:
            return {"supported": False, "status": None, "checked_at": None}
        return collect_raspberry_bootloader_status(self.config, self._state)


class PairingServer:
    def __init__(self, config: AgentConfig, port: int, ssdp_uuid: str, description_port: int) -> None:
        self.config = config
        self.description_port = description_port
        self.port = port
        self.ssdp_uuid = ssdp_uuid
        self.session = PairingSession(code=create_pairing_code(), expires_at=time.time() + PAIRING_TIMEOUT_SECONDS)
        self._pair_lock = threading.Lock()
        self._consumed = False
        self._request_event = threading.Event()
        self._closed_event = threading.Event()
        self._cert_dir = Path(tempfile.mkdtemp(prefix="hostwatch-pairing-"))
        self._httpd = self._build_server()
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        shutil.rmtree(self._cert_dir, ignore_errors=True)
        self._closed_event.set()

    def wait_for_request(self, timeout: int = PAIRING_TIMEOUT_SECONDS) -> PairingSession:
        if not self._request_event.wait(timeout=timeout):
            raise TimeoutError("Pairing request timed out")
        return self.session

    def wait_until_closed(self, timeout: int = 10) -> None:
        self._closed_event.wait(timeout=timeout)

    def approve(self) -> None:
        with self._pair_lock:
            self.session.approved = bool(self.session.request_id and time.time() < self.session.expires_at)

    def _build_server(self) -> ThreadingHTTPServer:
        generate_self_signed_cert(self._cert_dir)
        cert = ssl.PEM_cert_to_DER_cert((self._cert_dir / "pairing.crt").read_text())
        self.session.code = hashlib.sha256(cert).hexdigest() + "." + self.session.code

        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/description.xml":
                    self._send_xml(device_description_xml(outer))
                    return
                if self.path != "/api/hostwatch/pairing/info":
                    self.send_error(404)
                    return
                self._send_json(
                    200,
                    {
                        "node_uid": outer.config.node_uid,
                        "node_name": outer.config.node_name,
                        "ha_url_mode": outer.config.ha_url_mode,
                        "protocol": 2,
                        "expires_at": iso_timestamp(outer.session.expires_at),
                        **detect_platform(outer.config),
                    },
                )

            def do_POST(self) -> None:  # noqa: N802
                try:
                    payload = self._read_json()
                    with outer._pair_lock:
                        if outer._consumed or time.time() >= outer.session.expires_at:
                            self.send_error(410)
                            return
                        self._pair(payload)
                except (ValueError, TypeError, KeyError):
                    self.send_error(400)

            def _pair(self, payload: dict) -> None:
                if self.path == "/api/hostwatch/pairing/request":
                    if outer.session.request_id or not hmac.compare_digest(
                        outer.session.code, payload["pairing_code"]
                    ):
                        self.send_error(403)
                        return
                    url = payload["ha_url"]
                    parsed = urlparse(url)
                    if (parsed.scheme not in {"https", "http"} or not parsed.hostname
                            or parsed.username or parsed.query or parsed.fragment
                            or not url.isprintable() or not payload["ha_name"].isprintable()):
                        raise ValueError
                    outer.session.request_id = str(uuid.uuid4())
                    outer.session.requested_ha_name = payload.get("ha_name")
                    outer.session.requested_ha_url = payload.get("ha_url")
                    outer.session.requester_ip = self.client_address[0]
                    outer._request_event.set()
                    self._send_json(
                        200,
                        {
                            "request_id": outer.session.request_id,
                            "status": "pending_approval",
                            "protocol": 2,
                        },
                    )
                    return
                if self.path == "/api/hostwatch/pairing/complete":
                    if not outer.session.approved:
                        self._send_json(409, {"error": "approval_required"})
                        return
                    if payload.get("request_id") != outer.session.request_id:
                        self._send_json(400, {"error": "request_mismatch"})
                        return
                    if (payload["ha_url"] != outer.session.requested_ha_url
                            or payload["ha_name"] != outer.session.requested_ha_name
                            or not re.fullmatch("[0-9a-f]{64}", payload["node_secret"])):
                        raise ValueError
                    urls = {payload[f"{kind}_webhook_url"] for kind in (
                        "heartbeat", "metrics", "command_result", "command_poll"
                    )}
                    pattern = re.escape(payload["ha_url"]) + r"/api/webhook/[0-9a-f]{32}"
                    if len(urls) != 4 or not all(re.fullmatch(pattern, url) for url in urls):
                        raise ValueError
                    next_config = AgentConfig(
                        node_name=outer.config.node_name,
                        node_uid=outer.config.node_uid,
                        ha_url=payload.get("ha_url"),
                        ha_url_mode=outer.config.ha_url_mode,
                        heartbeat_webhook_url=payload.get("heartbeat_webhook_url"),
                        metrics_webhook_url=payload.get("metrics_webhook_url"),
                        command_result_webhook_url=payload.get("command_result_webhook_url"),
                        command_poll_webhook_url=payload.get("command_poll_webhook_url"),
                        node_id=payload.get("node_id"),
                        node_secret=payload.get("node_secret"),
                        allowed_ha_name=payload.get("ha_name"),
                        hardware_profile=outer.config.hardware_profile,
                        raspberry_model_override=outer.config.raspberry_model_override,
                        temperature_source=outer.config.temperature_source,
                        temperature_path=outer.config.temperature_path,
                        primary_interface=outer.config.primary_interface,
                        extra_interfaces=outer.config.extra_interfaces,
                        connection_style=outer.config.connection_style,
                        vpn_type=outer.config.vpn_type,
                        vpn_name=outer.config.vpn_name,
                        vpn_health_host=outer.config.vpn_health_host,
                        vpn_health_interface=outer.config.vpn_health_interface,
                        vpn_probe_interval_seconds=outer.config.vpn_probe_interval_seconds,
                        vpn_startup_grace_seconds=outer.config.vpn_startup_grace_seconds,
                        vpn_failure_threshold=outer.config.vpn_failure_threshold,
                        internet_health_host=outer.config.internet_health_host,
                        vpn_retries_before_reboot=outer.config.vpn_retries_before_reboot,
                        vpn_max_reboots_per_day=outer.config.vpn_max_reboots_per_day,
                    )
                    save_config(next_config)
                    outer._consumed = True
                    self._send_json(
                        200,
                        {
                            "status": "paired",
                            **detect_platform(next_config),
                        },
                    )
                    threading.Thread(target=outer._delayed_stop, daemon=True).start()
                    return
                self.send_error(404)

            def log_message(self, format: str, *args: object) -> None:
                return

            def _read_json(self) -> dict[str, Any]:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 16384:
                    raise ValueError
                raw = self.rfile.read(length)
                return json.loads(raw.decode("utf8"))

            def _send_json(self, status: int, payload: dict[str, Any]) -> None:
                body = json.dumps(payload).encode("utf8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _send_xml(self, body: str) -> None:
                encoded = body.encode("utf8")
                self.send_response(200)
                self.send_header("Content-Type", "text/xml")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

        httpd = ThreadingHTTPServer(("0.0.0.0", self.port), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self._cert_dir / "pairing.crt", self._cert_dir / "pairing.key")
        httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
        return httpd

    def _delayed_stop(self) -> None:
        time.sleep(0.25)
        self.stop()


def load_config() -> AgentConfig:
    if not DEFAULT_CONFIG_PATH.exists():
        return AgentConfig(node_name=default_node_name(), node_uid=stable_node_uid())
    data = json.loads(DEFAULT_CONFIG_PATH.read_text(encoding="utf8"))
    config = normalize_agent_config(
        AgentConfig(
        node_name=data.get("nodeName", default_node_name()),
        node_uid=data.get("nodeUid", stable_node_uid()),
        ha_url=data.get("haUrl"),
        ha_url_mode=data.get("haUrlMode", "local"),
        heartbeat_webhook_url=data.get("heartbeatWebhookUrl"),
        metrics_webhook_url=data.get("metricsWebhookUrl"),
        command_result_webhook_url=data.get("commandResultWebhookUrl"),
        command_poll_webhook_url=data.get("commandPollWebhookUrl"),
        node_id=data.get("nodeId"),
        node_secret=data.get("nodeSecret"),
        allowed_ha_name=data.get("allowedHaName"),
        hardware_profile=data.get("hardwareProfile", "auto"),
        raspberry_model_override=data.get("raspberryModelOverride"),
        temperature_source=data.get("temperatureSource", "auto"),
        temperature_path=data.get("temperaturePath"),
        primary_interface=data.get("primaryInterface", "auto"),
        extra_interfaces=data.get("extraInterfaces", []),
        connection_style=data.get("connectionStyle", "local"),
        vpn_type=data.get("vpnType"),
        vpn_name=data.get("vpnName"),
        vpn_health_host=data.get("vpnHealthHost"),
        vpn_health_interface=data.get("vpnHealthInterface"),
        vpn_probe_interval_seconds=data.get("vpnProbeIntervalSeconds", VPN_PROBE_INTERVAL_SECONDS),
        vpn_startup_grace_seconds=data.get("vpnStartupGraceSeconds", VPN_STARTUP_GRACE_SECONDS),
        vpn_failure_threshold=data.get("vpnFailureThreshold", VPN_RECOVERY_FAILURE_THRESHOLD),
        internet_health_host=data.get("internetHealthHost", DEFAULT_INTERNET_HEALTH_HOST),
        vpn_retries_before_reboot=max(0, parse_int_value(data.get("vpnRetriesBeforeReboot"), 0)),
        vpn_max_reboots_per_day=max(0, parse_int_value(data.get("vpnMaxRebootsPerDay"), 1)),
        )
    )
    if os.access(DEFAULT_CONFIG_PATH, os.W_OK) and config_to_payload(config) != data:
        try:
            save_config(config)
        except ConfigValidationError as exc:
            LOGGER.warning("Config auto-heal skipped because the current config is invalid: %s", "; ".join(exc.errors))
    return config


def save_config(config: AgentConfig) -> None:
    errors = validate_agent_config(config)
    if errors:
        raise ConfigValidationError(errors)
    DEFAULT_CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    payload = config_to_payload(config)
    with tempfile.NamedTemporaryFile(dir=DEFAULT_CONFIG_PATH.parent, delete=False) as handle:
        handle.write(json.dumps(payload, indent=2).encode())
        if MANAGED:
            import grp
            os.fchown(handle.fileno(), 0, grp.getgrnam("hostwatch").gr_gid)
            os.fchmod(handle.fileno(), 0o640)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(handle.name, DEFAULT_CONFIG_PATH)


def config_to_payload(config: AgentConfig) -> dict[str, Any]:
    normalized = normalize_agent_config(config)
    return {
        "nodeName": normalized.node_name,
        "nodeUid": normalized.node_uid,
        "haUrl": normalized.ha_url,
        "haUrlMode": normalized.ha_url_mode,
        "heartbeatWebhookUrl": normalized.heartbeat_webhook_url,
        "metricsWebhookUrl": normalized.metrics_webhook_url,
        "commandResultWebhookUrl": normalized.command_result_webhook_url,
        "commandPollWebhookUrl": normalized.command_poll_webhook_url,
        "nodeId": normalized.node_id,
        "nodeSecret": normalized.node_secret,
        "allowedHaName": normalized.allowed_ha_name,
        "hardwareProfile": normalized.hardware_profile,
        "raspberryModelOverride": normalized.raspberry_model_override,
        "temperatureSource": normalized.temperature_source,
        "temperaturePath": normalized.temperature_path,
        "primaryInterface": normalized.primary_interface,
        "extraInterfaces": normalized.extra_interfaces or [],
        "connectionStyle": normalized.connection_style,
        "vpnType": normalized.vpn_type,
        "vpnName": normalized.vpn_name,
        "vpnHealthHost": normalized.vpn_health_host,
        "vpnHealthInterface": normalized.vpn_health_interface,
        "vpnProbeIntervalSeconds": normalized.vpn_probe_interval_seconds,
        "vpnStartupGraceSeconds": normalized.vpn_startup_grace_seconds,
        "vpnFailureThreshold": normalized.vpn_failure_threshold,
        "internetHealthHost": normalized.internet_health_host,
        "vpnRetriesBeforeReboot": max(0, int(normalized.vpn_retries_before_reboot)),
        "vpnMaxRebootsPerDay": max(0, int(normalized.vpn_max_reboots_per_day)),
    }


def validate_agent_config_details(config: AgentConfig) -> list[tuple[str, str]]:
    normalized = normalize_agent_config(config)
    errors: list[tuple[str, str]] = []
    if normalized.temperature_source == "path" and not normalized.temperature_path:
        errors.append(("temperature_path", "Temperature source 'path' requires a temperature file path."))
    if normalized.connection_style == "vpn":
        if not normalized.vpn_type:
            errors.append(("vpn_type", "VPN connection style requires a VPN type."))
        if not normalized.vpn_name:
            errors.append(("vpn_name", "VPN connection style requires a VPN connection name/interface."))
        elif not re.fullmatch(r"[A-Za-z0-9_.@-]+", normalized.vpn_name):
            errors.append(("vpn_name", "VPN connection name/interface may contain only letters, digits, '.', '_', '@', and '-'."))
        if not normalized.vpn_health_host:
            errors.append(("vpn_health_host", "VPN connection style requires a VPN health host or IP address."))
        if normalized.vpn_retries_before_reboot and not normalized.internet_health_host:
            errors.append(("internet_health_host", "An internet health host is required to enable automatic reboot."))
        if normalized.vpn_health_interface and not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", normalized.vpn_health_interface):
            errors.append(("vpn_health_interface", "VPN health interface must be a valid Linux interface name."))
    return errors


def validate_agent_config(config: AgentConfig) -> list[str]:
    return [message for _key, message in validate_agent_config_details(config)]


def normalize_agent_config(config: AgentConfig) -> AgentConfig:
    node_name = normalize_text_value(config.node_name, default_node_name())
    node_uid = normalize_text_value(config.node_uid, stable_node_uid())
    ha_url_mode = normalize_choice_value(config.ha_url_mode, ("local", "external"), "local")
    hardware_profile = normalize_choice_value(config.hardware_profile, ("auto", "physical", "vm", "raspberry_pi"), "auto")
    temperature_source = normalize_choice_value(config.temperature_source, ("auto", "none", "path"), "auto")
    temperature_path = normalize_optional_text(config.temperature_path)
    primary_interface = normalize_text_value(config.primary_interface, "auto")
    extra_interfaces = normalize_string_list(config.extra_interfaces)
    raspberry_model_override = normalize_optional_text(config.raspberry_model_override)
    connection_style = normalize_choice_value(config.connection_style, ("local", "vpn"), "local")
    vpn_type = normalize_choice_value(config.vpn_type, ("wireguard", "openvpn"), None)
    vpn_name = normalize_optional_text(config.vpn_name)
    vpn_health_host = normalize_optional_text(config.vpn_health_host)
    internet_health_host = normalize_optional_text(config.internet_health_host) or DEFAULT_INTERNET_HEALTH_HOST
    vpn_retries_before_reboot = max(0, parse_int_value(config.vpn_retries_before_reboot, 0))
    vpn_max_reboots_per_day = max(0, parse_int_value(config.vpn_max_reboots_per_day, 1))
    if temperature_source != "path":
        temperature_path = None
    if connection_style != "vpn":
        connection_style = "local"
        vpn_type = None
        vpn_name = None
        vpn_health_host = None
        internet_health_host = DEFAULT_INTERNET_HEALTH_HOST
        vpn_retries_before_reboot = 0
        vpn_max_reboots_per_day = 1
    return AgentConfig(
        node_name=node_name,
        node_uid=node_uid,
        ha_url=config.ha_url,
        ha_url_mode=ha_url_mode,
        heartbeat_webhook_url=config.heartbeat_webhook_url,
        metrics_webhook_url=config.metrics_webhook_url,
        command_result_webhook_url=config.command_result_webhook_url,
        command_poll_webhook_url=config.command_poll_webhook_url,
        node_id=config.node_id,
        node_secret=config.node_secret,
        allowed_ha_name=config.allowed_ha_name,
        hardware_profile=hardware_profile,
        raspberry_model_override=raspberry_model_override,
        temperature_source=temperature_source,
        temperature_path=temperature_path,
        primary_interface=primary_interface,
        extra_interfaces=extra_interfaces,
        connection_style=connection_style,
        vpn_type=vpn_type,
        vpn_name=vpn_name,
        vpn_health_host=vpn_health_host,
        vpn_health_interface=normalize_optional_text(config.vpn_health_interface) if vpn_type == "openvpn" else None,
        vpn_probe_interval_seconds=max(1, parse_int_value(config.vpn_probe_interval_seconds, VPN_PROBE_INTERVAL_SECONDS)),
        vpn_startup_grace_seconds=max(0, parse_int_value(config.vpn_startup_grace_seconds, VPN_STARTUP_GRACE_SECONDS)),
        vpn_failure_threshold=max(1, parse_int_value(config.vpn_failure_threshold, VPN_RECOVERY_FAILURE_THRESHOLD)),
        internet_health_host=internet_health_host,
        vpn_retries_before_reboot=vpn_retries_before_reboot,
        vpn_max_reboots_per_day=vpn_max_reboots_per_day,
    )





def detect_platform(config: AgentConfig) -> dict[str, Any]:
    raspberry_model = read_raspberry_model(config)
    virtualization = detect_virtualization(config)
    cpu_temperature = read_cpu_temperature_celsius(config)
    network = collect_configured_ip_addresses(config)
    raspberry_pi_5 = is_raspberry_pi_5_model(raspberry_model)
    raspberry_bootloader_supported = is_raspberry_bootloader_supported_model(raspberry_model)
    cpu_model = "unknown"
    for line in Path("/proc/cpuinfo").read_text(encoding="utf8").splitlines():
        if ":" in line and line.lower().startswith("model name"):
            cpu_model = line.split(":", 1)[1].strip()
            break
    return {
        "capabilities": {
            "apt": shutil.which("apt") is not None,
            "powerControl": os.name == "posix",
            "raspberryPi": raspberry_model is not None,
            "raspberryPiBootloader": raspberry_bootloader_supported,
            "raspberryPi5": raspberry_pi_5,
            "temperatures": cpu_temperature is not None,
        },
        "platform": {
            "arch": os.uname().machine,
            "connectionStyle": config.connection_style,
            "cpuModel": cpu_model,
            "cpuCores": os.cpu_count() or 1,
            "hostname": socket.gethostname(),
            "ipAddress": network["primary"],
            "ipAddresses": network["addresses"],
            "os": "linux",
            "osRelease": os.uname().release,
            "totalMemoryBytes": read_total_memory(),
            "virtualization": virtualization,
            "raspberry_model": raspberry_model,
        },
    }


def is_raspberry_pi_5_model(model: str | None) -> bool:
    """Return whether a Raspberry Pi model string describes a Raspberry Pi 5."""
    return bool(model and "raspberry pi 5" in model.lower())


def raspberry_bootloader_chip_from_model(model: str | None) -> str | None:
    """Map Raspberry Pi model strings to EEPROM bootloader chip identifiers."""
    if not model:
        return None
    lowered = model.lower()
    if "raspberry pi 5" in lowered or "compute module 5" in lowered:
        return "2712"
    if (
        "raspberry pi 4" in lowered
        or "raspberry pi 400" in lowered
        or "compute module 4" in lowered
    ):
        return "2711"
    return None


def is_raspberry_bootloader_supported_model(model: str | None) -> bool:
    """Return whether this Raspberry Pi model has an updateable EEPROM bootloader."""
    return raspberry_bootloader_chip_from_model(model) is not None


def start_discovery(node_name: str, port: int) -> DiscoveryHandle:
    avahi = shutil.which("avahi-publish-service")
    if not avahi:
        return DiscoveryHandle(None, None)
    service_name = f"{node_name}-{port}-{uuid.uuid4().hex[:6]}"
    process = subprocess.Popen(
        [
            avahi,
            service_name,
            "_hostwatch._tcp",
            str(port),
            f"display_name={node_name}",
            "pairing=active",
            f"version={AGENT_VERSION}",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    return DiscoveryHandle(process, service_name)


class SsdpAnnouncer:
    ST = "urn:hostwatch:device:HostWatchNode:1"
    MULTICAST_HOST = "239.255.255.250"
    MULTICAST_PORT = 1900

    def __init__(
        self,
        node_name: str,
        port: int,
        description_port: int,
        device_uuid: str,
        primary_interface: str = "auto",
    ) -> None:
        self.node_name = node_name
        self.port = port
        self.description_port = description_port
        self.device_uuid = device_uuid
        self.location = f"http://{detect_local_ip(primary_interface)}:{description_port}/description.xml"
        self._stop_event = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        self._send_notify("ssdp:byebye")
        self._thread.join(timeout=2)

    def _run(self) -> None:
        self._send_notify("ssdp:alive")
        while not self._stop_event.wait(10):
            self._send_notify("ssdp:alive")

    def _send_notify(self, nts: str) -> None:
        payload = "\r\n".join(
            [
                "NOTIFY * HTTP/1.1",
                f"HOST: {self.MULTICAST_HOST}:{self.MULTICAST_PORT}",
                "CACHE-CONTROL: max-age=300",
                f"LOCATION: {self.location}",
                f"NT: {self.ST}",
                f"NTS: {nts}",
                f"SERVER: HostWatch/{AGENT_VERSION} UPnP/1.1 Python/{platform_python_version()}",
                f"USN: uuid:{self.device_uuid}::{self.ST}",
                f"X-HOSTWATCH-NAME: {self.node_name}",
                "",
                "",
            ]
        ).encode("utf8")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as sock:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
            sock.sendto(payload, (self.MULTICAST_HOST, self.MULTICAST_PORT))


class SsdpResponder:
    ST = "urn:hostwatch:device:HostWatchNode:1"
    MULTICAST_HOST = "239.255.255.250"
    MULTICAST_PORT = 1900

    def __init__(
        self,
        node_name: str,
        port: int,
        description_port: int,
        device_uuid: str,
        primary_interface: str = "auto",
    ) -> None:
        self.node_name = node_name
        self.port = port
        self.description_port = description_port
        self.device_uuid = device_uuid
        self.location = f"http://{detect_local_ip(primary_interface)}:{description_port}/description.xml"
        self._stop_event = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._socket: socket.socket | None = None

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._socket is not None:
            try:
                self._socket.close()
            except OSError:
                pass
        self._thread.join(timeout=2)

    def _run(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        self._socket = sock
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("", self.MULTICAST_PORT))
        except OSError:
            return

        membership = socket.inet_aton(self.MULTICAST_HOST) + socket.inet_aton("0.0.0.0")
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, membership)
        sock.settimeout(1)

        while not self._stop_event.is_set():
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break

            text = data.decode("utf8", "ignore")
            if "M-SEARCH * HTTP/1.1" not in text:
                continue
            if self.ST not in text and "ssdp:all" not in text:
                continue

            response = "\r\n".join(
                [
                    "HTTP/1.1 200 OK",
                    "CACHE-CONTROL: max-age=300",
                    "EXT:",
                    f"LOCATION: {self.location}",
                    f"SERVER: HostWatch/{AGENT_VERSION} UPnP/1.1 Python/{platform_python_version()}",
                    f"ST: {self.ST}",
                    f"USN: uuid:{self.device_uuid}::{self.ST}",
                    "",
                    "",
                ]
            ).encode("utf8")
            try:
                sock.sendto(response, addr)
            except OSError:
                continue


class DescriptionServer:
    def __init__(
        self,
        node_name: str,
        description_port: int,
        device_uuid: str,
        primary_interface: str = "auto",
    ) -> None:
        self.node_name = node_name
        self.description_port = description_port
        self.device_uuid = device_uuid
        self.primary_interface = primary_interface
        self._httpd = self._build_server()
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()

    def _build_server(self) -> ThreadingHTTPServer:
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                if self.path != "/description.xml":
                    self.send_error(404)
                    return
                body = description_xml_for(
                    node_name=outer.node_name,
                    device_uuid=outer.device_uuid,
                    description_port=outer.description_port,
                    primary_interface=outer.primary_interface,
                ).encode("utf8")
                self.send_response(200)
                self.send_header("Content-Type", "text/xml")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:
                return

        return ThreadingHTTPServer(("0.0.0.0", self.description_port), Handler)


def generate_self_signed_cert(cert_dir: Path) -> None:
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(cert_dir / "pairing.key"),
            "-out",
            str(cert_dir / "pairing.crt"),
            "-sha256",
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=hostwatch-pairing",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        text=True,
    )





def run_pair(config: AgentConfig, port: int) -> None:
    ssdp_uuid = config.node_uid
    description_port = port + 1
    discovery = start_discovery(config.node_name, port)
    description_server = DescriptionServer(
        config.node_name,
        description_port,
        ssdp_uuid,
        config.primary_interface,
    )
    ssdp = SsdpAnnouncer(config.node_name, port, description_port, ssdp_uuid, config.primary_interface)
    ssdp_responder = SsdpResponder(config.node_name, port, description_port, ssdp_uuid, config.primary_interface)
    pairing = PairingServer(config, port, ssdp_uuid, description_port)
    description_server.start()
    pairing.start()
    ssdp.start()
    ssdp_responder.start()
    print(f"HostWatch pairing active on port {port}")
    print(f"Node: {config.node_name}")
    print(f"Code: {pairing.session.code}")
    if discovery.service_name:
        print(f"Discovery active via avahi as {discovery.service_name}")
    else:
        print("Discovery unavailable: avahi-publish-service not found, manual add remains available.")
    print(f"SSDP active with UUID {ssdp_uuid}")
    print("Waiting for a Home Assistant pairing request...")
    LOGGER.info("Pairing mode active on port %s with SSDP UUID %s", port, ssdp_uuid)

    try:
        request_info = pairing.wait_for_request()
    except TimeoutError as exc:
        ssdp.stop()
        ssdp_responder.stop()
        discovery.stop()
        pairing.stop()
        description_server.stop()
        raise SystemExit(str(exc)) from exc

    print(f"Incoming request from HA: {request_info.requested_ha_name or 'unknown'}")
    print(f"HA URL: {request_info.requested_ha_url or 'unknown'}")
    print(f"HA IP: {request_info.requester_ip or 'unknown'}")
    print(f"Code: {request_info.code}")
    LOGGER.info(
        "Pairing request received from HA '%s' at %s",
        request_info.requested_ha_name or "unknown",
        request_info.requester_ip or "unknown",
    )
    answer = input("Approve this pairing request? [y/N] ").strip().lower()
    if answer != "y":
        ssdp.stop()
        ssdp_responder.stop()
        discovery.stop()
        pairing.stop()
        description_server.stop()
        print("Pairing cancelled.")
        LOGGER.info("Pairing request rejected locally")
        return

    pairing.approve()
    print("Pairing approved. Waiting for completion.")
    pairing.wait_until_closed()
    if not pairing._consumed:
        pairing.stop()
        raise SystemExit("Pairing timed out. Start a new pairing session.")
    LOGGER.info("Pairing approved and completed")
    ssdp.stop()
    ssdp_responder.stop()
    discovery.stop()
    description_server.stop()


def maintenance_call(config, command, name, value=""):
    def output(text):
        send_command_event(config, command, "chunk", "running", text)
    return hw_helper.call(name, value, timeout=3900, output=output)


def run_agent(config: AgentConfig) -> None:
    if not config.node_id or not config.node_secret:
        raise SystemExit("Agent is not paired. Run `python3 hostwatch_agent.py pair` first.")
    if not config.heartbeat_webhook_url or not config.metrics_webhook_url or not config.command_poll_webhook_url:
        raise SystemExit("Agent is paired with an old configuration. Pair it again to receive webhook URLs.")

    SHUTDOWN_EVENT.clear()

    def stop_handler(_signum: int, _frame: Any) -> None:
        SHUTDOWN_EVENT.set()

    signal.signal(signal.SIGINT, stop_handler)
    signal.signal(signal.SIGTERM, stop_handler)

    collector = SystemMetricsCollector(config)
    watchdog = None
    if collector._vpn_recovery.enabled:
        watchdog = threading.Thread(target=collector._vpn_recovery.run, name="vpn-watchdog", daemon=True)
        watchdog.start()
    if MANAGED:
        with tempfile.TemporaryFile(dir=DEFAULT_STATE_PATH.parent):
            pass
    hw_helper.notify_ready()
    while MANAGED and Path("/run/hostwatch-migration.pending").exists():
        if SHUTDOWN_EVENT.wait(0.5):
            return
    report_pending_upgrade(config, collector)
    LOGGER.info("Agent started for node '%s'", config.node_name)
    try:
        run_agent_loop(config, collector)
    finally:
        SHUTDOWN_EVENT.set()
        if watchdog:
            watchdog.join()
        LOGGER.info("Agent stopped")


def report_pending_upgrade(config, collector):
    pending = collector._state.get("pending_upgrade")
    if not isinstance(pending, dict) or not valid_run_id(pending.get("run_id")):
        return
    success = pending.get("version") == AGENT_VERSION
    message = f"Running agent {AGENT_VERSION}" if success else "Upgrade failed or rolled back"
    if send_command_event(config, pending, "finished", "completed" if success else "error",
                          message + "\n", returncode=0 if success else 1):
        collector._state.set("pending_upgrade", None)


def run_agent_loop(config: AgentConfig, collector: SystemMetricsCollector) -> None:
    next_heartbeat = next_metrics = next_command_poll = 0.0
    pending = None
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as worker:
        while not SHUTDOWN_EVENT.is_set():
            now = time.monotonic()
            if now >= next_heartbeat:
                send_heartbeat(config)
                next_heartbeat = now + HEARTBEAT_INTERVAL_SECONDS
            if pending and pending.done():
                try:
                    pending.result()
                except Exception:
                    LOGGER.exception("Command worker failed")
                pending = None
            # Only one owner of the collector at a time.
            if pending is None and now >= next_metrics:
                send_metrics(config, collector.collect())
                next_metrics = now + METRICS_INTERVAL_SECONDS
            if pending is None and now >= next_command_poll:
                pending = worker.submit(poll_commands, config, collector)
                next_command_poll = now + COMMAND_POLL_INTERVAL_SECONDS
            SHUTDOWN_EVENT.wait(1)


def send_heartbeat(config: AgentConfig) -> None:
    try:
        send_json(
            config.heartbeat_webhook_url,
            {"node_secret": config.node_secret},
        )
    except (error.URLError, TimeoutError, OSError, HostWatchRequestError) as exc:
        report_request_failure("heartbeat", exc)


def send_metrics(config: AgentConfig, snapshot: dict[str, Any]) -> None:
    try:
        send_json(
            config.metrics_webhook_url,
            {
                "node_secret": config.node_secret,
                "metrics": snapshot["metrics"],
                "platform": snapshot["platform"],
                "agent_version": AGENT_VERSION,
            },
        )
    except (error.URLError, TimeoutError, OSError, HostWatchRequestError) as exc:
        report_request_failure("metrics", exc)


def acknowledge_delivery(config: AgentConfig, command: dict) -> bool:
    """Persist acceptance before ACK; retry a lost ACK without executing twice."""
    command_id = command.get("id")
    if not valid_run_id(command_id):
        return False
    receipts = DEFAULT_STATE_PATH.with_suffix(".receipts")
    try:
        known = json.loads(receipts.read_text()) if receipts.exists() else []
        fresh = command_id not in known
        if fresh:
            with tempfile.NamedTemporaryFile(dir=receipts.parent, delete=False) as handle:
                handle.write(json.dumps([*known[-127:], command_id]).encode())
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(handle.name, receipts)
    except (OSError, ValueError, TypeError):
        LOGGER.error("Cannot persist command receipt; refusing command")
        return False
    try:
        send_json(config.command_result_webhook_url, {
            "node_secret": config.node_secret, "event": "received", "command_id": command_id,
        })
    except (OSError, HostWatchRequestError) as exc:
        report_request_failure("command receipt", exc)
    return fresh


def poll_commands(
    config: AgentConfig,
    collector: SystemMetricsCollector,
) -> None:
    try:
        response = send_json(config.command_poll_webhook_url, {"node_secret": config.node_secret})
    except (error.URLError, TimeoutError, OSError, HostWatchRequestError) as exc:
        report_request_failure("command poll", exc)
        return

    command = response.get("command")
    if not command:
        return

    if not isinstance(command, dict):
        return
    command_type = command.get("type")
    key = "target_run_id" if command_type == "fetch_command_output" else "run_id"
    if not valid_run_id(command.get(key)):
        LOGGER.warning("Discarded command with invalid run ID")
        return
    try:
        deadline = datetime.fromisoformat(command.get("expires_at", ""))
        if deadline.tzinfo is None or deadline.timestamp() <= time.time():
            return
    except (ValueError, TypeError, OverflowError):
        return
    if not acknowledge_delivery(config, command):
        return
    LOGGER.info("Command received: %s", command_type)
    if command_type == "fetch_command_output":
        output = CommandOutputStore().read(command.get("target_run_id"))
        if output is None:
            output = "Output is no longer available on this node.\n"
        send_command_event(
            config,
            {"id": command.get("id"), "run_id": command.get("target_run_id"), "type": "fetch_command_output"},
            "output_snapshot",
            "completed",
            output,
        )
        LOGGER.info("Command completed: fetch_command_output")
        return
    if command_type == "show_vpn_recovery_history":
        send_command_event(
            config,
            command,
            "finished",
            "completed",
            format_vpn_recovery_history(collector._state.get("vpn_recovery_history", [])),
            returncode=0,
        )
        LOGGER.info("Command completed: show_vpn_recovery_history")
        return
    send_command_event(config, command, "started", "running", "Command started\n")
    if command_type == "refresh_apt_check":
        result = run_refresh_apt_check(config, command, collector)
        send_metrics(config, collector.collect())
        send_command_event(
            config,
            command,
            "finished",
            result["status"],
            result["message"],
            returncode=result.get("returncode"),
        )
        LOGGER.info("Command completed: refresh_apt_check")
        return
    if command_type == "prepare_apt_update":
        result = run_prepare_apt_update(config, command, collector)
        send_metrics(config, collector.collect())
        send_command_event(
            config,
            command,
            "finished",
            result["status"],
            result["message"],
            returncode=result.get("returncode"),
        )
        LOGGER.info("Command completed: prepare_apt_update status=%s", result["status"])
        return
    if command_type == "refresh_bootloader_check":
        collector._state.set("bootloader", {})
        snapshot = collector.collect()
        send_metrics(config, snapshot)
        send_command_event(
            config,
            command,
            "chunk",
            "running",
            format_bootloader_check_output(snapshot["metrics"].get("bootloader", {})),
        )
        send_command_event(config, command, "finished", "completed", "Bootloader check refreshed\n", returncode=0)
        LOGGER.info("Command completed: refresh_bootloader_check")
        return
    if command_type == "set_eeprom_track":
        result = maintenance_call(config, command, "track", str(command.get("track", "")))
        collector._state.set("bootloader", {})
        send_metrics(config, collector.collect())
        send_command_event(
            config,
            command,
            "finished",
            result["status"],
            result["message"],
            returncode=result.get("returncode"),
        )
        LOGGER.info("Command completed: set_eeprom_track status=%s", result["status"])
        return
    if command_type == "set_eeprom_flashrom":
        result = maintenance_call(config, command, "flashrom", str(command.get("use_flashrom", "")))
        collector._state.set("bootloader", {})
        send_metrics(config, collector.collect())
        send_command_event(
            config,
            command,
            "finished",
            result["status"],
            result["message"],
            returncode=result.get("returncode"),
        )
        LOGGER.info("Command completed: set_eeprom_flashrom status=%s", result["status"])
        return
    if command_type == "apt_upgrade":
        result = run_apt_upgrade(config, command)
        if result["status"] == "completed":
            mark_apt_no_updates(collector)
        else:
            collector._apt_cache_checked_at = 0.0
        send_metrics(config, collector.collect())
        send_command_event(
            config,
            command,
            "finished",
            result["status"],
            result["message"],
            returncode=result.get("returncode"),
        )
        LOGGER.info("Command completed: apt_upgrade status=%s", result["status"])
        return
    if command_type == "bootloader_upgrade":
        result = maintenance_call(config, command, "bootloader")
        if result["status"] == "completed":
            mark_bootloader_no_pending(collector, reboot_required=True)
        else:
            collector._state.set("bootloader", {})
        send_metrics(config, collector.collect())
        if result["status"] == "completed":
            send_command_event(config, command, "chunk", "running", "Triggering required reboot...\n")
            reboot_result = run_power_command(["systemctl", "reboot", "--no-block"], "Reboot triggered")
            if reboot_result["status"] != "completed":
                result = {
                    "status": "error",
                    "message": f"Bootloader upgrade completed, but reboot failed:\n{reboot_result['message']}",
                    "returncode": reboot_result.get("returncode"),
                }
            else:
                result = {
                    "status": "completed",
                    "message": "Bootloader upgrade completed. Reboot triggered.\n",
                    "returncode": 0,
                }
        send_command_event(
            config,
            command,
            "finished",
            result["status"],
            result["message"],
            returncode=result.get("returncode"),
        )
        LOGGER.info("Command completed: bootloader_upgrade status=%s", result["status"])
        return
    if command_type == "agent_update":
        collector._state.set("pending_upgrade", {
            key: command.get(key) for key in ("id", "run_id", "type", "version")
        })
        result = maintenance_call(config, command, "agent_update", str(command.get("version", "")))
        if result["status"] == "running":
            return
        collector._state.set("pending_upgrade", None)
        send_command_event(
            config,
            command,
            "finished",
            result["status"],
            result["message"],
            returncode=result.get("returncode"),
        )
        LOGGER.info("Command completed: agent_update status=%s", result["status"])
        return
    if command_type == "reboot":
        send_command_event(config, command, "chunk", "running", "Triggering reboot...\n")
        result = run_power_command(["systemctl", "reboot"], "Reboot triggered")
        send_command_event(config, command, "finished", result["status"], result["message"], returncode=result.get("returncode"))
        LOGGER.info("Command completed: reboot status=%s", result["status"])
        return
    if command_type == "shutdown":
        send_command_event(config, command, "chunk", "running", "Triggering shutdown...\n")
        result = run_power_command(["systemctl", "poweroff"], "Shutdown triggered")
        send_command_event(config, command, "finished", result["status"], result["message"], returncode=result.get("returncode"))
        LOGGER.info("Command completed: shutdown status=%s", result["status"])
        return

    send_command_event(config, command, "finished", "unsupported", f"Unsupported command: {command_type}\n", returncode=127)
    LOGGER.warning("Unsupported command received: %s", command_type)


def send_command_result(
    config: AgentConfig, command: dict[str, Any], status: str, message: str
) -> None:
    send_command_event(config, command, "finished", status, message)


def send_command_event(
    config: AgentConfig,
    command: dict[str, Any],
    event: str,
    status: str,
    output: str,
    returncode: int | None = None,
) -> bool:
    if HELPER_OUTPUT:
        HELPER_OUTPUT(output)
        return True
    if not config.command_result_webhook_url:
        return False
    if event in {"started", "chunk", "finished"} and command.get("type") != "fetch_command_output":
        try:
            CommandOutputStore().append(command, output)
        except OSError:
            LOGGER.warning("Could not save local command output")
    payload: dict[str, Any] = {
        "node_secret": config.node_secret,
        "command_id": command.get("id"),
        "run_id": command.get("run_id"),
        "command_type": command.get("type"),
        "event": event,
        "status": status,
        "output": output,
    }
    if returncode is not None:
        payload["returncode"] = returncode
    try:
        send_json(config.command_result_webhook_url, payload)
        return True
    except (error.URLError, TimeoutError, OSError, HostWatchRequestError) as exc:
        report_request_failure("command result", exc)
        return False


def format_vpn_recovery_history(history: Any) -> str:
    items = history if isinstance(history, list) else []
    if not items:
        return "No VPN recovery history recorded.\n"
    lines = ["VPN recovery history", "--------------------", ""]
    for index, item in enumerate(reversed(items[-VPN_RECOVERY_HISTORY_LIMIT:]), start=1):
        if not isinstance(item, dict):
            continue
        lines.append(f"Entry {index}")
        lines.append(f"started: {item.get('started_at') or 'unknown'}")
        lines.append(f"ended: {item.get('ended_at') or 'unknown'}")
        if item.get("trigger"):
            lines.append(f"trigger: {item['trigger']}")
        else:
            lines.append(f"request kind: {item.get('request_kind') or 'unknown'}")
            request_error = re.sub(r"(/api/webhook/)[^\s,]+", r"\1[redacted]", str(item.get("request_error") or "unknown"))
            lines.append(f"request error: {request_error}")
        lines.append(f"vpn type: {item.get('vpn_type') or 'unknown'}")
        lines.append(f"vpn name: {item.get('vpn_name') or 'unknown'}")
        if item.get("vpn_health_interface"):
            lines.append(f"vpn health interface: {item['vpn_health_interface']}")
        lines.append(f"vpn health host: {item.get('vpn_health_host') or 'unknown'}")
        lines.append(f"vpn health reachable: {format_bool(item.get('vpn_health_ok'))}")
        if "vpn_health_ok_after" in item:
            lines.append(f"vpn health reachable after restart: {format_bool(item['vpn_health_ok_after'])}")
        lines.append(f"internet health host: {item.get('internet_health_host') or 'unknown'}")
        lines.append(f"internet without tunnel reachable: {format_bool(item.get('internet_ok_without_vpn'))}")
        lines.append(f"action: {item.get('action') or 'unknown'}")
        lines.append(f"tunnel stop result: {item.get('tunnel_stop_result') or 'unknown'}")
        if item.get("tunnel_stop_message"):
            lines.append(f"tunnel stop message: {item.get('tunnel_stop_message')}")
        lines.append(f"tunnel start result: {item.get('tunnel_start_result') or 'unknown'}")
        if item.get("tunnel_start_message"):
            lines.append(f"tunnel start message: {item.get('tunnel_start_message')}")
        if item.get("ha_host"):
            lines.append(f"HA host: {item['ha_host']}")
            lines.append(f"HA host IPs before: {format_list(item.get('ha_host_ips_before'))}")
            lines.append(f"HA host IPs after: {format_list(item.get('ha_host_ips_after'))}")
        if item.get("wireguard_endpoint_before") is not None or item.get("wireguard_endpoint_after") is not None:
            lines.append(f"WireGuard endpoint before: {item.get('wireguard_endpoint_before') or 'unknown'}")
            lines.append(f"WireGuard endpoint after: {item.get('wireguard_endpoint_after') or 'unknown'}")
            before = item.get("wireguard_endpoint_before")
            after = item.get("wireguard_endpoint_after")
            lines.append(f"WireGuard endpoint changed: {format_bool(before != after if before and after else None)}")
        if item.get("reboot_result") is not None:
            lines.append(f"reboot result: {item.get('reboot_result')}")
            lines.append(f"reboot message: {item.get('reboot_message') or '-'}")
        if item.get("recovered_at") is not None:
            lines.append(f"HA contact recovered at: {item.get('recovered_at')}")
        if item.get("vpn_recovered_at") is not None:
            lines.append(f"VPN recovered at: {item['vpn_recovered_at']}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def format_bool(value: Any) -> str:
    if value is True:
        return "yes"
    if value is False:
        return "no"
    return "unknown"


def format_list(value: Any) -> str:
    if isinstance(value, list) and value:
        return ", ".join(str(item) for item in value)
    return "unknown"


def run_refresh_apt_check(
    config: AgentConfig,
    command: dict[str, Any],
    collector: SystemMetricsCollector,
) -> dict[str, Any]:
    env = os.environ.copy()
    env["DEBIAN_FRONTEND"] = "noninteractive"
    send_command_event(config, command, "chunk", "running", "Refreshing APT package indexes\n")
    update = run_streamed_command(config, command, ["apt-get", "update"], timeout=600, env=env)
    if update["returncode"] != 0:
        collector._apt_cache_checked_at = 0.0
        collector._state.set("apt", {})
        return {"status": "error", "message": "APT check failed during apt-get update\n", "returncode": update["returncode"]}

    collector._apt_cache_checked_at = 0.0
    collector._state.set("apt", {})
    snapshot = collector.collect()
    apt = snapshot["metrics"].get("updates", {}).get("apt", {})
    send_command_event(
        config,
        command,
        "chunk",
        "running",
        format_apt_upgradeable_output(apt.get("upgradable_count")),
    )
    return {"status": "completed", "message": "APT check refreshed\n", "returncode": 0}


def run_prepare_apt_update(
    config: AgentConfig,
    command: dict[str, Any],
    collector: SystemMetricsCollector,
) -> dict[str, Any]:
    """Build an explicit APT update snapshot for the HA update entity."""
    env = os.environ.copy()
    env["DEBIAN_FRONTEND"] = "noninteractive"
    send_command_event(config, command, "chunk", "running", "Refreshing APT package indexes\n")
    update = run_streamed_command(config, command, ["apt-get", "update"], timeout=600, env=env)
    if update["returncode"] != 0:
        return {"status": "error", "message": "APT update snapshot failed during apt-get update\n", "returncode": update["returncode"]}

    send_command_event(config, command, "chunk", "running", "Collecting APT upgrade preview\n")
    preview = run_capture_command(
        ["apt-get", "upgrade", "--assume-no"],
        timeout=600,
        env=env,
    )
    preview_text = sanitize_apt_preview_output(merge_command_output(preview.get("stdout"), preview.get("stderr")))
    if preview["status"] != "completed":
        returncode = preview.get("returncode")
        if returncode not in {0, 1}:
            if preview_text:
                send_command_event(config, command, "chunk", "running", ensure_trailing_newline(preview_text))
            return {
                "status": "error",
                "message": "APT update snapshot failed during apt upgrade preview\n",
                "returncode": returncode,
            }

    upgradable_count = parse_apt_preview_upgradable_count(preview_text)
    if upgradable_count is None:
        upgradable_count = count_upgradable_packages()
    now = time.time()
    checked_at = iso_timestamp(now)
    last_upgraded_at = read_last_apt_upgrade_at()
    apt_payload = {
        "supported": True,
        "upgradable_count": upgradable_count,
        "checked_at": checked_at,
        "last_upgraded_at": last_upgraded_at,
    }
    collector._apt_cache_checked_at = now
    collector._apt_cache_count = upgradable_count
    collector._state.set("apt", apt_payload)
    collector._state.set(
        "apt_update",
        {
            "supported": True,
            "checked_at": checked_at,
            "last_upgraded_at": last_upgraded_at,
            "upgradable_count": upgradable_count,
            "updates_available": bool(isinstance(upgradable_count, int) and upgradable_count > 0),
            "preview": ensure_trailing_newline(preview_text),
        },
    )
    send_command_event(config, command, "chunk", "running", ensure_trailing_newline(preview_text))
    return {"status": "completed", "message": "APT update snapshot prepared\n", "returncode": 0}


def format_apt_upgradeable_output(upgradable_count: int | None) -> str:
    lines = [
        "",
        "APT upgradeable packages",
        "------------------------",
        f"Count: {upgradable_count if upgradable_count is not None else 'unknown'}",
    ]
    try:
        result = subprocess.run(
            ["apt", "list", "--upgradable"],
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (subprocess.SubprocessError, FileNotFoundError) as exc:
        lines.append(f"Failed to list upgradable packages: {exc}")
        return "\n".join(lines) + "\n"

    package_lines = [
        line.strip()
        for line in result.stdout.splitlines()
        if line.strip() and not line.startswith("Listing...")
    ]
    if not package_lines:
        lines.append("No upgradable packages.")
    else:
        lines.extend(package_lines)
    return "\n".join(lines) + "\n"


def parse_apt_preview_upgradable_count(preview_text: str) -> int | None:
    match = re.search(
        r"(?m)^(\d+)\s+upgraded,\s+\d+\s+newly installed,\s+\d+\s+to remove and\s+\d+\s+not upgraded\.",
        preview_text,
    )
    if not match:
        return None
    return int(match.group(1))


def count_upgradable_packages() -> int | None:
    try:
        result = subprocess.run(
            ["apt", "list", "--upgradable"],
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (subprocess.SubprocessError, FileNotFoundError):
        return None
    lines = [
        line.strip()
        for line in result.stdout.splitlines()
        if line.strip() and not line.startswith("Listing...")
    ]
    return len(lines)


def run_apt_upgrade(config: AgentConfig, command: dict[str, Any]) -> dict[str, Any]:
    env = os.environ.copy()
    env["DEBIAN_FRONTEND"] = "noninteractive"
    if is_recent_apt_check_available():
        send_command_event(
            config,
            command,
            "chunk",
            "running",
            f"Skipping apt-get update because APT was refreshed less than {APT_UPDATE_FRESH_SECONDS // 60} minutes ago\n",
        )
    else:
        update = run_streamed_command(config, command, ["apt-get", "update"], timeout=600, env=env)
        if update["returncode"] != 0:
            return {"status": "error", "message": "APT update failed\n", "returncode": update["returncode"]}
    upgrade = run_streamed_command(
        config,
        command,
        ["apt-get", "upgrade", "-y"],
        timeout=3600,
        env=env,
    )
    status = "completed" if upgrade["returncode"] == 0 else "error"
    return {"status": status, "message": "APT upgrade completed\n" if status == "completed" else "APT upgrade failed\n", "returncode": upgrade["returncode"]}


def mark_apt_no_updates(collector: SystemMetricsCollector) -> None:
    now = time.time()
    upgraded_at = iso_timestamp(now)
    payload = {
        "supported": True,
        "upgradable_count": 0,
        "checked_at": upgraded_at,
        "last_upgraded_at": upgraded_at,
    }
    collector._apt_cache_checked_at = now
    collector._apt_cache_count = 0
    collector._state.set("apt", payload)
    collector._state.set(
        "apt_update",
        {
            "supported": True,
            "checked_at": upgraded_at,
            "last_upgraded_at": upgraded_at,
            "upgradable_count": 0,
            "updates_available": False,
            "preview": "No packages are currently pending upgrade.\n",
        },
    )
    LOGGER.info("APT update state cleared after successful upgrade")


def is_recent_apt_check_available() -> bool:
    cached = AgentStateStore().get("apt", {})
    checked_at = cached.get("checked_at") if isinstance(cached, dict) else None
    checked_epoch = parse_iso_timestamp(checked_at) if isinstance(checked_at, str) else 0.0
    return bool(checked_epoch and (time.time() - checked_epoch) < APT_UPDATE_FRESH_SECONDS)


def mark_bootloader_no_pending(collector: SystemMetricsCollector, *, reboot_required: bool = True) -> None:
    now = time.time()
    cached = collector._state.get("bootloader", {})
    payload = dict(cached) if isinstance(cached, dict) else {}
    payload.update(
        {
            "supported": True,
            "status": "reboot_required" if reboot_required else "up_to_date",
            "checked_at": iso_timestamp(now),
            "pending_count": 0,
            "notes": None,
            "pending_releases": [],
        }
    )
    collector._state.set("bootloader", payload)
    LOGGER.info("Bootloader update state cleared after successful upgrade; reboot_required=%s", reboot_required)


def run_set_eeprom_track(config: AgentConfig, command_info: dict[str, Any]) -> dict[str, Any]:
    track = str(command_info.get("track") or "")
    if track not in RPI_EEPROM_TRACKS:
        return {"status": "error", "message": f"Invalid EEPROM release track: {track}\n", "returncode": 2}
    if not is_raspberry_bootloader_supported_model(read_raspberry_model(config)):
        return {
            "status": "unsupported",
            "message": "EEPROM release track is only supported on Raspberry Pi models with an EEPROM bootloader\n",
            "returncode": 1,
        }

    send_command_event(
        config,
        command_info,
        "chunk",
        "running",
        f"Setting {RPI_EEPROM_TRACK_VAR}={track} in {RPI_EEPROM_CONFIG_PATH}\n",
    )
    try:
        write_rpi_eeprom_config_value(
            RPI_EEPROM_TRACK_VAR,
            track,
            remove_aliases=RPI_EEPROM_TRACK_ALIASES,
        )
    except (OSError, PermissionError, ValueError) as exc:
        return {"status": "error", "message": f"Failed to set EEPROM release track: {exc}\n", "returncode": 1}

    status = get_rpi_eeprom_config_status(config)
    message = (
        "EEPROM release track updated\n"
        f"{RPI_EEPROM_TRACK_VAR}={status['track']}\n"
        "Run the bootloader check to refresh pending update information.\n"
    )
    LOGGER.info("EEPROM release track set to %s", status["track"])
    return {"status": "completed", "message": message, "returncode": 0}


def run_set_eeprom_flashrom(config: AgentConfig, command_info: dict[str, Any]) -> dict[str, Any]:
    value = str(command_info.get("use_flashrom") or "")
    if value not in {"0", "1"}:
        return {"status": "error", "message": f"Invalid EEPROM flashrom value: {value}\n", "returncode": 2}
    chip, track = detect_raspberry_chip_and_track(config)
    status = get_rpi_eeprom_config_status(config, chip, track)
    if not status["flashrom_supported"]:
        return {
            "status": "unsupported",
            "message": "EEPROM live flashing is only supported on Raspberry Pi 5 nodes\n",
            "returncode": 1,
        }

    send_command_event(
        config,
        command_info,
        "chunk",
        "running",
        f"Setting {RPI_EEPROM_FLASHROM_VAR}={value} in {RPI_EEPROM_CONFIG_PATH}\n",
    )
    try:
        write_rpi_eeprom_config_value(RPI_EEPROM_FLASHROM_VAR, value)
    except (OSError, PermissionError, ValueError) as exc:
        return {"status": "error", "message": f"Failed to set EEPROM live flashing: {exc}\n", "returncode": 1}

    next_status = get_rpi_eeprom_config_status(config, chip, track)
    label = "enabled" if next_status["flashrom"] == "1" else "disabled"
    message = (
        "EEPROM live flashing updated\n"
        f"{RPI_EEPROM_FLASHROM_VAR}={next_status['flashrom']} ({label})\n"
        "When enabled, Raspberry Pi 5 bootloader upgrades can flash live without an automatic reboot.\n"
    )
    LOGGER.info("EEPROM live flashing set to %s", next_status["flashrom"])
    return {"status": "completed", "message": message, "returncode": 0}


def run_bootloader_upgrade(config: AgentConfig, command_info: dict[str, Any]) -> dict[str, Any]:
    if not is_raspberry_bootloader_supported_model(read_raspberry_model(config)):
        return {
            "status": "unsupported",
            "message": "Bootloader upgrade is only supported on Raspberry Pi models with an EEPROM bootloader\n",
            "returncode": 1,
        }
    executable = shutil.which("rpi-eeprom-update")
    if not executable:
        return {"status": "unsupported", "message": "rpi-eeprom-update not available\n", "returncode": 127}
    sync_result = sync_raspberry_eeprom_firmware(config, command_info)
    if sync_result["returncode"] != 0:
        return {
            "status": "error",
            "message": "Bootloader firmware download/sync failed\n",
            "returncode": sync_result["returncode"],
        }
    result = run_streamed_command(config, command_info, [executable, "-a"], timeout=900)
    status = "completed" if result["returncode"] == 0 else "error"
    return {"status": status, "message": "Bootloader upgrade completed\n" if status == "completed" else "Bootloader upgrade failed\n", "returncode": result["returncode"]}


def sync_raspberry_eeprom_firmware(config: AgentConfig, command_info: dict[str, Any]) -> dict[str, int]:
    chip, track = detect_raspberry_chip_and_track(config)
    if not chip:
        send_command_event(config, command_info, "chunk", "error", "Could not detect Raspberry Pi bootloader chip\n")
        return {"returncode": 1}
    if os.geteuid() != 0:
        send_command_event(
            config,
            command_info,
            "chunk",
            "error",
            "Bootloader firmware sync requires the agent to run as root\n",
        )
        return {"returncode": 1}

    send_command_event(
        config,
        command_info,
        "chunk",
        "running",
        f"Detected Raspberry Pi bootloader chip={chip}, track={track}\n",
    )
    try:
        if chip not in {"2711", "2712"}:
            raise ValueError("Unsupported chip")
        tree_url = "https://api.github.com/repos/raspberrypi/rpi-eeprom/git/trees/master?recursive=1"
        with request.urlopen(tree_url, timeout=30) as response:
            tree = json.loads(response.read(2_000_000))
        if tree.get("truncated") is not False:
            raise ValueError("Incomplete firmware tree")
        dest = RPI_EEPROM_DEST_ROOT / f"bootloader-{chip}"
        dest.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=dest) as work:
            stage = Path(work)
            send_command_event(config, command_info, "chunk", "running", "Checking official firmware files\n")
            with request.urlopen(RPI_EEPROM_TARBALL_URL, timeout=60) as response:
                stage_firmware(response, tree["tree"], chip, stage)
            install_firmware(stage, dest)
    except (OSError, ValueError, KeyError, tarfile.TarError, error.URLError, TimeoutError) as exc:
        send_command_event(config, command_info, "chunk", "error", f"Firmware sync failed: {exc}\n")
        return {"returncode": 1}


    send_command_event(config, command_info, "chunk", "running", "Firmware files synced successfully\n")
    return {"returncode": 0}


def stage_firmware(stream, entries: list[dict], chip: str, stage: Path) -> None:
    """Copy only expected regular files matching the official Git tree."""
    prefix = f"firmware-{chip}/"
    allowed = re.compile(
        r"release-notes\.md|(?:default|latest)/(?:pieeprom-\d{4}-\d{2}-\d{2}|recovery|vl805-[0-9a-f]+)\.bin"
    )
    expected = {}
    for entry in entries:
        name = entry["path"].removeprefix(prefix)
        if entry["path"].startswith(prefix) and allowed.fullmatch(name):
            if entry["mode"] != "100644":
                raise ValueError("Unexpected firmware file mode")
            expected[name] = entry["sha"]
    for track in RPI_EEPROM_TRACKS:
        if f"{track}/recovery.bin" not in expected or not any(
            key.startswith(f"{track}/pieeprom-") for key in expected
        ):
            raise ValueError("Incomplete firmware track")
        (stage / track).mkdir()
    with tarfile.open(fileobj=stream, mode="r|gz") as archive:
        for index, member in enumerate(archive):
            if index > 4096 or member.offset_data + member.size > 768 * 1024**2:
                raise ValueError("Firmware archive too large")
            root = "rpi-eeprom-master/" + prefix
            if not member.name.startswith(root):
                continue
            name = member.name[len(root):]
            if not allowed.fullmatch(name):
                continue
            if not member.isfile() or not 0 < member.size <= 8 * 1024**2:
                raise ValueError("Invalid firmware archive member")
            with archive.extractfile(member) as source:
                data = source.read()
            # Git blob identity, not a publisher signature.
            digest = hashlib.sha1(f"blob {len(data)}\0".encode() + data, usedforsecurity=False)
            if digest.hexdigest() != expected.pop(name, None):
                raise ValueError("Firmware does not match the Git tree")
            (stage / name).write_bytes(data)
    if expected:
        raise ValueError("Missing firmware files")


def install_firmware(stage: Path, dest: Path) -> None:
    """Swap validated tracks on the same filesystem and roll back on I/O errors."""
    replaced = []
    try:
        for name in (*RPI_EEPROM_TRACKS, "release-notes.md"):
            if not (stage / name).exists():
                continue
            target = dest / name
            backup = stage / f"old-{name}"
            if target.is_symlink():
                raise ValueError("Unexpected firmware destination link")
            if target.exists():
                target.rename(backup)
            replaced.append((target, backup))
            (stage / name).rename(target)
    except (OSError, ValueError):
        for target, backup in reversed(replaced):
            if target.exists():
                target.rename(stage / target.name)
            if backup.exists():
                backup.rename(target)
        raise


def run_streamed_command(
    config: AgentConfig,
    command_info: dict[str, Any],
    argv: list[str],
    *,
    timeout: int,
    env: dict[str, str] | None = None,
) -> dict[str, int]:
    if os.geteuid() != 0:
        return maintenance_call(config, command_info, hw_helper.operation(argv))
    send_command_event(config, command_info, "chunk", "running", f"$ {' '.join(argv)}\n")
    try:
        process = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            env=env,
            bufsize=1,
        )
    except (OSError, FileNotFoundError) as exc:
        send_command_event(config, command_info, "chunk", "error", f"Failed to start command: {exc}\n")
        return {"returncode": 127}

    started = time.monotonic()
    assert process.stdout is not None
    while True:
        line = process.stdout.readline()
        if line:
            send_command_event(config, command_info, "chunk", "running", line)
        if process.poll() is not None:
            remainder = process.stdout.read()
            if remainder:
                send_command_event(config, command_info, "chunk", "running", remainder)
            return {"returncode": process.returncode or 0}
        if time.monotonic() - started > timeout:
            process.kill()
            send_command_event(config, command_info, "chunk", "error", "Command timed out\n")
            return {"returncode": 124}
        time.sleep(0.05)





def build_vpn_service_command(config: AgentConfig, action: str) -> list[str] | None:
    if action not in {"stop", "start"}:
        return None
    if config.connection_style != "vpn" or not config.vpn_type or not config.vpn_name:
        return None
    if not re.fullmatch(r"[A-Za-z0-9_.@-]+", config.vpn_name):
        return None
    if config.vpn_type == "wireguard":
        return ["systemctl", action, f"wg-quick@{config.vpn_name}.service"]
    if config.vpn_type == "openvpn":
        return ["systemctl", action, f"openvpn-client@{config.vpn_name}.service"]
    return None


def build_wireguard_show_command(config: AgentConfig) -> list[str] | None:
    if config.connection_style != "vpn" or config.vpn_type != "wireguard" or not config.vpn_name:
        return None
    if not re.fullmatch(r"[A-Za-z0-9_.@-]+", config.vpn_name):
        return None
    executable = shutil.which("wg") or "wg"
    return [executable, "show", config.vpn_name, "endpoints"]


def ping_host(host: str | None, *, interface: str | None = None, timeout_seconds: int = 3) -> bool:
    if MANAGED and os.geteuid() != 0:
        reply = hw_helper.call("vpn_probe" if interface else "internet_probe", timeout=12)
        if "reachable" not in reply:
            raise OSError("VPN probe helper unavailable")
        return reply["reachable"]
    target = (host or "").strip()
    if not target:
        return False
    executable = shutil.which("ping")
    if not executable:
        return False
    try:
        command = [executable, "-n", "-c", "1", "-W", str(timeout_seconds)]
        if interface:
            command.extend(["-I", interface])
        result = subprocess.run(
            [*command, "--", target],
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout_seconds + 2,
        )
        return result.returncode == 0
    except (subprocess.SubprocessError, FileNotFoundError, OSError):
        return False


def test_internet_without_vpn(config: AgentConfig) -> dict[str, Any]:
    """Temporarily stop the configured VPN, test internet reachability, and always bring it back."""
    stop_command = build_vpn_service_command(config, "stop")
    start_command = build_vpn_service_command(config, "start")
    before_endpoint = read_wireguard_endpoint(config)
    result: dict[str, Any] = {
        "internet_ok_without_vpn": None,
        "tunnel_stop_result": "unavailable",
        "tunnel_start_result": "unavailable",
        "wireguard_endpoint_before": before_endpoint,
        "wireguard_endpoint_after": None,
        "wireguard_endpoint_changed": None,
    }
    if stop_command is None or start_command is None:
        LOGGER.warning("Cannot test internet without VPN because the tunnel commands are not available")
        return result
    if SHUTDOWN_EVENT.is_set():
        return result
    try:
        stop_result = run_power_command(stop_command, f"Stopping {config.vpn_type} connection {config.vpn_name}")
        result["tunnel_stop_result"] = stop_result["status"]
        result["tunnel_stop_message"] = stop_result["message"].strip()
        if stop_result["status"] == "completed" and config.internet_health_host and not SHUTDOWN_EVENT.wait(2):
            result["internet_ok_without_vpn"] = ping_host(config.internet_health_host)
    finally:
        start_result = run_power_command(
            start_command, f"Starting {config.vpn_type} connection {config.vpn_name}", timeout=75
        )
        result["tunnel_start_result"] = start_result["status"]
        result["tunnel_start_message"] = start_result["message"].strip()
        if start_result["status"] != "completed":
            LOGGER.warning("Failed to restore VPN tunnel after internet diagnostics: %s", start_result["message"].strip())
        else:
            LOGGER.info("Restored VPN tunnel after connectivity diagnostics")
    after_endpoint = read_wireguard_endpoint(config)
    result["wireguard_endpoint_after"] = after_endpoint
    if before_endpoint and after_endpoint:
        result["wireguard_endpoint_changed"] = before_endpoint != after_endpoint
    return result


def run_capture_command(command: list[str], *, timeout: int = 10, env: dict[str, str] | None = None) -> dict[str, Any]:
    if os.geteuid() != 0:
        return hw_helper.call(hw_helper.operation(command), timeout=timeout + 10)
    try:
        result = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
        )
        return {
            "status": "completed" if result.returncode == 0 else "error",
            "stdout": result.stdout,
            "stderr": result.stderr,
            "returncode": result.returncode,
        }
    except (subprocess.SubprocessError, FileNotFoundError, OSError) as exc:
        return {"status": "error", "stdout": "", "stderr": str(exc), "returncode": 127}


def merge_command_output(stdout: Any, stderr: Any) -> str:
    parts: list[str] = []
    if isinstance(stdout, str) and stdout.strip():
        parts.append(stdout.rstrip())
    if isinstance(stderr, str) and stderr.strip():
        parts.append(stderr.rstrip())
    return "\n".join(parts)


def ensure_trailing_newline(text: str) -> str:
    if not text:
        return ""
    return text if text.endswith("\n") else f"{text}\n"


def sanitize_apt_preview_output(text: str) -> str:
    cleaned_lines: list[str] = []
    for raw_line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        line = raw_line.rstrip()
        if not line.strip():
            cleaned_lines.append("")
            continue
        if "apt does not have a stable CLI interface" in line:
            continue
        if line.strip() in {"Do you want to continue? [Y/n] N", "Abort."}:
            continue
        cleaned_lines.append(line)
    while cleaned_lines and not cleaned_lines[0].strip():
        cleaned_lines.pop(0)
    while cleaned_lines and not cleaned_lines[-1].strip():
        cleaned_lines.pop()
    return "\n".join(cleaned_lines)


def read_wireguard_endpoint(config: AgentConfig) -> str | None:
    command = build_wireguard_show_command(config)
    if command is None:
        return None
    result = run_capture_command(command, timeout=10)
    if result["status"] != "completed":
        return None
    lines = [line.strip() for line in str(result["stdout"]).splitlines() if line.strip()]
    if not lines:
        return None
    endpoints: list[str] = []
    for line in lines:
        parts = line.split()
        if len(parts) >= 2:
            if parts[1] == "(none)":
                return None
            endpoints.append(parts[1])
        else:
            return None
    return ", ".join(sorted(endpoints)) or None


def read_last_apt_upgrade_at() -> str | None:
    """Return the end timestamp of the latest real APT upgrade transaction."""
    history_dir = Path("/var/log/apt")
    if not history_dir.exists():
        return None
    history_paths = [history_dir / "history.log"]
    history_paths.extend(sorted(history_dir.glob("history.log.*"), reverse=True))
    for path in history_paths:
        text = read_apt_history_text(path)
        if not text:
            continue
        blocks = [block.strip() for block in text.split("\n\n") if block.strip()]
        for block in reversed(blocks):
            if "Upgrade:" not in block:
                continue
            for line in block.splitlines():
                if not line.startswith("End-Date:"):
                    continue
                parsed = parse_apt_history_timestamp(line.partition(":")[2].strip())
                if parsed:
                    return parsed
    return None


def read_apt_history_text(path: Path) -> str | None:
    try:
        if path.suffix == ".gz":
            with gzip.open(path, "rt", encoding="utf8", errors="replace") as handle:
                return handle.read()
        return path.read_text(encoding="utf8", errors="replace")
    except OSError:
        return None


def parse_apt_history_timestamp(value: str) -> str | None:
    normalized = " ".join(value.split())
    try:
        struct_time = time.strptime(normalized, "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None
    return iso_timestamp(time.mktime(struct_time))


def run_power_command(command: list[str], success_message: str, *, timeout: int = 30) -> dict[str, Any]:
    if os.geteuid() != 0:
        result = hw_helper.call(hw_helper.operation(command), timeout=timeout + 10)
        if result["status"] == "completed":
            result["message"] = success_message + "\n"
        return result
    try:
        subprocess.run(
            command,
            check=True,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return {"status": "completed", "message": f"{success_message}\n", "returncode": 0}
    except subprocess.CalledProcessError as exc:
        return {
            "status": "error",
            "message": summarize_command_output(exc.stdout, exc.stderr, f"{success_message} failed") + "\n",
            "returncode": exc.returncode,
        }
    except (subprocess.SubprocessError, OSError) as exc:
        return {"status": "error", "message": f"{success_message} failed: {exc}\n", "returncode": 127}





def report_request_failure(kind: str, exc: Exception) -> None:
    """Suppress noisy request errors during intentional shutdown/restart."""
    if SHUTDOWN_EVENT.is_set():
        LOGGER.debug("Ignoring %s failure during shutdown: %s", kind, exc)
        return
    detail = str(exc) if isinstance(exc, HostWatchRequestError) else type(exc).__name__
    print(f"[hostwatch-agent] {kind} failed: {detail}", flush=True)


def summarize_command_output(stdout: str | None, stderr: str | None, fallback: str) -> str:
    text = "\n".join(part.strip() for part in (stdout or "", stderr or "") if part.strip()).strip()
    if not text:
        return fallback
    condensed = " | ".join(line.strip() for line in text.splitlines() if line.strip())
    return condensed[:1200]


def create_pairing_code() -> str:
    return secrets.token_hex(16)


def default_node_name() -> str:
    return os.environ.get("HOSTNAME") or socket.gethostname() or "hostwatch-node"


def stable_node_uid() -> str:
    machine_id_path = Path("/etc/machine-id")
    if machine_id_path.exists():
        try:
            machine_id = machine_id_path.read_text(encoding="utf8").strip()
        except OSError:
            machine_id = ""
        if machine_id:
            return str(uuid.uuid5(uuid.NAMESPACE_DNS, machine_id))
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, default_node_name()))


def read_total_memory() -> int:
    with Path("/proc/meminfo").open("r", encoding="utf8") as handle:
        for line in handle:
            if line.startswith("MemTotal:"):
                return int(line.split()[1]) * 1024
    return 0


def read_cpu_temperature_celsius(config: AgentConfig) -> float | None:
    if config.temperature_source == "none":
        return None
    if config.temperature_source == "path" and config.temperature_path:
        return read_temperature_from_file(Path(config.temperature_path))

    thermal_base = Path("/sys/class/thermal")
    if not thermal_base.exists():
        return None

    preferred_labels = {"cpu", "cpu-thermal", "soc", "package id 0", "tctl", "x86_pkg_temp"}
    candidates: list[float] = []

    for zone in sorted(thermal_base.glob("thermal_zone*")):
        temp_file = zone / "temp"
        if not temp_file.exists():
            continue
        try:
            raw = temp_file.read_text(encoding="utf8").strip()
            value = float(raw)
        except (OSError, ValueError):
            continue
        if value > 1000:
            value = value / 1000.0

        label = ""
        type_file = zone / "type"
        if type_file.exists():
            try:
                label = type_file.read_text(encoding="utf8", errors="ignore").strip().lower()
            except OSError:
                label = ""

        if label in preferred_labels:
            return round(value, 1)
        candidates.append(value)

    if candidates:
        return round(candidates[0], 1)
    return None


def read_temperature_from_file(path: Path) -> float | None:
    if not path.exists():
        return None
    try:
        raw = path.read_text(encoding="utf8", errors="ignore").strip()
        value = float(raw)
    except (OSError, ValueError):
        return None
    if value > 1000:
        value = value / 1000.0
    return round(value, 1)


def read_raspberry_model(config: AgentConfig) -> str | None:
    if config.raspberry_model_override:
        return config.raspberry_model_override
    if config.hardware_profile == "vm":
        return None
    model_path = Path("/proc/device-tree/model")
    if not model_path.exists():
        if config.hardware_profile == "raspberry_pi":
            return "Raspberry Pi"
        return None
    try:
        model = model_path.read_text(encoding="utf8", errors="ignore").replace("\x00", "").strip()
    except OSError:
        return None
    if "raspberry" not in model.lower():
        if config.hardware_profile == "raspberry_pi":
            return "Raspberry Pi"
        return None
    return model


def detect_virtualization(config: AgentConfig) -> str | None:
    if config.hardware_profile == "vm":
        return "virtual machine"
    if config.hardware_profile in {"raspberry_pi", "physical"}:
        return "none"
    detector = shutil.which("systemd-detect-virt")
    if detector:
        result = subprocess.run(
            [detector],
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
        if result.returncode == 0:
            value = result.stdout.strip()
            return value or "virtualized"
    product_name = Path("/sys/class/dmi/id/product_name")
    if product_name.exists():
        try:
            name = product_name.read_text(encoding="utf8", errors="ignore").strip().lower()
        except OSError:
            name = ""
        if "virtual" in name or "vmware" in name or "kvm" in name or "virtualbox" in name:
            return name
    return "none"


def read_eeprom_status(command):
    if MANAGED and os.geteuid() != 0:
        reply = hw_helper.call("eeprom_status")
        return subprocess.CompletedProcess([command], reply["returncode"], reply["stdout"], reply["stderr"])
    return subprocess.run([command], check=False, capture_output=True, text=True, timeout=10)


def detect_raspberry_bootloader_status(config: AgentConfig) -> str | None:
    if config.hardware_profile == "vm":
        return None
    command = shutil.which("rpi-eeprom-update")
    if not command:
        return None
    try:
        result = read_eeprom_status(command)
    except (subprocess.SubprocessError, FileNotFoundError):
        return None

    output = f"{result.stdout}\n{result.stderr}".lower()
    if "up to date" in output:
        return "up_to_date"
    if "updates pending" in output or "update available" in output:
        return "update_available"
    if result.returncode == 0:
        return "unknown"
    return None


def collect_raspberry_bootloader_status(
    config: AgentConfig, state: AgentStateStore
) -> dict[str, Any]:
    cached = state.get("bootloader", {})
    checked_at = cached.get("checked_at")
    if cached and isinstance(checked_at, str) and not is_bootloader_check_due(checked_at):
        return cached

    now = time.time()
    current_status = detect_raspberry_bootloader_status(config)
    chip, track = detect_raspberry_chip_and_track(config)
    eeprom_config = get_rpi_eeprom_config_status(config, chip, track)
    current_epoch = get_installed_bootloader_epoch()
    notes = ""
    pending_count = 0
    latest_epoch = current_epoch
    latest_version = None

    if chip:
        remote_notes = fetch_rpi_release_notes(chip)
        if remote_notes:
            releases = parse_rpi_release_notes(remote_notes, track)
            pending = [release for release in releases if release["epoch"] > current_epoch]
            pending_count = len(pending)
            if pending:
                latest = pending[0]
                latest_epoch = latest["epoch"]
                latest_version = latest["date"]
                notes = summarize_release_notes(pending)

    if pending_count > 0:
        status = "update_available"
    elif current_status == "up_to_date":
        status = "up_to_date"
    else:
        status = current_status

    payload = {
        "supported": True,
        "status": status,
        "checked_at": iso_timestamp(now),
        "chip": chip,
        "track": track,
        "eeprom_config": eeprom_config,
        "current_epoch": current_epoch,
        "current_version": epoch_to_date(current_epoch),
        "latest_epoch": latest_epoch,
        "version": latest_version,
        "pending_count": pending_count,
        "notes": notes or None,
        "pending_releases": pending if pending_count > 0 else [],
    }
    state.set("bootloader", payload)
    LOGGER.info(
        "Raspberry Pi bootloader check completed: status=%s pending=%s track=%s chip=%s",
        status,
        pending_count,
        track,
        chip,
    )
    return payload


def is_apt_check_due(checked_at: str | None) -> bool:
    scheduled = latest_local_schedule(hour=0, minute=0)
    if scheduled is None:
        return True
    checked_epoch = parse_iso_timestamp(checked_at) if isinstance(checked_at, str) else 0.0
    return checked_epoch < scheduled.timestamp()


def is_bootloader_check_due(checked_at: str | None) -> bool:
    scheduled = latest_local_weekday_schedule(weekday=6, hour=0, minute=0)
    if scheduled is None:
        return True
    checked_epoch = parse_iso_timestamp(checked_at) if isinstance(checked_at, str) else 0.0
    return checked_epoch < scheduled.timestamp()


def latest_local_schedule(*, hour: int, minute: int) -> datetime | None:
    now = datetime.now().astimezone()
    scheduled = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if now < scheduled:
        scheduled = scheduled - timedelta(days=1)
    return scheduled


def latest_local_weekday_schedule(*, weekday: int, hour: int, minute: int) -> datetime | None:
    now = datetime.now().astimezone()
    scheduled = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    days_back = (scheduled.weekday() - weekday) % 7
    scheduled = scheduled - timedelta(days=days_back)
    if now < scheduled:
        scheduled = scheduled - timedelta(days=7)
    return scheduled


def detect_raspberry_chip_and_track(config: AgentConfig) -> tuple[str | None, str]:
    if config.hardware_profile == "vm":
        return None, "latest"

    chip: str | None = None
    track = read_rpi_eeprom_config().get(RPI_EEPROM_TRACK_VAR, "latest")
    command = shutil.which("rpi-eeprom-update")
    if command:
        try:
            result = read_eeprom_status(command)
        except (subprocess.SubprocessError, FileNotFoundError):
            result = None
        if result is not None:
            release_line = None
            for line in result.stdout.splitlines():
                stripped = line.strip()
                if stripped.startswith("RELEASE:"):
                    release_line = stripped.split(":", 1)[1].strip()
                    break
            if release_line:
                parts = release_line.split()
                if parts:
                    track = parts[0]
                if "bootloader-" in release_line:
                    try:
                        path = release_line.split("(", 1)[1].split(")", 1)[0]
                        path_parts = path.split("/")
                        for idx, part in enumerate(path_parts):
                            if part.startswith("bootloader-"):
                                chip = part.removeprefix("bootloader-")
                                if idx + 1 < len(path_parts):
                                    track = path_parts[idx + 1]
                                break
                    except (IndexError, ValueError):
                        pass

    model = read_raspberry_model(config)
    if chip is None:
        chip = raspberry_bootloader_chip_from_model(model)

    return chip, track or "latest"


def read_rpi_eeprom_config() -> dict[str, str]:
    """Read active key/value pairs from /etc/default/rpi-eeprom-update."""
    values: dict[str, str] = {}
    try:
        lines = RPI_EEPROM_CONFIG_PATH.read_text(encoding="utf8", errors="ignore").splitlines()
    except OSError:
        return values
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key:
            values[key] = value
    for alias in RPI_EEPROM_TRACK_ALIASES:
        if alias in values and RPI_EEPROM_TRACK_VAR not in values:
            values[RPI_EEPROM_TRACK_VAR] = values[alias]
    return values


def write_rpi_eeprom_config_value(
    key: str,
    value: str,
    *,
    remove_aliases: tuple[str, ...] = (),
) -> None:
    """Set a supported rpi-eeprom default variable without exposing free-form edits."""
    if os.geteuid() != 0:
        raise PermissionError("writing Raspberry Pi EEPROM defaults requires root")
    if key not in {RPI_EEPROM_TRACK_VAR, RPI_EEPROM_FLASHROM_VAR}:
        raise ValueError(f"unsupported EEPROM config key: {key}")

    try:
        original = RPI_EEPROM_CONFIG_PATH.read_text(encoding="utf8", errors="ignore").splitlines()
        stat_result = RPI_EEPROM_CONFIG_PATH.stat()
    except OSError:
        original = []
        stat_result = None

    aliases = set(remove_aliases)
    output: list[str] = []
    replaced = False
    for line in original:
        stripped = line.lstrip()
        uncommented = stripped[1:].lstrip() if stripped.startswith("#") else stripped
        if "=" not in uncommented:
            output.append(line)
            continue
        current_key = uncommented.split("=", 1)[0].strip()
        if current_key in aliases:
            continue
        if current_key == key:
            if not replaced:
                output.append(f"{key}={value}")
                replaced = True
            continue
        output.append(line)
    if not replaced:
        output.append(f"{key}={value}")

    RPI_EEPROM_CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=".rpi-eeprom-update.", dir=RPI_EEPROM_CONFIG_PATH.parent)
    temp_path = Path(temp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf8") as handle:
            handle.write("\n".join(output).rstrip() + "\n")
        if stat_result is not None:
            os.chmod(temp_path, stat_result.st_mode & 0o777)
            os.chown(temp_path, stat_result.st_uid, stat_result.st_gid)
        else:
            os.chmod(temp_path, 0o644)
        os.replace(temp_path, RPI_EEPROM_CONFIG_PATH)
    except Exception:
        temp_path.unlink(missing_ok=True)
        raise


def get_rpi_eeprom_config_status(config: AgentConfig, chip: str | None = None, track: str | None = None) -> dict[str, Any]:
    """Return current safe EEPROM config settings for metrics and maintenance output."""
    values = read_rpi_eeprom_config()
    model = read_raspberry_model(config)
    detected_chip = chip
    detected_track = track
    if detected_chip is None or detected_track is None:
        detected_chip, detected_track = detect_raspberry_chip_and_track(config)
    flashrom_value = values.get(RPI_EEPROM_FLASHROM_VAR, "0")
    return {
        "track": values.get(RPI_EEPROM_TRACK_VAR, detected_track or "latest"),
        "flashrom": "1" if str(flashrom_value).strip() == "1" else "0",
        "flashrom_supported": detected_chip == "2712" or is_raspberry_pi_5_model(model),
        "path": str(RPI_EEPROM_CONFIG_PATH),
    }


def rpi_eeprom_flashrom_enabled(config: AgentConfig) -> bool:
    status = get_rpi_eeprom_config_status(config)
    return bool(status.get("flashrom_supported") and status.get("flashrom") == "1")


def get_installed_bootloader_epoch() -> int:
    command = shutil.which("rpi-eeprom-update")
    if not command:
        return 0
    try:
        result = read_eeprom_status(command)
    except (subprocess.SubprocessError, FileNotFoundError):
        return 0
    for line in result.stdout.splitlines():
        stripped = line.strip()
        if stripped.startswith("CURRENT:") and "(" in stripped and ")" in stripped:
            epoch_text = stripped.split("(", 1)[1].split(")", 1)[0].replace(" ", "")
            try:
                return int(epoch_text)
            except ValueError:
                return 0
    return 0


def fetch_rpi_release_notes(chip: str) -> str | None:
    url = RPI_NOTES_URL_TEMPLATE.format(chip=chip)
    try:
        with request.urlopen(url, timeout=15) as response:
            return response.read().decode("utf8", errors="ignore")
    except (error.URLError, TimeoutError, OSError):
        return None


def parse_rpi_release_notes(raw_notes: str, track: str) -> list[dict[str, Any]]:
    releases: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    body_lines: list[str] = []

    def append_current() -> None:
        nonlocal current, body_lines
        if current is None:
            return
        body = "\n".join(line.rstrip() for line in body_lines).strip()
        current["body"] = body
        releases.append(current)
        current = None
        body_lines = []

    for line in raw_notes.splitlines():
        stripped = line.strip()
        if not stripped.startswith("## "):
            if current is not None:
                body_lines.append(line)
            continue
        append_current()
        rest = stripped[3:]
        if ":" not in rest:
            continue
        date_text, message = rest.split(":", 1)
        date_text = date_text.strip()
        message = message.strip()
        tag = None
        if "(latest)" in message:
            tag = "latest"
        elif "(default)" in message:
            tag = "default"
        if tag and tag != track:
            continue
        epoch = parse_release_date(date_text)
        if epoch <= 0:
            continue
        current = {"date": date_text, "message": message, "epoch": epoch, "tag": tag}
    append_current()
    releases.sort(key=lambda item: item["epoch"], reverse=True)
    return releases


def parse_release_date(value: str) -> int:
    try:
        return int(calendar.timegm(time.strptime(f"{value} 00:00:00", "%Y-%m-%d %H:%M:%S")))
    except ValueError:
        return 0


def epoch_to_date(value: int) -> str | None:
    if value <= 0:
        return None
    return time.strftime("%Y-%m-%d", time.gmtime(value))


def summarize_release_notes(releases: list[dict[str, Any]]) -> str:
    items: list[str] = []
    for index, release in enumerate(releases, start=1):
        body = release.get("body")
        if body:
            items.append(f"{index}. {release['date']}: {release['message']}\n{body}")
        else:
            items.append(f"{index}. {release['date']}: {release['message']}")
    return "\n\n".join(items)


def format_bootloader_check_output(bootloader: dict[str, Any]) -> str:
    if not bootloader.get("supported"):
        return "Bootloader check is not supported on this node.\n"

    lines = [
        "Raspberry Pi bootloader check",
        "-----------------------------",
        f"Status: {bootloader.get('status') or 'unknown'}",
        f"Chip: {bootloader.get('chip') or 'unknown'}",
        f"Track: {bootloader.get('track') or 'unknown'}",
        f"Current release: {bootloader.get('current_version') or 'unknown'}",
        f"Latest pending release: {bootloader.get('version') or 'none'}",
        f"Pending releases: {bootloader.get('pending_count', 0)}",
    ]
    eeprom_config = bootloader.get("eeprom_config") or {}
    if eeprom_config:
        lines.extend(
            [
                "",
                "EEPROM config",
                "-------------",
                f"{RPI_EEPROM_TRACK_VAR}: {eeprom_config.get('track') or 'unknown'}",
                f"{RPI_EEPROM_FLASHROM_VAR}: {eeprom_config.get('flashrom') or '0'}",
                f"Live flashing supported: {'yes' if eeprom_config.get('flashrom_supported') else 'no'}",
            ]
        )
    lines.append("")
    pending = bootloader.get("pending_releases") or []
    if not pending:
        lines.append("No pending bootloader releases.")
        return "\n".join(lines) + "\n"

    lines.append("Pending changelog")
    lines.append("-----------------")
    for release in pending:
        lines.append(f"## {release.get('date')} - {release.get('message')}")
        body = release.get("body")
        if body:
            lines.append(body)
        lines.append("")
    return "\n".join(lines)


def configure_agent_guided(config: AgentConfig) -> None:
    current = normalize_agent_config(config)
    print(f"Config file: {DEFAULT_CONFIG_PATH}")
    for field in CONFIG_FIELDS:
        if field.key in VPN_ADVANCED_FIELDS:
            continue
        if not is_config_field_visible(current, field.key):
            continue
        current = edit_config_field(current, field.key, guided=True)
    while True:
        details = validate_agent_config_details(current)
        if not details:
            break
        field_key, message = details[0]
        print("Configuration not saved:")
        print(f"- {message}")
        print(f"Re-opening: {next((field.label for field in CONFIG_FIELDS if field.key == field_key), field_key)}")
        current = edit_config_field(current, field_key, guided=True)
    save_config(current)
    LOGGER.info("Configuration saved")
    print("Configuration saved.")
    print(restart_agent_service_if_running())


def configure_agent(config: AgentConfig) -> None:
    if sys.stdin.isatty() and sys.stdout.isatty():
        try:
            configure_agent_tui(config)
            return
        except curses.error as exc:
            LOGGER.warning("Falling back to plain config menu because the TUI failed: %s", exc)
    configure_agent_text(config)


def configure_agent_text(config: AgentConfig) -> None:
    current = normalize_agent_config(config)
    while True:
        print("")
        print("HostWatch agent configuration")
        print("-----------------------------")
        print(f"Config file: {DEFAULT_CONFIG_PATH}")
        fields = visible_config_fields(current)
        for index, field in enumerate(fields, start=1):
            print(f"{index}. {field.label}: {config_field_display_value(current, field.key)}")
        print("")
        print("s. Save and exit")
        print("q. Quit without saving")
        choice = input("Select item to edit: ").strip().lower()
        if choice == "s":
            try:
                save_config(current)
            except ConfigValidationError as exc:
                print("Configuration not saved:")
                for error in exc.errors:
                    print(f"- {error}")
                continue
            LOGGER.info("Configuration saved")
            print("Configuration saved.")
            print(restart_agent_service_if_running())
            return
        if choice == "q":
            print("Configuration unchanged.")
            return
        try:
            index = int(choice) - 1
        except ValueError:
            print(f"Invalid choice: {choice}")
            continue
        if index < 0 or index >= len(fields):
            print(f"Invalid choice: {choice}")
            continue
        current = edit_config_field(current, fields[index].key, guided=False)


def configure_agent_tui(config: AgentConfig) -> None:
    state: dict[str, Any] = {"current": normalize_agent_config(config), "saved": False}

    def run(stdscr: Any) -> None:
        curses.curs_set(0)
        stdscr.keypad(True)
        selected = 0
        offset = 0
        message = "Use arrows, Enter to edit, S to save, Q to quit"
        while True:
            current = state["current"]
            fields = visible_config_fields(current)
            if not fields:
                return
            selected = max(0, min(selected, len(fields) - 1))
            height, width = stdscr.getmaxyx()
            list_top = 4
            list_height = max(5, height - 8)
            if selected < offset:
                offset = selected
            if selected >= offset + list_height:
                offset = selected - list_height + 1

            stdscr.erase()
            stdscr.addstr(0, 2, "HostWatch Agent Configuration", curses.A_BOLD)
            stdscr.addstr(1, 2, f"Config file: {DEFAULT_CONFIG_PATH}")
            stdscr.addstr(height - 2, 2, truncate_text(message, width - 4))
            stdscr.addstr(height - 1, 2, "Enter edit  S save  Q quit  Up/Down move")

            for row, field in enumerate(fields[offset:offset + list_height], start=list_top):
                index = offset + (row - list_top)
                label = truncate_text(field.label, max(10, width // 2 - 4))
                value = truncate_text(config_field_display_value(current, field.key), max(10, width - (width // 2) - 6))
                attr = curses.A_REVERSE if index == selected else curses.A_NORMAL
                stdscr.addstr(row, 2, label.ljust(max(10, width // 2 - 4)), attr)
                stdscr.addstr(row, width // 2, value, attr)
            stdscr.refresh()

            key = stdscr.getch()
            if key in (ord("q"), ord("Q"), 27):
                return
            if key in (ord("s"), ord("S"), curses.KEY_F2):
                try:
                    save_config(state["current"])
                except ConfigValidationError as exc:
                    tui_message_box(stdscr, "Configuration not saved", exc.errors)
                    message = exc.errors[0]
                    continue
                LOGGER.info("Configuration saved")
                restart_message = restart_agent_service_if_running()
                tui_message_box(stdscr, "Configuration saved", [restart_message])
                state["saved"] = True
                return
            if key in (curses.KEY_UP, ord("k")):
                selected = max(0, selected - 1)
                continue
            if key in (curses.KEY_DOWN, ord("j")):
                selected = min(len(fields) - 1, selected + 1)
                continue
            if key in (10, 13, curses.KEY_ENTER):
                updated, feedback = tui_edit_config_field(stdscr, state["current"], fields[selected])
                state["current"] = updated
                if feedback:
                    message = feedback

    curses.wrapper(run)
    if not state["saved"]:
        print("Configuration unchanged.")


def tui_edit_config_field(stdscr: Any, config: AgentConfig, field: ConfigField) -> tuple[AgentConfig, str | None]:
    current_value = config_field_display_value(config, field.key)
    if field.kind == "choice" and field.choices:
        selected = tui_select_option(stdscr, field.label, field.choices, getattr(config, field.key, None) or field.choices[0])
        if selected is None:
            return config, None
        return apply_config_field_value(config, field.key, selected)
    if field.kind == "int":
        entered = tui_input_box(stdscr, field.label, current_value)
        if entered is None:
            return config, None
        if not entered.strip():
            entered = current_value
        if not entered.strip().isdigit():
            tui_message_box(stdscr, "Invalid value", ["Please enter a valid non-negative integer."])
            return config, "Please enter a valid non-negative integer."
        return apply_config_field_value(config, field.key, int(entered.strip()))
    if field.kind == "csv":
        entered = tui_input_box(stdscr, field.label, ", ".join(config.extra_interfaces or []))
        if entered is None:
            return config, None
        values = [item.strip() for item in entered.split(",") if item.strip()]
        return apply_config_field_value(config, field.key, values)
    defaults: dict[str, str] = {
        "temperature_path": config.temperature_path or "/sys/class/thermal/thermal_zone0/temp",
        "vpn_name": config.vpn_name or ("wg0" if config.vpn_type == "wireguard" else "client"),
        "internet_health_host": config.internet_health_host or "",
    }
    entered = tui_input_box(stdscr, field.label, defaults.get(field.key, current_value if current_value != "none" else ""))
    if entered is None:
        return config, None
    return apply_config_field_value(config, field.key, entered)


def tui_select_option(stdscr: Any, title: str, options: tuple[str, ...], current: str) -> str | None:
    selected = max(0, options.index(current)) if current in options else 0
    while True:
        height = min(len(options) + 6, 16)
        width = max(40, len(title) + 6, max(len(option) for option in options) + 8)
        win = tui_centered_window(stdscr, height, width)
        win.keypad(True)
        win.addstr(1, 2, title, curses.A_BOLD)
        win.addstr(height - 2, 2, "Enter select  Esc cancel")
        for index, option in enumerate(options, start=0):
            attr = curses.A_REVERSE if index == selected else curses.A_NORMAL
            win.addstr(3 + index, 2, option, attr)
        win.refresh()
        key = win.getch()
        if key in (27, ord("q"), ord("Q")):
            return None
        if key in (curses.KEY_UP, ord("k")):
            selected = max(0, selected - 1)
        elif key in (curses.KEY_DOWN, ord("j")):
            selected = min(len(options) - 1, selected + 1)
        elif key in (10, 13, curses.KEY_ENTER):
            return options[selected]


def tui_input_box(stdscr: Any, title: str, default: str) -> str | None:
    height = 8
    width = max(60, min(100, len(title) + 20, len(default) + 20))
    win = tui_centered_window(stdscr, height, width)
    win.addstr(1, 2, title, curses.A_BOLD)
    win.addstr(height - 2, 2, "Enter save  Esc cancel")
    edit = curses.newwin(1, width - 4, (stdscr.getmaxyx()[0] - height) // 2 + 3, (stdscr.getmaxyx()[1] - width) // 2 + 2)
    edit.keypad(True)
    buffer = list(default)
    cursor = len(buffer)
    curses.curs_set(1)
    try:
        while True:
            win.refresh()
            edit.erase()
            visible = "".join(buffer)
            edit.addstr(0, 0, truncate_text(visible, width - 5))
            edit.move(0, min(cursor, width - 5))
            edit.refresh()
            key = edit.getch()
            if key == 27:
                return None
            if key in (10, 13, curses.KEY_ENTER):
                return "".join(buffer)
            if key in (curses.KEY_BACKSPACE, 127, 8):
                if cursor > 0:
                    cursor -= 1
                    del buffer[cursor]
                continue
            if key in (curses.KEY_LEFT,):
                cursor = max(0, cursor - 1)
                continue
            if key in (curses.KEY_RIGHT,):
                cursor = min(len(buffer), cursor + 1)
                continue
            if 32 <= key <= 126:
                buffer.insert(cursor, chr(key))
                cursor += 1
    finally:
        curses.curs_set(0)


def tui_message_box(stdscr: Any, title: str, lines: list[str]) -> None:
    wrapped = lines[:]
    height = min(max(6, len(wrapped) + 4), max(8, stdscr.getmaxyx()[0] - 2))
    width = min(max(40, max((len(line) for line in wrapped), default=0) + 4, len(title) + 6), max(42, stdscr.getmaxyx()[1] - 2))
    win = tui_centered_window(stdscr, height, width)
    win.addstr(1, 2, title, curses.A_BOLD)
    for index, line in enumerate(wrapped[: height - 4], start=2):
        win.addstr(index, 2, truncate_text(line, width - 4))
    win.addstr(height - 2, 2, "Press any key to continue")
    win.refresh()
    win.getch()


def tui_centered_window(stdscr: Any, height: int, width: int) -> Any:
    max_y, max_x = stdscr.getmaxyx()
    height = min(height, max_y - 2)
    width = min(width, max_x - 2)
    start_y = max(1, (max_y - height) // 2)
    start_x = max(1, (max_x - width) // 2)
    win = curses.newwin(height, width, start_y, start_x)
    win.box()
    return win


def truncate_text(value: str, width: int) -> str:
    if width <= 0:
        return ""
    if len(value) <= width:
        return value
    if width <= 3:
        return value[:width]
    return value[: width - 3] + "..."


def prompt_text(label: str, default: str) -> str:
    answer = input(f"{label} [{default}]: ").strip()
    return answer or default


def prompt_choice(label: str, current: str, choices: tuple[str, ...]) -> str:
    joined = "/".join(choices)
    while True:
        answer = input(f"{label} ({joined}) [{current}]: ").strip().lower()
        if not answer:
            return current
        if answer in choices:
            return answer
        print(f"Invalid choice: {answer}")


def prompt_csv(label: str, current: list[str]) -> list[str]:
    default = ",".join(current)
    answer = input(f"{label} [{default}]: ").strip()
    raw = answer if answer else default
    return [item.strip() for item in raw.split(",") if item.strip()]


def prompt_int(label: str, current: int, *, minimum: int = 0) -> int:
    while True:
        answer = input(f"{label} [{current}]: ").strip()
        if not answer:
            return current
        try:
            value = int(answer)
        except ValueError:
            print("Please enter a valid integer.")
            continue
        if value < minimum:
            print(f"Please enter a value greater than or equal to {minimum}.")
            continue
        return value


VPN_ADVANCED_FIELDS = {
    "vpn_probe_interval_seconds": 1,
    "vpn_startup_grace_seconds": 0,
    "vpn_failure_threshold": 1,
}


CONFIG_FIELDS: tuple[ConfigField, ...] = (
    ConfigField("node_name", "Node name"),
    ConfigField("ha_url_mode", "Home Assistant URL mode", "choice", ("local", "external")),
    ConfigField("hardware_profile", "Hardware profile", "choice", ("auto", "physical", "vm", "raspberry_pi")),
    ConfigField("raspberry_model_override", "Raspberry Pi model override"),
    ConfigField("temperature_source", "Temperature source", "choice", ("auto", "none", "path")),
    ConfigField("temperature_path", "Temperature file path"),
    ConfigField("primary_interface", "Primary network interface"),
    ConfigField("extra_interfaces", "Additional network interfaces", "csv"),
    ConfigField("connection_style", "Connection style", "choice", ("local", "vpn")),
    ConfigField("vpn_type", "VPN type", "choice", ("wireguard", "openvpn")),
    ConfigField("vpn_name", "VPN connection name/interface"),
    ConfigField("vpn_health_host", "VPN health host"),
    ConfigField("vpn_health_interface", "OpenVPN tunnel interface"),
    ConfigField("internet_health_host", "Internet health host"),
    ConfigField("vpn_probe_interval_seconds", "VPN probe interval (seconds)", "int"),
    ConfigField("vpn_startup_grace_seconds", "VPN startup grace (seconds)", "int"),
    ConfigField("vpn_failure_threshold", "Consecutive VPN probe failures", "int"),
    ConfigField("vpn_retries_before_reboot", "Reconnect attempts before reboot", "int"),
    ConfigField("vpn_max_reboots_per_day", "Maximum automatic reboots per day", "int"),
)


def is_config_field_visible(config: AgentConfig, key: str) -> bool:
    if key == "temperature_path":
        return config.temperature_source == "path"
    if key == "vpn_health_interface":
        return config.connection_style == "vpn" and config.vpn_type == "openvpn"
    if key in VPN_ADVANCED_FIELDS or key in {
        "vpn_type",
        "vpn_name",
        "vpn_health_host",
        "internet_health_host",
        "vpn_retries_before_reboot",
        "vpn_max_reboots_per_day",
    }:
        return config.connection_style == "vpn"
    return True


def visible_config_fields(config: AgentConfig) -> list[ConfigField]:
    return [field for field in CONFIG_FIELDS if is_config_field_visible(config, field.key)]


def apply_config_field_value(config: AgentConfig, key: str, value: Any) -> tuple[AgentConfig, str | None]:
    if key == "node_name":
        return replace_config(config, node_name=str(value).strip() or config.node_name), None
    if key == "ha_url_mode":
        return replace_config(config, ha_url_mode=value), None
    if key == "hardware_profile":
        return replace_config(config, hardware_profile=value), None
    if key == "raspberry_model_override":
        return replace_config(config, raspberry_model_override=(str(value).strip() or None)), None
    if key == "temperature_source":
        source = str(value).strip()
        next_path = config.temperature_path if source == "path" else None
        return replace_config(config, temperature_source=source, temperature_path=next_path), None
    if key == "temperature_path":
        if config.temperature_source != "path":
            return config, "Set temperature source to 'path' first."
        return replace_config(config, temperature_path=(str(value).strip() or None)), None
    if key == "primary_interface":
        return replace_config(config, primary_interface=(str(value).strip() or "auto")), None
    if key == "extra_interfaces":
        return replace_config(config, extra_interfaces=value), None
    if key == "connection_style":
        chosen = str(value).strip()
        updates: dict[str, Any] = {"connection_style": chosen}
        if chosen == "local":
            updates.update(
                {
                    "vpn_type": None,
                    "vpn_name": None,
                    "vpn_health_host": None,
                    "internet_health_host": DEFAULT_INTERNET_HEALTH_HOST,
                    "vpn_retries_before_reboot": 0,
                    "vpn_max_reboots_per_day": 1,
                }
            )
        elif config.vpn_type is None:
            updates["vpn_type"] = "wireguard"
        return replace_config(config, **updates), None
    if key == "vpn_type":
        if config.connection_style != "vpn":
            return config, "Set connection style to 'vpn' first."
        return replace_config(config, vpn_type=value), None
    if key == "vpn_name":
        if config.connection_style != "vpn":
            return config, "Set connection style to 'vpn' first."
        return replace_config(config, vpn_name=(str(value).strip() or None)), None
    if key == "vpn_health_host":
        if config.connection_style != "vpn":
            return config, "Set connection style to 'vpn' first."
        return replace_config(config, vpn_health_host=(str(value).strip() or None)), None
    if key == "vpn_health_interface":
        return replace_config(config, vpn_health_interface=normalize_optional_text(value)), None
    if key in VPN_ADVANCED_FIELDS:
        return replace_config(config, **{
            key: max(VPN_ADVANCED_FIELDS[key], parse_int_value(value, getattr(config, key)))
        }), None
    if key == "internet_health_host":
        if config.connection_style != "vpn":
            return config, "Set connection style to 'vpn' first."
        return replace_config(config, internet_health_host=normalize_optional_text(value)), None
    if key == "vpn_retries_before_reboot":
        if config.connection_style != "vpn":
            return config, "Set connection style to 'vpn' first."
        return replace_config(config, vpn_retries_before_reboot=max(0, parse_int_value(value, config.vpn_retries_before_reboot))), None
    if key == "vpn_max_reboots_per_day":
        if config.connection_style != "vpn":
            return config, "Set connection style to 'vpn' first."
        return replace_config(config, vpn_max_reboots_per_day=max(0, parse_int_value(value, config.vpn_max_reboots_per_day))), None
    return config, None


def edit_config_field(config: AgentConfig, key: str, *, guided: bool) -> AgentConfig:
    if key == "node_name":
        updated, message = apply_config_field_value(config, key, prompt_text("Node name", config.node_name))
        if message and not guided:
            print(message)
        return updated
    if key == "ha_url_mode":
        updated, _ = apply_config_field_value(
            config,
            key,
            prompt_choice("Home Assistant URL mode for pairing/webhooks", config.ha_url_mode, ("local", "external")),
        )
        return updated
    if key == "hardware_profile":
        updated, _ = apply_config_field_value(
            config,
            key,
            prompt_choice("Hardware profile", config.hardware_profile, ("auto", "physical", "vm", "raspberry_pi")),
        )
        return updated
    if key == "raspberry_model_override":
        updated, _ = apply_config_field_value(
            config,
            key,
            prompt_text("Raspberry Pi model override (blank for auto/none)", config.raspberry_model_override or ""),
        )
        return updated
    if key == "temperature_source":
        updated, _ = apply_config_field_value(
            config,
            key,
            prompt_choice("Temperature source", config.temperature_source, ("auto", "none", "path")),
        )
        return updated
    if key == "temperature_path":
        updated, message = apply_config_field_value(
            config,
            key,
            prompt_text("Temperature file path", config.temperature_path or "/sys/class/thermal/thermal_zone0/temp"),
        )
        if message and not guided:
            print(message)
        return updated
    if key == "primary_interface":
        updated, _ = apply_config_field_value(
            config,
            key,
            prompt_text("Primary network interface for discovery/IP display (auto or interface name)", config.primary_interface),
        )
        return updated
    if key == "extra_interfaces":
        updated, _ = apply_config_field_value(
            config,
            key,
            prompt_csv("Additional network interfaces for IP display (comma separated, blank for none)", config.extra_interfaces or []),
        )
        return updated
    if key == "connection_style":
        updated, _ = apply_config_field_value(config, key, prompt_choice("Connection style", config.connection_style, ("local", "vpn")))
        return updated
    if key == "vpn_type":
        updated, message = apply_config_field_value(
            config,
            key,
            prompt_choice("VPN type", config.vpn_type or "wireguard", ("wireguard", "openvpn")),
        )
        if message and not guided:
            print(message)
        return updated
    if key == "vpn_name":
        default_name = config.vpn_name or ("wg0" if config.vpn_type == "wireguard" else "client")
        updated, message = apply_config_field_value(config, key, prompt_text("VPN connection name/interface", default_name))
        if message and not guided:
            print(message)
        return updated
    if key == "vpn_health_host":
        updated, message = apply_config_field_value(config, key, prompt_text("VPN health host or IP address", config.vpn_health_host or ""))
        if message and not guided:
            print(message)
        return updated
    if key == "vpn_health_interface":
        updated, _ = apply_config_field_value(
            config, key, prompt_text("OpenVPN tunnel interface", config.vpn_health_interface or "")
        )
        return updated
    if key in VPN_ADVANCED_FIELDS:
        field = next(field for field in CONFIG_FIELDS if field.key == key)
        updated, _ = apply_config_field_value(
            config, key, prompt_int(field.label, getattr(config, key), minimum=VPN_ADVANCED_FIELDS[key])
        )
        return updated
    if key == "internet_health_host":
        updated, message = apply_config_field_value(
            config,
            key,
            prompt_text("Internet health host or IP address", config.internet_health_host or ""),
        )
        if message and not guided:
            print(message)
        return updated
    if key == "vpn_retries_before_reboot":
        updated, message = apply_config_field_value(
            config,
            key,
            prompt_int("Reconnect attempts before automatic reboot (0 disables reboot)", config.vpn_retries_before_reboot, minimum=0),
        )
        if message and not guided:
            print(message)
        return updated
    if key == "vpn_max_reboots_per_day":
        updated, message = apply_config_field_value(
            config,
            key,
            prompt_int("Maximum automatic reboots per day (0 disables the daily limit)", config.vpn_max_reboots_per_day, minimum=0),
        )
        if message and not guided:
            print(message)
        return updated
    return config


def replace_config(config: AgentConfig, **updates: Any) -> AgentConfig:
    return normalize_agent_config(AgentConfig(**{**config.__dict__, **updates}))


def config_field_display_value(config: AgentConfig, key: str) -> str:
    if key == "node_name":
        return config.node_name
    if key == "ha_url_mode":
        return config.ha_url_mode
    if key == "hardware_profile":
        return config.hardware_profile
    if key == "raspberry_model_override":
        return config.raspberry_model_override or "auto"
    if key == "temperature_source":
        return config.temperature_source
    if key == "temperature_path":
        return config.temperature_path or "none"
    if key == "primary_interface":
        return config.primary_interface
    if key == "extra_interfaces":
        return ", ".join(config.extra_interfaces or []) or "none"
    if key == "connection_style":
        return config.connection_style
    if key == "vpn_type":
        return config.vpn_type or "none"
    if key == "vpn_name":
        return config.vpn_name or "none"
    if key == "vpn_health_host":
        return config.vpn_health_host or "none"
    if key == "vpn_health_interface":
        return config.vpn_health_interface or "none"
    if key in VPN_ADVANCED_FIELDS:
        return str(getattr(config, key))
    if key == "internet_health_host":
        return config.internet_health_host or "none"
    if key == "vpn_retries_before_reboot":
        return str(config.vpn_retries_before_reboot)
    if key == "vpn_max_reboots_per_day":
        return str(config.vpn_max_reboots_per_day)
    return "unknown"


def normalize_text_value(value: Any, default: str) -> str:
    if not isinstance(value, str):
        return default
    normalized = value.strip()
    return normalized or default


def normalize_optional_text(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        return None
    normalized = value.strip()
    return normalized or None


def normalize_choice_value(value: Any, choices: tuple[str, ...], default: str | None) -> str | None:
    normalized = normalize_optional_text(value)
    if normalized in choices:
        return normalized
    return default


def normalize_string_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    result: list[str] = []
    for item in value:
        normalized = normalize_optional_text(item)
        if normalized:
            result.append(normalized)
    return result


def restart_agent_service_if_running() -> str:
    service_name = DEFAULT_SERVICE_NAME
    try:
        active = subprocess.run(
            ["systemctl", "is-active", "--quiet", service_name],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (subprocess.SubprocessError, FileNotFoundError, OSError) as exc:
        return f"Configuration saved. Could not check {service_name}: {exc}"
    if active.returncode != 0:
        return "Configuration saved. Restart the agent manually if it is not running under systemd."
    result = run_power_command(["systemctl", "restart", service_name], f"Restarting {service_name}")
    if result["status"] == "completed":
        return f"Configuration saved. {service_name} was restarted to apply the changes."
    return f"Configuration saved. Restart required to apply changes: {result['message'].strip()}"


def iso_timestamp(timestamp: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(timestamp))


def parse_iso_timestamp(value: str) -> float:
    try:
        return calendar.timegm(time.strptime(value, "%Y-%m-%dT%H:%M:%SZ"))
    except ValueError:
        return 0.0


def parse_int_value(value: Any, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def collect_configured_ip_addresses(config: AgentConfig) -> dict[str, Any]:
    primary_interface = config.primary_interface or "auto"
    primary_ip = detect_local_ip(primary_interface)
    primary_label = "Primary" if primary_interface == "auto" else primary_interface
    addresses: list[dict[str, str]] = []
    seen_addresses: set[str] = set()
    if primary_ip != "127.0.0.1":
        addresses.append({"interface": primary_label, "address": primary_ip})
        seen_addresses.add(primary_ip)

    for interface in config.extra_interfaces or []:
        address = get_interface_ipv4(interface)
        if not address or address in seen_addresses:
            continue
        item = {"interface": interface, "address": address}
        addresses.append(item)
        seen_addresses.add(address)

    return {"primary": primary_ip, "addresses": addresses}


def detect_local_ip(interface: str = "auto") -> str:
    if interface and interface != "auto":
        address = get_interface_ipv4(interface)
        if address:
            return address
        LOGGER.warning("Configured interface '%s' has no IPv4 address; falling back to auto detection", interface)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        try:
            sock.connect(("239.255.255.250", 1900))
            return sock.getsockname()[0]
        except OSError:
            return "127.0.0.1"


def get_interface_ipv4(interface: str) -> str | None:
    if not interface:
        return None
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        try:
            packed = struct.pack("256s", interface[:15].encode("utf8"))
            result = fcntl.ioctl(sock.fileno(), 0x8915, packed)
        except OSError:
            return None
    return socket.inet_ntoa(result[20:24])


def device_description_xml(server: PairingServer) -> str:
    return description_xml_for(
        node_name=server.config.node_name,
        device_uuid=server.ssdp_uuid,
        description_port=server.description_port,
        primary_interface=server.config.primary_interface,
    )


def description_xml_for(
    *,
    node_name: str,
    device_uuid: str,
    description_port: int,
    primary_interface: str = "auto",
) -> str:
    return f"""<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <specVersion>
    <major>1</major>
    <minor>0</minor>
  </specVersion>
  <device>
    <deviceType>urn:hostwatch:device:HostWatchNode:1</deviceType>
    <friendlyName>{node_name}</friendlyName>
    <manufacturer>HostWatch</manufacturer>
    <modelName>HostWatch Node</modelName>
    <modelNumber>{AGENT_VERSION}</modelNumber>
    <serialNumber>{device_uuid}</serialNumber>
    <UDN>uuid:{device_uuid}</UDN>
    <presentationURL>https://{detect_local_ip(primary_interface)}:{description_port - 1}/api/hostwatch/pairing/info</presentationURL>
  </device>
</root>
"""


def platform_python_version() -> str:
    return ".".join(str(part) for part in os.sys.version_info[:3])


def main() -> None:
    parser = argparse.ArgumentParser(description="HostWatch agent")
    parser.add_argument("mode", nargs="?", default="run", choices=["run", "pair", "config", "helper", "check", "normalize"])
    parser.add_argument("--expected-version")
    parser.add_argument("--port", type=int, default=DEFAULT_PAIRING_PORT)
    parser.add_argument("--guided", action="store_true", help="Use the guided configuration flow for config mode")
    args = parser.parse_args()

    if args.mode == "check":
        if args.expected_version != AGENT_VERSION:
            raise SystemExit("Incorrect staged version")
        return
    config = load_config()
    if args.mode == "normalize":
        return
    if args.mode == "helper":
        hw_helper.serve(sys.modules[__name__], config)
        return
    if args.mode == "config":
        if args.guided:
            configure_agent_guided(config)
        else:
            configure_agent(config)
        return
    if args.mode == "pair":
        run_pair(config, args.port)
        return
    if os.geteuid() == 0:
        raise SystemExit("Run the monitoring service as the hostwatch user")
    run_agent(config)


if __name__ == "__main__":
    main()
