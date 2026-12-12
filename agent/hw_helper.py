"""Private, socket-activated maintenance broker. No client-provided argv or paths."""
from __future__ import annotations

import json
import logging
import os
import re
import socket
import subprocess
import sys

SOCKET = "/run/hostwatch-maintenance.sock"
FIXED = {
    "apt_refresh": ["apt-get", "update"],
    "apt_preview": ["apt-get", "upgrade", "--assume-no"],
    "apt_upgrade": ["apt-get", "upgrade", "-y"],
    "reboot": ["systemctl", "reboot", "--no-block"],
    "shutdown": ["systemctl", "poweroff", "--no-block"],
    "eeprom_status": ["rpi-eeprom-update"],
}


def operation(argv):
    for name, fixed in FIXED.items():
        if argv == fixed or (name in {"reboot", "shutdown"} and argv == fixed[:2]):
            return name
    if len(argv) == 3 and argv[0] == "systemctl" and argv[1] in {"start", "stop"}:
        return "vpn_" + argv[1]
    if len(argv) == 4 and argv[1] == "show" and argv[3] == "endpoints":
        return "endpoint"
    raise ValueError("Unsupported operation")


def command_for(name, config):
    if name in FIXED:
        return FIXED[name]
    tunnel = config.vpn_name or ""
    if config.connection_style == "vpn" and re.fullmatch(r"[a-zA-Z0-9_.-]+", tunnel):
        prefix = {"wireguard": "wg-quick", "openvpn": "openvpn-client"}.get(config.vpn_type)
        if prefix and name in {"vpn_start", "vpn_stop"}:
            return ["systemctl", name[4:], f"{prefix}@{tunnel}.service"]
        if prefix == "wg-quick" and name == "endpoint":
            return ["wg", "show", tunnel, "endpoints"]
    raise ValueError("Unsupported operation or VPN configuration")


def call(name, value="", *, timeout=60, output=None):
    """Read bounded frames. The caller never forwards its environment."""
    try:
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(timeout)
            sock.connect(SOCKET)
            sock.sendall(json.dumps([name, value]).encode() + b"\n")
            with sock.makefile("rb") as stream:
                while True:
                    line = stream.readline(4194304)
                    if not line:
                        raise OSError("Maintenance helper disconnected")
                    frame = json.loads(line)
                    if "chunk" not in frame:
                        return frame
                    if output:
                        output(frame["chunk"])
    except (OSError, ValueError) as exc:
        return failure(str(exc))


def failure(message):
    return {"status": "error", "message": message + "\n", "stderr": message,
            "stdout": "", "returncode": 1}


def emit(data):
    try:
        print(json.dumps(data), flush=True)
    except BrokenPipeError:
        # Keep draining privileged subprocesses even if the client restarted.
        sys.stdout = open(os.devnull, "w")


def serve(agent, config):
    """One bounded request per systemd Accept=yes instance."""
    if os.geteuid() != 0:
        raise PermissionError("Helper requires systemd root context")
    try:
        name, value = json.loads(sys.stdin.buffer.readline(512))
        if not isinstance(name, str) or not isinstance(value, str):
            raise ValueError("Invalid request")
        agent.HELPER_OUTPUT = lambda text: emit({"chunk": text})
        if name == "agent_update":
            agent.hw_update.update(value, agent.AGENT_VERSION, agent.DEFAULT_SERVICE_NAME,
                lambda: emit({"status": "running", "returncode": 0,
                              "message": "Release verified. Restart and local health check pending.\n"}))
            return
        if name in {"vpn_probe", "internet_probe"} and config.connection_style == "vpn":
            tunnel = name == "vpn_probe"
            host = config.vpn_health_host if tunnel else config.internet_health_host
            interface = config.vpn_name if config.vpn_type == "wireguard" else config.vpn_health_interface
            emit({"reachable": agent.ping_host(host, interface=interface if tunnel else None)})
            return
        if name == "track":
            result = agent.run_set_eeprom_track(config, {"track": value})
        elif name == "flashrom":
            result = agent.run_set_eeprom_flashrom(config, {"use_flashrom": value})
        elif name == "bootloader":
            result = agent.run_bootloader_upgrade(config, {})
        else:
            argv = command_for(name, config)
            if name in {"apt_refresh", "apt_upgrade"}:
                result = agent.run_streamed_command(config, {}, argv, timeout=3600)
            else:
                result = agent.run_capture_command(argv, timeout=600 if name == "apt_preview" else 30)
                result["message"] = result["stderr"]
        emit(result)
    except Exception as exc:
        logging.exception("Maintenance request failed")
        emit(failure(str(exc)))


def notify_ready():
    address = os.getenv("NOTIFY_SOCKET")
    if address:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.connect("\0" + address[1:] if address.startswith("@") else address)
            sock.sendall(b"READY=1")
