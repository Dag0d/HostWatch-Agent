# HostWatch Agent

This repository contains the standalone Python agent used by HostWatch nodes.

The Home Assistant custom integration now lives in a separate repository:

- Integration: [github.com/Dag0d/HostWatch](https://github.com/Dag0d/HostWatch)

## What This Repository Contains

- [`agent/hostwatch_agent.py`](agent/hostwatch_agent.py): the HostWatch node agent
- [`agent/install.sh`](agent/install.sh): local and remote installer
- [`agent/README.md`](agent/README.md): installation and operational details
- [`docs/agent_updates.md`](docs/agent_updates.md): signed release process and update security model
- [`scripts/build_agent_release.py`](scripts/build_agent_release.py): build helper for signed release artifacts

## Purpose

The agent runs on Linux hosts and:

- collects local system state
- sends heartbeats and metrics to Home Assistant
- polls Home Assistant for allowlisted maintenance actions
- prepares explicit APT upgrade snapshots for the Home Assistant APT packages update entity
- installs signed agent updates from this repository's GitHub Releases

The installed APT version is the latest recorded end time of a completed transaction
with upgraded packages and no logged error. The agent checks local APT history
(including rotated and gzip logs) on each metrics cycle, reusing unchanged file
results. Manual and unattended upgrades count; index refreshes and no-op upgrades
do not. Without readable evidence the installed version is unknown.

The regular APT check uses an unprivileged `apt-get -s upgrade` to count packages
that the installer would upgrade. Packages not selected by APT (including phased
updates) are reported separately. Only an explicit preview prepares the HA
update entity; the daily check does not publish an installation offer.

It is intentionally not a remote shell and does not accept arbitrary commands.

## Installation

Quick start on a Debian-based host with the current HA integration:

```sh
sudo apt install python3-cryptography
cd agent
sudo ./install.sh
```

For full installation, remote install, and update examples, see [`agent/README.md`](agent/README.md).

## Signed Releases

This repository is the release source for signed agent updates.

The Home Assistant integration queries these releases and exposes them through a standard Home Assistant `update` entity. The agent then downloads and verifies:

- `hostwatch-agent-<version>.tar.gz`
- `hostwatch-agent-manifest-<version>.json`
- `hostwatch-agent-manifest-<version>.sig`

More detail is in [`docs/agent_updates.md`](docs/agent_updates.md).

## Maintenance safeguards

The agent accepts only 32-character lowercase hexadecimal run IDs. It rejects
expired or undated commands. Upgrade Home Assistant's HostWatch integration
to 2026.12.3 or later first. Keep the system clock synchronized. Webhook failures report
the host without the private URL or response body. Remote installation uses a
private temporary directory; `--remote-dir` selects its existing parent.

Raspberry Pi EEPROM sync checks the current official GitHub tree and stages only
regular firmware files for the detected chip and the default and latest tracks.
Missing files, mismatched Git blob IDs or an unavailable API abort the sync.
This checks consistency, not publisher identity: both sources depend on GitHub.
No older snapshot is substituted when verification fails.

## Related Repository

For the Home Assistant integration, HACS setup, and overall integration docs, use:

- [github.com/Dag0d/HostWatch](https://github.com/Dag0d/HostWatch)
