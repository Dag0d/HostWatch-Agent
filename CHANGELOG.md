# Changelog

## 2026.12.6

- Count packages selected by apt-get upgrade using an unprivileged simulation. Report packages not selected, including phased updates, separately.
- Use the same APT totals for scheduled checks, maintenance checks and explicit upgrade previews while preserving download and disk space estimates.

## 2026.12.5

- Derive the installed APT version from the latest completed package upgrade in local APT history, including rotated and compressed logs.
- Detect manual and unattended upgrades on the next metrics cycle. Ignore failed and empty transactions and report an unknown version when no upgrade is recorded.
- Recount pending packages after HostWatch upgrades instead of assuming none remain.

## 2026.12.4

- Run monitoring under a dedicated account with a restricted systemd unit and fixed maintenance operations over a private Unix socket.
- Encrypt and authenticate webhook traffic, pin the pairing certificate and persist command receipts.
- Keep heartbeats running during maintenance, redact webhook errors and restrict log file access.
- Check Raspberry Pi firmware against the official Git tree and stage only expected files.
- Verify staged agent releases and restore the previous files on local startup failure.

Install HostWatch integration 2026.12.3 or later first. Standard systemd installations use the signed bridge automatically. Requires system Python 3.10+ and cryptography. Custom paths or unsupported systems may require manual intervention.

## 2026.12.3 (migration bridge)

One-time signed transition for the legacy three-file updater. Preserves pairing and systemd drop-ins, installs python3-cryptography via APT if missing and checks the new service before enabling secure traffic. Keep this prerelease available. Do not install it manually.
