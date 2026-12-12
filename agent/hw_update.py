"""Signed agent installation and local systemd startup verification."""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from typing import Any
from urllib import request
from urllib.parse import quote, urlparse

RELEASE_REPOSITORY = "Dag0d/HostWatch-Agent"
RELEASE_API_LATEST_URL = f"https://api.github.com/repos/{RELEASE_REPOSITORY}/releases/latest"
RELEASE_API_TAG_URL_TEMPLATE = f"https://api.github.com/repos/{RELEASE_REPOSITORY}/releases/tags/{{tag}}"
RELEASE_ALLOWED_HOSTS = {"api.github.com", "github.com", "objects.githubusercontent.com"}
RELEASE_MANIFEST_PREFIX = "hostwatch-agent-manifest-"
RELEASE_TARBALL_PREFIX = "hostwatch-agent-"
RELEASE_ARTIFACT_TYPE = "agent"
RELEASE_BACKUP_DIR = Path(__file__).resolve().parent / ".rollback"
RELEASE_PUBLIC_KEY_PATH = Path(__file__).resolve().with_name("release_signing_public.pem")
RELEASE_REQUIRED_FILES = {
    "hostwatch_agent.py",
    "install.sh",
    "hw_transport.py", "hw_helper.py", "hw_update.py",
    "release_signing_public.pem",
}

def normalize_version(value: str | None) -> str | None:
    """Normalize a release version or tag to a bare version string."""
    if not isinstance(value, str):
        return None
    normalized = value.strip()
    if normalized.startswith("v"):
        normalized = normalized[1:]
    return normalized or None


def parse_version_components(value: str | None) -> tuple[int, ...] | None:
    """Parse dotted integer version strings like 2026.4.1."""
    normalized = normalize_version(value)
    if not normalized:
        return None
    parts = normalized.split(".")
    try:
        return tuple(int(part) for part in parts)
    except ValueError:
        return None


def compare_versions(left: str | None, right: str | None) -> int:
    """Compare two dotted integer versions."""
    left_parts = parse_version_components(left)
    right_parts = parse_version_components(right)
    if left_parts is None or right_parts is None:
        left_text = normalize_version(left) or ""
        right_text = normalize_version(right) or ""
        return (left_text > right_text) - (left_text < right_text)
    length = max(len(left_parts), len(right_parts))
    padded_left = left_parts + (0,) * (length - len(left_parts))
    padded_right = right_parts + (0,) * (length - len(right_parts))
    return (padded_left > padded_right) - (padded_left < padded_right)


def ensure_allowed_release_url(url: str) -> None:
    """Reject unexpected release hosts and non-HTTPS URLs."""
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise ValueError(f"release URL must use https: {url}")
    if parsed.hostname not in RELEASE_ALLOWED_HOSTS:
        raise ValueError(f"release URL host is not allowed: {parsed.hostname}")


def fetch_url_bytes(url: str, *, timeout: int = 30, accept: str | None = None) -> bytes:
    """Fetch raw bytes from a release URL with a fixed user agent."""
    ensure_allowed_release_url(url)
    headers = {"User-Agent": "HostWatch-Agent"}
    if accept:
        headers["Accept"] = accept
    req = request.Request(url, headers=headers, method="GET")
    with request.urlopen(req, timeout=timeout) as response:
        data = response.read(8 * 1024**2 + 1)
        if len(data) > 8 * 1024**2:
            raise ValueError("Oversized release asset")
        return data


def fetch_release_json(url: str) -> dict[str, Any]:
    """Fetch and parse a JSON document from an allowed release endpoint."""
    body = fetch_url_bytes(url, accept="application/vnd.github+json")
    return json.loads(body.decode("utf8"))


def get_agent_install_dir() -> Path:
    """Return the install directory that contains the running agent."""
    return Path(__file__).resolve().parent


def get_agent_script_path() -> Path:
    """Return the currently running agent script path."""
    return get_agent_install_dir() / "hostwatch_agent.py"


def get_public_key_path() -> Path:
    """Return the trusted public key path for release verification."""
    return RELEASE_PUBLIC_KEY_PATH


def fetch_github_release(version: str | None = None) -> dict[str, Any]:
    """Fetch GitHub release metadata for the latest or a tagged release."""
    if version:
        url = RELEASE_API_TAG_URL_TEMPLATE.format(tag=quote(normalize_version(version) or version, safe=""))
    else:
        url = RELEASE_API_LATEST_URL
    return fetch_release_json(url)


def select_release_asset(release: dict[str, Any], prefix: str, suffix: str) -> dict[str, Any]:
    """Return a matching release asset from GitHub release metadata."""
    for asset in release.get("assets", []):
        name = asset.get("name")
        if isinstance(name, str) and name.startswith(prefix) and name.endswith(suffix):
            return asset
    raise ValueError(f"missing release asset matching {prefix}*{suffix}")


def verify_release_manifest_signature(manifest_path: Path, signature_path: Path) -> None:
    """Verify a detached manifest signature with OpenSSL."""
    public_key_path = get_public_key_path()
    if not public_key_path.exists():
        raise ValueError(f"release signing public key not found: {public_key_path}")
    if not shutil.which("openssl"):
        raise ValueError("openssl is required for release signature verification")
    result = subprocess.run(
        [
            "openssl",
            "dgst",
            "-sha256",
            "-verify",
            str(public_key_path),
            "-signature",
            str(signature_path),
            str(manifest_path),
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    if result.returncode != 0:
        raise ValueError("manifest signature verification failed")


def load_and_verify_release_manifest(
    manifest_path: Path,
    signature_path: Path,
    *,
    expected_version: str, current_version: str,
) -> dict[str, Any]:
    """Verify and load a signed release manifest."""
    verify_release_manifest_signature(manifest_path, signature_path)
    manifest = json.loads(manifest_path.read_text(encoding="utf8"))
    version = normalize_version(manifest.get("version"))
    if version != normalize_version(expected_version):
        raise ValueError(f"manifest version mismatch: expected {expected_version}, got {version}")
    if manifest.get("artifact_type") != RELEASE_ARTIFACT_TYPE:
        raise ValueError(f"unexpected manifest artifact type: {manifest.get('artifact_type')}")
    artifact = manifest.get("artifact")
    if not isinstance(artifact, dict):
        raise ValueError("manifest artifact block is missing")
    artifact_url = artifact.get("url")
    artifact_sha256 = artifact.get("sha256")
    if not isinstance(artifact_url, str) or not isinstance(artifact_sha256, str):
        raise ValueError("manifest artifact url/sha256 is missing")
    ensure_allowed_release_url(artifact_url)
    minimum_agent_version = manifest.get("minimum_agent_version")
    if minimum_agent_version and compare_versions(current_version, minimum_agent_version) < 0:
        raise ValueError(
            f"this update requires at least agent {minimum_agent_version}, current agent is {current_version}"
        )
    return manifest


def download_release_assets(version: str, temp_dir: Path, current_version: str) -> tuple[dict[str, Any], Path, Path, Path]:
    """Download and verify signed release assets for one version."""
    release = fetch_github_release(version)
    manifest_asset = select_release_asset(release, RELEASE_MANIFEST_PREFIX, ".json")
    signature_asset = select_release_asset(release, RELEASE_MANIFEST_PREFIX, ".sig")
    tarball_asset = select_release_asset(release, RELEASE_TARBALL_PREFIX, ".tar.gz")

    manifest_path = temp_dir / "manifest.download"
    signature_path = temp_dir / "signature.download"
    tarball_path = temp_dir / "tarball.download"
    manifest_path.write_bytes(fetch_url_bytes(str(manifest_asset["browser_download_url"])))
    signature_path.write_bytes(fetch_url_bytes(str(signature_asset["browser_download_url"])))
    manifest = load_and_verify_release_manifest(manifest_path, signature_path, expected_version=version, current_version=current_version)

    tarball_path.write_bytes(fetch_url_bytes(str(manifest["artifact"]["url"]), timeout=120))
    digest = hashlib.sha256(tarball_path.read_bytes()).hexdigest()
    if digest != manifest["artifact"]["sha256"]:
        raise ValueError("release tarball sha256 does not match the signed manifest")
    return manifest, manifest_path, signature_path, tarball_path


def extract_release_archive(tarball_path: Path, destination: Path) -> None:
    """Safely extract the expected HostWatch release files from a tarball."""
    destination.mkdir(parents=True, exist_ok=True)
    with tarfile.open(tarball_path, "r:gz") as archive:
        members = archive.getmembers()
        names = {Path(member.name).name for member in members if member.isfile()}
        if names != RELEASE_REQUIRED_FILES or len(members) != len(names):
            raise ValueError(f"unexpected release archive contents: {sorted(names)}")
        for member in members:
            if not member.isfile() or member.size > 4 * 1024**2 or member.name != Path(member.name).name:
                raise ValueError("release archive contains unsupported non-file members")
            member_name = Path(member.name).name
            if member_name not in RELEASE_REQUIRED_FILES:
                raise ValueError(f"release archive contains an unexpected file: {member.name}")
            source = archive.extractfile(member)
            if source is None:
                raise ValueError(f"failed to extract {member.name}")
            target = destination / member_name
            with target.open("wb") as handle:
                shutil.copyfileobj(source, handle)
            os.chmod(target, 0o755 if member_name.endswith(".py") or member_name.endswith(".sh") else 0o644)



def install_files(source: Path, dest: Path) -> None:
    for name in sorted(RELEASE_REQUIRED_FILES):
        target = dest / name
        temp = dest / (name + ".new")
        shutil.copyfile(source / name, temp)
        temp.chmod(0o755 if name in {"hostwatch_agent.py", "install.sh"} else 0o644)
        temp.replace(target)


def restart(service: str) -> None:
    subprocess.run(["systemctl", "restart", service], timeout=100, check=True)
    time.sleep(5)
    subprocess.run(["systemctl", "is-active", "--quiet", service], timeout=10, check=True)


def activate(stage: Path, service: str) -> None:
    """Run in the independent socket service, never in the unit being restarted."""
    dest = get_agent_install_dir()
    backup = RELEASE_BACKUP_DIR
    backup.mkdir(mode=0o700, exist_ok=True)
    install_files(dest, backup)
    try:
        install_files(stage, dest)
        restart(service)
    except Exception:
        install_files(backup, dest)
        subprocess.run(["systemctl", "reset-failed", service], timeout=10, check=False)
        restart(service)
        raise


def update(version: str, current: str, service: str, ready) -> None:
    if not re.fullmatch(r"[0-9]{4}\.[0-9]{1,2}\.[0-9]{1,6}", version) or compare_versions(version, current) <= 0:
        raise ValueError("Expected a newer calendar version")
    with (get_agent_install_dir() / ".update.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            _, _, _, archive = download_release_assets(version, folder, current)
            stage = folder / "release"
            extract_release_archive(archive, stage)
            subprocess.run([sys.executable, "-I", str(stage / "hostwatch_agent.py"),
                            "check", "--expected-version", version], check=True, timeout=30)
            ready()
            time.sleep(3)
            activate(stage, service)
