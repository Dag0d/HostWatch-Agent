"""Appended to the standalone signed-release verifier for the v1 bootstrap."""
import hmac
import logging
import stat

BRIDGE = "2026.12.3"
TARGET = "2026.12.4"
SERVICE = "hostwatch-agent.service"
UNIT = Path("/etc/systemd/system") / SERVICE
WRAPPER = Path("/usr/local/bin/hostwatch-agent")
CONFIG = Path("/etc/hostwatch/agent.json")
STATE = Path("/var/lib/hostwatch")
SOCKET = "hostwatch-maintenance.socket"
HELPERS = (UNIT.parent / SOCKET, UNIT.parent / "hostwatch-maintenance@.service")
LEGACY = ("install.sh", "release_signing_public.pem", "hostwatch_agent.py")
GATE = Path("/run/hostwatch-migration.pending")
PYTHON = "/usr/bin/python3"


def run(*args, timeout=120, check=True):
    return subprocess.run(list(map(str, args)), stdin=subprocess.DEVNULL, check=check,
                          timeout=timeout, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                                               "DEBIAN_FRONTEND": "noninteractive"})


def trusted(path):
    info = path.lstat()
    if info.st_uid or info.st_mode & 0o022 or not (
        stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)
    ):
        raise RuntimeError(f"Untrusted migration path: {path}")


def previous_install(state):
    for parent in (state, state / "updates"):
        trusted(parent)
    backups = sorted((state / "updates").glob("*--" + BRIDGE), reverse=True)
    if not backups:
        raise RuntimeError("Legacy updater backup is missing")
    previous = backups[0]
    trusted(previous)
    for name in LEGACY:
        trusted(previous / name)
    return previous


def restore_legacy(previous, dest):
    for name in LEGACY:
        tmp = dest / (name + ".restore")
        shutil.copy2(previous / name, tmp)
        tmp.replace(dest / name)


def prerequisites():
    run(PYTHON, "-I", "-c", "import sys; sys.exit(sys.version_info < (3, 10))")
    probe = [PYTHON, "-I", "-c", "from cryptography.hazmat.primitives.ciphers.aead import AESGCM"]
    if run(*probe, check=False).returncode:
        run("apt-get", "-o", "Acquire::Retries=2", "update", timeout=600)
        run("apt-get", "-o", "DPkg::Lock::Timeout=120", "--no-remove",
            "--no-install-recommends", "-y", "install", "python3-cryptography", timeout=900)
        run(*probe)


def report_failure(config):
    """Report a failed transition without transmitting the legacy secret."""
    try:
        data = json.loads(config.read_text())
        url = data["commandResultWebhookUrl"]
        def post(body):
            req = request.Request(url, data=json.dumps(body).encode(),
                                  headers={"Content-Type": "application/json"})
            with request.urlopen(req, timeout=10) as response:
                return json.loads(response.read(4096))
        nonce = post({"v": 2, "challenge": True})["challenge"]
        if not re.fullmatch("[0-9a-f]{64}", nonce):
            return
        proof = hmac.new(data["nodeSecret"].encode(), ("migration-failed:" + nonce).encode(),
                         hashlib.sha256).hexdigest()
        post({"v": 2, "challenge": nonce, "migration_failed": proof})
    except Exception:
        logging.warning("Could not notify Home Assistant of failed migration")


def migrate():
    dest = get_agent_install_dir()
    if dest != Path("/opt/hostwatch") or os.geteuid() != 0:
        raise RuntimeError("Unsupported installation")
    for path in (dest, UNIT, WRAPPER, CONFIG.parent, CONFIG, STATE):
        trusted(path)
    if any(path.exists() for path in HELPERS):
        raise RuntimeError("Existing maintenance units; refusing to overwrite")
    if run("id", "-u", "hostwatch", check=False).returncode == 0:
        raise RuntimeError("Existing hostwatch account")
    with tempfile.TemporaryDirectory(dir=dest, prefix=".migration-") as work:
        folder = Path(work)
        _, _, _, archive = download_release_assets(TARGET, folder, BRIDGE)
        stage = folder / "stage"
        extract_release_archive(archive, stage)
        prerequisites()
        run(PYTHON, "-I", stage / "hostwatch_agent.py", "check", "--expected-version", TARGET)
        run("bash", "-n", stage / "install.sh")
        switch(stage, dest, folder)


def switch(stage, dest, folder):
    backup = folder / "original"
    backup.mkdir(mode=0o700)
    original_state = STATE.with_name("hostwatch.pre-v2")
    if original_state.exists() or GATE.exists():
        raise RuntimeError("Existing migration needs inspection")
    files = [dest / name for name in LEGACY] + [UNIT, WRAPPER, CONFIG]
    for path in files:
        shutil.copy2(path, backup / path.name)
    GATE.touch(mode=0o600, exist_ok=False)
    try:
        run("systemctl", "stop", SERVICE)
        STATE.rename(original_state)
        shutil.copytree(original_state, STATE, symlinks=True,
                        ignore=shutil.ignore_patterns("updates"))
        run("bash", stage / "install.sh", "--local", "--update", timeout=240)
        time.sleep(6)
        # systemctl is-active with multiple units succeeds if any one is active.
        run("systemctl", "is-active", "--quiet", SOCKET)
        run("systemctl", "is-active", "--quiet", SERVICE)
    except Exception:
        logging.exception("Migration failed; restoring previous installation")
        run("systemctl", "stop", SERVICE, check=False)
        run("systemctl", "disable", "--now", SOCKET, check=False)
        for path in HELPERS:
            path.unlink(missing_ok=True)
        for name in RELEASE_REQUIRED_FILES.difference(LEGACY):
            (dest / name).unlink(missing_ok=True)
        for path in files:
            shutil.copy2(backup / path.name, path)
            os.chown(path, 0, 0)
        CONFIG.parent.chmod(0o700)
        os.chown(CONFIG.parent, 0, 0)
        if original_state.exists():
            if STATE.exists():
                shutil.rmtree(STATE)
            original_state.rename(STATE)
        marker = Path("/etc/hostwatch-agent.created-user")
        if marker.exists():
            run("userdel", "hostwatch", check=False)
            marker.unlink()
        run("systemctl", "daemon-reload")
        run("systemctl", "reset-failed", SERVICE, check=False)
        run("systemctl", "start", SERVICE)
        raise
    finally:
        GATE.unlink(missing_ok=True)
    shutil.rmtree(original_state)


def bootstrap():
    if len(sys.argv) == 2 and sys.argv[1] == "migrate-v2":
        try:
            migrate()
        except Exception:
            report_failure(CONFIG)
            raise
        finally:
            Path(__file__).unlink(missing_ok=True)
        return
    dest = get_agent_install_dir()
    state = Path(os.environ.get("HOSTWATCH_STATE_PATH", str(STATE / "agent.state.json"))).parent
    previous = previous_install(state)
    runner = dest / ".hostwatch-bridge.py"
    shutil.copyfile(Path(__file__), runner)
    restore_legacy(previous, dest)
    try:
        if (state != STATE or os.environ.get("HOSTWATCH_CONFIG_PATH") != str(CONFIG)
                or os.environ.get("HOSTWATCH_SERVICE_NAME") != SERVICE
                or dest != Path("/opt/hostwatch")):
            raise RuntimeError("Automatic migration requires standard installation paths")
        run("systemd-run", "--collect", "--unit=hostwatch-v2-migration",
            PYTHON, "-I", runner, "migrate-v2")
    except Exception:
        logging.exception("Could not launch migration; keeping legacy agent")
        report_failure(Path(os.environ.get("HOSTWATCH_CONFIG_PATH", str(CONFIG))))
        runner.unlink(missing_ok=True)
    os.execv(sys.executable, [sys.executable, str(dest / "hostwatch_agent.py"), *sys.argv[1:]])


if __name__ == "__main__":
    bootstrap()
