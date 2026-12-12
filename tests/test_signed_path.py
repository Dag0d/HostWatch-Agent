"""Exercise both signature checks against a temporary release key and legacy updater."""
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from agent.hostwatch_agent import AGENT_VERSION


class SignedPathTest(unittest.TestCase):
    def test_signed_path(self):
        old = subprocess.run(["git", "show", "467f71136eb41f5d637f216b43db90f74a969ea8:agent/hostwatch_agent.py"],
                             capture_output=True)
        if old.returncode:
            self.skipTest("Legacy commit not available")
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            script = folder / "hostwatch_agent.py"
            script.write_bytes(old.stdout)
            private = folder / "test.pem"
            public = folder / "release_signing_public.pem"
            subprocess.run(["openssl", "genrsa", "-out", private, "2048"], check=True, capture_output=True)
            subprocess.run(["openssl", "rsa", "-in", private, "-pubout", "-out", public], check=True, capture_output=True)
            for version in ("2026.12.3", AGENT_VERSION):
                module = runpy.run_path(str(script))["download_release_assets"].__globals__
                dist = folder / version
                subprocess.run([sys.executable, "scripts/build_agent_release.py", "--version", version,
                                "--repo", "example/agent", "--output-dir", dist,
                                "--minimum-agent-version", "2026.12.3"], check=True)
                manifest = next(dist.glob("*.json"))
                subprocess.run(["openssl", "dgst", "-sha256", "-sign", private, "-out",
                                manifest.with_suffix(".sig"), manifest], check=True)
                release = {"assets": [{"name": p.name, "browser_download_url": p.name} for p in dist.iterdir()]}
                def fetch(url, **kwargs):
                    return (dist / url.split("/")[-1]).read_bytes()
                args = [version, folder]
                if version == AGENT_VERSION:
                    args.append("2026.12.3")
                with patch.dict(module, fetch_github_release=lambda _: release, fetch_url_bytes=fetch):
                    _, _, _, archive = module["download_release_assets"](*args)
                    stage = dist / "stage"
                    module["extract_release_archive"](archive, stage)
                    manifest.write_bytes(manifest.read_bytes() + b" ")
                    with self.assertRaises(ValueError):
                        module["download_release_assets"](*args)
                script.write_bytes((stage / script.name).read_bytes())
            self.assertIn(f'AGENT_VERSION = "{AGENT_VERSION}"', script.read_text().splitlines())
