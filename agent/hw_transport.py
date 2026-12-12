"""Authenticated webhook transport shared by the monitoring operations."""
from __future__ import annotations

import base64
import hmac
import json
import os
import re
import socket
from typing import Any
from urllib import error, request
from urllib.parse import urlparse

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

class HostWatchRequestError(Exception):
    """Raised when a webhook request returns an unexpected HTTP response."""


def transport_key(secret: str, endpoint: str, direction: str) -> bytes:
    """Derive separate AES keys per webhook and direction."""
    label = f"hostwatch/v2/{endpoint}/{direction}".encode()
    return hmac.digest(secret.encode(), label, "sha256")


def seal(key: bytes, binding: str, data: dict) -> dict:
    nonce = os.urandom(12)
    raw = json.dumps(data, separators=(",", ":"), allow_nan=False).encode()
    ciphertext = AESGCM(key).encrypt(nonce, raw, binding.encode())
    return {"v": 2, "box": base64.b64encode(nonce + ciphertext).decode("ascii")}


def unseal(key: bytes, binding: str, envelope: dict) -> dict:
    if envelope.get("v") != 2 or not isinstance(envelope.get("box"), str):
        raise ValueError("Invalid encrypted envelope")
    raw = base64.b64decode(envelope["box"], validate=True)
    if len(raw) < 28:
        raise ValueError("Incomplete encrypted envelope")
    data = json.loads(AESGCM(key).decrypt(raw[:12], raw[12:], binding.encode()))
    if not isinstance(data, dict):
        raise ValueError("Invalid encrypted data")
    return data


def send_json(url: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Fail closed: never send credentials or accept plaintext replies."""
    secret = payload["node_secret"]
    endpoint = urlparse(url).path.rsplit("/", 1)[-1]
    challenge = _post_json(url, {"v": 2, "challenge": True}).get("challenge")
    if not isinstance(challenge, str) or not re.fullmatch("[0-9a-f]{64}", challenge):
        raise HostWatchRequestError("Secure webhook unavailable; update Home Assistant integration")
    body = {k: v for k, v in payload.items() if k != "node_secret"}
    envelope = seal(transport_key(secret, endpoint, "request"), challenge, body)
    reply = _post_json(url, {**envelope, "challenge": challenge})
    try:
        return unseal(transport_key(secret, endpoint, "response"), envelope["box"][:16], reply)
    except (ValueError, InvalidTag) as exc:
        raise HostWatchRequestError("Response authentication failed") from exc


def _post_json(url: str, payload: dict[str, Any]) -> dict[str, Any]:
    data = json.dumps(payload).encode("utf8")
    req = request.Request(
        url,
        data=data,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "HostWatch-Agent/v2",
        },
        method="POST",
    )
    try:
        with request.urlopen(req, timeout=15) as response:
            body = response.read(65537)
            if len(body) > 65536:
                raise HostWatchRequestError("Oversized webhook response")
            try:
                result = json.loads(body)
                if not isinstance(result, dict):
                    raise ValueError("Invalid response")
                return result
            except ValueError as exc:
                raise HostWatchRequestError(
                    f"non-JSON response from host={urlparse(url).hostname} (status={response.status})"
                ) from exc
    except error.HTTPError as exc:
        exc.close()
        raise HostWatchRequestError(f"HTTP {exc.code} host={urlparse(url).hostname}") from exc
    except error.URLError as exc:
        raise HostWatchRequestError(format_url_error(url, exc)) from exc


def format_url_error(url: str, exc: error.URLError) -> str:
    """Return a clearer request error string for DNS and transport failures."""
    parsed = urlparse(url)
    hostname = parsed.hostname or "unknown"
    reason = exc.reason
    if isinstance(reason, socket.gaierror):
        return f"DNS resolution failed for host={hostname} (errno={reason.errno})"
    if isinstance(reason, TimeoutError):
        return f"connection timed out for host={hostname}"
    return f"connection failed for host={hostname} ({type(reason).__name__})"
