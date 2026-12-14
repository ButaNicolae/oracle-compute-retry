"""Durable state. Stores: GitHub contents API on a dedicated branch, or a local file (tests/dev).

Every save is a compare-and-swap (blob sha / mtime token). Failure raises StateError and the
caller must fail closed (no mutable OCI call).
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SCHEMA_VERSION = 1
ENC_PREFIX = "enc:v1:"
_AAD = b"oracle-compute-retry/state/v1"
TERMINAL_STATUSES = {"success", "needs_attention", "blocked"}

INITIAL_STATE = {
    "schema_version": SCHEMA_VERSION,
    "status": "idle",  # idle | ambiguous | accepted | success | needs_attention | blocked
    "attempt_count": 0,
    "next_ad_index": 0,
    "next_attempt_at": None,
    "consecutive_429": 0,
    "last_429_op": None,  # "read" | "launch"
    "read_failures": 0,
    "pending": None,  # {token, request_id, ad, payload_hash, started_at, resends}
    "instance_id": None,
    "public_ip": None,
    "last_error": None,
    "last_summary_at": None,  # last heartbeat/summary message sent
    "notifications": {},  # key -> {subject, text, created_at, done, channels_done, attempts}
    "updated_at": None,
}


class StateError(Exception):
    pass


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(s: str | None) -> datetime | None:
    if not s:
        return None
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def new_state() -> dict:
    return copy.deepcopy(INITIAL_STATE)


def is_terminal(state: dict) -> bool:
    return state.get("status") in TERMINAL_STATUSES


def validate_state(s: dict) -> dict:
    if not isinstance(s, dict) or s.get("schema_version") != SCHEMA_VERSION:
        raise StateError(f"unsupported state schema: {s.get('schema_version') if isinstance(s, dict) else s!r}")
    merged = {**new_state(), **s}
    if merged["status"] not in {"idle", "ambiguous", "accepted", *TERMINAL_STATUSES}:
        raise StateError(f"unknown status {merged['status']!r}")
    return merged


def parse_key(value: str) -> bytes:
    """STATE_ENCRYPTION_KEY: either urlsafe base64 of exactly 32 random bytes (`statectl genkey`), or any
    passphrase of at least 24 characters (e.g. from a password manager), stretched with scrypt."""
    v = (value or "").strip()
    try:
        raw = base64.urlsafe_b64decode(v + "=" * (-len(v) % 4))
    except ValueError:
        raw = b""
    if len(raw) == 32:
        return raw
    if len(v) < 24:
        raise StateError("STATE_ENCRYPTION_KEY must be 32 random bytes in base64 or a passphrase of 24+ characters")
    return hashlib.scrypt(v.encode(), salt=b"oracle-compute-retry/state-key/v1", n=2**14, r=8, p=1, dklen=32)


def encrypt_state(plain: bytes, key: bytes) -> str:
    nonce = os.urandom(12)
    return ENC_PREFIX + base64.b64encode(nonce + AESGCM(key).encrypt(nonce, plain, _AAD)).decode()


def decrypt_state(text: str, key: bytes | None) -> bytes:
    """Encrypted text needs the key. Plaintext is accepted so an existing state can be migrated."""
    text = text.strip()
    if not text.startswith(ENC_PREFIX):
        return text.encode("utf-8")
    if key is None:
        raise StateError("state is encrypted but STATE_ENCRYPTION_KEY is not set")
    try:
        blob = base64.b64decode(text[len(ENC_PREFIX):])
        return AESGCM(key).decrypt(blob[:12], blob[12:], _AAD)
    except (InvalidTag, ValueError):
        raise StateError("cannot decrypt state (wrong STATE_ENCRYPTION_KEY or corrupted file)") from None


class LocalStore:
    def __init__(self, path: str | Path, fail_writes: bool = False):
        self.path = Path(path)
        self.fail_writes = fail_writes

    def load(self):
        if not self.path.exists():
            return new_state(), None
        return validate_state(json.loads(self.path.read_text(encoding="utf-8"))), str(self.path.stat().st_mtime_ns)

    def save(self, state: dict, token):
        if self.fail_writes:
            raise StateError("simulated write failure")
        current = str(self.path.stat().st_mtime_ns) if self.path.exists() else None
        if current != token:
            raise StateError("state changed concurrently")
        state = {**state, "updated_at": iso(now_utc())}
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(state, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(tmp, self.path)
        return str(self.path.stat().st_mtime_ns)


class GitHubStore:
    """state.json on a dedicated branch via the contents API (each PUT is one atomic commit).

    With a key the file holds only AES-GCM ciphertext, so the branch can be public without leaking the
    instance IP/OCID. Without a key the file is plaintext: only acceptable in a private repository.
    """

    def __init__(self, repo: str, token: str, branch: str = "state", path: str = "state.json",
                 api: str = "https://api.github.com", opener=None, key: bytes | None = None):
        self.repo, self.token, self.branch, self.path, self.api = repo, token, branch, path, api
        self._open = opener or urllib.request.urlopen
        self.key = key

    def is_private(self) -> bool | None:
        """True/False from the repository API, None when it cannot be determined."""
        status, body = self._req("GET", url=f"{self.api}/repos/{self.repo}")
        return bool(body.get("private")) if status == 200 and "private" in body else None

    def _req(self, method: str, body: dict | None = None, url: str | None = None):
        if url is None:
            url = f"{self.api}/repos/{self.repo}/contents/{self.path}"
            if method == "GET":
                url += f"?ref={self.branch}"
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method, headers={
            "Authorization": f"Bearer {self.token}", "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "oracle-compute-retry"})
        try:
            with self._open(req, timeout=20) as r:
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            return e.code, {}
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise StateError(f"state store unreachable: {type(e).__name__}") from e

    def load(self):
        status, body = self._req("GET")
        if status == 404:
            return new_state(), None
        if status != 200:
            raise StateError(f"state read failed: HTTP {status}")
        raw = decrypt_state(base64.b64decode(body["content"]).decode("utf-8"), self.key)
        return validate_state(json.loads(raw)), body["sha"]

    def save(self, state: dict, token):
        state = {**state, "updated_at": iso(now_utc())}
        plain = json.dumps(state, indent=2, sort_keys=True).encode()
        stored = encrypt_state(plain, self.key).encode() if self.key else plain
        content = base64.b64encode(stored).decode()
        body = {"message": "state: update [skip ci]", "content": content, "branch": self.branch}
        if token:
            body["sha"] = token
        status, resp = self._req("PUT", body)
        if status not in (200, 201):
            raise StateError(f"state write failed: HTTP {status}")
        return resp["content"]["sha"]


class StateManager:
    """Holds the in-memory state and persists it (CAS)."""

    def __init__(self, store):
        self.store = store
        self.state, self.token = store.load()

    def save(self):
        self.token = self.store.save(self.state, self.token)
