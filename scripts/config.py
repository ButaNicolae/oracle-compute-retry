"""Config loading/validation and secret redaction. No network access here."""
from __future__ import annotations

import atexit
import io
import json
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

REQUIRED_OCI_SECRETS = [
    "OCI_TENANCY", "OCI_USER", "OCI_FINGERPRINT", "OCI_PRIVATE_KEY",
    "OCI_COMPARTMENT_ID", "OCI_SUBNET_ID", "OCI_IMAGE_ID", "OCI_SSH_PUBLIC_KEY",
]
TELEGRAM_SECRETS = ["TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID"]
SMTP_SECRETS = ["SMTP_HOST", "SMTP_PORT", "SMTP_USERNAME", "SMTP_PASSWORD", "SMTP_FROM", "SMTP_TO"]
SENSITIVE_ENV = [
    "OCI_PRIVATE_KEY", "OCI_PASSPHRASE", "OCI_FINGERPRINT", "OCI_TENANCY", "OCI_USER",
    "OCI_COMPARTMENT_ID", "OCI_SUBNET_ID", "OCI_IMAGE_ID", "OCI_SSH_PUBLIC_KEY", "OCI_STACK_ID",
    "TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID", "SMTP_PASSWORD", "SMTP_USERNAME", "SMTP_TO",
    "SMTP_FROM", "GITHUB_TOKEN", "OCI_AVAILABILITY_DOMAINS", "STATE_ENCRYPTION_KEY",
]

DEFAULTS = {
    "retry_interval_minutes": 25, "monitor_wait_seconds": 90, "token_max_age_hours": 23,
    "max_ambiguous_resends": 3, "max_read_failures": 6, "assign_public_ip": True,
    "boot_volume_vpus_per_gb": 10, "state_branch": "state", "state_path": "state.json",
    "workflow_file": "provision.yml", "disable_workflow_on_terminal": True, "notify_every_run": False,
    "summary_interval_hours": 8,
    "free_limits": {"a1_ocpus": 2, "a1_memory_gbs": 12, "block_storage_gbs": 200},
}
REQUIRED_KEYS = ["region", "shape", "display_name", "ocpus", "memory_gbs", "boot_volume_gbs",
                 "availability_domains"]


class ConfigError(Exception):
    pass


@dataclass
class Config:
    data: dict
    secrets: dict = field(default_factory=dict)

    def __getattr__(self, name):
        try:
            return self.__dict__["data"][name]
        except KeyError as e:
            raise AttributeError(name) from e

    @property
    def telegram_enabled(self) -> bool:
        return all(self.secrets.get(k) for k in TELEGRAM_SECRETS)

    @property
    def smtp_enabled(self) -> bool:
        return all(self.secrets.get(k) for k in SMTP_SECRETS)


def load_config(path: str | Path = "config.json") -> dict:
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError as e:
        raise ConfigError(f"config file not found: {path}") from e
    except json.JSONDecodeError as e:
        raise ConfigError(f"config is not valid JSON: {e}") from e
    if not isinstance(raw, dict):
        raise ConfigError("config must be a JSON object")
    data = {**DEFAULTS, **raw}
    # Keep tenancy-specific availability domains out of a public repo: a secret can override the file.
    ads = [a.strip() for a in re.split(r"[,\n]", os.environ.get("OCI_AVAILABILITY_DOMAINS") or "") if a.strip()]
    if ads:
        data["availability_domains"] = ads
    missing = [k for k in REQUIRED_KEYS if k not in data]
    if missing:
        raise ConfigError(f"config missing keys: {missing}")
    _validate(data)
    return data


def _validate(d: dict) -> None:
    def num(key, lo, hi=None):
        v = d.get(key)
        if isinstance(v, bool) or not isinstance(v, (int, float)) or v < lo or (hi and v > hi):
            raise ConfigError(f"config '{key}' invalid: {v!r}")
    num("ocpus", 1)
    num("memory_gbs", 1)
    num("boot_volume_gbs", 47)
    num("retry_interval_minutes", 5)
    num("monitor_wait_seconds", 0, 300)
    num("summary_interval_hours", 0, 168)
    num("token_max_age_hours", 1, 24)
    num("max_ambiguous_resends", 0, 10)
    num("max_read_failures", 1)
    if not d["shape"].startswith("VM.Standard.A1"):
        raise ConfigError("this tool only supports the A1 shape (Always Free); refusing other shapes")
    ads = d["availability_domains"]
    if not isinstance(ads, list) or not ads or not all(isinstance(a, str) and a for a in ads):
        raise ConfigError("availability_domains must be a non-empty list of strings")
    fl = d["free_limits"]
    if d["ocpus"] > fl["a1_ocpus"] or d["memory_gbs"] > fl["a1_memory_gbs"]:
        raise ConfigError("requested OCPU/RAM exceeds configured Always Free limits")
    if d["boot_volume_gbs"] > fl["block_storage_gbs"]:
        raise ConfigError("boot volume exceeds Always Free block storage limit")
    if d["boot_volume_vpus_per_gb"] != 10:
        raise ConfigError("boot_volume_vpus_per_gb must be 10 (Balanced); higher VPU is paid")
    if d["assign_public_ip"] is not True:
        raise ConfigError("assign_public_ip must be true for this project")


def load_secrets(env=None) -> dict:
    env = os.environ if env is None else env
    names = (REQUIRED_OCI_SECRETS + ["OCI_PASSPHRASE", "OCI_STACK_ID", "OCI_AVAILABILITY_DOMAINS",
                                     "STATE_ENCRYPTION_KEY", "GITHUB_TOKEN"]
             + TELEGRAM_SECRETS + SMTP_SECRETS)
    return {k: v for k in names if (v := (env.get(k) or "").strip() or None)}


def check_secrets(secrets: dict, *, need_oci: bool, need_stack: bool) -> None:
    problems = []
    if need_oci:
        problems += [f"missing secret {k}" for k in REQUIRED_OCI_SECRETS if k not in secrets]
    if need_stack and "OCI_STACK_ID" not in secrets:
        problems.append("missing secret OCI_STACK_ID (needed to verify no Terraform job is active)")
    for group in (TELEGRAM_SECRETS, SMTP_SECRETS):
        present = [k for k in group if k in secrets]
        if present and len(present) != len(group):
            problems.append(f"partial notification config, missing: {[k for k in group if k not in secrets]}")
    if problems:
        raise ConfigError("; ".join(problems))


_RUNTIME_SENSITIVE: set[str] = set()


def register_sensitive(*values) -> None:
    """Values learned at runtime (e.g. names of existing instances) that must never reach the logs."""
    _RUNTIME_SENSITIVE.update(str(v) for v in values if v and len(str(v)) >= 4)


def redact(text: str, secrets: dict | None = None) -> str:
    """Remove known secret values, PEM blocks, bot tokens, OCIDs, IPv4 addresses and AD names from text."""
    text = str(text)
    values = set(_RUNTIME_SENSITIVE)
    for k, v in (secrets or {}).items():
        if k in SENSITIVE_ENV and v and len(v) >= 4:
            values.add(v)
            values.update(line for line in v.splitlines() if len(line) >= 8)
    for v in sorted(values, key=len, reverse=True):
        text = text.replace(v, "[REDACTED]")
    text = re.sub(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
                  "[REDACTED PEM]", text, flags=re.S)
    text = re.sub(r"bot\d{6,}:[A-Za-z0-9_-]{20,}", "bot[REDACTED]", text)
    text = re.sub(r"ocid1\.[a-z0-9_]+\.oc1\.[a-z0-9-]*\.[a-z0-9]{10,}", "ocid1.[REDACTED]", text)
    # Derived values GitHub cannot mask on its own: public logs must not show the VM's IP or tenancy AD prefix.
    text = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "[REDACTED IP]", text)
    text = re.sub(r"\b[A-Za-z0-9]{3,8}:[A-Z0-9]+(?:-[A-Z0-9]+)*-AD-\d+\b", "[REDACTED AD]", text, flags=re.I)
    return text


class RedactingStream(io.TextIOBase):
    """Line-buffered wrapper: every byte the process writes (print, tracebacks, logging, warnings) is redacted."""

    def __init__(self, inner, secrets: dict):
        self._inner, self._secrets, self._buf = inner, secrets, ""

    def writable(self) -> bool:
        return True

    @property
    def encoding(self):
        return getattr(self._inner, "encoding", "utf-8")

    def write(self, s) -> int:
        self._buf += str(s)
        if "\n" in self._buf:
            head, self._buf = self._buf.rsplit("\n", 1)
            self._inner.write(redact(head, self._secrets) + "\n")
        return len(s)

    def flush(self) -> None:
        try:
            if self._buf:
                self._inner.write(redact(self._buf, self._secrets))
                self._buf = ""
            self._inner.flush()
        except (ValueError, OSError):  # inner stream already closed (interpreter shutdown, test capture)
            pass


def install_redacting_output(secrets: dict) -> None:
    """Public repos have public logs: route stdout AND stderr through redact() for the whole process."""
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name)
        if not isinstance(stream, RedactingStream):
            wrapped = RedactingStream(stream, secrets)
            setattr(sys, name, wrapped)
            atexit.register(wrapped.flush)
