"""Running live from a PUBLIC repository must not leak: state is encrypted, logs mask IP/AD."""
import base64
import json
import os
from types import SimpleNamespace as NS

import pytest

from scripts import config as C
from scripts import provision, statectl
from scripts.state import ENC_PREFIX, GitHubStore, StateError, StateManager, decrypt_state, encrypt_state, parse_key
from tests.conftest import SECRETS, cfg
from tests.test_units import FakeHTTP

KEY = base64.urlsafe_b64encode(os.urandom(32)).decode()


def test_encrypted_roundtrip_hides_ip_and_ocid():
    http = FakeHTTP()
    gs = GitHubStore("o/r", "tok", opener=http, key=parse_key(KEY))
    sm = StateManager(gs)
    sm.state.update(public_ip="203.0.113.7", instance_id="ocid1.instance.oc1.eu-frankfurt-1.aaaaaaaasecretvalue")
    sm.save()
    stored = http.content.decode()
    assert stored.startswith(ENC_PREFIX)
    assert "203.0.113.7" not in stored and "ocid1" not in stored and "status" not in stored
    assert StateManager(gs).state["public_ip"] == "203.0.113.7"


def test_wrong_key_and_missing_key_fail_closed():
    http = FakeHTTP()
    sm = StateManager(GitHubStore("o/r", "tok", opener=http, key=parse_key(KEY)))
    sm.save()
    other = base64.urlsafe_b64encode(os.urandom(32)).decode()
    with pytest.raises(StateError, match="decrypt"):
        StateManager(GitHubStore("o/r", "tok", opener=http, key=parse_key(other)))
    with pytest.raises(StateError, match="not set"):
        StateManager(GitHubStore("o/r", "tok", opener=http, key=None))


def test_plaintext_state_is_migrated_on_next_save():
    http = FakeHTTP()
    sm = StateManager(GitHubStore("o/r", "tok", opener=http))  # old plaintext store
    sm.state["attempt_count"] = 7
    sm.save()
    assert not http.content.decode().startswith(ENC_PREFIX)
    gs = GitHubStore("o/r", "tok", opener=http, key=parse_key(KEY))
    sm2 = StateManager(gs)
    assert sm2.state["attempt_count"] == 7
    sm2.save()
    assert http.content.decode().startswith(ENC_PREFIX)


def test_tampered_ciphertext_rejected():
    blob = encrypt_state(b"{}", parse_key(KEY))
    bad = blob[:-6] + ("AAAAAA" if not blob.endswith("AAAAAA") else "BBBBBB")
    with pytest.raises(StateError):
        decrypt_state(bad, parse_key(KEY))


@pytest.mark.parametrize("bad", ["", "short", base64.urlsafe_b64encode(b"x" * 8).decode(), "!!!notbase64!!!"])
def test_bad_keys_rejected(bad):
    with pytest.raises(StateError):
        parse_key(bad)


def test_passphrase_key_is_deterministic_and_works():
    pw = "correct horse battery staple 7391"
    assert parse_key(pw) == parse_key(pw + " ") and parse_key(pw) != parse_key(pw + "x") and len(parse_key(pw)) == 32
    blob = encrypt_state(b"{}", parse_key(pw))
    assert decrypt_state(blob, parse_key(pw)) == b"{}"


def _store_args(monkeypatch, private, key=None):
    monkeypatch.setenv("GITHUB_REPOSITORY", "o/r")
    monkeypatch.setenv("GITHUB_TOKEN", "tok")
    if key:
        monkeypatch.setenv("STATE_ENCRYPTION_KEY", key)
    else:
        monkeypatch.delenv("STATE_ENCRYPTION_KEY", raising=False)
    monkeypatch.setattr(GitHubStore, "is_private", lambda self: private)
    return NS(local_state=None)


@pytest.mark.parametrize("private", [False, None])
def test_public_or_unknown_repo_without_key_is_refused(monkeypatch, private):
    with pytest.raises(C.ConfigError, match="STATE_ENCRYPTION_KEY"):
        provision.make_store(cfg(), _store_args(monkeypatch, private))


def test_private_repo_without_key_and_public_with_key_are_allowed(monkeypatch):
    assert provision.make_store(cfg(), _store_args(monkeypatch, True)).key is None
    assert provision.make_store(cfg(), _store_args(monkeypatch, False, KEY)).key is not None
    # dry-run never writes, so it needs no key even on a public repo
    assert provision.make_store(cfg(), _store_args(monkeypatch, False), writes=False).key is None


def test_is_private_reads_repo_api():
    class H:
        def __init__(self, body, status=200):
            self.body, self.status = body, status

        def __call__(self, req, timeout=0):
            import urllib.error
            if self.status != 200:
                raise urllib.error.HTTPError(req.full_url, self.status, "x", {}, None)
            assert req.full_url == "https://api.github.com/repos/o/r"
            body, st = self.body, self.status

            class R:
                status = st
                def read(s): return json.dumps(body).encode()  # noqa: E301
                def __enter__(s): return s  # noqa: E301
                def __exit__(s, *a): pass  # noqa: E301
            return R()
    assert GitHubStore("o/r", "t", opener=H({"private": True})).is_private() is True
    assert GitHubStore("o/r", "t", opener=H({"private": False})).is_private() is False
    assert GitHubStore("o/r", "t", opener=H({}, 404)).is_private() is None


def test_redact_masks_ip_and_availability_domain():
    out = C.redact("RUNNING at 203.0.113.7 in abcd:EU-FRANKFURT-1-AD-2 and Xy12:EU-FRANKFURT-1-AD-1")
    assert "203.0.113.7" not in out and "abcd" not in out and "Xy12" not in out
    assert "[REDACTED IP]" in out and "[REDACTED AD]" in out


def test_runner_logs_never_contain_ip_or_ad(env):
    env.run()  # success path logs "instance RUNNING at 1.2.3.4"
    blob = "\n".join(env.logs)
    assert "RUNNING" in blob and "1.2.3.4" not in blob


def test_ad_secret_overrides_config_file(monkeypatch, tmp_path):
    monkeypatch.setenv("OCI_AVAILABILITY_DOMAINS", "abcd:EU-FRANKFURT-1-AD-1, abcd:EU-FRANKFURT-1-AD-3")
    assert C.load_config("config.example.json")["availability_domains"] == [
        "abcd:EU-FRANKFURT-1-AD-1", "abcd:EU-FRANKFURT-1-AD-3"]
    monkeypatch.delenv("OCI_AVAILABILITY_DOMAINS")
    assert len(C.load_config("config.example.json")["availability_domains"]) == 3


def test_ad_and_key_secrets_are_redacted_and_loaded():
    s = C.load_secrets({"OCI_AVAILABILITY_DOMAINS": "abcd:EU-FRANKFURT-1-AD-1", "STATE_ENCRYPTION_KEY": KEY})
    assert "abcd" not in C.redact("x abcd:EU-FRANKFURT-1-AD-1 y " + KEY, s) and KEY not in C.redact(KEY, s)


def test_dry_and_preflight_output_is_redacted(monkeypatch, tmp_path, capsys):
    for k, v in SECRETS.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setenv("OCI_AVAILABILITY_DOMAINS", "abcd:EU-FRANKFURT-1-AD-1")
    rc = provision.main(["--config", "config.example.json", "--local-state", str(tmp_path / "s.json")])
    out = capsys.readouterr().out
    assert rc == 0 and "abcd" not in out and "AD=" in out


def test_statectl_genkey_and_requires_env(monkeypatch, capsys):
    assert statectl.main(["genkey"]) == 0
    assert len(parse_key(capsys.readouterr().out.strip())) == 32
    for k in ("GITHUB_REPOSITORY", "GITHUB_TOKEN", "STATE_ENCRYPTION_KEY"):
        monkeypatch.delenv(k, raising=False)
    assert statectl.main(["show"]) == 2
    assert statectl.main([]) == 2
