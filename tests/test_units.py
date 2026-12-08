import base64
import json
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime

import oci
import pytest

from scripts import config as C
from scripts import ocigw
from scripts.notify import Notifier, NotifyError
from scripts.provision import dry_run, main
from scripts.state import GitHubStore, LocalStore, StateError, StateManager, new_state
from tests.conftest import SECRETS, cfg


def svc(status, code="X", message="m", headers=None):
    return oci.exceptions.ServiceError(status, code, headers or {}, message)


def test_classify():
    assert ocigw.classify(svc(500, "InternalError", "Out of host capacity")).kind == "capacity"
    assert ocigw.classify(svc(500, "InternalError", "boom")).kind == "ambiguous"
    assert ocigw.classify(svc(503)).kind == "ambiguous"
    assert ocigw.classify(svc(429, headers={"Retry-After": "120"})).retry_after == 120
    assert ocigw.classify(svc(401)).kind == "auth"
    assert ocigw.classify(svc(400, "LimitExceeded")).kind == "quota"
    assert ocigw.classify(svc(400)).kind == "fatal"
    assert ocigw.classify(svc(409)).kind == "fatal"
    assert ocigw.classify(oci.exceptions.RequestException("x")).kind == "ambiguous"
    assert ocigw.classify(TimeoutError()).kind == "ambiguous"


def test_retry_after_http_date():
    now = datetime(2026, 1, 1, tzinfo=UTC)
    assert ocigw.parse_retry_after(format_datetime(now + timedelta(seconds=90)), now) == 90
    assert ocigw.parse_retry_after("garbage") is None
    assert ocigw.parse_retry_after(None) is None


def test_pagination():
    class R:
        def __init__(self, d, n):
            self.data, self.next_page = d, n
    pages = {None: R([1, 2], "p2"), "p2": R([3], None)}
    seen = []

    def fn(**kw):
        seen.append(kw.get("page"))
        return pages[kw.get("page")]
    assert ocigw.paged(fn) == [1, 2, 3] and seen == [None, "p2"]


def test_launch_details_fields_and_stable_hash():
    d1 = ocigw.build_details(cfg(), SECRETS, "AD-1", "rid")
    d2 = ocigw.build_details(cfg(), SECRETS, "AD-1", "rid")
    assert ocigw.payload_hash(d1) == ocigw.payload_hash(d2)
    assert ocigw.payload_hash(d1) != ocigw.payload_hash(ocigw.build_details(cfg(), SECRETS, "AD-2", "rid"))
    assert d1.shape_config.ocpus == 2.0 and d1.shape_config.memory_in_gbs == 12.0
    assert d1.source_details.boot_volume_size_in_gbs == 150 and d1.source_details.boot_volume_vpus_per_gb == 10
    assert d1.create_vnic_details.assign_public_ip is True
    assert d1.metadata["ssh_authorized_keys"].startswith("ssh-rsa")


def test_sdk_signature_still_supports_retry_token():
    import inspect
    assert "opc_retry_token" in inspect.getsource(oci.core.ComputeClient.launch_instance)


def test_config_example_valid_and_invalid(tmp_path):
    assert C.load_config("config.example.json")["shape"] == "VM.Standard.A1.Flex"
    base = json.load(open("config.example.json"))
    for patch in ({"ocpus": 4}, {"shape": "VM.Standard.E4.Flex"}, {"boot_volume_vpus_per_gb": 20},
                  {"availability_domains": []}, {"retry_interval_minutes": 1}):
        p = tmp_path / "c.json"
        p.write_text(json.dumps({**base, **patch}))
        with pytest.raises(C.ConfigError):
            C.load_config(p)
    p.write_text("{not json")
    with pytest.raises(C.ConfigError):
        C.load_config(p)
    with pytest.raises(C.ConfigError):
        C.load_config(tmp_path / "missing.json")


def test_missing_and_partial_secrets():
    with pytest.raises(C.ConfigError, match="OCI_PRIVATE_KEY"):
        C.check_secrets({}, need_oci=True, need_stack=True)
    with pytest.raises(C.ConfigError, match="partial"):
        C.check_secrets({**SECRETS, "SMTP_HOST": "h"}, need_oci=True, need_stack=True)
    C.check_secrets({}, need_oci=False, need_stack=False)


def test_redact():
    out = C.redact("key=" + SECRETS["OCI_PRIVATE_KEY"] + " tok=" + SECRETS["TELEGRAM_BOT_TOKEN"], SECRETS)
    assert "SUPERSECRET" not in out and "ABCDEFGH" not in out
    assert "ocid1.[REDACTED]" in C.redact("ocid1.instance.oc1.eu-frankfurt-1.aaaaaaaabbbbbbbbbb")


def test_local_store_cas(tmp_path):
    s = LocalStore(tmp_path / "s.json")
    sm1, = [StateManager(s)]
    sm1.save()
    sm2 = StateManager(s)
    sm1.save()
    with pytest.raises(StateError):
        sm2.save()


def test_bad_schema_rejected(tmp_path):
    p = tmp_path / "s.json"
    p.write_text('{"schema_version": 99}')
    with pytest.raises(StateError):
        LocalStore(p).load()


class FakeHTTP:
    def __init__(self):
        self.content, self.sha, self.calls = None, None, []

    def __call__(self, req, timeout=0):
        import urllib.error
        self.calls.append((req.get_method(), req.full_url))
        if req.get_method() == "GET":
            if self.content is None:
                raise urllib.error.HTTPError(req.full_url, 404, "nf", {}, None)
            body = {"content": base64.b64encode(self.content).decode(), "sha": self.sha}
        else:
            b = json.loads(req.data)
            if b.get("sha") != self.sha:
                raise urllib.error.HTTPError(req.full_url, 409, "conflict", {}, None)
            self.content, self.sha = base64.b64decode(b["content"]), f"sha{len(self.calls)}"
            body = {"content": {"sha": self.sha}}

        class R:
            status = 200
            def read(s): return json.dumps(body).encode()  # noqa: E301
            def __enter__(s): return s  # noqa: E301
            def __exit__(s, *a): pass  # noqa: E301
        return R()


def test_github_store_roundtrip_and_conflict():
    http = FakeHTTP()
    gs = GitHubStore("o/r", "tok", opener=http)
    sm = StateManager(gs)
    sm.state["attempt_count"] = 5
    sm.save()
    sm2 = StateManager(gs)
    assert sm2.state["attempt_count"] == 5
    sm.save()
    with pytest.raises(StateError):
        sm2.save()  # stale sha -> fail closed
    assert all("state" in c[1] for c in http.calls)


def test_notifier_per_channel_retry_and_dedup(tmp_path):
    n = Notifier({**SECRETS, "SMTP_HOST": "h", "SMTP_PORT": "587", "SMTP_USERNAME": "u", "SMTP_PASSWORD": "p",
                  "SMTP_FROM": "a@b", "SMTP_TO": "c@d"})
    assert n.channels == ["telegram", "smtp"]
    sent = []

    def send(ch, s, t):
        if ch == "smtp" and "fail" not in sent:
            sent.append("fail")
            raise NotifyError("x")
        sent.append(ch)
    n.send_channel = send
    sm = StateManager(LocalStore(tmp_path / "s.json"))
    assert n.enqueue(sm.state, "k", "s", "t") and not n.enqueue(sm.state, "k", "s", "t")
    assert n.deliver_pending(sm, lambda m: None) == 1
    assert n.deliver_pending(sm, lambda m: None) == 0
    assert sent.count("telegram") == 1  # telegram not re-sent when smtp is retried


def test_telegram_request_shape():
    seen = {}

    class R:
        status = 200
        def read(s): return b'{"ok": true}'  # noqa: E301
        def __enter__(s): return s  # noqa: E301
        def __exit__(s, *a): pass  # noqa: E301

    def op(req, timeout=0):
        seen["url"], seen["data"] = req.full_url, req.data
        return R()
    Notifier(SECRETS, opener=op)._telegram("s", "t")
    assert seen["url"].startswith("https://api.telegram.org/bot") and b"chat_id=42" in seen["data"]


def test_dry_run_no_secrets_leak():
    out = []
    dry_run(cfg(), SECRETS, new_state(), Notifier(SECRETS), out.append)
    blob = "\n".join(out)
    assert "dry" in blob.lower() and not any(v in blob for v in SECRETS.values())


def test_live_refused_without_approval(monkeypatch, tmp_path, capsys):
    for k, v in SECRETS.items():
        monkeypatch.setenv(k, v)
    monkeypatch.delenv("LIVE_ENABLED", raising=False)
    rc = main(["--mode", "live", "--config", "config.example.json", "--local-state", str(tmp_path / "s.json")])
    assert rc == 2 and "REFUSED" in capsys.readouterr().out


def test_dry_run_cli_without_secrets(monkeypatch, tmp_path, capsys):
    for k in list(SECRETS) + ["LIVE_ENABLED"]:
        monkeypatch.delenv(k, raising=False)
    rc = main(["--config", "config.example.json", "--local-state", str(tmp_path / "s.json")])
    assert rc == 0 and "DRY-RUN" in capsys.readouterr().out
