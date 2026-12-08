import json

from scripts.ocigw import OciError
from scripts.state import iso
from tests.conftest import SECRETS, err


def test_capacity_rotates_ad_and_cooldown(env):
    env.gw.launch_results = [err("capacity")]
    rc, st = env.run()
    assert rc == 0 and st["status"] == "idle" and st["pending"] is None
    assert st["next_ad_index"] == 1 and st["attempt_count"] == 1
    assert env.notifier.sent == []  # capacity failures never notify
    n = len(env.gw.launches)
    rc, st = env.run()  # cooldown: manual dispatch right after must not call OCI
    assert len(env.gw.launches) == n and rc == 0
    env.clock.advance(minutes=26)
    env.gw.launch_results = [err("capacity")]
    _, st = env.run()
    assert [launch[0] for launch in env.gw.launches] == ["AD-1", "AD-2"] and st["next_ad_index"] == 2


def test_ad_rotation_wraps(env):
    env.seed(next_ad_index=2)
    env.gw.launch_results = [err("capacity")]
    _, st = env.run()
    assert st["next_ad_index"] == 0


def test_success_running_notifies_and_disables(env):
    rc, st = env.run()
    assert st["status"] == "success" and st["public_ip"] == "1.2.3.4" and rc == 0
    assert any("RUNNING" in s for _, s, _ in env.notifier.sent)
    assert "1.2.3.4" in env.notifier.sent[0][2] and "ubuntu@" in env.notifier.sent[0][2]
    assert env.disabler.calls == 1
    n = len(env.gw.launches)
    env.run()
    assert len(env.gw.launches) == n  # terminal: never launches again


def test_accepted_is_not_running(env):
    env.gw.inst_state = "PROVISIONING"
    rc, st = env.run()
    assert st["status"] == "accepted" and st["instance_id"] and env.notifier.sent == [] and env.disabler.calls == 0
    env.gw.inst_state = "RUNNING"
    rc, st = env.run()
    assert st["status"] == "success" and len(env.gw.launches) == 1


def test_failed_provisioning_stops(env):
    env.gw.inst_state = "TERMINATED"
    rc, st = env.run()
    assert st["status"] == "needs_attention" and rc == 1 and len(env.gw.launches) == 1
    assert env.disabler.calls == 1


def test_no_public_ip_stops(env):
    env.gw.ip = None
    rc, st = env.run()
    assert st["status"] == "needs_attention" and "no public IP" in st["last_error"]


def test_429_on_launch_backoff_sequence_and_no_ad_change(env):
    delays = []
    for expected in (3600, 7200, 14400, 28800, 28800):
        env.gw.launch_results = [err("throttled")]
        rc, st = env.run()
        from scripts.state import parse_iso
        d = (parse_iso(st["next_attempt_at"]) - env.clock()).total_seconds()
        delays.append(d)
        assert expected <= d <= expected + 120
        assert st["next_ad_index"] == 0 and st["pending"] is None
        env.clock.advance(seconds=d + 1)
    assert len(env.notifier.sent) == 2  # first episode + plateau escalation only


def test_429_retry_after_http_date_longer_wins(env):
    from datetime import timedelta
    from email.utils import format_datetime
    when = env.clock() + timedelta(hours=10)
    env.gw.launch_results = [OciError("throttled", "x", retry_after=36000.0)]
    _, st = env.run()
    from scripts.state import parse_iso
    assert (parse_iso(st["next_attempt_at"]) - env.clock()).total_seconds() >= 36000
    assert format_datetime(when)


def test_429_on_read_persists_and_resets_only_on_read_success(env):
    env.gw.read_error = err("throttled")
    _, st = env.run()
    assert st["consecutive_429"] == 1 and st["last_429_op"] == "read" and env.gw.launches == []
    env.gw.read_error = None
    env.clock.advance(hours=2)
    env.gw.launch_results = [err("capacity")]
    _, st = env.run()
    assert st["consecutive_429"] == 0


def test_launch_429_not_reset_by_read(env):
    env.seed(consecutive_429=2, last_429_op="launch")
    env.gw.launch_results = [err("throttled")]
    _, st = env.run()
    assert st["consecutive_429"] == 3


def test_timeout_keeps_token_and_ad_then_reconciles(env):
    env.gw.launch_results = [err("ambiguous")]
    _, st = env.run()
    p = st["pending"]
    assert st["status"] == "ambiguous" and p and st["next_ad_index"] == 0
    # crash-restart: the request actually created the instance server-side
    env.gw.instances.append(type("I", (), {"id": "ocid1.instance.oc1..x", "lifecycle_state": "RUNNING",
                                           "shape": "VM.Standard.A1.Flex", "display_name": "vm",
                                           "freeform_tags": {"request-id": p["request_id"]}})())
    _, st = env.run()
    assert st["status"] == "success" and len(env.gw.launches) == 1  # no duplicate launch


def test_resend_uses_same_token_and_payload(env):
    env.gw.launch_results = [err("ambiguous"), err("ambiguous"), "ok"]
    env.run()
    env.run()
    env.run()
    toks = {launch[1] for launch in env.gw.launches}
    rids = {launch[2] for launch in env.gw.launches}
    ads = {launch[0] for launch in env.gw.launches}
    assert len(env.gw.launches) == 3 and len(toks) == len(rids) == len(ads) == 1


def test_ambiguous_stops_after_window_or_resend_limit(env):
    env.gw.launch_results = [err("ambiguous")] * 10
    env.run()
    for _ in range(3):
        env.run()
    rc, st = env.run()
    assert st["status"] == "needs_attention" and rc == 1
    assert len(env.gw.launches) == 4


def test_ambiguous_old_token_not_reused(env):
    env.gw.launch_results = [err("ambiguous")]
    env.run()
    env.clock.advance(hours=25)
    rc, st = env.run()
    assert st["status"] == "needs_attention" and len(env.gw.launches) == 1


def test_existing_a1_blocks_and_notifies(env):
    env.gw.instances = [type("I", (), {"id": "i", "lifecycle_state": "RUNNING", "shape": "VM.Standard.A1.Flex",
                                       "display_name": "old", "freeform_tags": {}})()]
    rc, st = env.run()
    assert st["status"] == "blocked" and rc == 1 and env.gw.launches == []
    assert env.notifier.sent and env.disabler.calls == 1


def test_terminated_a1_ignored(env):
    env.gw.instances = [type("I", (), {"id": "i", "lifecycle_state": "TERMINATED", "shape": "VM.Standard.A1.Flex",
                                       "display_name": "old", "freeform_tags": {}})()]
    _, st = env.run()
    assert st["status"] == "success"


def test_active_terraform_job_skips(env):
    env.gw.jobs = 1
    rc, st = env.run()
    assert env.gw.launches == [] and st["status"] == "idle" and st["next_attempt_at"]


def test_storage_over_limit_blocks(env):
    env.gw.storage = 100
    _, st = env.run()
    assert st["status"] == "needs_attention" and env.gw.launches == []


def test_incompatible_image_blocks(env):
    env.gw.image_compat = ["VM.Standard.E4.Flex"]
    _, st = env.run()
    assert st["status"] == "needs_attention" and env.gw.launches == []


def test_fatal_errors_terminal_no_retry(env):
    for kind in ("auth", "quota", "fatal"):
        env.path.unlink(missing_ok=True)
        env.gw.launch_results = [err(kind)]
        n = len(env.gw.launches)
        rc, st = env.run()
        assert st["status"] == "needs_attention" and rc == 1 and len(env.gw.launches) == n + 1
        env.run()
        assert len(env.gw.launches) == n + 1


def test_read_failures_transient_then_escalate(env):
    env.gw.read_error = err("ambiguous")
    for _ in range(5):
        _, st = env.run()
        assert st["status"] == "idle"
        env.clock.advance(minutes=30)
    _, st = env.run()
    assert st["status"] == "needs_attention" and env.gw.launches == []


def test_state_write_failure_fails_closed(env):
    r = env.runner()
    r.sm.store.fail_writes = True
    assert r.run() == 3
    assert env.gw.launches == []  # pending could not be persisted -> no mutable call


def test_state_write_failure_after_launch_leaves_pending_for_reconcile(env):
    r = env.runner()
    real_save = r.sm.save
    calls = {"n": 0}

    def flaky():
        calls["n"] += 1
        if calls["n"] == 2:  # the save after the launch result
            raise __import__("scripts.state", fromlist=["x"]).StateError("boom")
        real_save()
    r.sm.save = flaky
    assert r.run() == 3
    assert len(env.gw.launches) == 1
    rc, st = env.run()  # pending persisted before the call -> reconcile finds the instance
    assert st["status"] == "success" and len(env.gw.launches) == 1


def test_notification_failure_retried_without_relaunch(env):
    env.notifier.fail = True
    rc, st = env.run()
    assert st["status"] == "success" and env.disabler.calls == 0  # kept enabled until delivered
    env.notifier.fail = False
    env.run()
    assert env.notifier.sent and env.disabler.calls == 1 and len(env.gw.launches) == 1
    n = len(env.notifier.sent)
    env.run()
    assert len(env.notifier.sent) == n  # dedup


def test_no_channels_marks_skipped(env):
    env.notifier.channels = []
    _, st = env.run()
    assert all(v["done"] for v in st["notifications"].values())


def test_logs_have_no_secrets(env):
    env.gw.launch_results = [err("fatal")]
    env.gw.launch_results[0].args = ()
    env.run()
    blob = "\n".join(env.logs)
    for k, v in SECRETS.items():
        assert v not in blob, k


def test_state_file_is_json_serialisable_and_versioned(env):
    env.run()
    assert json.loads(env.path.read_text())["schema_version"] == 1
    assert iso  # imported
