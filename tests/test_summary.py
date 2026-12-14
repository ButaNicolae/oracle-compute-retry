from scripts.provision import send_run_summary
from tests.conftest import err


def test_outcome_capacity_and_summary(env):
    env.gw.launch_results = [err("capacity")]
    r = env.runner()
    rc = r.run()
    assert "no capacity in AD-1" in r.outcome and "AD-2" in r.outcome
    send_run_summary(r, env.notifier, rc)
    assert env.notifier.sent and "no capacity" in env.notifier.sent[-1][2]


def test_outcome_cooldown_and_success(env):
    env.run()
    r = env.runner()
    r.run()
    assert r.outcome.startswith("success") or "SUCCESS" in r.outcome or "terminal" in r.outcome


def test_summary_failure_is_harmless(env):
    r = env.runner()
    r.run()
    env.notifier.fail = True
    send_run_summary(r, env.notifier, 0)  # must not raise


def test_heartbeat_policy():
    from datetime import timedelta

    from scripts.provision import should_send_summary
    from scripts.state import iso, now_utc

    now = now_utc()
    cfg = {"notify_every_run": False, "summary_interval_hours": 8}
    # never sent before -> send once
    assert should_send_summary(cfg, {"last_summary_at": None}, 0, now)
    # sent 10 min ago -> quiet
    assert not should_send_summary(cfg, {"last_summary_at": iso(now - timedelta(minutes=10))}, 0, now)
    # sent 7h30 ago -> still quiet; 7h56 ago (inside the 5 min slack) -> send
    assert not should_send_summary(cfg, {"last_summary_at": iso(now - timedelta(hours=7, minutes=30))}, 0, now)
    assert should_send_summary(cfg, {"last_summary_at": iso(now - timedelta(hours=7, minutes=56))}, 0, now)
    # errors always notify
    assert should_send_summary(cfg, {"last_summary_at": iso(now)}, 1, now)
    # interval 0 disables the heartbeat; notify_every_run forces it
    assert not should_send_summary({**cfg, "summary_interval_hours": 0}, {"last_summary_at": None}, 0, now)
    assert should_send_summary({**cfg, "notify_every_run": True}, {"last_summary_at": iso(now)}, 0, now)
