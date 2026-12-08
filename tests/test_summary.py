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
