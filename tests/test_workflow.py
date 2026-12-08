import re
from pathlib import Path

import yaml

WF = yaml.safe_load(Path(".github/workflows/provision.yml").read_text(encoding="utf-8"))
TRIGGERS = WF.get("on") or WF.get(True)  # PyYAML parses `on` as boolean True


def test_triggers_and_cron():
    assert "workflow_dispatch" in TRIGGERS
    assert TRIGGERS["schedule"] == [{"cron": "7,27,47 0-22/2 * * *"}, {"cron": "7,37 1-23/2 * * *"}]


def test_cron_runs_per_day_fit_budget():
    per_day = 12 * 3 + 12 * 2
    assert per_day * 30 <= 1800


def test_concurrency_never_cancels():
    assert WF["concurrency"]["cancel-in-progress"] is False


def test_permissions_minimal_and_timeout():
    assert WF["permissions"] == {"contents": "write", "actions": "write"}
    job = WF["jobs"]["provision"]
    assert job["timeout-minutes"] <= 5


def test_schedule_gated_on_variable():
    assert "vars.LIVE_ENABLED" in WF["jobs"]["provision"]["if"]


def test_actions_pinned_to_sha():
    for f in Path(".github/workflows").glob("*.yml"):
        for line in f.read_text().splitlines():
            if "uses:" in line:
                assert len(line.split("@")[1].split()[0]) == 40, line


def test_no_input_interpolated_into_shell():
    for step in WF["jobs"]["provision"]["steps"]:
        assert "${{" not in step.get("run", "")


def test_no_secrets_in_repo():
    for p in Path(".").rglob("*"):
        if p.is_file() and not any(x in p.parts for x in (".venv", ".git", ".pytest_cache", ".ruff_cache", "__pycache__", "tests")):
            t = p.read_text(encoding="utf-8", errors="ignore")
            assert not re.search(r"BEGIN [A-Z ]*PRIVATE KEY-----\s*[A-Za-z0-9+/]{20,}", t), p
