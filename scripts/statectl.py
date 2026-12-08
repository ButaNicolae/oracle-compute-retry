"""Inspect or reset the (encrypted) state from your own machine. Never run in CI.

    python -m scripts.statectl genkey      # print a new STATE_ENCRYPTION_KEY (or use any 24+ char passphrase)
    python -m scripts.statectl show        # decrypt and print state.json
    python -m scripts.statectl reset       # status=idle, clear pending/instance/cooldown (after a terminal state)

show/reset need GITHUB_REPOSITORY=owner/repo, GITHUB_TOKEN (contents read/write; `gh auth token` works)
and STATE_ENCRYPTION_KEY in the environment.
"""
from __future__ import annotations

import base64
import json
import os
import secrets
import sys

from .state import GitHubStore, StateError, StateManager, parse_key


def main(argv=None) -> int:
    cmd = (argv if argv is not None else sys.argv[1:])[:1]
    if cmd == ["genkey"]:
        print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())
        return 0
    if cmd not in (["show"], ["reset"]):
        print(__doc__)
        return 2
    repo, token = os.environ.get("GITHUB_REPOSITORY"), os.environ.get("GITHUB_TOKEN")
    key = os.environ.get("STATE_ENCRYPTION_KEY")
    if not (repo and token and key):
        print("set GITHUB_REPOSITORY, GITHUB_TOKEN and STATE_ENCRYPTION_KEY")
        return 2
    try:
        sm = StateManager(GitHubStore(repo, token, key=parse_key(key)))
        if cmd == ["reset"]:
            sm.state.update(status="idle", pending=None, instance_id=None, public_ip=None, next_attempt_at=None,
                            consecutive_429=0, last_429_op=None, read_failures=0, last_error=None, notifications={})
            sm.save()
        print(json.dumps(sm.state, indent=2, sort_keys=True))
    except StateError as e:
        print(f"state error: {e}")
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
