# Changelog

## Unreleased
- Cron every 10 minutes (public repo: free minutes); capacity cooldown 5 minutes; long pauses only on 429.
- Process-wide output redaction (tracebacks, logging, warnings); instance names never logged;
  notification errors never carry the token-bearing URL.
- Safe to run live from a public repo: encrypted state (`STATE_ENCRYPTION_KEY`), plaintext writes refused on public repos,
  IP/AD masking in all output, `OCI_AVAILABILITY_DOMAINS` secret, `scripts.statectl` (genkey/show/reset).
- Operations guide (`docs/OPERATIONS.md`) and troubleshooting notes.

## 2026-12-07
- Live mode available (requires `LIVE_ENABLED` and `FREE_TIER_CONFIRMED`).
- Per-run Telegram summary (`notify_every_run`).
- Mixed cron cadence (about 60 runs/day), internal cooldown of 15 minutes.

## 2026-12-07 (initial)
- Oracle A1 provisioning through GitHub Actions: durable state on the
  `state` branch, idempotency token, 429 backoff, reconciliation,
  Telegram/SMTP notifications, mock tests, dry-run by default.
