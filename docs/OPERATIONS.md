# Operations guide

Day-to-day notes for running the provisioning workflow.

## Checking status

- Runs: `gh run list -w provision.yml -L 20`
- State: `python -m scripts.statectl show` (the file on the `state` branch is encrypted;
  see README, "Running live from a public repository"). Fields: `status`, `attempt_count`,
  `next_ad_index`, `next_attempt_at`, `consecutive_429`, `last_error`.

## Reading the outcome of a run

| Outcome | Meaning |
|---|---|
| out of host capacity | Normal. Oracle has no free A1 capacity right now. Retried later. |
| cooldown skip | The internal 5 minute pause has not elapsed. No OCI call is made. |
| 429 | Oracle rate limit. Backoff 1/2/4/8 h with jitter. A Telegram alert is sent on the 1st and 4th. |
| success | Instance created. Public IP is sent by Telegram and the workflow disables itself. |
| needs_attention / blocked | Terminal. Read `last_error`, fix the cause, then `python -m scripts.statectl reset`. |

## Pause and resume

- Pause: set the repository variable `LIVE_ENABLED` to `false`
  (scheduled runs then skip with 0 billable minutes), or run
  `gh workflow disable provision.yml`.
- Resume: set `LIVE_ENABLED` back to `true` and `gh workflow enable provision.yml`.

## Scheduling caveat

GitHub does not guarantee cron timing. On private repositories with little
activity, scheduled runs can be delayed or skipped for hours. This is a
platform behaviour, not a bug in the workflow. A manual `workflow_dispatch`
always works. If cron stays too sparse, an external trigger can call the
`workflow_dispatch` API on a fixed interval.

## Cost

The cron runs every 10 minutes (144 runs/day). This is free only because the
repository is public; a private repository would exceed the 2000 free minutes.
Longer pauses happen only after an HTTP 429 from Oracle (1/2/4/8 h backoff).
Never run this together with another
system that creates the same instance (for example Cloud Shell scripts).

## Telegram messages

- Immediate alerts: success (with the public IP), terminal states, errors, and
  429 on the 1st and 4th occurrence. Capacity failures alone never alert.
- Heartbeat: one summary message every `summary_interval_hours` (default 8),
  showing the last outcome, attempt count and next AD. Set it to `0` to turn
  the heartbeat off, or set `notify_every_run` to `true` for a message on every run.
