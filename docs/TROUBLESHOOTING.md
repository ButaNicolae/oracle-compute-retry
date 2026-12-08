# Troubleshooting

## Scheduled runs are rare or missing
GitHub may delay or skip cron on quiet private repositories. Check
`gh run list -w provision.yml` for `schedule` events. A manual run
(`workflow_dispatch`) is always possible.

## A run is skipped immediately
Scheduled runs only execute when the repository variable `LIVE_ENABLED`
is `true`. Live mode also needs `FREE_TIER_CONFIRMED=true`.

## Telegram message does not arrive
Run the workflow manually with mode `notify-test`. Check that
`TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` secrets exist and that you
have sent a message to the bot at least once.

## State write fails
The workflow fails closed: it will not call Oracle if it cannot persist
state first. Check that the `state` branch exists, that the workflow has
`contents: write` permission and that `STATE_ENCRYPTION_KEY` matches the key the
state was written with ("cannot decrypt state" means a different key).

## REFUSED: plaintext state on a public repository
Set the `STATE_ENCRYPTION_KEY` secret (`python -m scripts.statectl genkey`). An existing plaintext
state is migrated to encrypted on the next write.

## Run takes longer than 60 seconds
Billing rounds each job up to a full minute, so 55 s and 70 s cost 1 and
2 minutes. Dependency installation takes about 30 s of the total.
