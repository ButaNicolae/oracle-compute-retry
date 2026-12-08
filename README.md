# oracle-compute-retry

Tries to create **one** Oracle Always Free Ampere A1 instance (`VM.Standard.A1.Flex`, 2 OCPU / 12 GB / 150 GB boot,
public IP, `eu-frankfurt-1`) from GitHub Actions, without your PC or Cloud Shell. One bounded attempt per run, durable state
on an AES-GCM **encrypted** `state` branch, notifications by Telegram and/or SMTP. **It ships disabled: nothing live happens until you
approve it (see "Go live").**

## How it works
1. Cron mixed cadence (even hours :07/:27/:47, odd hours :07/:37; 60 runs/day) → job runs only if repo variable `LIVE_ENABLED=true`; otherwise it is skipped (0 minutes).
2. Load and decrypt `state.json` from branch `state` (contents API, compare-and-swap). Wrong/missing key ⇒ fail closed. Write failure ⇒ **fail closed**, no launch.
3. Terminal? stop (and disable the workflow once notifications are delivered). Cooldown not elapsed? exit, no OCI call (also on manual dispatch).
4. Pending/ambiguous request? reconcile by freeform tag `request-id`; resend with the **same** token/payload/AD only within 23 h and ≤3 times, else stop for manual check.
5. Otherwise read-only preflight: ARM-compatible image, regional public subnet, no existing non-terminated A1 instance (paginated), storage ≤ 200 GB, no active Resource Manager job on the stack. Any A1 found ⇒ stop + notify. Cannot verify ⇒ no launch.
6. Persist pending token/AD/payload hash **before** `launch_instance(opc_retry_token=…)`; SDK retries disabled, timeouts 10 s/60 s.
7. Outcomes: out of host capacity ⇒ rotate AD, wait 10 min (log only, no alert). 429 ⇒ backoff 1/2/4/8 h (+0–120 s jitter, longer `Retry-After` wins), same AD, alert on first and on plateau. Timeout/5xx ⇒ keep token, no rotation, reconcile next run. Auth/quota/config/unknown ⇒ terminal + immediate alert. Accepted ≠ RUNNING: monitored (≤90 s per run, then next run); on RUNNING → public IP → alert → terminal → workflow disabled.
Nothing is ever deleted; Terraform is never touched.

## Files
`.github/workflows/provision.yml` (actions pinned to SHAs, concurrency `oracle-provision`, `cancel-in-progress: false`, timeout 5 min) ·
`scripts/{provision,ocigw,state,notify,config}.py` · `config.json` (non-secret; `config.example.json`) · `tests/` · `ci.yml` (lint+tests, manual/PR only).

## Modes
| mode | OCI calls | writes | use |
|---|---|---|---|
| `dry-run` (default) | none | none | validates config, shows plan |
| `preflight` | read-only | none | checks image/subnet/A1/storage/jobs |
| `notify-test` | none | none | test Telegram/SMTP |
| `live` | yes | state | requires `LIVE_ENABLED=true` **and** `FREE_TIER_CONFIRMED=true` |

## Setup (you do this)
### 1. OCI: dedicated API user and key
1. Console → Identity & Security → Domains → Default → Groups → create group `oracle-retry-group`.
2. Users → create user `oracle-retry-bot` (no console password needed), add to the group.
3. Policy (root compartment) named `oracle-retry-policy`:
```
Allow group 'Default'/'oracle-retry-group' to manage instance-family in tenancy
Allow group 'Default'/'oracle-retry-group' to use virtual-network-family in tenancy
Allow group 'Default'/'oracle-retry-group' to read volume-family in tenancy
Allow group 'Default'/'oracle-retry-group' to read orm-stacks in tenancy
Allow group 'Default'/'oracle-retry-group' to read orm-jobs in tenancy
```
(Drop `'Default'/` if you are not on identity domains.) If `preflight` or the first launch reports NotAuthorized, read the exact message in the logs; do not widen to admin.
4. User `oracle-retry-bot` → API keys → **Add API key → Generate API key pair** → download the private key (`.pem`) → the console shows a config preview: copy `user`, `tenancy`, `fingerprint`. Keep the PEM on your PC only.
This key is distinct from your SSH key.

### 2. GitHub secrets (run in PowerShell, inside the repo folder)
```powershell
gh secret set OCI_PRIVATE_KEY < C:\path\to\oracle-retry-bot.pem
gh secret set OCI_TENANCY            # paste tenancy OCID when prompted
gh secret set OCI_USER               # user OCID
gh secret set OCI_FINGERPRINT
gh secret set OCI_COMPARTMENT_ID     # root tenancy OCID (same as tenancy)
gh secret set OCI_SUBNET_ID
gh secret set OCI_IMAGE_ID
gh secret set OCI_STACK_ID           # ocid1.ormstack... (backup stack, used only to check no job is running)
gh secret set OCI_SSH_PUBLIC_KEY < path/to/your-ssh-key.pub
gh secret set OCI_PASSPHRASE         # only if the PEM has a passphrase
gh secret set OCI_AVAILABILITY_DOMAINS   # e.g. "abcd:EU-FRANKFURT-1-AD-1,abcd:EU-FRANKFURT-1-AD-2,abcd:EU-FRANKFURT-1-AD-3"
python -m scripts.statectl genkey    # prints a key (or use any random 24+ char passphrase); then: gh secret set STATE_ENCRYPTION_KEY
```
(Find the compartment, subnet, image and stack OCIDs in the OCI console.) The `GITHUB_TOKEN` is automatic.

### 3. Notifications (either or both)
- **Telegram:** in Telegram talk to `@BotFather` → `/newbot` → copy the token. Send any message to your new bot, then open `https://api.telegram.org/bot<TOKEN>/getUpdates` and read `message.chat.id`. `gh secret set TELEGRAM_BOT_TOKEN` and `gh secret set TELEGRAM_CHAT_ID`.
- **SMTP (TLS):** e.g. Gmail: enable 2-step verification, create an App password; `SMTP_HOST=smtp.gmail.com`, `SMTP_PORT=587` (STARTTLS) or `465`, `SMTP_USERNAME`, `SMTP_PASSWORD` (app password), `SMTP_FROM`, `SMTP_TO`. All six must be set together.
- Fallback: GitHub emails workflow failures (Settings → Notifications → Actions); the job exits 1 on fatal states.
Test: Actions → provision → Run workflow → `notify-test`.

### 4. Billing guard (GitHub)
Settings → Billing and plans → **Budgets and alerts**: make sure an Actions budget of **$0 with "Stop usage"** exists (or no payment method on file). Check *Usage this month* for other repos' consumption. See "Cost" below.

### 5. Cut over from Cloud Shell (never run both)
In Cloud Shell press Ctrl+C on `retry.sh` during its sleep; check `launch.pending`; in the Console check Compute → Instances (any A1, any state) and Resource Manager → stack jobs. If a request may be pending, reconcile first before migrating.

## Go live (only after your approval)
1. Run `dry-run`, then `preflight` (Actions → Run workflow). Fix blockers.
2. Confirm Always Free eligibility yourself and that billing guard is set, then:
```powershell
gh variable set FREE_TIER_CONFIRMED --body true
gh variable set LIVE_ENABLED --body true
gh workflow enable provision.yml
```
Stop/pause: `gh variable set LIVE_ENABLED --body false` or `gh workflow disable provision.yml`. Resume: the reverse.
Inspect or reset the encrypted state from your PC (the file is unreadable on GitHub by design):
```powershell
$env:GITHUB_REPOSITORY="owner/repo"; $env:GITHUB_TOKEN=(gh auth token); $env:STATE_ENCRYPTION_KEY="..."
python -m scripts.statectl show     # decrypt and print
python -m scripts.statectl reset    # status=idle after a terminal state
```
From your phone: GitHub app → repo → Actions (logs); you get the result by Telegram/SMTP.

## External trigger (recommended)
GitHub may delay or skip `schedule` runs for hours. For a reliable cadence, let an external cron service
call the `workflow_dispatch` API every 12 minutes (the internal 10 minute cooldown stays below that gap):
1. Fine-grained token: GitHub → Settings → Developer settings → Fine-grained tokens → Generate. Repository
   access: **only this repository**. Permissions: **Actions: Read and write** (nothing else). Pick an expiry
   and note the date; dispatches stop when it expires.
2. In the cron service (e.g. cron-job.org) create a job: every 12 minutes, `POST`
   `https://api.github.com/repos/OWNER/REPO/actions/workflows/provision.yml/dispatches`, headers
   `Authorization: Bearer <token>`, `Accept: application/vnd.github+json`, `X-GitHub-Api-Version: 2022-11-28`,
   body `{"ref":"main","inputs":{"mode":"live"}}`. Success is HTTP 204.
3. Live still requires `LIVE_ENABLED=true` and `FREE_TIER_CONFIRMED=true`; overlapping runs queue
   (`concurrency`), and the cooldown prevents back-to-back OCI calls. After success the workflow disables
   itself, so dispatches start failing: then delete the cron job and the token.
The token can start/cancel runs and disable workflows, but it cannot read secrets.

## Running live from a public repository
Safe to do **only with these in place** (all enforced by the code, not just by convention):
- **State is encrypted.** The `state` branch is public, but `state.json` is AES-GCM ciphertext (key = secret `STATE_ENCRYPTION_KEY`). It holds the instance IP and OCID, so on a public (or unknown-visibility) repo a write **without** the key is refused (`REFUSED ... plaintext state`).
- **Logs are masked.** Public repos have public Actions logs. stdout and stderr of the whole process are wrapped,
  so prints, tracebacks, library logging and warnings all go through `redact()`, which removes secret values, PEM blocks, bot tokens, OCIDs, **IPv4 addresses** and **availability-domain names**. The real IP/OCID is only delivered by Telegram/SMTP.
- **Tenancy-specific values live in secrets, not files.** `OCI_AVAILABILITY_DOMAINS` overrides `availability_domains`, so the committed `config.json` only has placeholders. Do not put your real AD prefix, VM name or OCIDs in `config.json`.
- **No secrets for forks/PRs.** `provision.yml` runs only on `schedule` and `workflow_dispatch` (collaborators only); `ci.yml` uses `pull_request` (no secrets, read-only token). Never switch either to `pull_request_target`.
- Remaining public signals: run history (times, success/failure) and commit times on the `state` branch. Neither contains IPs, OCIDs or keys.
- GitHub may auto-disable scheduled workflows on a public repo after 60 days without repository activity; re-enable it if runs stop.
- Public repos get unlimited Actions minutes, so the minute budget below only matters for private repos.

## Cost (verify; not guaranteed)
- Mixed cadence = 60 runs/day ≈ **1,800 runs / 30 days** (a plain 30 min cadence would be 1,440). Each job is billed rounded **up per minute**, so ≈1,800 billable minutes if a run takes ≤1 min (leaves ~200 of 2,000), **3,600 if it takes 1–2 min**. Private repos on GitHub Free include 2,000 minutes/month (per their pricing docs; confirm in your Billing page). A run with dependency install may exceed 1 min: **measure with a `dry-run`** before going live. If runs take >1 min, switch to the 30 min cadence (`7,37 * * * *`, 1,440 min) or accept the budget.
- 10-minute cadence (≥4,320 min/month) exceeds the free quota: **not enabled**; requires your explicit approval and set `retry_interval_minutes` ≈ 8 (cooldown must stay below the cron gap, otherwise runs are billed but skipped).
- Skipped jobs (`LIVE_ENABLED` unset) and a terminal+disabled workflow consume nothing. Success disables the workflow.
- OCI: A1 2 OCPU/12 GB + 150 GB boot + ephemeral public IP are within the documented Always Free limits (200 GB block total, shared). Account-level eligibility cannot be checked via API: hence `FREE_TIER_CONFIRMED`. Service limits ≠ free tier ≠ physical capacity.

## Limitations
No live test has been executed. Capacity-failure daily summary not implemented. Notifications are best effort (no alert if Actions is suspended). Scheduled runs can be delayed. `VM.Standard.A1` only.

## Development
```
python -m venv .venv && .venv\Scripts\pip install -r requirements-dev.txt
ruff check . && pytest -q
```

## More documentation

See [docs/OPERATIONS.md](docs/OPERATIONS.md), [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) and [CHANGELOG.md](CHANGELOG.md) for status checks, outcomes,
pause/resume and notes about GitHub cron delays.
