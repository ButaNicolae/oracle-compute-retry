"""One bounded provisioning attempt per run. See README for the algorithm and safety rules.

Modes: dry-run (default, no OCI, no writes) | preflight (read-only OCI) | notify-test | live.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import sys
import time
import urllib.error
import urllib.request
import uuid
from datetime import timedelta

from . import ocigw
from .config import (
    ConfigError,
    check_secrets,
    install_redacting_output,
    load_config,
    load_secrets,
    redact,
    register_sensitive,
)
from .notify import Notifier
from .ocigw import OciError, ssh_user_for
from .state import GitHubStore, LocalStore, StateError, StateManager, is_terminal, iso, now_utc, parse_iso, parse_key

EXIT_OK, EXIT_ATTENTION, EXIT_USAGE, EXIT_STATE = 0, 1, 2, 3


class Preflight:
    def __init__(self):
        self.blockers: list[tuple[str, str]] = []
        self.warnings: list[str] = []
        self.info: dict = {}

    def block(self, code, msg):
        self.blockers.append((code, msg))


class WorkflowDisabler:
    def __init__(self, repo, token, workflow_file, opener=None):
        self.repo, self.token, self.wf = repo, token, workflow_file
        self._open = opener or urllib.request.urlopen

    def disable(self) -> bool:
        req = urllib.request.Request(
            f"https://api.github.com/repos/{self.repo}/actions/workflows/{self.wf}/disable", method="PUT",
            headers={"Authorization": f"Bearer {self.token}", "Accept": "application/vnd.github+json",
                     "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "oracle-compute-retry"})
        try:
            with self._open(req, timeout=20) as r:
                return r.status in (200, 204)
        except (urllib.error.URLError, OSError):
            return False


class Runner:
    def __init__(self, cfg, secrets, sm, gw, notifier, *, disabler=None, now=now_utc, sleep=time.sleep,
                 rng=None, run_url=None, log=print):
        self.cfg, self.secrets, self.sm, self.gw, self.notifier = cfg, secrets, sm, gw, notifier
        self.disabler, self.now, self.sleep = disabler, now, sleep
        self.rng = rng or random.Random()
        self.run_url = run_url
        self._log = log
        self.outcome = "no action"
        self.st = sm.state

    def log(self, msg):
        self._log(redact(msg, self.secrets))

    # -- helpers ---------------------------------------------------------------------------
    def save(self):
        self.sm.save()

    def notify(self, key, subject, text):
        if self.notifier.enqueue(self.st, key, subject, text):
            self.save()

    def link(self):
        return f"\nRun: {self.run_url}" if self.run_url else ""

    def set_next(self, seconds):
        self.st["next_attempt_at"] = iso(self.now() + timedelta(seconds=seconds))

    def terminal(self, status, reason, notify_key=None, subject=None, text=None):
        self.st["status"] = status
        self.st["last_error"] = redact(reason, self.secrets)[:500]
        if notify_key:
            self.notifier.enqueue(self.st, notify_key, subject, text or reason)
        self.save()
        self.log(f"TERMINAL {status}: {self.st['last_error']}")
        self.outcome = f"STOP {status}: {self.st['last_error']}"

    def rotate_ad(self):
        self.st["next_ad_index"] = (self.st["next_ad_index"] + 1) % len(self.cfg["availability_domains"])

    # -- main ------------------------------------------------------------------------------
    def run(self) -> int:
        try:
            self.notifier.deliver_pending(self.sm, self.log)
            if is_terminal(self.st):
                return self.finish_terminal()
            nxt = parse_iso(self.st["next_attempt_at"])
            if nxt and nxt > self.now():
                self.log(f"cooldown active until {self.st['next_attempt_at']}; no OCI calls")
                self.outcome = f"skipped (cooldown until {self.st['next_attempt_at']})"
                return EXIT_OK
            try:
                rc = self.handle_pending() if self.st["pending"] or self.st["instance_id"] else self.attempt()
            except OciError as e:
                rc = self.handle_error(e, op="read")
            if is_terminal(self.st):
                self.notifier.deliver_pending(self.sm, self.log)
                return self.finish_terminal()
            return rc
        except StateError as e:
            self.log(f"FAIL CLOSED: state persistence failed ({e}); no further mutable calls")
            return EXIT_STATE

    def finish_terminal(self) -> int:
        self.outcome = self.outcome if self.outcome != "no action" else f"terminal state: {self.st['status']}"
        undone = [k for k, v in self.st["notifications"].items() if not v["done"]]
        if self.disabler and self.cfg["disable_workflow_on_terminal"] and not undone:
            if self.disabler.disable():
                self.log("workflow disabled (terminal state, notifications delivered)")
            else:
                self.log("WARNING: could not disable the workflow; disable it manually "
                         "(gh workflow disable provision.yml) to stop consuming minutes")
        elif undone:
            self.log(f"terminal; workflow kept enabled until notifications delivered: {undone}")
        return EXIT_ATTENTION if self.st["status"] in ("needs_attention", "blocked") else EXIT_OK

    # -- error policy for read operations -----------------------------------------------------
    def handle_error(self, e: OciError, op: str) -> int:
        self.log(f"OCI error ({op}): {e}")
        if e.kind == "throttled":
            return self.apply_429(e, op)
        if e.kind == "ambiguous":
            self.st["read_failures"] += 1
            self.st["last_error"] = redact(str(e), self.secrets)[:500]
            if self.st["read_failures"] >= self.cfg["max_read_failures"]:
                self.terminal("needs_attention", f"{self.st['read_failures']} consecutive read failures: {e}",
                              "read-failures", "Oracle retry: persistent OCI read failures",
                              f"Could not verify state {self.st['read_failures']} times in a row. "
                              f"Last: {e}{self.link()}")
                return EXIT_ATTENTION
            self.set_next(self.cfg["retry_interval_minutes"] * 60)
            self.save()
            self.outcome = f"OCI read failure #{self.st['read_failures']} (no launch): {e}"
            return EXIT_OK
        self.terminal("needs_attention", f"{e}", f"fatal-{e.kind}", f"Oracle retry: FATAL ({e.kind})",
                      f"Automation stopped. {e}\nNothing was deleted. Fix the cause and reset state.{self.link()}")
        return EXIT_ATTENTION

    def apply_429(self, e: OciError, op: str) -> int:
        n = self.st["consecutive_429"] = self.st["consecutive_429"] + 1
        self.st["last_429_op"] = op
        delay = min(3600 * 2 ** (n - 1), 8 * 3600) + self.rng.uniform(0, 120)
        delay = max(delay, e.retry_after or 0)
        self.set_next(delay)
        self.st["last_error"] = f"429 on {op} (episode count {n})"
        if n in (1, 4):  # first of episode, and once when the backoff reaches its plateau
            self.notifier.enqueue(self.st, f"429-{n}-{self.st['attempt_count']}", "Oracle retry: throttled (429)",
                                  f"HTTP 429 on {op}. Backoff {int(delay)}s, next attempt at "
                                  f"{self.st['next_attempt_at']}. Episode count: {n}.{self.link()}")
        self.save()
        self.outcome = f"429 throttled on {op}; backoff {int(delay)}s, next at {self.st['next_attempt_at']}"
        self.log(f"429 backoff {int(delay)}s until {self.st['next_attempt_at']}")
        return EXIT_OK

    # -- preflight ---------------------------------------------------------------------------
    def preflight(self) -> Preflight:
        cfg, s, pf = self.cfg, self.secrets, Preflight()
        img = self.gw.get_image(s["OCI_IMAGE_ID"])
        pf.info["image_os"] = f"{img.operating_system} {img.operating_system_version}"
        pf.info["ssh_user"] = ssh_user_for(img.operating_system)
        if cfg["shape"] not in self.gw.image_shapes(s["OCI_IMAGE_ID"]):
            pf.block("IMAGE_INCOMPATIBLE", f"image is not compatible with {cfg['shape']} (not an ARM image?)")
        if pf.info["ssh_user"] is None:
            pf.warnings.append("unknown image OS: SSH username not verified")
        sub = self.gw.get_subnet(s["OCI_SUBNET_ID"])
        if getattr(sub, "prohibit_public_ip_on_vnic", False):
            pf.block("SUBNET_PRIVATE", "subnet prohibits public IPs")
        if getattr(sub, "availability_domain", None):
            pf.block("SUBNET_AD_SPECIFIC", "subnet is AD-specific; rotation across ADs would fail")
        insts = self.gw.list_instances()
        register_sensitive(*(getattr(i, "display_name", None) for i in insts))
        a1 = [i for i in insts if i.shape.startswith(ocigw.A1_PREFIX) and i.lifecycle_state != "TERMINATED"]
        # States only: instance names are user data and would end up in public logs.
        pf.info["a1_instances"] = [i.lifecycle_state for i in a1]
        if a1:
            pf.block("A1_EXISTS", f"{len(a1)} A1 instance(s) already exist (states: "
                     + ", ".join(i.lifecycle_state for i in a1) + "); check Compute > Instances")
        used = self.gw.storage_used_gb()
        pf.info["storage_used_gb"] = used
        limit = cfg["free_limits"]["block_storage_gbs"]
        if used + cfg["boot_volume_gbs"] > limit:
            pf.block("STORAGE_EXCEEDS", f"existing volumes {used} GB + {cfg['boot_volume_gbs']} GB > {limit} GB")
        jobs = self.gw.active_terraform_jobs(s["OCI_STACK_ID"])
        pf.info["active_terraform_jobs"] = jobs
        if jobs:
            pf.block("TF_ACTIVE", f"{jobs} active Resource Manager job(s) on the stack")
        pf.warnings.append("Always Free eligibility of the ACCOUNT cannot be verified via API; "
                           "requires FREE_TIER_CONFIRMED=true (your explicit confirmation)")
        return pf

    # -- new attempt ---------------------------------------------------------------------------
    def attempt(self) -> int:
        pf = self.preflight()
        if self.st["last_429_op"] == "read":
            self.st["consecutive_429"], self.st["last_429_op"] = 0, None
        self.st["read_failures"] = 0
        codes = {c for c, _ in pf.blockers}
        if "A1_EXISTS" in codes:
            msg = dict(pf.blockers)["A1_EXISTS"]
            self.terminal("blocked", msg, "a1-exists", "Oracle retry: A1 instance already exists",
                          f"{msg}\nLaunches stopped; nothing was changed or deleted.{self.link()}")
            return EXIT_ATTENTION
        hard = [(c, m) for c, m in pf.blockers if c not in ("TF_ACTIVE",)]
        if hard:
            msg = "; ".join(f"{c}: {m}" for c, m in hard)
            self.terminal("needs_attention", msg, "preflight-blocked", "Oracle retry: preflight blocked",
                          f"{msg}{self.link()}")
            return EXIT_ATTENTION
        if "TF_ACTIVE" in codes:
            self.log("Terraform/Resource Manager job active; skipping this attempt")
            self.outcome = "skipped (Terraform job active)"
            self.set_next(self.cfg["retry_interval_minutes"] * 60)
            self.save()
            return EXIT_OK
        ads = self.cfg["availability_domains"]
        ad = ads[self.st["next_ad_index"] % len(ads)]
        request_id = uuid.uuid4().hex
        details = ocigw.build_details(self.cfg, self.secrets, ad, request_id)
        self.st["pending"] = {"token": uuid.uuid4().hex, "request_id": request_id, "ad": ad,
                              "payload_hash": ocigw.payload_hash(details), "started_at": iso(self.now()),
                              "resends": 0}
        self.st["attempt_count"] += 1
        self.st["status"] = "ambiguous"  # until the outcome is known
        self.save()  # persisted BEFORE the mutable call; failure raises StateError -> fail closed
        return self.do_launch(first=True)

    def do_launch(self, first: bool) -> int:
        p = self.st["pending"]
        details = ocigw.build_details(self.cfg, self.secrets, p["ad"], p["request_id"])
        if ocigw.payload_hash(details) != p["payload_hash"]:
            self.terminal("needs_attention", "payload changed since the pending request; manual check required",
                          "payload-changed", "Oracle retry: needs manual verification",
                          f"A previous launch may exist but config changed. Check the console.{self.link()}")
            return EXIT_ATTENTION
        self.log(f"launch attempt #{self.st['attempt_count']} in {p['ad']} ({'first' if first else 'resend'})")
        try:
            inst = self.gw.launch(details, p["token"])
        except OciError as e:
            return self.launch_error(e, first)
        self.st.update(instance_id=inst.id, status="accepted", pending=None, consecutive_429=0,
                       last_429_op=None, last_error=None, next_attempt_at=None)
        self.st["launch_ad"] = p["ad"]
        self.save()
        self.log("launch accepted (not yet RUNNING); monitoring")
        return self.monitor()

    def launch_error(self, e: OciError, first: bool) -> int:
        self.log(f"launch error: {e}")
        if e.kind == "capacity":
            ads = self.cfg["availability_domains"]
            nxt = ads[(self.st["next_ad_index"] + 1) % len(ads)]
            self.outcome = (f"no capacity in {self.st['pending']['ad']} "
                            f"(attempt #{self.st['attempt_count']}); next AD: {nxt}")
            self.st.update(pending=None, status="idle", consecutive_429=0, last_429_op=None,
                           last_error="out of host capacity")
            self.rotate_ad()
            self.set_next(self.cfg["retry_interval_minutes"] * 60)
            self.save()
            return EXIT_OK
        if e.kind == "throttled":
            if first:
                self.st["pending"], self.st["status"] = None, "idle"  # rejected before processing
            return self.apply_429(e, "launch")
        if e.kind == "ambiguous":
            self.outcome = "launch outcome unknown (timeout/5xx); will reconcile next run"
            self.st["status"] = "ambiguous"
            self.st["last_error"] = redact(str(e), self.secrets)[:500]
            self.save()  # next run reconciles with the SAME token; no AD rotation, no new token
            return EXIT_OK
        pending_note = ""
        if e.status == 409:
            pending_note = " The request token may be linked to an existing instance: verify in the console."
        else:
            self.st["pending"] = None  # definitive rejection: nothing was created
        self.terminal("needs_attention", f"{e}.{pending_note}", f"fatal-{e.kind}",
                      f"Oracle retry: FATAL ({e.kind})",
                      f"Automation stopped. {e}.{pending_note}\nNothing was deleted or recreated.{self.link()}")
        return EXIT_ATTENTION

    # -- pending / accepted ------------------------------------------------------------------
    def handle_pending(self) -> int:
        if self.st["instance_id"]:
            return self.monitor()
        p = self.st["pending"]
        insts = self.gw.list_instances()
        register_sensitive(*(getattr(i, "display_name", None) for i in insts))
        found = [i for i in insts if (i.freeform_tags or {}).get("request-id") == p["request_id"]]
        live = [i for i in found if i.lifecycle_state != "TERMINATED"]
        if live:
            self.st.update(instance_id=live[0].id, status="accepted", pending=None)
            self.save()
            self.log("reconciled: pending request had created an instance")
            return self.monitor()
        age_h = (self.now() - parse_iso(p["started_at"])).total_seconds() / 3600
        if found or age_h > self.cfg["token_max_age_hours"] or p["resends"] >= self.cfg["max_ambiguous_resends"]:
            why = ("instance for the pending request was terminated" if found else
                   "idempotency window exhausted or resend limit reached")
            self.terminal("needs_attention", f"ambiguous launch cannot be resolved automatically: {why}",
                          "ambiguous-unresolved", "Oracle retry: ambiguous launch needs manual verification",
                          f"{why}. Check the OCI console for an instance named {self.cfg['display_name']}, "
                          f"then reset state.{self.link()}")
            return EXIT_ATTENTION
        p["resends"] += 1
        self.save()
        return self.do_launch(first=False)

    def monitor(self) -> int:
        deadline = self.now() + timedelta(seconds=self.cfg["monitor_wait_seconds"])
        iid = self.st["instance_id"]
        while True:
            inst = self.gw.get_instance(iid)
            state = inst.lifecycle_state
            if state == "RUNNING":
                return self.finish_running(inst)
            if state not in ("PROVISIONING", "STARTING"):
                self.terminal("needs_attention", f"instance is {state} instead of RUNNING",
                              "provision-failed", "Oracle retry: instance provisioning failed",
                              f"Instance {iid} is in state {state}. Not recreating automatically.{self.link()}")
                return EXIT_ATTENTION
            if self.now() >= deadline:
                self.outcome = f"launch ACCEPTED; instance still {state}, checking next run"
                self.log(f"instance still {state}; will check again next run")
                return EXIT_OK
            self.sleep(15)

    def finish_running(self, inst) -> int:
        ip = None
        for i in range(4):
            ip = self.gw.public_ip(inst.id)
            if ip or i == 3:
                break
            self.sleep(10)
        c = self.cfg
        if not ip:
            self.terminal("needs_attention", "instance RUNNING but no public IP found",
                          "no-public-ip", "Oracle retry: instance running WITHOUT public IP",
                          f"Instance {inst.id} is RUNNING but has no public IP. Not recreating.{self.link()}")
            return EXIT_ATTENTION
        user = ssh_user_for(self.gw.get_image(self.secrets["OCI_IMAGE_ID"]).operating_system) or "<user>"
        text = (f"Instance RUNNING\nRegion: {c['region']}\nAD: {self.st.get('launch_ad')}\nShape: {c['shape']}\n"
                f"{c['ocpus']} OCPU / {c['memory_gbs']} GB RAM / {c['boot_volume_gbs']} GB boot\n"
                f"Public IP: {ip}\nOCID: {inst.id}\nSSH (indicative): ssh -i <your-private-key> {user}@{ip}"
                f"{self.link()}")
        self.st.update(public_ip=ip, status="success", last_error=None)
        self.notifier.enqueue(self.st, "running", "Oracle retry: instance RUNNING", text)
        self.save()
        self.outcome = f"SUCCESS: instance RUNNING at {ip}"
        self.log(f"SUCCESS: instance RUNNING at {ip}")
        return EXIT_OK


# ------------------------------------------------------------------------------------------------
def dry_run(cfg, secrets, state, notifier, out=print) -> int:
    """No OCI call, no state write, no notification."""
    ads = cfg["availability_domains"]
    out("DRY-RUN (no OCI calls, no writes)")
    out(f"status={state['status']} attempts={state['attempt_count']} next_attempt_at={state['next_attempt_at']}")
    out(f"pending={'yes' if state['pending'] else 'no'} instance_id={'set' if state['instance_id'] else 'none'}")
    out(f"would target {cfg['shape']} {cfg['ocpus']} OCPU/{cfg['memory_gbs']} GB, boot {cfg['boot_volume_gbs']} GB "
        f"@{cfg['boot_volume_vpus_per_gb']} VPU, AD={ads[state['next_ad_index'] % len(ads)]}")
    keys = ("OCI_TENANCY", "OCI_USER", "OCI_FINGERPRINT", "OCI_PRIVATE_KEY")
    out(f"OCI secrets present: {all(k in secrets for k in keys)}")
    out(f"notification channels: {notifier.channels or 'none'}")
    if is_terminal(state):
        out("terminal state: a live run would not launch anything")
    return EXIT_OK


def send_run_summary(runner, notifier, rc) -> None:
    """Best-effort per-run message. Not queued in state; failures never change the exit code."""
    st = runner.st
    ads = runner.cfg["availability_domains"]
    text = (f"{runner.outcome}\nstatus={st['status']} attempts={st['attempt_count']} "
            f"next_ad={ads[st['next_ad_index'] % len(ads)]}{runner.link()}")
    for ch in notifier.channels:
        try:
            notifier.send_channel(ch, f"Oracle retry run (exit {rc})", text)
        except Exception as e:  # noqa: BLE001
            runner.log(f"run summary via {ch} failed: {type(e).__name__}")


SUMMARY_SLACK = timedelta(minutes=5)  # runs are ~10 min apart: avoid drifting the heartbeat later each cycle


def should_send_summary(cfg, state, rc, now) -> bool:
    """Errors always; otherwise one heartbeat every summary_interval_hours (0 = never)."""
    if cfg.get("notify_every_run") or rc != EXIT_OK:
        return True
    hours = cfg.get("summary_interval_hours") or 0
    if not hours:
        return False
    last = parse_iso(state.get("last_summary_at"))
    return last is None or now - last >= timedelta(hours=hours) - SUMMARY_SLACK


def make_store(cfg, args, writes=True):
    repo, token = os.environ.get("GITHUB_REPOSITORY"), os.environ.get("GITHUB_TOKEN")
    if args.local_state:
        return LocalStore(args.local_state)
    if repo and token:
        raw_key = (os.environ.get("STATE_ENCRYPTION_KEY") or "").strip()
        store = GitHubStore(repo, token, cfg["state_branch"], cfg["state_path"],
                            key=parse_key(raw_key) if raw_key else None)
        if writes and store.key is None and store.is_private() is not True:
            # Plaintext state holds the public IP and OCID: never write it where others can read it.
            raise ConfigError("repository is public (or its visibility is unknown) and STATE_ENCRYPTION_KEY "
                              "is not set; refusing to store plaintext state. Generate one with "
                              "`python -m scripts.statectl genkey` and add it as a secret.")
        return store
    raise ConfigError("no state store: set GITHUB_REPOSITORY+GITHUB_TOKEN or pass --local-state")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["dry-run", "preflight", "live"], default="dry-run")
    ap.add_argument("--config", default="config.json")
    ap.add_argument("--local-state")
    args = ap.parse_args(argv)
    secrets = load_secrets()
    install_redacting_output(secrets)  # before anything can print, warn or raise
    try:
        cfg = load_config(args.config)
        check_secrets(secrets, need_oci=args.mode != "dry-run", need_stack=args.mode != "dry-run")
        notifier = Notifier(secrets)
        if args.mode == "live" and not (os.environ.get("LIVE_ENABLED") == "true"
                                        and os.environ.get("FREE_TIER_CONFIRMED") == "true"):
            print("REFUSED: live mode requires repo variables LIVE_ENABLED=true and FREE_TIER_CONFIRMED=true "
                  "(explicit owner approval). No OCI call was made.")
            return EXIT_USAGE
        store = make_store(cfg, args, writes=args.mode != "dry-run")
        sm = StateManager(store)
    except (ConfigError, StateError) as e:
        print(f"CONFIG/STATE ERROR: {redact(e, load_secrets())}")
        return EXIT_USAGE if isinstance(e, ConfigError) else EXIT_STATE
    if args.mode == "dry-run":
        return dry_run(cfg, secrets, sm.state, notifier, out=lambda m: print(redact(m, secrets)))
    try:
        gw = ocigw.OciGateway(cfg, secrets)
    except OciError as e:
        print(f"ERROR: {redact(e, secrets)}")
        return EXIT_USAGE
    srv, repo = os.environ.get("GITHUB_SERVER_URL"), os.environ.get("GITHUB_REPOSITORY")
    run_id = os.environ.get("GITHUB_RUN_ID")
    run_url = f"{srv}/{repo}/actions/runs/{run_id}" if srv and repo and run_id else None
    if args.mode == "preflight":
        r = Runner(cfg, secrets, sm, gw, notifier, run_url=run_url)
        try:
            pf = r.preflight()
        except OciError as e:
            print(f"PREFLIGHT ERROR: {redact(e, secrets)}")
            return EXIT_ATTENTION
        print(redact(json.dumps({"info": pf.info, "warnings": pf.warnings, "blockers": pf.blockers},
                                indent=2, default=str), secrets))
        return EXIT_ATTENTION if pf.blockers else EXIT_OK
    token = secrets.get("GITHUB_TOKEN")
    disabler = WorkflowDisabler(repo, token, cfg["workflow_file"]) if repo and token else None
    runner = Runner(cfg, secrets, sm, gw, notifier, disabler=disabler, run_url=run_url)
    rc = runner.run()
    now = now_utc()
    if should_send_summary(cfg, runner.st, rc, now):
        send_run_summary(runner, notifier, rc)
        runner.st["last_summary_at"] = iso(now)
        try:
            runner.save()
        except StateError as e:  # best effort: a lost marker only means one extra heartbeat
            runner.log(f"could not record summary time: {redact(e, secrets)}")
    return rc


if __name__ == "__main__":
    sys.exit(main())
