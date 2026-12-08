"""Notifications: Telegram and SMTP(TLS), independently configurable by presence of secrets.

Events are queued in state (dedup by key) and delivered with per-channel tracking, so a failed
channel is retried on later runs without re-sending to channels that already succeeded.
"""
from __future__ import annotations

import json
import smtplib
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from email.message import EmailMessage

from .config import SMTP_SECRETS, TELEGRAM_SECRETS, install_redacting_output, redact
from .state import iso, now_utc


class NotifyError(Exception):
    pass


class Notifier:
    def __init__(self, secrets: dict, opener=None, smtp_factory=None):
        self.secrets = secrets
        self._open = opener or urllib.request.urlopen
        self._smtp = smtp_factory
        self.channels = []
        if all(secrets.get(k) for k in TELEGRAM_SECRETS):
            self.channels.append("telegram")
        if all(secrets.get(k) for k in SMTP_SECRETS):
            self.channels.append("smtp")

    # -- channels ---------------------------------------------------------------------------
    def _telegram(self, subject: str, text: str) -> None:
        token, chat = self.secrets["TELEGRAM_BOT_TOKEN"], self.secrets["TELEGRAM_CHAT_ID"]
        data = urllib.parse.urlencode({"chat_id": chat, "text": f"{subject}\n\n{text}"[:4000],
                                       "disable_web_page_preview": "true"}).encode()
        req = urllib.request.Request(f"https://api.telegram.org/bot{token}/sendMessage", data=data)
        try:
            with self._open(req, timeout=15) as r:
                body = json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            raise NotifyError(f"telegram HTTP {e.code}") from None
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise NotifyError(f"telegram network error: {type(e).__name__}") from None
        except Exception as e:  # noqa: BLE001 - never let an exception carry the token-bearing URL
            raise NotifyError(f"telegram error: {type(e).__name__}") from None
        if not body.get("ok"):
            raise NotifyError("telegram rejected the message")

    def _email(self, subject: str, text: str) -> None:
        s = self.secrets
        msg = EmailMessage()
        msg["Subject"], msg["From"], msg["To"] = subject, s["SMTP_FROM"], s["SMTP_TO"]
        msg.set_content(text)
        port = int(s["SMTP_PORT"])
        ctx = ssl.create_default_context()
        try:
            if self._smtp:
                srv = self._smtp(s["SMTP_HOST"], port)
            elif port == 465:
                srv = smtplib.SMTP_SSL(s["SMTP_HOST"], port, timeout=20, context=ctx)
            else:
                srv = smtplib.SMTP(s["SMTP_HOST"], port, timeout=20)
                srv.starttls(context=ctx)  # TLS is mandatory; no plaintext fallback
            with srv:
                srv.login(s["SMTP_USERNAME"], s["SMTP_PASSWORD"])
                srv.send_message(msg)
        except Exception as e:  # noqa: BLE001 - type name only, never the message
            raise NotifyError(f"smtp error: {type(e).__name__}") from None

    def send_channel(self, channel: str, subject: str, text: str) -> None:
        {"telegram": self._telegram, "smtp": self._email}[channel](subject, text)

    # -- queue ------------------------------------------------------------------------------
    @staticmethod
    def enqueue(state: dict, key: str, subject: str, text: str) -> bool:
        """Add an event once. Returns False if the key was already queued (dedup)."""
        if key in state["notifications"]:
            return False
        state["notifications"][key] = {"subject": subject, "text": text, "created_at": iso(now_utc()),
                                       "done": False, "channels_done": [], "attempts": 0}
        return True

    def deliver_pending(self, sm, log=print) -> int:
        """Try to deliver all undelivered events. Returns number still pending."""
        changed, pending = False, 0
        for key, ev in sm.state["notifications"].items():
            if ev["done"]:
                continue
            if not self.channels:
                ev["done"], ev["channels_done"] = True, ["none-configured"]
                changed = True
                continue
            for ch in self.channels:
                if ch in ev["channels_done"]:
                    continue
                ev["attempts"] += 1
                try:
                    self.send_channel(ch, ev["subject"], ev["text"])
                    ev["channels_done"].append(ch)
                except NotifyError as e:
                    log(f"notify[{ch}] failed for {key}: {redact(e, self.secrets)}")
                changed = True
            ev["done"] = all(c in ev["channels_done"] for c in self.channels)
            pending += 0 if ev["done"] else 1
        if changed:
            sm.save()
        return pending


def main(argv=None) -> int:
    """`python -m scripts.notify` sends a test notification. Never touches OCI."""
    from .config import load_secrets
    secrets = load_secrets()
    install_redacting_output(secrets)
    n = Notifier(secrets)
    if not n.channels:
        print("No notification channel configured (set Telegram and/or SMTP secrets).")
        return 2
    rc = 0
    for ch in n.channels:
        try:
            n.send_channel(ch, "oracle-compute-retry: test notification",
                           "Test message. No OCI call was made. If you see this, the channel works.")
            print(f"{ch}: OK")
        except NotifyError as e:
            print(f"{ch}: FAILED ({redact(e, n.secrets)})")
            rc = 1
    return rc


if __name__ == "__main__":
    sys.exit(main())
