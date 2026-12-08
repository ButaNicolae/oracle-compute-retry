"""Whole-process leak tests: anything the process writes (prints, tracebacks, logging, warnings) is redacted."""
import io
import os
import subprocess
import sys
import textwrap
from types import SimpleNamespace as NS

import pytest

from scripts import config as C
from scripts.notify import Notifier, NotifyError
from tests.conftest import SECRETS

IP = "198.51.100.23"
AD = "Fake:EU-FRANKFURT-1-AD-2"
IID = "ocid1.instance.oc1.eu-frankfurt-1.aaaaaaaa" + "x" * 52


def test_stream_redacts_across_chunked_writes_and_flushes_tail():
    out = io.StringIO()
    s = C.RedactingStream(out, SECRETS)
    s.write("ip=198.51.")
    s.write("100.23 tok=" + SECRETS["TELEGRAM_BOT_TOKEN"] + "\nad=" + AD)
    assert out.getvalue() == "ip=[REDACTED IP] tok=[REDACTED]\n"
    s.flush()
    assert AD not in out.getvalue() and "[REDACTED AD]" in out.getvalue()


@pytest.mark.parametrize("snippet", [
    f"raise RuntimeError('boom {IP} {IID} {AD}')",
    f"import logging; logging.getLogger('x').warning('retry /instances/{IID} {IP}')",
    f"import warnings; warnings.warn('odd reply from {IP} in {AD}')",
    f"print('{IP}', end='')",
])
def test_whole_process_output_is_redacted(snippet):
    code = textwrap.dedent(f"""
        import sys; sys.path.insert(0, {os.getcwd()!r})
        from scripts.config import install_redacting_output
        install_redacting_output({{}})
        {snippet}
    """)
    p = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=30)
    out = p.stdout + p.stderr
    assert IP not in out and IID not in out and AD not in out, out


def test_runtime_names_are_redacted():
    C.register_sensitive("My-Personal-VM", None, "ab")
    assert C.redact("instance My-Personal-VM failed ab") == "instance [REDACTED] failed ab"


def test_preflight_never_puts_instance_names_in_messages(env):
    env.gw.instances = [NS(id="i", lifecycle_state="RUNNING", shape="VM.Standard.A1.Flex",
                           display_name="My-Personal-VM", freeform_tags={})]
    rc, st = env.run()
    assert st["status"] == "blocked"
    assert "My-Personal-VM" not in st["last_error"] and "My-Personal-VM" not in "\n".join(env.logs)
    assert all("My-Personal-VM" not in t for _, _, t in env.notifier.sent)


def test_telegram_unexpected_error_never_carries_the_url():
    def op(req, timeout=0):
        raise ValueError(f"cannot handle {req.full_url}")
    with pytest.raises(NotifyError) as e:
        Notifier(SECRETS, opener=op)._telegram("s", "t")
    assert SECRETS["TELEGRAM_BOT_TOKEN"] not in str(e.value) and e.value.__cause__ is None
