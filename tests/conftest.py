import copy
import random
from datetime import UTC, datetime
from types import SimpleNamespace as NS

import pytest

from scripts.config import DEFAULTS
from scripts.notify import Notifier
from scripts.ocigw import OciError
from scripts.provision import Runner
from scripts.state import LocalStore, StateManager

SECRETS = {
    "OCI_TENANCY": "ocid1.tenancy.oc1..aaaaaaaatenancysecret", "OCI_USER": "ocid1.user.oc1..aaaaaaaausersecret",
    "OCI_FINGERPRINT": "aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99",
    "OCI_PRIVATE_KEY": "-----BEGIN PRIVATE KEY-----\nSUPERSECRETKEYBODY\n-----END PRIVATE KEY-----",
    "OCI_COMPARTMENT_ID": "ocid1.tenancy.oc1..aaaaaaaatenancysecret",
    "OCI_SUBNET_ID": "ocid1.subnet.oc1.eu-frankfurt-1.aaaaaaaasubnetsecret",
    "OCI_IMAGE_ID": "ocid1.image.oc1.eu-frankfurt-1.aaaaaaaaimagesecret",
    "OCI_SSH_PUBLIC_KEY": "ssh-rsa AAAAPUBKEY ssh-key-test", "OCI_STACK_ID": "ocid1.ormstack.oc1.eu-frankfurt-1.aaaastack",
    "TELEGRAM_BOT_TOKEN": "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef", "TELEGRAM_CHAT_ID": "42",
}


def cfg():
    return {**copy.deepcopy(DEFAULTS), "region": "eu-frankfurt-1", "shape": "VM.Standard.A1.Flex",
            "display_name": "vm", "ocpus": 2, "memory_gbs": 12, "boot_volume_gbs": 150,
            "availability_domains": ["AD-1", "AD-2", "AD-3"], "monitor_wait_seconds": 0}


def err(kind, **kw):
    return OciError(kind, kind, **kw)


class FakeGW:
    def __init__(self):
        self.instances, self.jobs, self.storage = [], 0, 0
        self.launch_results = []  # exceptions or "ok"
        self.launches = []  # (ad, token, payload tags)
        self.read_error = None
        self.inst_state = "RUNNING"
        self.ip = "1.2.3.4"
        self.pages = None
        self.image_compat = ["VM.Standard.A1.Flex"]

    def _r(self):
        if self.read_error:
            raise self.read_error

    def get_image(self, _):
        self._r()
        return NS(operating_system="Canonical Ubuntu", operating_system_version="24.04")

    def image_shapes(self, _):
        return self.image_compat

    def get_subnet(self, _):
        return NS(prohibit_public_ip_on_vnic=False, availability_domain=None)

    def list_instances(self):
        self._r()
        return list(self.instances)

    def storage_used_gb(self):
        return self.storage

    def active_terraform_jobs(self, _):
        return self.jobs

    def launch(self, details, token):
        self.launches.append((details.availability_domain, token, details.freeform_tags["request-id"]))
        r = self.launch_results.pop(0) if self.launch_results else "ok"
        if isinstance(r, Exception):
            raise r
        inst = NS(id="ocid1.instance.oc1..new", lifecycle_state="PROVISIONING", shape="VM.Standard.A1.Flex",
                  display_name="vm", freeform_tags=dict(details.freeform_tags))
        self.instances.append(inst)
        return inst

    def get_instance(self, iid):
        self._r()
        return NS(id=iid, lifecycle_state=self.inst_state)

    def public_ip(self, _):
        return self.ip


class FakeNotifier(Notifier):
    def __init__(self, fail=False, channels=("telegram",)):
        super().__init__({})
        self.channels, self.sent, self.fail = list(channels), [], fail

    def send_channel(self, channel, subject, text):
        from scripts.notify import NotifyError
        if self.fail:
            raise NotifyError("down")
        self.sent.append((channel, subject, text))


class Disabler:
    def __init__(self):
        self.calls = 0

    def disable(self):
        self.calls += 1
        return True


class Clock:
    def __init__(self):
        self.t = datetime(2026, 12, 7, 12, 0, 0, tzinfo=UTC)

    def __call__(self):
        return self.t

    def advance(self, **kw):
        from datetime import timedelta
        self.t += timedelta(**kw)


class Env:
    def __init__(self, tmp_path):
        self.gw, self.clock, self.notifier, self.disabler = FakeGW(), Clock(), FakeNotifier(), Disabler()
        self.path = tmp_path / "state.json"
        self.logs = []

    def runner(self):
        sm = StateManager(LocalStore(self.path))
        return Runner(cfg(), SECRETS, sm, self.gw, self.notifier, disabler=self.disabler, now=self.clock,
                      sleep=lambda s: self.clock.advance(seconds=s), rng=random.Random(1), log=self.logs.append)

    def run(self):
        r = self.runner()
        rc = r.run()
        return rc, r.st

    def seed(self, **kw):
        sm = StateManager(LocalStore(self.path))
        sm.state.update(kw)
        sm.save()


@pytest.fixture(autouse=True)
def _clear_runtime_sensitive():
    from scripts import config
    config._RUNTIME_SENSITIVE.clear()
    yield
    config._RUNTIME_SENSITIVE.clear()


@pytest.fixture
def env(tmp_path):
    return Env(tmp_path)
