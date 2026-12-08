"""Thin OCI SDK adapter. All SDK errors are normalised to OciError(kind=...).

Kinds: throttled (429) | capacity (confirmed out of host capacity) | quota | auth | fatal |
       ambiguous (timeouts, network errors, other 5xx: outcome of a mutating call is unknown).
SDK retries are disabled everywhere (NoneRetryStrategy) so every call is exactly one request.
"""
from __future__ import annotations

import email.utils
import hashlib
import json
from datetime import datetime, timezone

import oci

A1_PREFIX = "VM.Standard.A1"
LIVE_STATES = {"PROVISIONING", "RUNNING", "STARTING", "STOPPING", "STOPPED", "CREATING_IMAGE", "MOVING"}
TAG_OWNER = "oracle-compute-retry"
SSH_USERS = {"canonical ubuntu": "ubuntu", "oracle linux": "opc", "oracle autonomous linux": "opc",
             "centos": "opc", "rocky linux": "rocky", "almalinux": "almalinux", "debian": "debian"}


class OciError(Exception):
    def __init__(self, kind, message, status=None, code=None, retry_after=None):
        super().__init__(f"{kind}: {message}")
        self.kind, self.message, self.status, self.code, self.retry_after = kind, message, status, code, retry_after


def parse_retry_after(value, now: datetime | None = None) -> float | None:
    """Retry-After: delta-seconds or HTTP-date. Returns seconds (>=0, capped 24h) or None."""
    if value is None:
        return None
    value = str(value).strip()
    try:
        secs = float(value)
    except ValueError:
        try:
            dt = email.utils.parsedate_to_datetime(value)
        except (TypeError, ValueError):
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        secs = (dt - (now or datetime.now(timezone.utc))).total_seconds()
    return max(0.0, min(secs, 86400.0))


def _header(headers, name):
    if not headers:
        return None
    for k, v in dict(headers).items():
        if str(k).lower() == name:
            return v
    return None


def classify(e: Exception, now: datetime | None = None) -> OciError:
    if isinstance(e, oci.exceptions.ServiceError):
        msg = (e.message or "").strip()
        low = msg.lower()
        base = dict(status=e.status, code=e.code)
        if e.status == 429:
            return OciError("throttled", "HTTP 429 TooManyRequests",
                            retry_after=parse_retry_after(_header(e.headers, "retry-after"), now), **base)
        if e.status == 500 and ("out of host capacity" in low or "out of capacity" in low):
            return OciError("capacity", "Out of host capacity", **base)
        if e.code in ("LimitExceeded", "QuotaExceeded") or "quota" in low:
            return OciError("quota", f"{e.code}: {msg[:200]}", **base)
        if e.status in (401, 403, 404):
            return OciError("auth", f"HTTP {e.status} {e.code}: {msg[:200]}", **base)
        if e.status == 409:
            return OciError("fatal", f"HTTP 409 {e.code}: {msg[:200]} (conflict / token)", **base)
        if 400 <= e.status < 500:
            return OciError("fatal", f"HTTP {e.status} {e.code}: {msg[:200]}", **base)
        return OciError("ambiguous", f"HTTP {e.status} {e.code}: {msg[:120]}", **base)
    if isinstance(e, (oci.exceptions.RequestException, oci.exceptions.ConnectTimeout,
                      TimeoutError, ConnectionError, OSError)):
        return OciError("ambiguous", f"network/timeout: {type(e).__name__}")
    return OciError("fatal", f"unexpected {type(e).__name__}: {str(e)[:200]}")


def call(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except OciError:
        raise
    except Exception as e:  # noqa: BLE001 - normalised on purpose
        raise classify(e) from None


def paged(fn, *args, max_pages=100, **kwargs):
    items, page = [], None
    for _ in range(max_pages):
        r = call(fn, *args, **({**kwargs, "page": page} if page else kwargs))
        items.extend(r.data or [])
        page = getattr(r, "next_page", None)
        if not page:
            return items
    raise OciError("fatal", "pagination did not terminate")


def ssh_user_for(os_name: str | None) -> str | None:
    return SSH_USERS.get((os_name or "").strip().lower())


def build_details(cfg: dict, secrets: dict, ad: str, request_id: str):
    return oci.core.models.LaunchInstanceDetails(
        availability_domain=ad,
        compartment_id=secrets["OCI_COMPARTMENT_ID"],
        shape=cfg["shape"],
        display_name=cfg["display_name"],
        shape_config=oci.core.models.LaunchInstanceShapeConfigDetails(
            ocpus=float(cfg["ocpus"]), memory_in_gbs=float(cfg["memory_gbs"])),
        source_details=oci.core.models.InstanceSourceViaImageDetails(
            image_id=secrets["OCI_IMAGE_ID"], boot_volume_size_in_gbs=int(cfg["boot_volume_gbs"]),
            boot_volume_vpus_per_gb=int(cfg["boot_volume_vpus_per_gb"])),
        create_vnic_details=oci.core.models.CreateVnicDetails(
            subnet_id=secrets["OCI_SUBNET_ID"], assign_public_ip=True),
        metadata={"ssh_authorized_keys": secrets["OCI_SSH_PUBLIC_KEY"]},
        freeform_tags={"managed-by": TAG_OWNER, "request-id": request_id},
    )


def payload_hash(details) -> str:
    return hashlib.sha256(json.dumps(oci.util.to_dict(details), sort_keys=True, default=str).encode()).hexdigest()


class OciGateway:
    def __init__(self, cfg: dict, secrets: dict):
        conf = {"tenancy": secrets["OCI_TENANCY"], "user": secrets["OCI_USER"],
                "fingerprint": secrets["OCI_FINGERPRINT"], "key_content": secrets["OCI_PRIVATE_KEY"],
                "region": cfg["region"]}
        if secrets.get("OCI_PASSPHRASE"):
            conf["pass_phrase"] = secrets["OCI_PASSPHRASE"]
        try:
            oci.config.validate_config(conf)
        except Exception as e:  # noqa: BLE001
            raise OciError("fatal", f"invalid OCI config: {type(e).__name__}") from None
        kw = {"retry_strategy": oci.retry.NoneRetryStrategy(), "timeout": (10, 60)}
        self.cfg, self.secrets = cfg, secrets
        self.compute = oci.core.ComputeClient(conf, **kw)
        self.network = oci.core.VirtualNetworkClient(conf, **kw)
        self.block = oci.core.BlockstorageClient(conf, **kw)
        self.orm = oci.resource_manager.ResourceManagerClient(conf, **kw)

    @property
    def compartment(self):
        return self.secrets["OCI_COMPARTMENT_ID"]

    # reads -----------------------------------------------------------------------------------
    def list_instances(self):
        return paged(self.compute.list_instances, self.compartment, limit=100)

    def get_instance(self, instance_id):
        return call(self.compute.get_instance, instance_id).data

    def get_image(self, image_id):
        return call(self.compute.get_image, image_id).data

    def image_shapes(self, image_id):
        return [e.shape for e in paged(self.compute.list_image_shape_compatibility_entries, image_id)]

    def get_subnet(self, subnet_id):
        return call(self.network.get_subnet, subnet_id).data

    def storage_used_gb(self):
        """Sum of existing boot + block volumes (not terminating/terminated) in the compartment."""
        total = 0
        for ad in self.cfg["availability_domains"]:
            for bv in paged(self.block.list_boot_volumes, availability_domain=ad, compartment_id=self.compartment):
                if bv.lifecycle_state in ("AVAILABLE", "PROVISIONING", "RESTORE_IN_PROGRESS", "CREATING_BACKUP"):
                    total += int(bv.size_in_gbs or 0)
        for v in paged(self.block.list_volumes, compartment_id=self.compartment):
            if v.lifecycle_state in ("AVAILABLE", "PROVISIONING", "RESTORE_IN_PROGRESS"):
                total += int(v.size_in_gbs or 0)
        return total

    def active_terraform_jobs(self, stack_id):
        n = 0
        for st in ("ACCEPTED", "IN_PROGRESS", "CANCELING"):
            n += len(paged(self.orm.list_jobs, compartment_id=self.compartment, stack_id=stack_id,
                           lifecycle_state=st))
        return n

    def public_ip(self, instance_id):
        atts = paged(self.compute.list_vnic_attachments, self.compartment, instance_id=instance_id)
        for a in sorted((a for a in atts if a.lifecycle_state == "ATTACHED"), key=lambda a: a.nic_index or 0):
            ip = call(self.network.get_vnic, a.vnic_id).data.public_ip
            if ip:
                return ip
        return None

    # mutation: exactly one request, never retried by the SDK ----------------------------------
    def launch(self, details, token):
        return call(self.compute.launch_instance, details, opc_retry_token=token).data
