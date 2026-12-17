"""Generate a strictly privatized macOS System Information Report (.spx)."""

from __future__ import annotations

import os
import plistlib
import subprocess
from typing import Iterable, List, Optional, Tuple

from .privatize import Redactor, _collect_local_identifiers

DEFAULT_DATA_TYPES: Tuple[str, ...] = (
    "SPHardwareDataType",
    "SPSoftwareDataType",
    "SPDisplaysDataType",
    "SPMemoryDataType",
    "SPPowerDataType",
)

# Ordered list of (substring_in_lowercase_key, redaction_kind) for consistent REDACTED-<KIND>-<N> tokens
SENSITIVE_KEY_KINDS: Tuple[Tuple[str, str], ...] = (
    ("display-serial", "DISPLAY-SERIAL"),
    ("display-product-id", "DISPLAY-PRODUCT-ID"),
    ("display-vendor-id", "DISPLAY-VENDOR-ID"),
    ("displayid", "DISPLAY-ID"),
    ("serial", "SERIAL"),
    ("udid", "UDID"),
    ("uuid", "UUID"),
    ("host_name", "HOST"),
    ("hostname", "HOST"),
    ("computer_name", "HOST"),
    ("user_name", "USER"),
    ("username", "USER"),
    ("mac_address", "MAC"),
    ("ip_address", "IP"),
    ("edid", "EDID"),
    ("model_number", "MODEL"),
    ("device_name", "DEVICE"),
)


def _match_sensitive_kind(key: str) -> Optional[str]:
    kl = key.lower()
    for substr, kind in SENSITIVE_KEY_KINDS:
        if substr in kl:
            return kind
    return None


def _scrub_items(obj: object, redactor: Redactor) -> object:
    """Recursively pseudonymize sensitive values inside _items while preserving valid .spx plist structure."""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            kind = _match_sensitive_kind(str(k))
            if kind is not None and not isinstance(v, (dict, list)):
                out[k] = redactor.token_for(kind, v)
            else:
                out[k] = _scrub_items(v, redactor)
        return out
    if isinstance(obj, list):
        return [_scrub_items(item, redactor) for item in obj]
    if isinstance(obj, str):
        return redactor.redact_text(obj)
    if isinstance(obj, bytes):
        return b""
    return obj


def _scrub_section(section: object, redactor: Redactor) -> object:
    """Scrub _items in each system_profiler section while keeping _properties schema intact."""
    if not isinstance(section, dict):
        return section
    out = dict(section)
    if "_items" in out:
        out["_items"] = _scrub_items(out["_items"], redactor)
    return out


def generate_privatized_sysinfo(
    out_path: str,
    data_types: Optional[Iterable[str]] = None,
) -> Tuple[str, int, List[Tuple[str, str]]]:
    """Run system_profiler on safe data types, redact all PII/IDs with stable tokens, write .spx XML, and audit."""
    types = list(data_types) if data_types else list(DEFAULT_DATA_TYPES)
    raw_xml = subprocess.check_output(
        ["system_profiler", "-xml", *types],
        stderr=subprocess.DEVNULL,
    )
    parsed = plistlib.loads(raw_xml)

    username, literals = _collect_local_identifiers()
    redactor = Redactor(username, literals)
    if isinstance(parsed, list):
        scrubbed = [_scrub_section(sec, redactor) for sec in parsed]
    else:
        scrubbed = _scrub_items(parsed, redactor)

    xml_bytes = plistlib.dumps(scrubbed, fmt=plistlib.FMT_XML)
    xml_text = xml_bytes.decode("utf-8", errors="replace")
    leaks = redactor.audit_text(os.path.basename(out_path), xml_text)

    abs_out = os.path.abspath(os.path.expanduser(out_path))
    os.makedirs(os.path.dirname(abs_out) or ".", exist_ok=True)
    with open(abs_out, "wb") as f:
        f.write(xml_bytes)
    os.chmod(abs_out, 0o644)

    return abs_out, os.path.getsize(abs_out), leaks
