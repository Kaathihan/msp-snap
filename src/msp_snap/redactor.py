"""Automatic PII and secret redaction utilities for msp-snap."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

_BEARER_RE = re.compile(r"(?i)\b(Bearer)\s+[A-Za-z0-9\-._~+/]+=*")
_URL_CRED_RE = re.compile(
    r"([a-zA-Z][a-zA-Z0-9+.-]*://[^:/@\s]+):([^@\s]+)@"
)
_KV_SECRET_RE = re.compile(
    r"(?i)\b(api[_-]?key|token|secret|password|passwd|pwd|access[_-]?token|"
    r"refresh[_-]?token|client[_-]?secret|auth[_-]?token|private[_-]?key)"
    r"(\s*[:=]\s*)(['\"]?)([^\s'\",;]+)(\3)"
)
_KNOWN_TOKEN_RE = re.compile(
    r"\b("
    r"ghp_[A-Za-z0-9]{20,}|"
    r"gho_[A-Za-z0-9]{20,}|"
    r"github_pat_[A-Za-z0-9_]{20,}|"
    r"sk-[A-Za-z0-9\-_]{16,}|"
    r"xox[baprs]-[A-Za-z0-9-]+|"
    r"AKIA[0-9A-Z]{16}|"
    r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
    r")\b"
)
_EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

_SENSITIVE_ENV_KEY_RE = re.compile(
    r"(?i)(token|secret|password|passwd|pwd|api[_-]?key|auth|credential)"
)


def _is_internal_ipv4(ip_str: str) -> bool:
    """Return True if ip_str is a valid private, link-local, or CGNAT IPv4 address."""
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False
    if addr.is_loopback:
        return False
    return addr.is_private or addr.is_link_local


def _mask_internal_ipv4(match: re.Match[str]) -> str:
    """Mask host octets of internal IPv4 addresses while preserving prefix context."""
    ip_str = match.group(0)
    if not _is_internal_ipv4(ip_str):
        return ip_str
    parts = ip_str.split(".")
    if parts[0] == "10":
        return "10.x.x.x"
    return f"{parts[0]}.{parts[1]}.x.x"


def redact_text(text: str, *, redact_ips: bool = False) -> str:
    """Redact bearer tokens, URL passwords, secrets, emails, and optionally internal IPs."""
    if not text:
        return text

    result = _URL_CRED_RE.sub(r"\1:[REDACTED]@", text)
    result = _BEARER_RE.sub(r"\1 [REDACTED]", result)
    result = _KV_SECRET_RE.sub(r"\1\2\3[REDACTED]\5", result)
    result = _KNOWN_TOKEN_RE.sub("[REDACTED_TOKEN]", result)
    result = _EMAIL_RE.sub("[REDACTED_EMAIL]", result)

    if redact_ips:
        result = _IPV4_RE.sub(_mask_internal_ipv4, result)

    return result


def redact_env_value(key: str, value: str, *, redact_ips: bool = False) -> str:
    """Redact an environment variable value based on its key and content."""
    if _SENSITIVE_ENV_KEY_RE.search(key):
        return "[REDACTED]"
    return redact_text(value, redact_ips=redact_ips)


def redact_structure(obj: Any, *, redact_ips: bool = False, _key: str = "") -> Any:
    """Recursively redact strings inside dicts, lists, and tuples."""
    if isinstance(obj, str):
        if _key in {"schema_version", "captured_at_utc", "boot_time_utc", "not_before", "not_after", "doh_provider"}:
            return obj
        return redact_text(obj, redact_ips=redact_ips)
    if isinstance(obj, list):
        return [redact_structure(item, redact_ips=redact_ips, _key=_key) for item in obj]
    if isinstance(obj, tuple):
        return tuple(redact_structure(item, redact_ips=redact_ips, _key=_key) for item in obj)
    if isinstance(obj, dict):
        redacted: dict[str, Any] = {}
        for k, v in obj.items():
            if _key == "other_proxy_vars" and isinstance(v, str):
                redacted[k] = redact_env_value(str(k), v, redact_ips=redact_ips)
            else:
                redacted[k] = redact_structure(v, redact_ips=redact_ips, _key=str(k))
        return redacted
    return obj
