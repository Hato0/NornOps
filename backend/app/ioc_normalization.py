"""IOC parsing, type detection, validation, and deduplication.

Conservative, explicit rules only. No enrichment or network lookups here.
Supported types: ip, domain, url, hash, email. Anything else is "unknown".
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

# md5, sha1, sha256 hex lengths.
_HASH_LENGTHS = {32, 40, 64}
_HEX_RE = re.compile(r"^[a-f0-9]+$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+$")
# Dotted-quad shape used to route malformed IPv4 to the "ip" type instead of "domain".
_IPV4_SHAPE_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)"
    r"(?:(?!-)[a-z0-9-]{1,63}(?<!-)\.)+"  # one or more labels
    r"(?![0-9]+$)(?!-)[a-z0-9-]{2,63}(?<!-)$"  # TLD: not all-numeric, >= 2 chars
)

# Common defanging patterns seen in threat-intel feeds and reports.
_DEFANG_REPLACEMENTS = (
    ("[.]", "."),
    ("(.)", "."),
    ("[dot]", "."),
    ("[:]", ":"),
    ("[@]", "@"),
    ("[at]", "@"),
)


@dataclass(frozen=True)
class NormalizedIOC:
    type: str
    value: str
    valid: bool


def _refang(value: str) -> str:
    result = value
    for needle, repl in _DEFANG_REPLACEMENTS:
        result = result.replace(needle, repl)
    return re.sub(r"^hxxp(s?)://", r"http\1://", result, flags=re.IGNORECASE)


def _normalize_ip(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def _normalize_url(value: str) -> str | None:
    parts = urlsplit(value)
    if parts.scheme not in {"http", "https"} or not parts.netloc:
        return None
    return parts._replace(scheme=parts.scheme.lower(), netloc=parts.netloc.lower()).geturl()


def _normalize_domain(value: str) -> str | None:
    value = value.lower().rstrip(".")
    return value if _DOMAIN_RE.match(value) else None


def _normalize_email(value: str) -> str | None:
    value = value.lower()
    if not _EMAIL_RE.match(value):
        return None
    _, _, domain = value.partition("@")
    return value if _normalize_domain(domain) else None


def _normalize_hash(value: str) -> str | None:
    value = value.lower()
    return value if _HEX_RE.match(value) and len(value) in _HASH_LENGTHS else None


def _classify(raw: str) -> NormalizedIOC:
    value = _refang(raw.strip())
    if not value:
        return NormalizedIOC(type="unknown", value=raw.strip(), valid=False)

    if "://" in value:
        normalized = _normalize_url(value)
        return NormalizedIOC("url", normalized or value, normalized is not None)

    if "@" in value:
        normalized = _normalize_email(value)
        return NormalizedIOC("email", normalized or value.lower(), normalized is not None)

    ip = _normalize_ip(value)
    if ip is not None:
        return NormalizedIOC("ip", ip, True)
    if _IPV4_SHAPE_RE.match(value):
        return NormalizedIOC("ip", value, False)

    hash_value = _normalize_hash(value)
    if hash_value is not None:
        return NormalizedIOC("hash", hash_value, True)

    if "." in value:
        normalized = _normalize_domain(value)
        return NormalizedIOC("domain", normalized or value.lower(), normalized is not None)

    return NormalizedIOC("unknown", value, False)


def normalize_iocs(raw_values: list[str]) -> list[NormalizedIOC]:
    """Classify and validate raw IOC strings, deduplicating identical results.

    Deduplication is by (type, normalized value), preserving first-seen order.
    """
    seen: set[tuple[str, str]] = set()
    results: list[NormalizedIOC] = []
    for raw in raw_values:
        ioc = _classify(raw)
        key = (ioc.type, ioc.value)
        if key in seen:
            continue
        seen.add(key)
        results.append(ioc)
    return results
