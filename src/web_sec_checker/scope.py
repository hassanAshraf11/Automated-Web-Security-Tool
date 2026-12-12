"""Authorized-lab scope validation and URL guardrails."""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

ALLOWED_SCHEMES = frozenset({"http", "https"})
DEFAULT_PORTS = {"http": 80, "https": 443}


class ScopeError(ValueError):
    """Raised when a target URL or redirect destination violates lab scope."""


@dataclass(slots=True)
class ScopePolicy:
    """Defines which hosts and IP ranges are authorized for scanning."""

    allow_private: bool = False
    allowlist_hosts: set[str] = field(default_factory=set)
    allowlist_cidrs: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = field(
        default_factory=list
    )

    @classmethod
    def from_entries(
        cls,
        entries: list[str] | None = None,
        allow_private: bool = False,
    ) -> ScopePolicy:
        """Build a ScopePolicy from raw hostname, IP, or CIDR allowlist strings."""
        hosts: set[str] = set()
        cidrs: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for raw in entries or []:
            item = raw.strip()
            if not item or item.startswith("#"):
                continue
            try:
                if "/" in item:
                    cidrs.append(ipaddress.ip_network(item, strict=False))
                else:
                    ip = ipaddress.ip_address(item)
                    prefix = 32 if ip.version == 4 else 128
                    cidrs.append(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))
                continue
            except ValueError:
                hosts.add(item.lower().rstrip("."))
        return cls(
            allow_private=allow_private,
            allowlist_hosts=hosts,
            allowlist_cidrs=cidrs,
        )

    @classmethod
    def from_file(cls, path: Path, allow_private: bool = False) -> ScopePolicy:
        """Load allowlist entries from a newline-delimited file."""
        lines = path.read_text(encoding="utf-8").splitlines()
        return cls.from_entries(lines, allow_private=allow_private)


def _is_ip_authorized(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    hostname: str,
    policy: ScopePolicy,
) -> bool:
    """Return True only if the resolved IP satisfies the authorized lab policy."""
    if ip.is_loopback:
        return True
    if any(ip in net for net in policy.allowlist_cidrs):
        return True
    if policy.allow_private and (ip.is_private or ip.is_link_local):
        return True
    if hostname in policy.allowlist_hosts and (ip.is_private or ip.is_link_local):
        return True
    return False


def validate_target_url(raw_url: str, policy: ScopePolicy | None = None) -> str:
    """Validate URL syntax, scheme, and resolved IP against the authorized-lab policy.

    Returns a normalized URL string or raises ScopeError if out of scope.
    """
    active_policy = policy or ScopePolicy()
    candidate = raw_url.strip()
    if not candidate:
        raise ScopeError("Empty target URL.")

    parsed = urlsplit(candidate)
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise ScopeError(
            f"Unsupported URL scheme '{parsed.scheme or '(none)'}'. Only http and https are allowed."
        )

    if parsed.username or parsed.password:
        raise ScopeError("URLs containing embedded credentials are not permitted.")

    hostname = parsed.hostname
    if not hostname:
        raise ScopeError(f"Target URL '{raw_url}' is missing a hostname.")

    normalized_host = hostname.lower().rstrip(".")
    try:
        port = parsed.port or DEFAULT_PORTS[scheme]
    except ValueError as exc:
        raise ScopeError(f"Invalid port in target URL '{raw_url}'.") from exc

    try:
        addr_info = socket.getaddrinfo(
            normalized_host, port, type=socket.SOCK_STREAM
        )
    except socket.gaierror as exc:
        raise ScopeError(
            f"Could not resolve hostname '{normalized_host}': {exc}"
        ) from exc

    resolved_ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for entry in addr_info:
        ip_str = entry[4][0]
        # Strip IPv6 zone identifier if present (e.g., fe80::1%lo)
        ip_clean = ip_str.split("%", 1)[0]
        resolved_ips.append(ipaddress.ip_address(ip_clean))

    if not resolved_ips:
        raise ScopeError(f"No IP addresses resolved for '{normalized_host}'.")

    for ip in resolved_ips:
        if not _is_ip_authorized(ip, normalized_host, active_policy):
            raise ScopeError(
                f"Target '{normalized_host}' resolved to unauthorized IP {ip}. "
                "Scanning is restricted to loopback or explicitly allowlisted lab targets."
            )

    netloc = parsed.netloc
    path = parsed.path or "/"
    return urlunsplit((scheme, netloc, path, parsed.query, ""))
