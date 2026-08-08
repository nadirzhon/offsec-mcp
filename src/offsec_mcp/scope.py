"""Authorization scope guard.

Active tools (port scanning, live HTTP probing) contact a target directly and
must only ever run against systems the operator is authorized to test. This
module enforces an allow-list before any such tool executes.

Configure scope in one of two ways:

  * ``OFFSEC_SCOPE`` — comma-separated list of domains / wildcards / CIDRs, e.g.
        OFFSEC_SCOPE="example.com,*.staging.example.com,10.0.0.0/24"
  * ``OFFSEC_SCOPE_FILE`` — path to a file with one entry per line (``#`` comments allowed).

Passive OSINT tools (crt.sh, NVD, RDAP, analysing pasted JS) never touch the
target and therefore do not require scope.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import os
from functools import lru_cache


class ScopeError(PermissionError):
    """Raised when an active tool is invoked against an out-of-scope target."""


def _read_entries() -> list[str]:
    entries: list[str] = []
    raw = os.environ.get("OFFSEC_SCOPE", "")
    entries.extend(part.strip() for part in raw.split(",") if part.strip())

    path = os.environ.get("OFFSEC_SCOPE_FILE")
    if path and os.path.isfile(path):
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.split("#", 1)[0].strip()
                if line:
                    entries.append(line)
    return entries


@lru_cache(maxsize=1)
def _scope() -> tuple[tuple[str, ...], tuple[ipaddress._BaseNetwork, ...]]:
    hosts: list[str] = []
    nets: list[ipaddress._BaseNetwork] = []
    for entry in _read_entries():
        try:
            nets.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            hosts.append(entry.lower().rstrip("."))
    return tuple(hosts), tuple(nets)


def reload_scope() -> None:
    """Drop the cached scope (call after mutating the environment, e.g. in tests)."""
    _scope.cache_clear()


def _host_matches(host: str, patterns: tuple[str, ...]) -> bool:
    host = host.lower().rstrip(".")
    for pat in patterns:
        if host == pat or fnmatch.fnmatch(host, pat):
            return True
        # a bare "example.com" entry also authorises its sub-domains
        if not any(c in pat for c in "*?[") and host.endswith("." + pat):
            return True
    return False


def _ip_matches(host: str, nets: tuple[ipaddress._BaseNetwork, ...]) -> bool:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return any(ip in net for net in nets)


def is_configured() -> bool:
    hosts, nets = _scope()
    return bool(hosts or nets)


def in_scope(target: str) -> bool:
    """Return ``True`` if *target* (a host or IP) is within the configured scope."""
    host = _normalize(target)
    hosts, nets = _scope()
    return _host_matches(host, hosts) or _ip_matches(host, nets)


def require_scope(target: str) -> None:
    """Raise :class:`ScopeError` unless *target* is authorised.

    An explicit ``OFFSEC_ALLOW_ANY=1`` disables the guard entirely — intended only
    for isolated lab environments the operator fully controls.
    """
    if os.environ.get("OFFSEC_ALLOW_ANY") == "1":
        return
    if not is_configured():
        raise ScopeError(
            f"Refusing to actively probe {target!r}: no authorization scope is set. "
            "Set OFFSEC_SCOPE (e.g. 'example.com,10.0.0.0/24') or OFFSEC_SCOPE_FILE "
            "to the targets you are permitted to test. Passive OSINT tools work without scope."
        )
    if not in_scope(target):
        raise ScopeError(
            f"{target!r} is not in your authorization scope. Add it to OFFSEC_SCOPE "
            "only if you have explicit written permission to test it."
        )


def _normalize(target: str) -> str:
    """Reduce a URL or host[:port] to a bare host."""
    t = target.strip()
    if "://" in t:
        t = t.split("://", 1)[1]
    t = t.split("/", 1)[0]
    # strip IPv6 brackets / trailing port
    if t.startswith("[") and "]" in t:
        return t[1 : t.index("]")]
    if t.count(":") == 1:
        t = t.split(":", 1)[0]
    return t.rstrip(".")
