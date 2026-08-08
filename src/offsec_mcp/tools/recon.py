"""Passive reconnaissance: subdomain discovery, DNS, and RDAP registration data.

All functions here are passive OSINT — they query third-party datasets, not the
target itself — so they do not require an authorization scope.
"""

from __future__ import annotations

import asyncio

import httpx

from ..scope import _normalize

_UA = "offsec-mcp/0.1 (+https://github.com/nadirzhon/offsec-mcp)"
_TIMEOUT = httpx.Timeout(20.0, connect=10.0)


async def subdomains(domain: str) -> dict:
    """Passively enumerate sub-domains from Certificate Transparency (crt.sh)."""
    domain = _normalize(domain)
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    found: set[str] = set()
    async with httpx.AsyncClient(timeout=_TIMEOUT, headers={"User-Agent": _UA}) as client:
        resp = await client.get(url)
        resp.raise_for_status()
        for row in resp.json():
            for name in str(row.get("name_value", "")).splitlines():
                name = name.strip().lstrip("*.").lower()
                if name.endswith(domain) and "@" not in name:
                    found.add(name)
    subs = sorted(found)
    return {
        "domain": domain,
        "source": "crt.sh (Certificate Transparency)",
        "count": len(subs),
        "subdomains": subs,
    }


async def dns_lookup(domain: str) -> dict:
    """Resolve common DNS record types for *domain* via DNS-over-HTTPS (Cloudflare)."""
    domain = _normalize(domain)
    types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME"]
    records: dict[str, list[str]] = {}
    async with httpx.AsyncClient(timeout=_TIMEOUT, headers={"User-Agent": _UA}) as client:
        async def one(rtype: str) -> None:
            try:
                r = await client.get(
                    "https://cloudflare-dns.com/dns-query",
                    params={"name": domain, "type": rtype},
                    headers={"accept": "application/dns-json"},
                )
                data = r.json()
                answers = [a["data"] for a in data.get("Answer", []) if "data" in a]
                if answers:
                    records[rtype] = answers
            except Exception:  # noqa: BLE001, S110 - a single record type failing is non-fatal
                pass

        await asyncio.gather(*(one(t) for t in types))
    return {"domain": domain, "records": records}


async def whois_rdap(domain: str) -> dict:
    """Fetch registration data via RDAP (the modern, JSON successor to WHOIS)."""
    domain = _normalize(domain)
    async with httpx.AsyncClient(
        timeout=_TIMEOUT, headers={"User-Agent": _UA}, follow_redirects=True
    ) as client:
        resp = await client.get(f"https://rdap.org/domain/{domain}")
        resp.raise_for_status()
        data = resp.json()

    events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", [])}
    registrar = None
    for ent in data.get("entities", []):
        if "registrar" in ent.get("roles", []):
            for item in ent.get("vcardArray", [[], []])[1]:
                if item and item[0] == "fn":
                    registrar = item[3]
    return {
        "domain": domain,
        "status": data.get("status", []),
        "registrar": registrar,
        "registered": events.get("registration"),
        "expires": events.get("expiration"),
        "last_changed": events.get("last changed"),
        "nameservers": [ns.get("ldhName") for ns in data.get("nameservers", [])],
    }
