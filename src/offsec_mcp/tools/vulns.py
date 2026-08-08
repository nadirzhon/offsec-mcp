"""CVE intelligence via the NVD API 2.0.

Passive: queries the public National Vulnerability Database, never the target.
An optional ``NVD_API_KEY`` env var raises NVD's rate limits.
"""

from __future__ import annotations

import os

import httpx

_UA = "offsec-mcp/0.1 (+https://github.com/nadirzhon/offsec-mcp)"
_TIMEOUT = httpx.Timeout(30.0, connect=10.0)
_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def _headers() -> dict:
    h = {"User-Agent": _UA}
    key = os.environ.get("NVD_API_KEY")
    if key:
        h["apiKey"] = key
    return h


def _summarize(item: dict) -> dict:
    cve = item.get("cve", item)
    metrics = cve.get("metrics", {})
    score, severity, vector = None, None, None
    for ver in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if ver in metrics and metrics[ver]:
            data = metrics[ver][0]["cvssData"]
            score = data.get("baseScore")
            severity = data.get("baseSeverity") or metrics[ver][0].get("baseSeverity")
            vector = data.get("vectorString")
            break
    desc = next(
        (d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"),
        "",
    )
    return {
        "id": cve.get("id"),
        "cvss": score,
        "severity": severity,
        "vector": vector,
        "published": cve.get("published"),
        "description": desc[:600],
    }


async def cve_search(keyword: str, min_cvss: float = 0.0, limit: int = 20) -> dict:
    """Search recent CVEs by keyword, filtered by minimum CVSS base score."""
    params = {"keywordSearch": keyword, "resultsPerPage": min(max(limit, 1), 100)}
    async with httpx.AsyncClient(timeout=_TIMEOUT, headers=_headers()) as client:
        resp = await client.get(_BASE, params=params)
        resp.raise_for_status()
        data = resp.json()
    results = [_summarize(v) for v in data.get("vulnerabilities", [])]
    if min_cvss:
        results = [r for r in results if (r["cvss"] or 0) >= min_cvss]
    results.sort(key=lambda r: r["cvss"] or 0, reverse=True)
    return {
        "keyword": keyword,
        "min_cvss": min_cvss,
        "total_matches": data.get("totalResults", 0),
        "returned": len(results),
        "results": results,
    }


async def cve_lookup(cve_id: str) -> dict:
    """Fetch full details for a specific CVE id (e.g. ``CVE-2024-3094``)."""
    cve_id = cve_id.strip().upper()
    async with httpx.AsyncClient(timeout=_TIMEOUT, headers=_headers()) as client:
        resp = await client.get(_BASE, params={"cveId": cve_id})
        resp.raise_for_status()
        data = resp.json()
    vulns = data.get("vulnerabilities", [])
    if not vulns:
        return {"id": cve_id, "found": False}
    detail = _summarize(vulns[0])
    cve = vulns[0]["cve"]
    detail["references"] = [r.get("url") for r in cve.get("references", [])][:15]
    detail["found"] = True
    return detail
