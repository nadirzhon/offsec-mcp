"""Web-layer tools: HTTP fingerprinting, security-header audit, JS intelligence.

``http_probe`` and ``security_headers`` contact the target and require scope.
``analyze_js`` works on pasted content without scope; fetching a URL requires it.
"""

from __future__ import annotations

import re

import httpx

from ..scope import require_scope

_UA = "offsec-mcp/0.1 (+https://github.com/nadirzhon/offsec-mcp)"
_TIMEOUT = httpx.Timeout(20.0, connect=10.0)

# --- tech fingerprints (header/body signals) --------------------------------
_TECH = [
    ("WordPress", re.compile(r"wp-content|wp-includes", re.IGNORECASE)),
    ("Next.js", re.compile(r"__next|/_next/static", re.IGNORECASE)),
    ("React", re.compile(r"react(?:\.production)?\.min\.js|data-reactroot", re.IGNORECASE)),
    ("Vue.js", re.compile(r"vue(?:\.runtime)?\.min\.js|data-v-", re.IGNORECASE)),
    ("Laravel", re.compile(r"laravel_session|XSRF-TOKEN", re.IGNORECASE)),
    ("Django", re.compile(r"csrftoken|__admin__", re.IGNORECASE)),
]

# --- security headers we grade ----------------------------------------------
_SEC_HEADERS = {
    "content-security-policy": "Content-Security-Policy",
    "strict-transport-security": "Strict-Transport-Security",
    "x-frame-options": "X-Frame-Options",
    "x-content-type-options": "X-Content-Type-Options",
    "referrer-policy": "Referrer-Policy",
    "permissions-policy": "Permissions-Policy",
}

# --- JS secret patterns (subset of jsintel coverage) ------------------------
_SECRET_PATTERNS = {
    "aws_access_key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "google_api_key": re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
    "stripe_key": re.compile(r"sk_live_[0-9A-Za-z]{24,}"),
    "github_token": re.compile(r"gh[pousr]_[0-9A-Za-z]{36,}"),
    "slack_token": re.compile(r"xox[baprs]-[0-9A-Za-z\-]{10,}"),
    "jwt": re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    "private_key": re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"),
    "bearer": re.compile(r"[Bb]earer\s+[A-Za-z0-9\-._~+/]{20,}"),
}
_ENDPOINT_RE = re.compile(r"""["'`](/(?:api|v\d|graphql|admin|internal|auth)[^"'`\s?#]{0,120})""")
_PARAM_RE = re.compile(r"[?&]([a-zA-Z_][a-zA-Z0-9_]{1,30})=")


async def http_probe(url: str) -> dict:
    """Fetch *url* and report status, key headers, and detected technologies."""
    if "://" not in url:
        url = "https://" + url
    require_scope(url)
    async with httpx.AsyncClient(
        timeout=_TIMEOUT, headers={"User-Agent": _UA}, follow_redirects=True
    ) as client:
        resp = await client.get(url)
    body = resp.text[:200_000]
    tech = [name for name, rx in _TECH if rx.search(body) or rx.search(str(resp.headers))]
    if resp.headers.get("server"):
        tech.append(f"Server: {resp.headers['server']}")
    if resp.headers.get("x-powered-by"):
        tech.append(f"X-Powered-By: {resp.headers['x-powered-by']}")
    return {
        "url": str(resp.url),
        "status": resp.status_code,
        "final_redirect": str(resp.url) != url,
        "title": _title(body),
        "technologies": tech,
        "content_type": resp.headers.get("content-type"),
        "server": resp.headers.get("server"),
    }


async def security_headers(url: str) -> dict:
    """Audit a site's HTTP security headers and assign a simple grade."""
    if "://" not in url:
        url = "https://" + url
    require_scope(url)
    async with httpx.AsyncClient(
        timeout=_TIMEOUT, headers={"User-Agent": _UA}, follow_redirects=True
    ) as client:
        resp = await client.get(url)
    present, missing = {}, []
    for key, label in _SEC_HEADERS.items():
        if key in resp.headers:
            present[label] = resp.headers[key]
        else:
            missing.append(label)
    score = round(len(present) / len(_SEC_HEADERS) * 100)
    grade = "A" if score >= 90 else "B" if score >= 70 else "C" if score >= 50 else "D" if score >= 30 else "F"
    return {
        "url": str(resp.url),
        "grade": grade,
        "score": score,
        "present": present,
        "missing": missing,
    }


async def analyze_js(source: str) -> dict:
    """Extract secrets, endpoints, and parameters from JS.

    *source* may be raw JavaScript, or an ``http(s)://`` URL to fetch (URL fetch
    requires the host to be in scope).
    """
    if source.strip().startswith(("http://", "https://")):
        require_scope(source)
        async with httpx.AsyncClient(
            timeout=_TIMEOUT, headers={"User-Agent": _UA}, follow_redirects=True
        ) as client:
            resp = await client.get(source.strip())
            content = resp.text
        origin = source.strip()
    else:
        content, origin = source, "<inline>"

    secrets = []
    for kind, rx in _SECRET_PATTERNS.items():
        for m in dict.fromkeys(rx.findall(content)):
            secrets.append({"type": kind, "match": _redact(m)})
    endpoints = sorted(dict.fromkeys(_ENDPOINT_RE.findall(content)))
    params = sorted(dict.fromkeys(_PARAM_RE.findall(content)))
    return {
        "source": origin,
        "secrets": secrets,
        "endpoints": endpoints[:200],
        "parameters": params[:200],
        "summary": f"{len(secrets)} secrets, {len(endpoints)} endpoints, {len(params)} params",
    }


def _title(html: str) -> str | None:
    m = re.search(r"<title[^>]*>(.*?)</title>", html, re.IGNORECASE | re.DOTALL)
    return m.group(1).strip()[:200] if m else None


def _redact(value: str) -> str:
    """Show only enough of a secret to identify it — never the full credential."""
    if len(value) <= 12:
        return value[:4] + "…"
    return value[:8] + "…" + value[-4:]
