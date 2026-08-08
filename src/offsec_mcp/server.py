"""offsec-mcp — an MCP server exposing offensive-security tooling to AI agents.

Passive OSINT tools run freely; active tools that contact a target enforce an
authorization scope. See the README for configuration and responsible-use terms.
"""

from __future__ import annotations

from fastmcp import FastMCP

from . import scope as _scope
from .tools import network, recon, vulns, web

mcp = FastMCP(
    "offsec-mcp",
    instructions=(
        "Offensive-security toolkit. PASSIVE tools (recon_subdomains, dns_lookup, "
        "whois, cve_search, cve_lookup, analyze_js on pasted content) need no setup. "
        "ACTIVE tools (port_scan, http_probe, security_headers) contact the target "
        "and require an authorization scope via OFFSEC_SCOPE / OFFSEC_SCOPE_FILE. "
        "Only test systems the operator is explicitly authorized to assess."
    ),
)


# --- passive reconnaissance -------------------------------------------------
@mcp.tool()
async def recon_subdomains(domain: str) -> dict:
    """Passively enumerate sub-domains of a domain from Certificate Transparency logs."""
    return await recon.subdomains(domain)


@mcp.tool()
async def dns_lookup(domain: str) -> dict:
    """Resolve A/AAAA/MX/NS/TXT/CNAME records for a domain (via DNS-over-HTTPS)."""
    return await recon.dns_lookup(domain)


@mcp.tool()
async def whois(domain: str) -> dict:
    """Look up domain registration data (registrar, dates, nameservers) via RDAP."""
    return await recon.whois_rdap(domain)


# --- vulnerability intelligence ---------------------------------------------
@mcp.tool()
async def cve_search(keyword: str, min_cvss: float = 0.0, limit: int = 20) -> dict:
    """Search the NVD for recent CVEs by keyword, filtered by minimum CVSS score."""
    return await vulns.cve_search(keyword, min_cvss, limit)


@mcp.tool()
async def cve_lookup(cve_id: str) -> dict:
    """Fetch full details and references for a specific CVE id (e.g. CVE-2024-3094)."""
    return await vulns.cve_lookup(cve_id)


# --- web intelligence -------------------------------------------------------
@mcp.tool()
async def analyze_js(source: str) -> dict:
    """Extract secrets, endpoints, and parameters from JavaScript (pasted content or a URL)."""
    return await web.analyze_js(source)


@mcp.tool()
async def http_probe(url: str) -> dict:
    """Fetch a URL and report status, key headers, and detected technologies. [active — needs scope]"""
    return await web.http_probe(url)


@mcp.tool()
async def security_headers(url: str) -> dict:
    """Audit a site's HTTP security headers and grade them A–F. [active — needs scope]"""
    return await web.security_headers(url)


# --- active network reconnaissance ------------------------------------------
@mcp.tool()
async def port_scan(host: str, ports: list[int] | None = None) -> dict:
    """TCP-connect scan a host for open ports (defaults to common ports). [active — needs scope]"""
    return await network.port_scan(host, ports)


# --- scope introspection ----------------------------------------------------
@mcp.tool()
def scope_status() -> dict:
    """Report whether an authorization scope is configured for active tools."""
    return {
        "configured": _scope.is_configured(),
        "allow_any": __import__("os").environ.get("OFFSEC_ALLOW_ANY") == "1",
        "note": "Active tools require targets to be in OFFSEC_SCOPE unless OFFSEC_ALLOW_ANY=1.",
    }


def main() -> None:
    """Console-script entry point: run the server over stdio."""
    mcp.run()


if __name__ == "__main__":
    main()
