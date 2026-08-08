"""Active network reconnaissance: TCP connect port scanning.

This contacts the target directly and therefore always requires an authorization
scope (see :mod:`offsec_mcp.scope`).
"""

from __future__ import annotations

import asyncio

from ..scope import _normalize, require_scope

# Well-known ports worth checking by default.
COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
    1723, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 27017,
]

_SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 135: "msrpc", 139: "netbios", 143: "imap", 443: "https",
    445: "smb", 993: "imaps", 995: "pop3s", 1723: "pptp", 3306: "mysql",
    3389: "rdp", 5432: "postgres", 5900: "vnc", 6379: "redis", 8080: "http-alt",
    8443: "https-alt", 9200: "elasticsearch", 27017: "mongodb",
}


async def port_scan(
    host: str,
    ports: list[int] | None = None,
    timeout: float = 2.0,
    concurrency: int = 200,
) -> dict:
    """TCP-connect scan *host* for open ports. Requires the host to be in scope."""
    host = _normalize(host)
    require_scope(host)

    targets = ports or COMMON_PORTS
    if len(targets) > 2000:
        raise ValueError("Refusing to scan more than 2000 ports in a single call.")

    sem = asyncio.Semaphore(concurrency)
    open_ports: list[dict] = []

    async def probe(port: int) -> None:
        async with sem:
            try:
                fut = asyncio.open_connection(host, port)
                _reader, writer = await asyncio.wait_for(fut, timeout=timeout)
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:  # noqa: BLE001, S110 - best-effort socket close
                    pass
                open_ports.append({"port": port, "service": _SERVICES.get(port, "unknown")})
            except (asyncio.TimeoutError, OSError):
                pass

    await asyncio.gather(*(probe(p) for p in targets))
    open_ports.sort(key=lambda x: x["port"])
    return {
        "host": host,
        "scanned": len(targets),
        "open_count": len(open_ports),
        "open_ports": open_ports,
    }
