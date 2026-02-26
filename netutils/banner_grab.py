"""Banner grabbing and service detection for open ports."""

import asyncio
import re
from typing import Optional

import httpx

from netutils.models import PortResult

# Port to service mapping (common)
PORT_SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios", 143: "imap",
    443: "https", 445: "smb", 993: "imaps", 995: "pop3s", 1433: "mssql",
    1521: "oracle", 3306: "mysql", 3389: "rdp", 5432: "postgresql",
    5900: "vnc", 6379: "redis", 8080: "http-proxy", 8443: "https-alt",
    27017: "mongodb",
}


async def grab_http_banner(ip: str, port: int, timeout: float = 3.0) -> Optional[str]:
    """Fetch HTTP/HTTPS headers and title."""
    scheme = "https" if port in (443, 8443) else "http"
    url = f"{scheme}://{ip}:{port}/"
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True, verify=False) as client:
            r = await client.get(url)
            server = r.headers.get("Server", "")
            title_match = re.search(r"<title[^>]*>([^<]+)</title>", r.text, re.I)
            title = title_match.group(1).strip()[:80] if title_match else ""
            parts = [p for p in [server, title] if p]
            return " | ".join(parts) if parts else r.headers.get("X-Powered-By", "")[:100]
    except Exception:
        return None


async def enrich_port_result(ip: str, pr: PortResult, timeout: float = 3.0) -> PortResult:
    """Add service name and banner to port result."""
    pr.service = PORT_SERVICES.get(pr.port, "unknown")
    if pr.port in (80, 443, 8080, 8443):
        pr.banner = await grab_http_banner(ip, pr.port, timeout)
    return pr


async def enrich_port_scan(ip: str, open_ports: list[PortResult]) -> list[PortResult]:
    """Enrich all open ports with banners (HTTP/HTTPS only for speed)."""
    tasks = [enrich_port_result(ip, p) for p in open_ports]
    return await asyncio.gather(*tasks)
