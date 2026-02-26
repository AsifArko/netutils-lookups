"""Port scan with comprehensive nmap (when available) or Python fallback."""

import asyncio
from typing import Optional

from netutils.banner_grab import enrich_port_scan
from netutils.models import PortResult, PortScanData
from netutils.nmap_scan import nmap_scan_ip

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
    1433, 1521, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 27017,
]


async def _python_port_scan(
    ip: str,
    ports: list[int],
    timeout: float,
    grab_banners: bool,
) -> tuple[PortScanData, dict]:
    """Fallback Python-based port scan (no nmap required)."""
    results: list[PortResult] = []
    closed = 0

    async def _check_port(port: int) -> Optional[PortResult]:
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port),
                timeout=timeout,
            )
            writer.close()
            await writer.wait_closed()
            return PortResult(port=port, state="open")
        except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
            return None

    tasks = [_check_port(p) for p in ports]
    done = await asyncio.gather(*tasks, return_exceptions=True)

    for r in done:
        if isinstance(r, PortResult):
            results.append(r)
        else:
            closed += 1

    if grab_banners and results:
        results = list(await enrich_port_scan(ip, results))

    return (
        PortScanData(
            open_ports=results,
            closed_count=closed,
            scanned_ports=ports,
            scan_method="python",
        ),
        {"open": [p.port for p in results]},
    )


async def port_scan_ip(
    ip: str,
    ports: Optional[list[int]] = None,
    timeout: float = 2.0,
    grab_banners: bool = True,
    use_nmap: bool = True,
) -> tuple[PortScanData, dict]:
    """
    Async port scan. Uses comprehensive nmap (-sV version detection) when
    nmap is installed; otherwise falls back to Python TCP connect + banner grab.
    """
    ports = ports or COMMON_PORTS

    if use_nmap:
        nmap_result = await nmap_scan_ip(
            ip,
            ports=ports,
            timeout_sec=90,
            version_detect=True,
            default_scripts=False,
        )
        if nmap_result is not None:
            port_data, raw = nmap_result
            if grab_banners and port_data.open_ports:
                # Enrich with HTTP banners for web ports
                enriched = list(await enrich_port_scan(ip, port_data.open_ports))
                port_data = PortScanData(
                    open_ports=enriched,
                    closed_count=port_data.closed_count,
                    scanned_ports=port_data.scanned_ports,
                    scan_method="nmap",
                )
            return port_data, raw

    return await _python_port_scan(ip, ports, timeout, grab_banners)
