"""Comprehensive nmap-based port scanning with service version detection."""

import asyncio
import ipaddress
import shutil
from typing import Optional

from netutils.models import PortResult, PortScanData

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
    1433, 1521, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 27017,
]

FAST_PORTS = [21, 22, 23, 80, 443, 445, 3389, 8080]


def normalize_subnet(subnet: str) -> str:
    """Convert single IP to /24 subnet (e.g. 10.0.0.189 -> 10.0.0.0/24)."""
    subnet = subnet.strip()
    if "/" in subnet or "-" in subnet:
        return subnet
    try:
        addr = ipaddress.ip_address(subnet)
        if addr.version == 4:
            # Get /24 network
            network = ipaddress.ip_network(f"{addr}/24", strict=False)
            return str(network)
        return subnet
    except ValueError:
        return subnet


def _nmap_available() -> bool:
    """Check if nmap is installed and executable."""
    return shutil.which("nmap") is not None


def _parse_nmap_xml(xml_output: str, ip: str) -> list[PortResult]:
    """Parse nmap XML output into PortResult list."""
    import xml.etree.ElementTree as ET

    results: list[PortResult] = []
    try:
        root = ET.fromstring(xml_output)
    except ET.ParseError:
        return results

    # Find host matching our IP
    for host in root.findall(".//host"):
        addr_elem = host.find(".//address[@addr]")
        if addr_elem is None or addr_elem.get("addr") != ip:
            continue

        for port_elem in host.findall(".//port"):
            port_id = port_elem.get("portid")
            protocol = port_elem.get("protocol", "tcp")
            if not port_id or protocol != "tcp":
                continue
            try:
                port_num = int(port_id)
            except ValueError:
                continue

            state_elem = port_elem.find("state")
            state = state_elem.get("state", "unknown") if state_elem is not None else "unknown"

            service = None
            version = None
            svc_elem = port_elem.find("service")
            if svc_elem is not None:
                service = svc_elem.get("name") or svc_elem.get("product")
                if svc_elem.get("version"):
                    version = svc_elem.get("version", "")
                    if svc_elem.get("product") and service != svc_elem.get("product"):
                        version = f"{svc_elem.get('product')} {version}".strip()
                elif svc_elem.get("product"):
                    service = svc_elem.get("product")

            if state in ("open", "open|filtered"):
                results.append(
                    PortResult(
                        port=port_num,
                        state="open",
                        service=service,
                        version=version,
                    )
                )
        break

    return results


async def nmap_scan_ip(
    ip: str,
    ports: Optional[list[int]] = None,
    timeout_sec: int = 120,
    version_detect: bool = True,
    default_scripts: bool = False,
) -> tuple[PortScanData, dict] | None:
    """
    Run comprehensive nmap scan with service version detection.
    Returns None if nmap is not available.
    """
    if not _nmap_available():
        return None

    ports = ports or COMMON_PORTS
    port_str = ",".join(str(p) for p in ports)

    # -sV: version detection, -sT: TCP connect (no raw packets, works without root)
    # --version-intensity 5: more thorough version probe
    args = [
        "nmap",
        "-sT",
        "-Pn",
        "-n",
        f"--host-timeout={timeout_sec}s",
        "-oX",
        "-",
        ip,
        "-p",
        port_str,
    ]
    if version_detect:
        args.insert(1, "-sV")
        args.insert(2, "--version-intensity")
        args.insert(3, "5")
    if default_scripts:
        args.insert(1, "-sC")

    try:
        proc = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(
            proc.communicate(),
            timeout=float(timeout_sec + 10),
        )
        if proc.returncode != 0 and not stdout:
            return None

        results = _parse_nmap_xml(stdout.decode("utf-8", errors="replace"), ip)
        scanned = ports
        closed = len(ports) - len(results)

        return (
            PortScanData(
                open_ports=results,
                closed_count=closed,
                scanned_ports=scanned,
                scan_method="nmap",
            ),
            {"open": [p.port for p in results], "nmap_version_detect": version_detect},
        )
    except (asyncio.TimeoutError, FileNotFoundError, OSError):
        return None


async def nmap_scan_network(
    subnet: str,
    timeout_sec: int = 180,
    deep_scan: bool = False,
) -> list[dict] | None:
    """
    Scan local network for devices with MAC addresses (ARP scan).
    Requires root/sudo on most systems for -sn -PR (ARP ping).
    subnet: e.g. "192.168.1.0/24", "10.0.0.189" (auto-expanded to /24), or "192.168.1.0-254"
    deep_scan: if True, also run port scan on discovered hosts (limit 5 hosts).
    Returns list of {ip, mac, hostname, vendor, open_ports?, os?} or None if nmap unavailable.
    """
    if not _nmap_available():
        return None

    subnet = normalize_subnet(subnet)

    # Validate subnet
    try:
        if "/" in subnet:
            ipaddress.ip_network(subnet, strict=False)
        elif "-" in subnet:
            ipaddress.ip_address(subnet.split("-")[0])
        else:
            ipaddress.ip_address(subnet)
    except ValueError:
        return None

    # -sn: no port scan, -PR: ARP ping (gets MAC on local network)
    # -n: no DNS (faster), we'll get hostname from nmap if available
    args = [
        "nmap",
        "-sn",
        "-PR",
        "-n",
        f"--host-timeout={timeout_sec}s",
        "-oX",
        "-",
        subnet,
    ]

    try:
        proc = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(
            proc.communicate(),
            timeout=float(timeout_sec + 30),
        )
        if proc.returncode != 0 and not stdout:
            return None

        hosts = _parse_nmap_hosts_xml(stdout.decode("utf-8", errors="replace"))

        if deep_scan and hosts:
            # Port scan on first 5 hosts (fast ports only to stay within timeout)
            for i, host in enumerate(hosts[:5]):
                if host.get("ip"):
                    port_data, _ = await nmap_scan_ip(
                        host["ip"],
                        ports=FAST_PORTS,
                        timeout_sec=60,
                        version_detect=False,
                    )
                    if port_data and port_data.open_ports:
                        host["open_ports"] = [
                            {"port": p.port, "service": p.service, "version": p.version}
                            for p in port_data.open_ports
                        ]
                    else:
                        host["open_ports"] = []

        return hosts
    except (asyncio.TimeoutError, FileNotFoundError, OSError):
        return None


async def nmap_ping_sweep(subnet: str, timeout_sec: int = 120) -> list[str] | None:
    """Ping sweep only - no ARP, works without root. Returns list of up IPs."""
    if not _nmap_available():
        return None
    subnet = normalize_subnet(subnet)
    try:
        args = ["nmap", "-sn", "-n", "-PE", "-PP", "-PM", f"--host-timeout={timeout_sec}s", "-oX", "-", subnet]
        proc = await asyncio.create_subprocess_exec(*args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=float(timeout_sec + 20))
        if proc.returncode != 0 and not stdout:
            return None
        hosts = _parse_nmap_hosts_xml(stdout.decode("utf-8", errors="replace"))
        return [h["ip"] for h in hosts if h.get("ip")]
    except Exception:
        return None


def _parse_nmap_hosts_xml(xml_output: str) -> list[dict]:
    """Parse nmap host discovery XML into list of host dicts."""
    import xml.etree.ElementTree as ET

    hosts: list[dict] = []
    try:
        root = ET.fromstring(xml_output)
    except ET.ParseError:
        return hosts

    for host in root.findall(".//host"):
        if host.find("status") is not None and host.find("status").get("state") != "up":
            continue

        ip = None
        mac = None
        vendor = None
        hostname = None

        for addr in host.findall("address"):
            addr_type = addr.get("addrtype")
            if addr_type == "ipv4" or addr_type == "ipv6":
                ip = addr.get("addr")
            elif addr_type == "mac":
                mac = addr.get("addr")
                vendor = addr.get("vendor")

        for hn in host.findall("hostnames/hostname"):
            if hn.get("type") == "user" or hostname is None:
                hostname = hn.get("name")

        if ip:
            hosts.append({
                "ip": ip,
                "mac": mac,
                "vendor": vendor,
                "hostname": hostname,
            })

    return hosts
