"""FastAPI web application."""

import os
import signal
import subprocess
import time
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from jinja2 import Environment, FileSystemLoader

from netutils.core import NetUtils

app = FastAPI(title="NetUtils", description="Network Intelligence & OSINT Platform")
nu = NetUtils()

TEMPLATES = Path(__file__).parent / "templates"
STATIC = Path(__file__).parent / "static"
env = Environment(loader=FileSystemLoader(str(TEMPLATES)))

if STATIC.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC)), name="static")


def render(template: str, **ctx) -> str:
    t = env.get_template(template)
    return t.render(**ctx)


@app.get("/", response_class=HTMLResponse)
async def index():
    return render("index.html")


@app.get("/api/lookup/ip/{ip}")
async def api_lookup_ip(
    ip: str,
    full: bool = Query(True, description="Include port scan and all checks"),
):
    try:
        report = await nu.lookup_ip_async(
            ip,
            include_port_scan=full,
        )
        return report.model_dump(exclude={"raw_responses"})
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.get("/api/lookup/mac/{mac}")
async def api_lookup_mac(mac: str):
    try:
        report = await nu.lookup_mac_async(mac)
        return report.model_dump()
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.get("/api/lookup/domain/{domain}")
async def api_lookup_domain(domain: str):
    try:
        report = await nu.lookup_domain_async(domain)
        return report.model_dump()
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.get("/api/tools/ping/{host}")
async def api_ping(host: str):
    from netutils.network_tools import ping

    return await ping(host)


@app.get("/api/tools/nslookup/{host}")
async def api_nslookup(host: str, record_type: str = "A"):
    from netutils.network_tools import nslookup

    return await nslookup(host, record_type)


@app.get("/api/tools/scan-network")
async def api_scan_network(
    subnet: str = Query(..., description="Subnet or single IP, e.g. 192.168.1.0/24 or 10.0.0.189"),
    deep: bool = Query(False, description="Run port scan on discovered hosts"),
):
    """Scan local network for devices. Single IP auto-expands to /24. deep=True adds port scan."""
    from netutils.nmap_scan import normalize_subnet, nmap_scan_network

    hosts = await nmap_scan_network(subnet, deep_scan=deep)
    if hosts is None:
        raise HTTPException(
            status_code=503,
            detail="Nmap not available or scan failed. Install nmap; ARP scan may require root/sudo.",
        )
    normalized = normalize_subnet(subnet)
    return {"subnet": subnet, "normalized_subnet": normalized, "hosts": hosts, "deep_scan": deep}


def _kill_port(port: int) -> bool:
    """Kill any process listening on the given port. Sends SIGTERM for graceful shutdown."""
    try:
        result = subprocess.run(
            ["lsof", "-ti", f":{port}"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if result.returncode == 0 and result.stdout.strip():
            pids = result.stdout.strip().split()
            for pid in pids:
                try:
                    os.kill(int(pid), signal.SIGTERM)
                except (ProcessLookupError, ValueError):
                    pass
            time.sleep(1)
            return True
    except Exception:
        pass
    return False


def run_server(host: str = "0.0.0.0", port: Optional[int] = 8085):
    import uvicorn

    port = port or int(os.environ.get("PORT", "8085"))

    if _kill_port(port):
        print(f"Freed port {port} (killed previous process)")

    uvicorn.run(
        "netutils.web.app:app",
        host=host,
        port=port,
        reload=True,
    )
