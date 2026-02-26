"""
Example: Integrate NetUtils with your web app middleware.

This shows how to log IP intelligence when requests hit protected routes.
Use with Flask, FastAPI, or similar.
"""

# FastAPI example
"""
from fastapi import FastAPI, Request
from netutils.core import NetUtils
import asyncio

app = FastAPI()
nu = NetUtils()

@app.middleware("http")
async def log_suspicious_access(request: Request, call_next):
    ip = request.client.host
    path = request.url.path

    # Only enrich sensitive routes
    if path.startswith("/api/") or path.startswith("/admin/"):
        try:
            report = await nu.lookup_ip_async(ip)
            if report.is_suspicious:
                # Log for security team
                print(f"ALERT: Suspicious IP {ip} accessed {path} | "
                      f"Threat:{report.threat_score} Country:{report.geolocation.country}")
        except Exception:
            pass  # Don't block request on lookup failure

    return await call_next(request)
"""

# Flask example
"""
from flask import Flask, request
from netutils.core import NetUtils

app = Flask(__name__)
nu = NetUtils()

@app.before_request
def check_suspicious():
    if request.path.startswith("/api/") or request.path.startswith("/admin/"):
        ip = request.remote_addr
        try:
            report = nu.lookup_ip(ip)
            if report.is_suspicious:
                app.logger.warning(
                    f"Suspicious IP {ip} | Threat:{report.threat_score} | "
                    f"Path:{request.path}"
                )
        except Exception:
            pass
"""

# Generic: enrich and store with your visitor log
def enrich_visitor_record(ip: str, route: str, user_agent: str | None = None) -> dict:
    """Call this when logging a visitor. Returns dict to store in your DB."""
    from netutils.core import NetUtils

    nu = NetUtils()
    report = nu.lookup_ip(ip)

    return {
        "ip": ip,
        "route": route,
        "user_agent": user_agent,
        "country": report.geolocation.country,
        "isp": report.geolocation.isp,
        "threat_score": report.threat_score,
        "is_suspicious": report.is_suspicious,
        "is_proxy": report.threat.is_proxy,
    }
