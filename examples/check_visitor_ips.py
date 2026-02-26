"""
Example: Check stored visitor IPs from your app.

Use this to batch-analyze IPs you've collected from your application's
access logs. Run against a list of IPs (e.g. from your database export).
"""

import asyncio
import sys
from pathlib import Path

# Add parent to path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from netutils.core import NetUtils


async def check_ips(ip_list: list[str]) -> None:
    """Check multiple IPs and flag suspicious ones."""
    nu = NetUtils()

    for ip in ip_list:
        ip = ip.strip()
        if not ip or ip.startswith("#"):
            continue
        try:
            report = await nu.lookup_ip_async(ip)
            status = "⚠️ SUSPICIOUS" if report.is_suspicious else "✓"
            print(f"{status} {ip} | {report.geolocation.country or '?'} | "
                  f"ISP: {report.geolocation.isp or '?'} | "
                  f"Threat: {report.threat_score}")
        except Exception as e:
            print(f"❌ {ip} | Error: {e}")


if __name__ == "__main__":
    # Example: read IPs from stdin or file
    if len(sys.argv) > 1:
        with open(sys.argv[1]) as f:
            ips = f.readlines()
    else:
        ips = ["8.8.8.8", "1.1.1.1"]  # demo

    asyncio.run(check_ips(ips))
