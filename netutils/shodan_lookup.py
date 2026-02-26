"""Shodan host lookup - requires API key."""

from typing import Optional

import httpx

from netutils.models import ShodanData


async def shodan_host_lookup(ip: str, api_key: Optional[str] = None) -> tuple[Optional[ShodanData], dict]:
    """
    Shodan host lookup. Requires paid API.
    https://developer.shodan.io/
    """
    if not api_key:
        return None, {}

    try:
        url = f"https://api.shodan.io/shodan/host/{ip}"
        params = {"key": api_key}
        async with httpx.AsyncClient(timeout=30.0) as client:
            r = await client.get(url, params=params)
            r.raise_for_status()
            data = r.json()

        sd = ShodanData(
            ports=data.get("ports", []),
            hostnames=data.get("hostnames", []),
            vulns=data.get("vulns", []) or [],
            tags=data.get("tags", []) or [],
            os=data.get("os"),
            org=data.get("org"),
            asn=data.get("asn"),
            data=data.get("data", [])[:20],
        )
        return sd, {"shodan": data}
    except Exception:
        return None, {}
