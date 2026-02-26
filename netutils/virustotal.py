"""VirusTotal IP/domain report - requires API key."""

from typing import Optional

import httpx

from netutils.models import VirusTotalData


async def virustotal_domain_report(
    domain: str, api_key: Optional[str] = None
) -> tuple[Optional[VirusTotalData], dict]:
    """
    VirusTotal domain report. Free tier: 4 req/min.
    https://developers.virustotal.com/reference/domains
    """
    if not api_key:
        return None, {}

    try:
        url = f"https://www.virustotal.com/api/v3/domains/{domain}"
        headers = {"x-apikey": api_key}
        async with httpx.AsyncClient(timeout=30.0) as client:
            r = await client.get(url, headers=headers)
            if r.status_code == 404:
                return None, {}
            r.raise_for_status()
            data = r.json().get("data", {})

        attrs = data.get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        cats = attrs.get("last_analysis_results", {}) or {}
        categories = {k: v.get("category", "") for k, v in list(cats.items())[:10]}

        vt = VirusTotalData(
            malicious=stats.get("malicious", 0),
            suspicious=stats.get("suspicious", 0),
            harmless=stats.get("harmless", 0),
            undetected=stats.get("undetected", 0),
            categories=categories,
            last_analysis_date=attrs.get("last_analysis_date"),
        )
        return vt, {"virustotal": data}
    except Exception:
        return None, {}


async def virustotal_ip_report(ip: str, api_key: Optional[str] = None) -> tuple[Optional[VirusTotalData], dict]:
    """
    VirusTotal IP report. Free tier: 4 req/min.
    https://developers.virustotal.com/
    """
    if not api_key:
        return None, {}

    try:
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
        headers = {"x-apikey": api_key}
        async with httpx.AsyncClient(timeout=30.0) as client:
            r = await client.get(url, headers=headers)
            r.raise_for_status()
            data = r.json().get("data", {})

        attrs = data.get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        cats = attrs.get("last_analysis_results", {}) or {}
        categories = {k: v.get("category", "") for k, v in list(cats.items())[:10]}

        vt = VirusTotalData(
            malicious=stats.get("malicious", 0),
            suspicious=stats.get("suspicious", 0),
            harmless=stats.get("harmless", 0),
            undetected=stats.get("undetected", 0),
            categories=categories,
            last_analysis_date=attrs.get("last_analysis_date"),
        )
        return vt, {"virustotal": data}
    except Exception:
        return None, {}
