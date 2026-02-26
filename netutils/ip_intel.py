"""IP intelligence - geolocation, ASN, threat feeds."""

import re
from typing import Optional

import httpx

from netutils.models import AbuseContact, CompanyInfo, Geolocation, ThreatIntel


def _normalize_ip(ip: str) -> str:
    """Validate and normalize IP address."""
    ip = ip.strip()
    # Basic validation
    ipv4 = re.match(r"^(\d{1,3}\.){3}\d{1,3}$", ip)
    if ipv4:
        return ip
    # IPv6 - allow compressed form
    if ":" in ip:
        return ip
    raise ValueError(f"Invalid IP address: {ip}")


async def lookup_ip_api(ip: str) -> tuple[Geolocation, dict]:
    """
    IP-API.com - No key required, 45 req/min.
    https://ip-api.com/docs/api:json
    """
    url = f"http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,region,regionName,city,lat,lon,timezone,isp,org,as,asname,reverse,proxy,hosting,query"
    async with httpx.AsyncClient(timeout=15.0) as client:
        r = await client.get(url)
        r.raise_for_status()
        data = r.json()

    if data.get("status") == "fail":
        raise ValueError(data.get("message", "Lookup failed"))

    geo = Geolocation(
        country=data.get("country"),
        country_code=data.get("countryCode"),
        region=data.get("regionName"),
        city=data.get("city"),
        latitude=data.get("lat"),
        longitude=data.get("lon"),
        timezone=data.get("timezone"),
        isp=data.get("isp"),
        org=data.get("org"),
        asn=data.get("as"),
        reverse_dns=data.get("reverse"),
    )

    threat = ThreatIntel(
        is_proxy=data.get("proxy"),
        is_hosting=data.get("hosting"),
    )

    return geo, {"ip_api": data, "threat_hints": threat.model_dump(exclude_none=True)}


async def lookup_ipinfo(ip: str, token: Optional[str] = None) -> tuple[Geolocation, dict]:
    """
    IPInfo.io - Requires token for API, free tier available.
    """
    if not token:
        return Geolocation(), {}

    url = f"https://ipinfo.io/{ip}?token={token}"
    async with httpx.AsyncClient(timeout=15.0) as client:
        r = await client.get(url)
        r.raise_for_status()
        data = r.json()

    loc = data.get("loc", "")
    lat, lon = None, None
    if loc and "," in loc:
        parts = loc.split(",")
        try:
            lat, lon = float(parts[0]), float(parts[1])
        except (ValueError, IndexError):
            pass

    geo = Geolocation(
        country=data.get("country"),
        city=data.get("city"),
        region=data.get("region"),
        latitude=lat,
        longitude=lon,
        timezone=data.get("timezone"),
        org=data.get("org"),
        asn=data.get("asn"),
        reverse_dns=data.get("hostname"),
    )

    company = None
    abuse = None
    if isinstance(data.get("company"), dict):
        c = data["company"]
        company = CompanyInfo(
            name=c.get("name"),
            domain=c.get("domain"),
            type=c.get("type"),
        )
    if isinstance(data.get("abuse"), dict):
        a = data["abuse"]
        addr = a.get("address")
        if isinstance(addr, dict):
            addr = ", ".join(str(v) for v in addr.values() if v)
        abuse = AbuseContact(
            name=a.get("name"),
            email=a.get("email"),
            phone=a.get("phone"),
            address=addr if isinstance(addr, str) else None,
        )

    return geo, {"ipinfo": data, "ipinfo_company": company, "ipinfo_abuse": abuse}


async def lookup_abuseipdb(ip: str, api_key: Optional[str] = None) -> tuple[ThreatIntel, dict]:
    """
    AbuseIPDB - Threat intelligence. Requires API key, free tier: 1000/day.
    https://www.abuseipdb.com/api
    """
    if not api_key:
        return ThreatIntel(), {}

    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {"Key": api_key, "Accept": "application/json"}
    params = {"ipAddress": ip, "maxAgeInDays": 90}

    async with httpx.AsyncClient(timeout=15.0) as client:
        r = await client.get(url, headers=headers, params=params)
        r.raise_for_status()
        data = r.json().get("data", {})

    threat = ThreatIntel(
        abuse_score=data.get("abuseConfidenceScore", 0),
        abuse_reports=data.get("totalReports"),
        is_proxy="proxy" in (data.get("usageType") or "").lower(),
        last_reported=data.get("lastReportedAt"),
    )

    return threat, {"abuseipdb": data}


def merge_geolocation(*geos: Geolocation) -> Geolocation:
    """Merge multiple geolocation results, preferring non-null values."""
    merged = Geolocation()
    for g in geos:
        for k, v in g.model_dump().items():
            if v is not None and getattr(merged, k) is None:
                setattr(merged, k, v)
    return merged


def merge_threat(*threats: ThreatIntel) -> ThreatIntel:
    """Merge threat intel, preferring higher abuse scores."""
    merged = ThreatIntel()
    for t in threats:
        for k, v in t.model_dump().items():
            if v is not None:
                current = getattr(merged, k)
                if current is None:
                    setattr(merged, k, v)
                elif k == "abuse_score" and isinstance(v, (int, float)):
                    setattr(merged, k, max(current, v))
                elif k == "abuse_reports" and isinstance(v, (int, float)):
                    setattr(merged, k, max(current or 0, v))
    return merged
