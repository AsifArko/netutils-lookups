"""GreyNoise threat intelligence - requires API key."""

from typing import Optional

import httpx

from netutils.models import GreyNoiseData


async def greynoise_lookup(ip: str, api_key: Optional[str] = None) -> tuple[Optional[GreyNoiseData], dict]:
    """
    GreyNoise Community API (free) or Enterprise.
    https://docs.greynoise.io/
    """
    if not api_key:
        return None, {}

    try:
        url = f"https://api.greynoise.io/v3/community/{ip}"
        headers = {"Key": api_key, "Accept": "application/json"}
        async with httpx.AsyncClient(timeout=15.0) as client:
            r = await client.get(url, headers=headers)
            r.raise_for_status()
            data = r.json()

        gn = GreyNoiseData(
            seen=data.get("seen", False),
            classification=data.get("classification"),
            first_seen=data.get("first_seen"),
            last_seen=data.get("last_seen"),
            tags=data.get("tags", []) or [],
            riot=data.get("riot", False),
            noise=data.get("noise", False),
        )
        return gn, {"greynoise": data}
    except Exception:
        return None, {}
