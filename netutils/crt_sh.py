"""Certificate Transparency lookup via crt.sh - find certs for IP/domain."""

import httpx


async def crt_sh_lookup(domain_or_ip: str) -> tuple[list[dict], dict]:
    """
    Query crt.sh for certificates. Works with domain or IP.
    Returns list of {name_value, issuer_name, not_before, not_after}.
    """
    try:
        url = "https://crt.sh/"
        params = {"q": domain_or_ip, "output": "json"}
        async with httpx.AsyncClient(timeout=15.0) as client:
            r = await client.get(url, params=params)
            r.raise_for_status()
            data = r.json() if r.text else []

        if not isinstance(data, list):
            data = []

        # Dedupe by name_value, limit to 50
        seen = set()
        entries = []
        for item in data[:100]:
            if not isinstance(item, dict):
                continue
            name = item.get("name_value") or item.get("common_name") or ""
            if name and name not in seen:
                seen.add(name)
                entries.append({
                    "domain": name,
                    "issuer": item.get("issuer_name"),
                    "not_before": item.get("not_before"),
                    "not_after": item.get("not_after"),
                })
            if len(entries) >= 50:
                break

        return entries, {"crt_sh": entries}
    except Exception:
        return [], {}
