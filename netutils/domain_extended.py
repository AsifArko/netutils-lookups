"""Extended domain intelligence - HTTP, security headers, real subdomains. All from scratch, no paid APIs."""

from typing import Optional

import httpx


async def fetch_http_headers(domain: str, use_https: bool = True) -> dict:
    """Fetch HTTP/HTTPS headers. Returns dict with headers, status, redirect chain."""
    result = {
        "url": "",
        "status_code": None,
        "headers": {},
        "redirect_chain": [],
        "final_url": None,
        "error": None,
    }
    scheme = "https" if use_https else "http"
    url = f"{scheme}://{domain}"
    result["url"] = url
    try:
        async with httpx.AsyncClient(
            timeout=15.0,
            follow_redirects=True,
            headers={"User-Agent": "NetUtils/1.0"},
            verify=True,
        ) as client:
            r = await client.get(url)
            result["status_code"] = r.status_code
            result["headers"] = dict(r.headers)
            result["final_url"] = str(r.url)
            for resp in r.history:
                result["redirect_chain"].append({
                    "url": str(resp.url),
                    "status": resp.status_code,
                })
    except Exception as e:
        result["error"] = str(e)
        if use_https:
            # Fallback to HTTP
            return await fetch_http_headers(domain, use_https=False)
    return result


def _parse_security_headers(headers: dict) -> dict:
    """Extract security-related headers."""
    security_keys = [
        "strict-transport-security", "x-frame-options", "x-content-type-options",
        "x-xss-protection", "content-security-policy", "referrer-policy",
        "permissions-policy", "x-permitted-cross-domain-policies",
        "cross-origin-embedder-policy", "cross-origin-opener-policy",
    ]
    return {k: headers.get(k) or headers.get(k.replace("-", "_")) for k in security_keys}


async def fetch_robots_txt(domain: str) -> Optional[str]:
    """Fetch robots.txt content."""
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            r = await client.get(f"https://{domain}/robots.txt")
            if r.status_code == 200:
                return r.text[:8000]  # Limit size
    except Exception:
        pass
    return None


async def fetch_security_txt(domain: str) -> Optional[str]:
    """Fetch security.txt from well-known path."""
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            r = await client.get(f"https://{domain}/.well-known/security.txt")
            if r.status_code == 200:
                return r.text[:4000]
    except Exception:
        pass
    return None


def extract_real_subdomains(
    domain: str,
    cert_transparency: list,
    dns_data,
) -> list[dict]:
    """
    Extract only REAL subdomains that actually exist:
    - From Certificate Transparency (crt.sh): domains with issued SSL certs
    - From DNS records: MX exchanges, NS, CNAME that are subdomains of the domain
    No brute-force guessing - only verified sources.
    """
    domain_lower = domain.lower().rstrip(".")
    base = domain_lower if domain_lower.startswith(".") else f".{domain_lower}"
    seen = set()
    result = []

    def _is_subdomain(d: str) -> bool:
        d = d.lower().rstrip(".")
        if d == domain_lower:
            return False
        return d.endswith(base) and len(d) > len(base)

    def _add(name: str, ips: list = None):
        name = name.lower().rstrip(".")
        if _is_subdomain(name) and name not in seen:
            seen.add(name)
            result.append({"subdomain": name, "ips": ips or []})

    # From Certificate Transparency - real certs issued for real subdomains
    for entry in cert_transparency or []:
        name = (
            (entry.get("domain") if isinstance(entry, dict) else getattr(entry, "domain", None))
            or (entry.get("name_value") if isinstance(entry, dict) else None)
            or ""
        )
        if not name:
            continue
        for part in str(name).replace(" ", "\n").split():
            part = part.strip().rstrip(".")
            if part.startswith("*."):
                part = part[2:]
            if _is_subdomain(part):
                _add(part)

    # From DNS: MX exchanges, NS, CNAME
    if dns_data:
        for mx in dns_data.mx or []:
            ex = mx.get("exchange") if isinstance(mx, dict) else str(mx)
            if ex:
                host = ex.rstrip(".").lower()
                if _is_subdomain(host):
                    _add(host)
        for ns in dns_data.ns or []:
            host = str(ns).rstrip(".").lower()
            if _is_subdomain(host):
                _add(host)
        for cname in dns_data.cname or []:
            host = str(cname).rstrip(".").lower()
            if _is_subdomain(host):
                _add(host)

    return result


async def get_domain_http_intel(domain: str) -> dict:
    """Aggregate HTTP/security intel for domain."""
    headers_result = await fetch_http_headers(domain)
    robots = await fetch_robots_txt(domain)
    security_txt = await fetch_security_txt(domain)

    security_headers = {}
    if headers_result.get("headers"):
        security_headers = _parse_security_headers(headers_result["headers"])
        security_headers = {k: v for k, v in security_headers.items() if v}

    return {
        "http": headers_result,
        "security_headers": security_headers,
        "robots_txt": robots,
        "security_txt": security_txt,
    }
