"""WHOIS and RDAP lookups with extensive data extraction."""

import ipaddress
from typing import Optional

import httpx

from netutils.models import AbuseContact, RDAPEntity, RDAPExtendedData, WHOISData

IANA_IPV4_BOOTSTRAP = "https://data.iana.org/rdap/ipv4.json"
IANA_IPV6_BOOTSTRAP = "https://data.iana.org/rdap/ipv6.json"


def _parse_vcard(vcard_array: list) -> dict:
    """Extract name, email, phone, org, country, address from vCard array."""
    result = {}
    if not isinstance(vcard_array, list):
        return result
    for item in vcard_array:
        if not isinstance(item, list):
            continue
        for part in item:
            if isinstance(part, list) and len(part) >= 2:
                key, val = part[0], part[-1]
                if key == "fn":
                    result["name"] = val
                elif key == "email":
                    result["email"] = val.get("uri") if isinstance(val, dict) else val
                elif key == "tel":
                    result["phone"] = val.get("uri") if isinstance(val, dict) else val
                elif key == "org":
                    result["org"] = val
                elif key == "ad" and isinstance(val, dict):
                    result["country"] = val.get("country")
                    # Build full address from vCard ad
                    parts = [
                        val.get("street-address"),
                        val.get("locality"),
                        val.get("region"),
                        val.get("postal-code"),
                        val.get("country"),
                    ]
                    addr = ", ".join(str(p) for p in parts if p)
                    if addr:
                        result["address"] = addr
    return result


def _find_rdap_server_in_bootstrap(addr: ipaddress.IPv4Address | ipaddress.IPv6Address, data: dict) -> str | None:
    """Find best-matching RDAP server URL from bootstrap JSON."""
    try:
        services = data.get("services", [])
        best_match = None
        best_prefix_len = -1

        for prefixes, servers in services:
            for prefix_str in prefixes:
                try:
                    net = ipaddress.ip_network(prefix_str, strict=False)
                    if addr in net:
                        prefix_len = net.prefixlen
                        if prefix_len > best_prefix_len and servers:
                            best_prefix_len = prefix_len
                            best_match = servers[0]
                except ValueError:
                    continue

        return best_match
    except Exception:
        return None


async def rdap_lookup_ip(ip: str) -> tuple[Optional[WHOISData], dict]:
    """
    RDAP lookup for IP - registration/assignment info.
    Uses IANA bootstrap for authoritative RIR server; falls back to rdap.org.
    """
    url = f"https://rdap.org/ip/{ip}"
    try:
        addr = ipaddress.ip_address(ip)
        bootstrap_url = IANA_IPV6_BOOTSTRAP if addr.version == 6 else IANA_IPV4_BOOTSTRAP
        async with httpx.AsyncClient(timeout=10.0) as client:
            r = await client.get(bootstrap_url)
            r.raise_for_status()
            bootstrap = r.json()
        server = _find_rdap_server_in_bootstrap(addr, bootstrap)
        if server:
            url = f"{server.rstrip('/')}/ip/{ip}"
    except Exception:
        pass

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            r = await client.get(url)
            r.raise_for_status()
            data = r.json()

        entities = data.get("entities", [])
        org_name = None
        country = None
        for e in entities:
            if "registrant" in (e.get("roles") or []):
                parsed = _parse_vcard(e.get("vcardArray", []) or [])
                org_name = parsed.get("name")
                country = parsed.get("country")
                break
            if not org_name and e.get("vcardArray"):
                parsed = _parse_vcard(e.get("vcardArray", []) or [])
                org_name = parsed.get("name")
                country = parsed.get("country")
                break

        whois = WHOISData(
            domain=data.get("name"),
            registrar=org_name or data.get("name"),
            registrant_country=country,
            name_servers=[n for n in (data.get("nameservers") or []) if isinstance(n, str)],
        )
        return whois, {"rdap": data}
    except Exception:
        # Fallback to rdap.org if bootstrap server failed
        if url != f"https://rdap.org/ip/{ip}":
            try:
                url = f"https://rdap.org/ip/{ip}"
                async with httpx.AsyncClient(timeout=15.0) as client:
                    r = await client.get(url)
                    r.raise_for_status()
                    data = r.json()
                entities = data.get("entities", [])
                org_name = country = None
                for e in entities:
                    if "registrant" in (e.get("roles") or []):
                        parsed = _parse_vcard(e.get("vcardArray", []) or [])
                        org_name, country = parsed.get("name"), parsed.get("country")
                        break
                whois = WHOISData(
                    domain=data.get("name"),
                    registrar=org_name or data.get("name"),
                    registrant_country=country,
                    name_servers=[n for n in (data.get("nameservers") or []) if isinstance(n, str)],
                )
                return whois, {"rdap": data}
            except Exception:
                pass
        return None, {}


def extract_rdap_extended(rdap_data: dict) -> Optional[RDAPExtendedData]:
    """Extract extended RDAP data: CIDR, events, remarks, links, status."""
    if not rdap_data:
        return None

    cidr = None
    start_addr = None
    end_addr = None
    if "cidr0_cidrs" in rdap_data:
        cidrs = rdap_data["cidr0_cidrs"]
        if isinstance(cidrs, list) and cidrs:
            first = cidrs[0]
            if isinstance(first, dict):
                prefix = first.get("v4prefix") or first.get("v6prefix")
                length = first.get("length")
                cidr = f"{prefix}/{length}" if prefix and length is not None else prefix
            elif isinstance(first, str):
                cidr = first
    if "startAddress" in rdap_data:
        start_addr = rdap_data["startAddress"]
    if "endAddress" in rdap_data:
        end_addr = rdap_data["endAddress"]

    status = list(rdap_data.get("status") or [])

    events = []
    for ev in rdap_data.get("events") or []:
        if isinstance(ev, dict):
            events.append({
                "eventAction": ev.get("eventAction"),
                "eventDate": ev.get("eventDate"),
            })

    remarks = []
    for r in rdap_data.get("remarks") or []:
        if isinstance(r, dict) and "description" in r:
            desc = r["description"]
            if isinstance(desc, list):
                remarks.extend(str(d) for d in desc if d)
            else:
                remarks.append(str(desc))

    links = []
    for lnk in rdap_data.get("links") or []:
        if isinstance(lnk, dict) and lnk.get("href"):
            links.append({"rel": lnk.get("rel"), "href": lnk.get("href")})

    return RDAPExtendedData(
        cidr=cidr,
        start_address=start_addr,
        end_address=end_addr,
        status=status,
        events=events,
        remarks=remarks,
        links=links,
    )


def extract_rdap_entities(rdap_data: dict) -> list[RDAPEntity]:
    """Extract all contact entities from RDAP response with full address."""
    entities = []
    for e in rdap_data.get("entities", []):
        roles = e.get("roles") or []
        vcards = e.get("vcardArray") or []
        parsed = {}
        for v in vcards:
            if isinstance(v, list):
                for part in v:
                    if isinstance(part, list) and len(part) >= 2:
                        key, val = part[0], part[-1]
                        if key == "fn":
                            parsed["name"] = val
                        elif key == "email":
                            parsed["email"] = val.get("uri") if isinstance(val, dict) else val
                        elif key == "tel":
                            parsed["phone"] = val.get("uri") if isinstance(val, dict) else val
                        elif key == "org":
                            parsed["org"] = val
                        elif key == "ad" and isinstance(val, dict):
                            parsed["country"] = val.get("country")
                            parts = [
                                val.get("street-address"),
                                val.get("locality"),
                                val.get("region"),
                                val.get("postal-code"),
                                val.get("country"),
                            ]
                            addr = ", ".join(str(p) for p in parts if p)
                            if addr:
                                parsed["address"] = addr
        if parsed:
            entities.append(
                RDAPEntity(
                    role=", ".join(roles) if roles else None,
                    name=parsed.get("name"),
                    email=parsed.get("email"),
                    phone=parsed.get("phone"),
                    org=parsed.get("org"),
                    country=parsed.get("country"),
                    address=parsed.get("address"),
                )
            )
    return entities


async def rdap_lookup_domain(domain: str) -> tuple[Optional[dict], dict]:
    """
    RDAP lookup for domain - registration/contact info.
    Uses rdap.org which bootstraps to the correct TLD server.
    """
    url = f"https://rdap.org/domain/{domain}"
    try:
        async with httpx.AsyncClient(timeout=15.0, follow_redirects=True) as client:
            r = await client.get(url)
            if r.status_code in (404, 400):
                return None, {}
            r.raise_for_status()
            data = r.json()
        return data, {"rdap": data}
    except Exception:
        return None, {}


def extract_abuse_from_rdap(rdap_data: dict) -> Optional[AbuseContact]:
    """Extract abuse contact from RDAP if present."""
    for e in rdap_data.get("entities", []):
        if "abuse" in (e.get("roles") or []):
            vcards = e.get("vcardArray") or []
            for v in vcards:
                if isinstance(v, list):
                    parsed = _parse_vcard([v])
                    if parsed:
                        return AbuseContact(
                            name=parsed.get("name"),
                            email=parsed.get("email"),
                            phone=parsed.get("phone"),
                            address=parsed.get("address"),
                        )
    return None


async def whois_lookup_domain(domain: str) -> tuple[Optional[WHOISData], dict]:
    """WHOIS lookup for domain using python-whois."""
    import asyncio

    def _sync():
        try:
            import whois

            return whois.whois(domain)
        except Exception:
            return None

    try:
        loop = asyncio.get_event_loop()
        w = await loop.run_in_executor(None, _sync)
        if not w:
            return None, {}

        emails = []
        if hasattr(w, "emails") and w.emails:
            el = w.emails if isinstance(w.emails, list) else [w.emails]
            emails = [str(e).strip() for e in el if e and str(e).strip() and "@" in str(e)]
        status_list = []
        if hasattr(w, "status") and w.status:
            sl = w.status if isinstance(w.status, list) else [w.status]
            status_list = [str(s) for s in sl if s]
        dnssec = getattr(w, "dnssec", None)
        if dnssec is not None:
            dnssec = bool(dnssec)
        registrant = getattr(w, "registrant", None) or getattr(w, "name", None)
        if registrant and isinstance(registrant, str) and "@" not in registrant:
            pass  # use as registrant name
        else:
            registrant = None
        admin_email = getattr(w, "admin_email", None) or (emails[0] if emails else None)
        tech_email = getattr(w, "tech_email", None) or (emails[1] if len(emails) > 1 else None)

        whois_data = WHOISData(
            domain=domain,
            registrar=w.registrar,
            creation_date=str(w.creation_date) if w.creation_date else None,
            expiration_date=str(w.expiration_date) if w.expiration_date else None,
            updated_date=str(w.updated_date) if w.updated_date else None,
            name_servers=list(w.name_servers) if w.name_servers else [],
            registrant=registrant,
            registrant_country=w.country,
            admin_email=admin_email,
            tech_email=tech_email,
            status=status_list,
            emails=emails,
            dnssec=dnssec,
        )
        return whois_data, {"whois": str(w)}
    except Exception:
        return None, {}
