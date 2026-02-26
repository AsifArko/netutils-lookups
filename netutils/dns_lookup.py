"""DNS lookups - A, AAAA, MX, NS, TXT, PTR, SOA, SRV, CAA."""

import asyncio
from typing import Optional

import dns.resolver
import dns.reversename

from netutils.models import DNSData


def _dns_resolve_sync(domain: str) -> tuple[DNSData, dict]:
    """Synchronous DNS resolution (run in executor)."""
    dns_data = DNSData()

    def _resolve(qname: str, rtype: str) -> list:
        try:
            answers = dns.resolver.resolve(qname, rtype)
            return [str(r) for r in answers]
        except Exception:
            return []

    dns_data.a = _resolve(domain, "A")
    dns_data.aaaa = _resolve(domain, "AAAA")
    dns_data.ns = _resolve(domain, "NS")
    dns_data.txt = _resolve(domain, "TXT")
    try:
        mx_answers = dns.resolver.resolve(domain, "MX")
        dns_data.mx = [{"preference": r.preference, "exchange": str(r.exchange)} for r in mx_answers]
    except Exception:
        pass
    try:
        cname_answers = dns.resolver.resolve(domain, "CNAME")
        dns_data.cname = [str(r) for r in cname_answers]
    except Exception:
        pass
    try:
        soa_answers = dns.resolver.resolve(domain, "SOA")
        if soa_answers:
            soa = soa_answers[0]
            dns_data.soa = {
                "mname": str(soa.mname),
                "rname": str(soa.rname),
                "serial": soa.serial,
                "refresh": soa.refresh,
                "retry": soa.retry,
                "expire": soa.expire,
                "minimum": soa.minimum,
            }
    except Exception:
        pass
    for srv_name in [f"_https._tcp.{domain}", f"_http._tcp.{domain}", f"_sip._tcp.{domain}", f"_xmpp-client._tcp.{domain}"]:
        try:
            srv_answers = dns.resolver.resolve(srv_name, "SRV")
            dns_data.srv.extend([{"name": srv_name, "priority": r.priority, "weight": r.weight, "port": r.port, "target": str(r.target)} for r in srv_answers])
            break
        except Exception:
            pass
    try:
        caa_answers = dns.resolver.resolve(domain, "CAA")
        dns_data.caa = [
            {
                "tag": r.tag.decode() if isinstance(r.tag, bytes) else str(r.tag),
                "value": r.value.decode() if isinstance(r.value, bytes) else str(r.value),
            }
            for r in caa_answers
        ]
    except Exception:
        dns_data.caa = []
    return dns_data, {"a": dns_data.a, "aaaa": dns_data.aaaa, "mx": dns_data.mx, "ns": dns_data.ns, "txt": dns_data.txt, "soa": dns_data.soa, "srv": dns_data.srv, "caa": dns_data.caa}


async def dns_lookup_domain(domain: str) -> tuple[DNSData, dict]:
    """Resolve A, AAAA, MX, NS, TXT for domain."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(None, _dns_resolve_sync, domain)


def _ptr_sync(ip: str) -> tuple[DNSData, dict]:
    dns_data = DNSData()
    try:
        rev = dns.reversename.from_address(ip)
        ptr_answers = dns.resolver.resolve(rev, "PTR")
        dns_data.ptr = [str(r) for r in ptr_answers]
        return dns_data, {"ptr": dns_data.ptr}
    except Exception:
        return dns_data, {}


async def dns_lookup_ip(ip: str) -> tuple[DNSData, dict]:
    """PTR (reverse DNS) lookup for IP."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(None, _ptr_sync, ip)
