"""Core NetUtils orchestrator."""

import os
from typing import Optional

from dotenv import load_dotenv

from netutils.crt_sh import crt_sh_lookup
from netutils.dns_lookup import dns_lookup_domain, dns_lookup_ip
from netutils.greynoise import greynoise_lookup
from netutils.ip_block import analyze_ip_block
from netutils.ip_intel import (
    lookup_abuseipdb,
    lookup_ip_api,
    lookup_ipinfo,
    merge_geolocation,
    merge_threat,
)
from netutils.mac_lookup import lookup_mac_vendor
from netutils.models import (
    AbuseContact,
    CompanyInfo,
    CrtShEntry,
    DNSData,
    Geolocation,
    IPReport,
    MACReport,
    OrganizationInfo,
    RequestFingerprint,
    ThreatIntel,
)
from netutils.port_scan import port_scan_ip
from netutils.shodan_lookup import shodan_host_lookup
from netutils.ssl_cert import ssl_cert_lookup
from netutils.virustotal import virustotal_domain_report, virustotal_ip_report
from netutils.whois_lookup import (
    extract_abuse_from_rdap,
    extract_rdap_entities,
    extract_rdap_extended,
    rdap_lookup_domain,
    rdap_lookup_ip,
    whois_lookup_domain,
)

load_dotenv()


class NetUtils:
    """Main entry point for network intelligence lookups."""

    def __init__(
        self,
        abuseipdb_key: Optional[str] = None,
        ipinfo_token: Optional[str] = None,
        greynoise_key: Optional[str] = None,
        virustotal_key: Optional[str] = None,
        shodan_key: Optional[str] = None,
    ):
        self.abuseipdb_key = abuseipdb_key or os.getenv("ABUSEIPDB_API_KEY")
        self.ipinfo_token = ipinfo_token or os.getenv("IPINFO_TOKEN")
        self.greynoise_key = greynoise_key or os.getenv("GREYNOISE_API_KEY")
        self.virustotal_key = virustotal_key or os.getenv("VIRUSTOTAL_API_KEY")
        self.shodan_key = shodan_key or os.getenv("SHODAN_API_KEY")

    async def lookup_ip_async(
        self,
        ip: str,
        include_threat: bool = True,
        include_ipinfo: bool = True,
        include_whois: bool = True,
        include_dns: bool = True,
        include_port_scan: bool = True,
        include_ssl: bool = True,
        include_greynoise: bool = True,
        include_virustotal: bool = True,
        include_shodan: bool = True,
    ) -> IPReport:
        """Async IP lookup aggregating all configured sources."""
        import asyncio

        geo_ipapi, raw_ipapi = await lookup_ip_api(ip)
        geo_ipinfo = Geolocation()
        raw_ipinfo = {}
        company_info: CompanyInfo | None = None
        abuse_from_ipinfo: AbuseContact | None = None
        if include_ipinfo and self.ipinfo_token:
            geo_ipinfo, raw_ipinfo = await lookup_ipinfo(ip, self.ipinfo_token)
            company_info = raw_ipinfo.get("ipinfo_company")
            abuse_from_ipinfo = raw_ipinfo.get("ipinfo_abuse")

        threat = ThreatIntel()
        raw_abuse = {}
        if include_threat and self.abuseipdb_key:
            threat, raw_abuse = await lookup_abuseipdb(ip, self.abuseipdb_key)

        if raw_ipapi.get("threat_hints"):
            th = raw_ipapi["threat_hints"]
            if threat.is_proxy is None and th.get("is_proxy") is not None:
                threat.is_proxy = th["is_proxy"]
            if threat.is_hosting is None and th.get("is_hosting") is not None:
                threat.is_hosting = th["is_hosting"]

        geo = merge_geolocation(geo_ipapi, geo_ipinfo)
        sources = ["ip-api"]
        if raw_ipinfo:
            sources.append("ipinfo")
        if raw_abuse:
            sources.append("abuseipdb")

        whois_data, raw_whois = None, {}
        rdap_entities = []
        abuse_contact: AbuseContact | None = abuse_from_ipinfo
        if include_whois:
            whois_data, raw_whois = await rdap_lookup_ip(ip)
            if whois_data:
                sources.append("rdap")
            rdap_data = raw_whois.get("rdap")
            rdap_extended = None
            if rdap_data:
                rdap_entities = extract_rdap_entities(rdap_data)
                rdap_extended = extract_rdap_extended(rdap_data)
                if abuse_contact is None:
                    abuse_contact = extract_abuse_from_rdap(rdap_data)

        dns_data, raw_dns = DNSData(), {}
        if include_dns:
            dns_data, raw_dns = await dns_lookup_ip(ip)
            if dns_data.ptr:
                sources.append("dns-ptr")

        port_data, raw_ports = None, {}
        if include_port_scan:
            port_data, raw_ports = await port_scan_ip(ip)
            if port_data and port_data.open_ports:
                sources.append("port-scan")

        ssl_data, raw_ssl = None, {}
        host_for_ssl = geo.reverse_dns or ip
        if include_ssl and host_for_ssl:
            ssl_data, raw_ssl = await ssl_cert_lookup(host_for_ssl)
            if ssl_data:
                sources.append("ssl")

        gn_data, raw_gn = None, {}
        if include_greynoise and self.greynoise_key:
            gn_data, raw_gn = await greynoise_lookup(ip, self.greynoise_key)
            if gn_data:
                sources.append("greynoise")

        vt_data, raw_vt = None, {}
        if include_virustotal and self.virustotal_key:
            vt_data, raw_vt = await virustotal_ip_report(ip, self.virustotal_key)
            if vt_data:
                sources.append("virustotal")

        shodan_data, raw_shodan = None, {}
        if include_shodan and self.shodan_key:
            shodan_data, raw_shodan = await shodan_host_lookup(ip, self.shodan_key)
            if shodan_data:
                sources.append("shodan")

        ip_block = analyze_ip_block(ip)[0]
        if ip_block:
            sources.append("ip-block")

        cert_ct: list[CrtShEntry] = []
        try:
            ct_entries, _ = await crt_sh_lookup(ip)
            cert_ct = [CrtShEntry(**e) for e in ct_entries[:20]]
            if cert_ct:
                sources.append("crt.sh")
        except Exception:
            pass

        domain_for_ct = geo.reverse_dns or (dns_data.ptr[0] if dns_data.ptr else None)
        if domain_for_ct and not cert_ct:
            try:
                ct_entries, _ = await crt_sh_lookup(domain_for_ct)
                cert_ct = [CrtShEntry(**e) for e in ct_entries[:20]]
                if cert_ct:
                    sources.append("crt.sh")
            except Exception:
                pass

        org_info = None
        if whois_data:
            org_info = OrganizationInfo(
                domain=whois_data.domain,
                registrar=whois_data.registrar,
                registrant_country=whois_data.registrant_country,
            )
        domain_for_whois = geo.reverse_dns or (dns_data.ptr[0].rstrip(".") if dns_data.ptr else None)
        if not org_info and domain_for_whois:
            try:
                dw, _ = await whois_lookup_domain(domain_for_whois)
                if dw:
                    org_info = OrganizationInfo(
                        domain=domain_for_whois,
                        registrar=dw.registrar,
                        registrant_country=dw.registrant_country,
                        creation_date=dw.creation_date,
                        expiration_date=dw.expiration_date,
                    )
                    sources.append("whois-domain")
            except Exception:
                pass

        return IPReport(
            ip=ip,
            geolocation=geo,
            threat=threat,
            whois=whois_data,
            dns=dns_data if dns_data.ptr or dns_data.a else None,
            port_scan=port_data,
            ssl_cert=ssl_data,
            greynoise=gn_data,
            virustotal=vt_data,
            shodan=shodan_data,
            ip_block=ip_block,
            cert_transparency=cert_ct,
            organization=org_info,
            abuse_contact=abuse_contact,
            rdap_entities=rdap_entities,
            rdap_extended=rdap_extended,
            company=company_info,
            sources_used=sources,
            raw_responses={
                **raw_ipapi,
                **raw_ipinfo,
                **raw_abuse,
                **raw_whois,
                **raw_dns,
                **raw_ports,
                **raw_ssl,
                **raw_gn,
                **raw_vt,
                **raw_shodan,
            },
        )

    def lookup_ip(
        self,
        ip: str,
        full: bool = True,
        **kwargs,
    ) -> IPReport:
        """Synchronous IP lookup. full=True enables all checks including port scan."""
        import asyncio

        if not full:
            kwargs.setdefault("include_port_scan", False)
        return asyncio.run(self.lookup_ip_async(ip, **kwargs))

    async def lookup_mac_async(self, mac: str) -> MACReport:
        """Async MAC vendor lookup."""
        return await lookup_mac_vendor(mac)

    def lookup_mac(self, mac: str) -> MACReport:
        """Synchronous MAC lookup."""
        import asyncio

        return asyncio.run(self.lookup_mac_async(mac))

    async def lookup_domain_async(self, domain: str) -> "DomainReport":
        """Async domain lookup (DNS, WHOIS, SSL, RDAP, crt.sh, HTTP, subdomains, port scan)."""
        from netutils.models import DomainHTTPIntel, DomainReport

        dns_data, _ = await dns_lookup_domain(domain)
        whois_data, _ = await whois_lookup_domain(domain)
        ssl_data, _ = await ssl_cert_lookup(domain)
        sources = ["dns"]
        if whois_data:
            sources.append("whois")
        if ssl_data:
            sources.append("ssl")

        rdap_raw, _ = await rdap_lookup_domain(domain)
        rdap_entities = []
        rdap_extended = None
        if rdap_raw:
            sources.append("rdap")
            rdap_entities = extract_rdap_entities(rdap_raw)
            rdap_extended = extract_rdap_extended(rdap_raw)

        cert_ct: list[CrtShEntry] = []
        try:
            ct_entries, _ = await crt_sh_lookup(domain)
            cert_ct = [CrtShEntry(**e) for e in ct_entries[:30]]
            if cert_ct:
                sources.append("crt.sh")
        except Exception:
            pass

        vt_data = None
        if self.virustotal_key:
            vt_data, _ = await virustotal_domain_report(domain, self.virustotal_key)
            if vt_data:
                sources.append("virustotal")

        # Extended: HTTP headers, security, real subdomains only (from CT + DNS)
        http_intel = None
        subdomains = []
        reverse_dns = []
        port_scan_data = None
        try:
            from netutils.domain_extended import extract_real_subdomains, get_domain_http_intel

            http_result = await get_domain_http_intel(domain)
            if http_result.get("http") and not http_result["http"].get("error"):
                sources.append("http")
                h = http_result["http"]
                raw_headers = h.get("headers") or {}
                headers_limited = {k: (v[:200] if len(str(v)) > 200 else v) for k, v in raw_headers.items() if k.lower() not in ("set-cookie",)}
                http_intel = DomainHTTPIntel(
                    status_code=h.get("status_code"),
                    headers=headers_limited,
                    security_headers=http_result.get("security_headers", {}),
                    redirect_chain=h.get("redirect_chain", []),
                    robots_txt=http_result.get("robots_txt"),
                    security_txt=http_result.get("security_txt"),
                    server=raw_headers.get("server") or raw_headers.get("Server"),
                    final_url=h.get("final_url"),
                )
            # Real subdomains only: from Certificate Transparency + DNS (MX, NS, CNAME)
            subdomains = extract_real_subdomains(domain, cert_ct, dns_data)
            # Resolve IPs for each real subdomain (limit 20 to avoid excessive lookups)
            for s in subdomains[:20]:
                if not s.get("ips"):
                    try:
                        sd_dns, _ = await dns_lookup_domain(s["subdomain"])
                        if sd_dns and (sd_dns.a or sd_dns.aaaa):
                            s["ips"] = (sd_dns.a or []) + (sd_dns.aaaa or [])
                    except Exception:
                        pass
            if subdomains:
                sources.append("subdomains")
        except Exception:
            pass

        # Reverse DNS for A records
        if dns_data and dns_data.a:
            for ip in dns_data.a[:5]:
                ptr_data, _ = await dns_lookup_ip(ip)
                if ptr_data and ptr_data.ptr:
                    reverse_dns.append({"ip": ip, "ptr": ptr_data.ptr})
            if reverse_dns:
                sources.append("ptr")

        # Port scan on first A record IP
        if dns_data and dns_data.a:
            port_scan_data, _ = await port_scan_ip(dns_data.a[0])
            if port_scan_data and port_scan_data.open_ports:
                sources.append("port-scan")

        return DomainReport(
            domain=domain,
            dns=dns_data,
            whois=whois_data,
            ssl_cert=ssl_data,
            cert_transparency=cert_ct,
            virustotal=vt_data,
            rdap_entities=rdap_entities,
            rdap_extended=rdap_extended,
            http_intel=http_intel,
            subdomains=subdomains,
            reverse_dns=reverse_dns,
            port_scan=port_scan_data,
            sources_used=sources,
        )

    def lookup_domain(self, domain: str) -> "DomainReport":
        """Synchronous domain lookup."""
        import asyncio

        return asyncio.run(self.lookup_domain_async(domain))

    @staticmethod
    def fingerprint_from_headers(headers: dict) -> RequestFingerprint:
        """Build fingerprint from HTTP request headers."""
        ua = headers.get("User-Agent") or headers.get("user-agent")
        lang = headers.get("Accept-Language") or headers.get("accept-language")
        return RequestFingerprint(user_agent=ua, accept_language=lang)
