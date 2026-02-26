"""Data models for network intelligence reports."""

from typing import Any, Optional
from pydantic import BaseModel, Field


class Geolocation(BaseModel):
    """Geolocation data for an IP address."""

    country: Optional[str] = None
    country_code: Optional[str] = None
    region: Optional[str] = None
    city: Optional[str] = None
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    timezone: Optional[str] = None
    isp: Optional[str] = None
    org: Optional[str] = None
    asn: Optional[str] = None
    reverse_dns: Optional[str] = None


class ThreatIntel(BaseModel):
    """Threat intelligence data."""

    abuse_score: Optional[int] = Field(None, ge=0, le=100)
    abuse_reports: Optional[int] = None
    is_proxy: Optional[bool] = None
    is_vpn: Optional[bool] = None
    is_tor: Optional[bool] = None
    is_hosting: Optional[bool] = None
    last_reported: Optional[str] = None
    categories: list[str] = Field(default_factory=list)


class WHOISData(BaseModel):
    """WHOIS registration data."""

    domain: Optional[str] = None
    registrar: Optional[str] = None
    creation_date: Optional[str] = None
    expiration_date: Optional[str] = None
    updated_date: Optional[str] = None
    name_servers: list[str] = Field(default_factory=list)
    registrant: Optional[str] = None
    registrant_country: Optional[str] = None
    admin_email: Optional[str] = None
    tech_email: Optional[str] = None
    status: list[str] = Field(default_factory=list)
    emails: list[str] = Field(default_factory=list)
    dnssec: Optional[bool] = None
    raw: Optional[str] = None


class DNSRecord(BaseModel):
    """Single DNS record."""

    type: str
    name: str
    value: str
    ttl: Optional[int] = None


class DNSData(BaseModel):
    """DNS lookup results."""

    a: list[str] = Field(default_factory=list)
    aaaa: list[str] = Field(default_factory=list)
    mx: list[dict] = Field(default_factory=list)  # [{preference, exchange}]
    ns: list[str] = Field(default_factory=list)
    txt: list[str] = Field(default_factory=list)
    ptr: list[str] = Field(default_factory=list)
    soa: Optional[dict] = None
    cname: list[str] = Field(default_factory=list)
    srv: list[dict] = Field(default_factory=list)  # [{priority, weight, port, target}]
    caa: list[dict] = Field(default_factory=list)  # [{tag, value}]


class PortResult(BaseModel):
    """Single port scan result."""

    port: int
    state: str  # open, closed, filtered
    service: Optional[str] = None
    version: Optional[str] = None  # Service version from nmap -sV
    banner: Optional[str] = None


class PortScanData(BaseModel):
    """Port scan results."""

    open_ports: list[PortResult] = Field(default_factory=list)
    closed_count: int = 0
    scanned_ports: list[int] = Field(default_factory=list)
    scan_method: Optional[str] = None  # "nmap" or "python"


class SSLCertData(BaseModel):
    """SSL/TLS certificate info."""

    subject: Optional[str] = None
    issuer: Optional[str] = None
    valid_from: Optional[str] = None
    valid_until: Optional[str] = None
    san: list[str] = Field(default_factory=list)  # Subject Alternative Names
    serial_number: Optional[str] = None
    fingerprint: Optional[str] = None
    is_valid: bool = True


class GreyNoiseData(BaseModel):
    """GreyNoise threat intelligence."""

    seen: bool = False
    classification: Optional[str] = None  # malicious, benign, unknown
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    tags: list[str] = Field(default_factory=list)
    spoofable: Optional[bool] = None
    riot: bool = False  # Rule It Out - known benign
    noise: bool = False


class VirusTotalData(BaseModel):
    """VirusTotal scan results."""

    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0
    categories: dict[str, str] = Field(default_factory=dict)
    last_analysis_date: Optional[str] = None


class ShodanData(BaseModel):
    """Shodan host data."""

    ports: list[int] = Field(default_factory=list)
    hostnames: list[str] = Field(default_factory=list)
    vulns: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    os: Optional[str] = None
    org: Optional[str] = None
    asn: Optional[str] = None
    data: list[dict] = Field(default_factory=list)  # Raw banners


class IPBlockInfo(BaseModel):
    """IP block/subnet information."""

    network: Optional[str] = None
    netmask: Optional[str] = None
    broadcast: Optional[str] = None
    first_ip: Optional[str] = None
    last_ip: Optional[str] = None
    num_hosts: Optional[int] = None
    is_private: bool = False
    is_reserved: bool = False


class CrtShEntry(BaseModel):
    """Certificate Transparency entry."""

    domain: str
    issuer: Optional[str] = None
    not_before: Optional[str] = None
    not_after: Optional[str] = None


class OrganizationInfo(BaseModel):
    """Organization/registrant info from domain WHOIS (reverse DNS chain)."""

    domain: Optional[str] = None
    registrar: Optional[str] = None
    registrant: Optional[str] = None
    registrant_country: Optional[str] = None
    creation_date: Optional[str] = None
    expiration_date: Optional[str] = None


class AbuseContact(BaseModel):
    """Abuse/network contact for reporting."""

    name: Optional[str] = None
    email: Optional[str] = None
    phone: Optional[str] = None
    address: Optional[str] = None


class RDAPEntity(BaseModel):
    """Contact entity from RDAP (registrant, abuse, technical, etc.)."""

    role: Optional[str] = None
    name: Optional[str] = None
    email: Optional[str] = None
    phone: Optional[str] = None
    org: Optional[str] = None
    country: Optional[str] = None
    address: Optional[str] = None


class RDAPExtendedData(BaseModel):
    """Extended RDAP data: events, remarks, CIDR, links."""

    cidr: Optional[str] = None
    start_address: Optional[str] = None
    end_address: Optional[str] = None
    status: list[str] = Field(default_factory=list)
    events: list[dict] = Field(default_factory=list)  # [{eventAction, eventDate}]
    remarks: list[str] = Field(default_factory=list)
    links: list[dict] = Field(default_factory=list)  # [{rel, href}]


class CompanyInfo(BaseModel):
    """Company/organization from IPInfo (Business plan)."""

    name: Optional[str] = None
    domain: Optional[str] = None
    type: Optional[str] = None


class RequestFingerprint(BaseModel):
    """Request/session fingerprint (from headers, user-agent, etc.)."""

    user_agent: Optional[str] = None
    user_agent_parsed: Optional[dict] = None
    accept_language: Optional[str] = None
    common_headers: Optional[dict] = None
    header_hash: Optional[str] = None


class IPReport(BaseModel):
    """Complete intelligence report for an IP address."""

    ip: str
    geolocation: Geolocation = Field(default_factory=Geolocation)
    threat: ThreatIntel = Field(default_factory=ThreatIntel)
    whois: Optional[WHOISData] = None
    dns: Optional[DNSData] = None
    port_scan: Optional[PortScanData] = None
    ssl_cert: Optional[SSLCertData] = None
    greynoise: Optional[GreyNoiseData] = None
    virustotal: Optional[VirusTotalData] = None
    shodan: Optional[ShodanData] = None
    ip_block: Optional[IPBlockInfo] = None
    cert_transparency: list[CrtShEntry] = Field(default_factory=list)
    organization: Optional[OrganizationInfo] = None
    fingerprint: Optional[RequestFingerprint] = None
    abuse_contact: Optional[AbuseContact] = None
    rdap_entities: list[RDAPEntity] = Field(default_factory=list)
    rdap_extended: Optional["RDAPExtendedData"] = None
    company: Optional[CompanyInfo] = None
    sources_used: list[str] = Field(default_factory=list)
    raw_responses: dict = Field(default_factory=dict, exclude=True)

    @property
    def threat_score(self) -> int:
        """0-100 threat score (higher = more suspicious)."""
        return self.threat.abuse_score or 0

    @property
    def is_suspicious(self) -> bool:
        """True if abuse score > 25 or known proxy/VPN."""
        if self.threat.abuse_score and self.threat.abuse_score > 25:
            return True
        if self.threat.is_proxy or self.threat.is_vpn or self.threat.is_tor:
            return True
        return False


class MACReport(BaseModel):
    """Report for a MAC address (OUI vendor lookup)."""

    mac: str
    vendor: Optional[str] = None
    oui: Optional[str] = None
    is_private: bool = False
    is_multicast: bool = False
    is_local_admin: bool = False
    # Extended fields from macaddress.io or derived
    vendor_country: Optional[str] = None
    vendor_country_code: Optional[str] = None
    company_address: Optional[str] = None
    block_size: Optional[int] = None
    block_type: Optional[str] = None  # MA-L, MA-M, MA-S, IAB
    transmission_type: Optional[str] = None  # unicast, multicast, broadcast
    administration_type: Optional[str] = None  # UAA, LAA
    eui64: Optional[str] = None  # EUI-64 format
    nic_part: Optional[str] = None  # Last 3 octets (NIC portion)
    is_virtual_machine: Optional[bool] = None
    block_border_left: Optional[str] = None
    block_border_right: Optional[str] = None
    date_created: Optional[str] = None
    date_updated: Optional[str] = None
    mac_formats: Optional[dict] = None  # colon, dash, dot, no_separator, cisco
    binary: Optional[str] = None
    ig_bit: Optional[str] = None  # I/G bit interpretation
    ul_bit: Optional[str] = None  # U/L bit interpretation


class DomainHTTPIntel(BaseModel):
    """HTTP/security intel for domain."""

    status_code: Optional[int] = None
    headers: dict = Field(default_factory=dict)
    security_headers: dict = Field(default_factory=dict)
    redirect_chain: list = Field(default_factory=list)
    robots_txt: Optional[str] = None
    security_txt: Optional[str] = None
    server: Optional[str] = None
    final_url: Optional[str] = None


class DomainReport(BaseModel):
    """Report for a domain name."""

    domain: str
    dns: Optional[DNSData] = None
    whois: Optional[WHOISData] = None
    ssl_cert: Optional[SSLCertData] = None
    cert_transparency: list[CrtShEntry] = Field(default_factory=list)
    virustotal: Optional[VirusTotalData] = None
    rdap_entities: list[RDAPEntity] = Field(default_factory=list)
    rdap_extended: Optional[RDAPExtendedData] = None
    http_intel: Optional[DomainHTTPIntel] = None
    subdomains: list[dict] = Field(default_factory=list)  # [{subdomain, ips}]
    reverse_dns: list[dict] = Field(default_factory=list)  # [{ip, ptr}]
    port_scan: Optional["PortScanData"] = None
    sources_used: list[str] = Field(default_factory=list)
