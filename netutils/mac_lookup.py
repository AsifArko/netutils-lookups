"""MAC address vendor lookup via OUI database."""

import os
import re
from typing import Optional

import httpx

from netutils.models import MACReport

# IEEE OUI format: first 3 octets (6 hex chars) identify vendor
OUI_PATTERN = re.compile(r"^([0-9A-Fa-f]{2}[:-])([0-9A-Fa-f]{2}[:-])([0-9A-Fa-f]{2})")

# Cached OUI lookup (IEEE format: XX-XX-XX\tVendor)
_oui_cache: dict[str, str] = {}


async def _fetch_ieee_oui(oui_hex: str) -> Optional[str]:
    """Fetch vendor from IEEE OUI database (free, no key). Fallback when macvendors has no data."""
    global _oui_cache
    if len(oui_hex) < 6:
        return None
    oui_dash = f"{oui_hex[:2]}-{oui_hex[2:4]}-{oui_hex[4:6]}".upper()
    if oui_dash in _oui_cache:
        return _oui_cache[oui_dash]
    try:
        url = "https://standards-oui.ieee.org/oui.txt"
        async with httpx.AsyncClient(timeout=25.0) as client:
            r = await client.get(url)
            if r.status_code == 200:
                for line in r.text.splitlines():
                    if line.strip().startswith(oui_dash):
                        # Format: "00-00-00   (hex)\t\tVENDOR NAME"
                        idx = line.find("(hex)")
                        if idx > 0:
                            vendor = line[idx + 5:].strip()
                            if vendor:
                                _oui_cache[oui_dash] = vendor
                                return vendor
                        parts = line.split("\t")
                        for p in reversed(parts):
                            if p.strip() and "(hex)" not in p:
                                _oui_cache[oui_dash] = p.strip()
                                return p.strip()
                        break
    except Exception:
        pass
    return None


def _normalize_mac(mac: str) -> str:
    """Normalize MAC to XX:XX:XX:XX:XX:XX."""
    mac = mac.strip().replace("-", ":").replace(".", ":")
    if len(mac) == 12 and mac.isalnum():
        return ":".join(mac[i : i + 2] for i in range(0, 12, 2))
    m = re.match(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$", mac)
    if m:
        return mac.lower()
    raise ValueError(f"Invalid MAC address: {mac}")


def _get_oui(mac: str) -> str:
    """Extract OUI (first 3 octets) from MAC."""
    normalized = _normalize_mac(mac)
    return normalized[:8].replace(":", "").upper()


def _mac_flags(mac: str) -> tuple[bool, bool, bool]:
    """Check if MAC is private, multicast, or locally administered."""
    normalized = _normalize_mac(mac)
    first_byte = int(normalized[:2], 16)
    is_multicast = bool(first_byte & 0x01)
    is_local_admin = bool(first_byte & 0x02)
    # Private MAC ranges (e.g. 02:00:00:00:00:00 - 02:FF:FF:FF:FF:FF)
    is_private = normalized.startswith("02:") or normalized.startswith("06:")
    return is_private, is_multicast, is_local_admin


def _to_eui64(mac: str) -> str:
    """Convert EUI-48 MAC to EUI-64 format (insert FF:FE in the middle)."""
    parts = mac.split(":")
    if len(parts) != 6:
        return ""
    # Flip U/L bit in first byte of OUI for EUI-64
    first = int(parts[0], 16) ^ 0x02  # Toggle bit 1
    return f"{first:02x}:{parts[1]}:{parts[2]}:ff:fe:{parts[3]}:{parts[4]}:{parts[5]}"


def _get_nic_part(mac: str) -> str:
    """Extract NIC (last 3 octets) from MAC."""
    parts = mac.split(":")
    if len(parts) == 6:
        return ":".join(parts[3:6])
    return ""


def _get_transmission_type(is_multicast: bool) -> str:
    """Derive transmission type from multicast flag."""
    return "multicast" if is_multicast else "unicast"


def _get_administration_type(is_local_admin: bool) -> str:
    """Derive administration type (UAA vs LAA)."""
    return "LAA" if is_local_admin else "UAA"


async def _lookup_macaddress_io(mac: str, api_key: str) -> Optional[dict]:
    """Lookup MAC via macaddress.io API for extended vendor/block details."""
    try:
        url = "https://api.macaddress.io/v1"
        params = {"apiKey": api_key, "output": "json", "search": mac}
        async with httpx.AsyncClient(timeout=15.0) as client:
            r = await client.get(url, params=params)
            if r.status_code == 200:
                return r.json()
    except Exception:
        pass
    return None


async def lookup_mac_vendor(mac: str, macaddress_io_key: Optional[str] = None) -> MACReport:
    """
    Lookup MAC vendor using macvendors.com API (free, no key).
    If MACADDRESS_IO_API_KEY is set, also fetches extended data (vendor country,
    block size, VM detection, etc.).
    """
    mac = _normalize_mac(mac)
    oui = _get_oui(mac)
    is_private, is_multicast, is_local_admin = _mac_flags(mac)

    vendor = None
    try:
        url = f"https://api.macvendors.com/{mac}"
        async with httpx.AsyncClient(timeout=10.0) as client:
            r = await client.get(url)
            if r.status_code == 200:
                vendor = r.text.strip() or None
    except Exception:
        pass

    # Derived fields (always available)
    eui64 = _to_eui64(mac)
    nic_part = _get_nic_part(mac)
    transmission_type = _get_transmission_type(is_multicast)
    administration_type = _get_administration_type(is_local_admin)

    # Extended lookup via macaddress.io (optional)
    api_key = macaddress_io_key or os.getenv("MACADDRESS_IO_API_KEY")
    ext_vendor = None
    ext_country = None
    ext_country_code = None
    ext_address = None
    ext_block_size = None
    ext_block_type = None
    ext_vm = None
    ext_border_left = None
    ext_border_right = None
    ext_date_created = None
    ext_date_updated = None

    if api_key:
        data = await _lookup_macaddress_io(mac, api_key)
        if data:
            vd = data.get("vendorDetails") or {}
            bd = data.get("blockDetails") or {}
            md = data.get("macAddressDetails") or {}
            ext_vendor = vd.get("companyName") or vendor
            ext_country = vd.get("countryName")
            ext_country_code = vd.get("countryCode")
            ext_address = vd.get("companyAddress")
            ext_block_size = bd.get("blockSize")
            ext_block_type = bd.get("assignmentBlockSize")
            ext_border_left = bd.get("borderLeft")
            ext_border_right = bd.get("borderRight")
            ext_date_created = bd.get("dateCreated")
            ext_date_updated = bd.get("dateUpdated")
            vm_info = md.get("virtualMachine")
            if vm_info is not None:
                ext_vm = str(vm_info).lower() in ("true", "1", "yes")
            if ext_vendor and not vendor:
                vendor = ext_vendor

    # Fallback: IEEE OUI database if macvendors didn't return vendor
    if not vendor:
        vendor = await _fetch_ieee_oui(oui)

    # All MAC format variations (computed from scratch)
    mac_clean = mac.replace(":", "").lower()
    mac_formats = {
        "colon": mac,
        "dash": mac.replace(":", "-"),
        "dot": mac.replace(":", "."),
        "no_separator": mac_clean,
        "cisco": f"{mac_clean[:4]}.{mac_clean[4:8]}.{mac_clean[8:]}" if len(mac_clean) >= 12 else mac_clean,
    }

    # Binary representation
    binary = " ".join(f"{int(b, 16):08b}" for b in mac.split(":"))

    # First byte bits
    first_byte = int(mac[:2], 16)
    ig_bit = "1 (multicast)" if (first_byte & 0x01) else "0 (unicast)"
    ul_bit = "1 (locally administered)" if (first_byte & 0x02) else "0 (universally administered)"

    return MACReport(
        mac=mac,
        vendor=vendor,
        oui=oui,
        mac_formats=mac_formats,
        binary=binary,
        ig_bit=ig_bit,
        ul_bit=ul_bit,
        is_private=is_private,
        is_multicast=is_multicast,
        is_local_admin=is_local_admin,
        vendor_country=ext_country,
        vendor_country_code=ext_country_code,
        company_address=ext_address,
        block_size=ext_block_size,
        block_type=ext_block_type,
        transmission_type=transmission_type,
        administration_type=administration_type,
        eui64=eui64,
        nic_part=nic_part,
        is_virtual_machine=ext_vm,
        block_border_left=ext_border_left,
        block_border_right=ext_border_right,
        date_created=ext_date_created,
        date_updated=ext_date_updated,
    )
