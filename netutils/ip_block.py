"""IP block/range and subnet analysis."""

import ipaddress
from typing import Optional

from netutils.models import IPBlockInfo


def analyze_ip_block(ip_str: str) -> tuple[Optional[IPBlockInfo], dict]:
    """
    Analyze IP address - determine likely block (e.g. /24 for IPv4).
    """
    try:
        ip = ipaddress.ip_address(ip_str)
        is_private = ip.is_private
        is_reserved = ip.is_reserved or ip.is_loopback or ip.is_multicast

        if ip.version == 4:
            network = ipaddress.ip_network(f"{ip_str}/24", strict=False)
        else:
            network = ipaddress.ip_network(f"{ip_str}/64", strict=False)

        last = str(network.broadcast_address) if ip.version == 4 else (str(list(network.hosts())[-1]) if network.num_addresses > 2 else str(network.network_address))

        info = IPBlockInfo(
            network=str(network),
            netmask=str(network.netmask),
            broadcast=str(network.broadcast_address) if ip.version == 4 else None,
            first_ip=str(network.network_address),
            last_ip=last,
            num_hosts=network.num_addresses,
            is_private=is_private,
            is_reserved=is_reserved,
        )
        return info, {"ip_block": info.model_dump()}
    except Exception:
        return None, {}
