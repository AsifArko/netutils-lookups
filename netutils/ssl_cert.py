"""SSL/TLS certificate lookup."""

import functools
import ssl
import socket
from typing import Optional

from netutils.models import SSLCertData


def _get_cert_sync(host: str, port: int = 443, timeout: float = 5.0) -> tuple[Optional[SSLCertData], dict]:
    """Fetch SSL cert from host:port."""
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                if not cert:
                    return None, {}

        san = []
        for name in cert.get("subjectAltName", []) or []:
            if name[0] == "DNS":
                san.append(name[1])

        return SSLCertData(
            subject=str(cert.get("subject", [])),
            issuer=str(cert.get("issuer", [])),
            valid_from=cert.get("notBefore"),
            valid_until=cert.get("notAfter"),
            san=san,
            serial_number=str(cert.get("serialNumber", "")),
        ), {"raw": cert}
    except Exception:
        return None, {}


async def ssl_cert_lookup(host: str, port: int = 443) -> tuple[Optional[SSLCertData], dict]:
    """Async SSL cert lookup."""
    import asyncio

    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(None, functools.partial(_get_cert_sync, host, port, 5.0))
