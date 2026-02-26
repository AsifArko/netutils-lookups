"""Network utilities: ping, traceroute, nslookup."""

import asyncio
import subprocess
from typing import Optional


async def ping(host: str, count: int = 4) -> dict:
    """Ping host and return stats."""
    try:
        proc = await asyncio.create_subprocess_exec(
            "ping",
            "-c",
            str(count),
            host,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=15.0)
        out = (stdout or b"").decode(errors="replace")
        return {"success": proc.returncode == 0, "output": out, "error": stderr.decode() if stderr else None}
    except asyncio.TimeoutError:
        return {"success": False, "output": "", "error": "Timeout"}
    except FileNotFoundError:
        return {"success": False, "output": "", "error": "ping not found"}
    except Exception as e:
        return {"success": False, "output": "", "error": str(e)}


async def traceroute(host: str, max_hops: int = 15) -> dict:
    """Traceroute to host."""
    try:
        proc = await asyncio.create_subprocess_exec(
            "traceroute",
            "-m",
            str(max_hops),
            host,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=60.0)
        out = (stdout or b"").decode(errors="replace")
        return {"success": True, "output": out, "error": stderr.decode() if stderr else None}
    except asyncio.TimeoutError:
        return {"success": False, "output": "", "error": "Timeout"}
    except FileNotFoundError:
        return {"success": False, "output": "", "error": "traceroute not found"}
    except Exception as e:
        return {"success": False, "output": "", "error": str(e)}


async def nslookup(host: str, record_type: str = "A") -> dict:
    """DNS lookup using system nslookup or dig."""
    try:
        proc = await asyncio.create_subprocess_exec(
            "nslookup",
            "-type=" + record_type,
            host,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=10.0)
        out = (stdout or b"").decode(errors="replace")
        return {"success": proc.returncode == 0, "output": out, "error": stderr.decode() if stderr else None}
    except Exception as e:
        return {"success": False, "output": "", "error": str(e)}
