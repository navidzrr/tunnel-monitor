"""Tunnel-device and IPsec SA introspection via iproute2.

Everything here is best-effort: a missing `ip` binary or an unsupported
kernel just yields empty results rather than failing the poll.
"""
from __future__ import annotations

import asyncio
import json
import re
import shutil


async def _run(cmd: list[str], timeout: float = 5.0) -> tuple[int, str, str]:
    if not shutil.which(cmd[0]):
        return 127, "", f"{cmd[0]} not found"
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        return proc.returncode or 0, out.decode(errors="replace"), err.decode(errors="replace")
    except asyncio.TimeoutError:
        return 124, "", "timeout"
    except OSError as exc:
        return 1, "", str(exc)


async def link_detail(iface: str) -> dict:
    """Tunnel endpoints, key, ttl and encapsulation for a gre/ipip/sit device."""
    rc, out, err = await _run(["ip", "-details", "-json", "link", "show", iface])
    if rc == 0 and out.strip():
        try:
            data = json.loads(out)
            if data:
                d = data[0]
                info = d.get("linkinfo", {}) or {}
                kind = info.get("info_kind", "")
                idata = info.get("info_data", {}) or {}
                return {
                    "iface": iface,
                    "kind": kind,
                    "local": idata.get("local"),
                    "remote": idata.get("remote"),
                    "ttl": idata.get("ttl"),
                    "key": idata.get("ikey") or idata.get("okey"),
                    "mtu": d.get("mtu"),
                    "flags": d.get("flags", []),
                    "operstate": d.get("operstate"),
                    "raw": None,
                }
        except (ValueError, KeyError, IndexError):
            pass

    # Older iproute2 without JSON support — fall back to text.
    rc, out, err = await _run(["ip", "-details", "link", "show", iface])
    if rc != 0:
        return {"iface": iface, "kind": None, "err": err.strip() or "not found"}

    detail: dict = {"iface": iface, "raw": out.strip()}
    m = re.search(r"\b(gre|gretap|ipip|sit|vti|ip6tnl|erspan)\b", out)
    detail["kind"] = m.group(1) if m else None
    m = re.search(r"remote\s+(\S+)", out)
    detail["remote"] = m.group(1) if m else None
    m = re.search(r"local\s+(\S+)", out)
    detail["local"] = m.group(1) if m else None
    m = re.search(r"mtu\s+(\d+)", out)
    detail["mtu"] = int(m.group(1)) if m else None
    m = re.search(r"state\s+(\S+)", out)
    detail["operstate"] = (m.group(1) or "").lower() if m else None
    return detail


async def addresses(iface: str) -> list[str]:
    rc, out, _ = await _run(["ip", "-json", "addr", "show", iface])
    if rc == 0 and out.strip():
        try:
            data = json.loads(out)
            if data:
                return [
                    f"{a['local']}/{a['prefixlen']}"
                    for a in data[0].get("addr_info", [])
                    if a.get("local")
                ]
        except (ValueError, KeyError, IndexError):
            pass
    rc, out, _ = await _run(["ip", "addr", "show", iface])
    return re.findall(r"inet6?\s+(\S+)", out) if rc == 0 else []


async def xfrm_state() -> dict:
    """IPsec security associations from `ip -s xfrm state`.

    Reports SA count plus per-SA byte/packet counters, so you can tell an
    SA that exists from one that is actually carrying traffic.
    """
    rc, out, err = await _run(["ip", "-s", "xfrm", "state"])
    if rc != 0:
        return {"available": False, "count": 0, "sas": [], "err": err.strip() or "unavailable"}

    sas: list[dict] = []
    current: dict | None = None
    for line in out.splitlines():
        stripped = line.strip()
        m = re.match(r"^src\s+(\S+)\s+dst\s+(\S+)", stripped)
        if m:
            if current:
                sas.append(current)
            current = {"src": m.group(1), "dst": m.group(2)}
            continue
        if current is None:
            continue
        m = re.search(r"proto\s+(\S+)\s+spi\s+(\S+)", stripped)
        if m:
            current["proto"] = m.group(1)
            current["spi"] = m.group(2)
        m = re.search(r"\bmode\s+(\S+)", stripped)
        if m:
            current["mode"] = m.group(1)
        # `ip -s` prints: bytes packets  (on the line after "lifetime current:")
        m = re.match(r"^(\d+)\(bytes\),\s*(\d+)\(packets\)", stripped)
        if m:
            current["bytes"] = int(m.group(1))
            current["packets"] = int(m.group(2))
    if current:
        sas.append(current)

    return {"available": True, "count": len(sas), "sas": sas, "err": None}


async def xfrm_policy_count() -> int:
    rc, out, _ = await _run(["ip", "xfrm", "policy"])
    if rc != 0:
        return 0
    return len(re.findall(r"^src\s+\S+\s+dst\s+\S+", out, re.MULTILINE))


async def swanctl_sas() -> dict:
    """strongSwan SA detail, when swanctl is installed."""
    rc, out, err = await _run(["swanctl", "--list-sas", "--raw"], timeout=8.0)
    if rc != 0:
        return {"available": False, "err": err.strip() or "swanctl unavailable"}
    established = len(re.findall(r"state=ESTABLISHED", out))
    installed = len(re.findall(r"state=INSTALLED", out))
    return {
        "available": True,
        "established": established,
        "installed": installed,
        "raw": out[:4000],
        "err": None,
    }


async def route_to(host: str) -> dict:
    """Which interface and gateway the kernel picks for this destination.

    Confirms that traffic to the far end is genuinely leaving via the tunnel
    and not slipping out over the default route.
    """
    rc, out, err = await _run(["ip", "-json", "route", "get", host])
    if rc == 0 and out.strip():
        try:
            data = json.loads(out)
            if data:
                d = data[0]
                return {
                    "dev": d.get("dev"),
                    "gateway": d.get("gateway"),
                    "prefsrc": d.get("prefsrc"),
                    "err": None,
                }
        except (ValueError, KeyError, IndexError):
            pass
    rc, out, err = await _run(["ip", "route", "get", host])
    if rc != 0:
        return {"dev": None, "err": err.strip() or "unavailable"}
    dev = re.search(r"\bdev\s+(\S+)", out)
    gw = re.search(r"\bvia\s+(\S+)", out)
    src = re.search(r"\bsrc\s+(\S+)", out)
    return {
        "dev": dev.group(1) if dev else None,
        "gateway": gw.group(1) if gw else None,
        "prefsrc": src.group(1) if src else None,
        "err": None,
    }
