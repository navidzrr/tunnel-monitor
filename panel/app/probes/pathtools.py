"""Path MTU discovery, traceroute and iperf3 throughput.

PMTU matters more on GRE/IPIP than on most links: the encapsulation header
shrinks the usable MTU, and if MSS clamping isn't set up, small packets
(pings, SSH keystrokes) sail through while large ones (file transfers, TLS
handshakes) silently black-hole. That failure mode looks like "the tunnel is
fine but nothing works", and only a PMTU probe surfaces it.
"""
from __future__ import annotations

import asyncio
import json
import re
import shutil
import socket
import struct
import time

from . import icmp

# GRE adds 24 bytes over IPv4 (20 IP + 4 GRE); IPIP adds 20. On a 6to4-style
# GRE tunnel the inner traffic is IPv6, so the header ahead of our payload is
# 40 + 8, not 20 + 8 — getting this wrong shifts every PMTU result by 20 bytes.
# icmp.overhead_for() resolves the right value per target.

# ICMPv6 control types (they differ from their IPv4 counterparts).
ICMPV6_DEST_UNREACH = 1
ICMPV6_TIME_EXCEEDED = 3
ICMP4_DEST_UNREACH = 3
ICMP4_TIME_EXCEEDED = 11


async def discover_pmtu(
    host: str, low: int = 576, high: int = 1500, timeout: float = 1.5
) -> dict:
    """Binary-search the largest packet that crosses the path unfragmented.

    `low`/`high` are total IP packet sizes. Returns the effective path MTU.
    """
    overhead = icmp.overhead_for(host)
    lo_payload = max(0, low - overhead)
    hi_payload = max(lo_payload, high - overhead)

    # Establish that the floor works at all before searching above it.
    if not await icmp.ping_once_df(host, lo_payload, timeout):
        # Retry once — a single drop shouldn't condemn the floor.
        if not await icmp.ping_once_df(host, lo_payload, timeout):
            return {"mtu": None, "err": f"no DF reply even at {low} bytes", "ts": int(time.time())}

    if await icmp.ping_once_df(host, hi_payload, timeout):
        return {"mtu": high, "err": None, "ts": int(time.time()), "note": "at or above probe ceiling"}

    lo, hi = lo_payload, hi_payload
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if await icmp.ping_once_df(host, mid, timeout):
            lo = mid
        else:
            hi = mid
        await asyncio.sleep(0.05)

    return {
        "mtu": lo + overhead,
        "err": None,
        "ts": int(time.time()),
        "note": None,
    }


async def traceroute(host: str, max_hops: int = 20, timeout: float = 1.5) -> dict:
    """ICMP traceroute over IPv4 or IPv6.

    Each TTL (hop limit on v6) gets one probe; routers reply with Time
    Exceeded and we record where it came from. On a 6to4 GRE tunnel this is
    normally a single hop — more than one means traffic is not taking the
    tunnel you think it is.
    """
    loop = asyncio.get_running_loop()
    try:
        ip, af = icmp.resolve(host)
    except socket.gaierror as exc:
        return {"hops": [], "err": f"dns: {exc}"}

    v6 = af == socket.AF_INET6
    if v6:
        level, optname = socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS
        echo_reply = icmp.ICMPV6_ECHO_REPLY
        exceeded, unreach = ICMPV6_TIME_EXCEEDED, ICMPV6_DEST_UNREACH
    else:
        level, optname = socket.IPPROTO_IP, socket.IP_TTL
        echo_reply = icmp.ICMP_ECHO_REPLY
        exceeded, unreach = ICMP4_TIME_EXCEEDED, ICMP4_DEST_UNREACH

    hops: list[dict] = []
    ident = 0xBEEF

    for ttl in range(1, max_hops + 1):
        try:
            sock, _raw = icmp.open_socket(af)
        except OSError as exc:
            return {"hops": hops, "err": f"socket: {exc}"}
        try:
            sock.setsockopt(level, optname, ttl)
        except OSError as exc:
            sock.close()
            return {"hops": hops, "err": f"cannot set hop limit: {exc}"}

        pkt = icmp._build_packet(ident, ttl, 32, v6)
        sent = time.perf_counter()
        got: dict = {"ttl": ttl, "ip": None, "ms": None}
        fut = loop.create_future()

        def _reader(s=sock, g=got, f=fut, start=sent) -> None:
            try:
                data, addr = s.recvfrom(2048)
            except (BlockingIOError, OSError):
                return
            raw = icmp.strip_ip_header(data, af)
            if len(raw) < 8:
                return
            itype = raw[0]
            if itype == echo_reply:
                g["ip"] = addr[0]
                g["final"] = True
            elif itype in (exceeded, unreach):
                g["ip"] = addr[0]
                g["final"] = itype == unreach
                g["unreachable"] = itype == unreach
            else:
                return
            g["ms"] = round((time.perf_counter() - start) * 1000.0, 3)
            if not f.done():
                f.set_result(True)

        loop.add_reader(sock.fileno(), _reader)
        try:
            sock.sendto(pkt, (ip, 0))
            try:
                await asyncio.wait_for(asyncio.shield(fut), timeout=timeout)
            except asyncio.TimeoutError:
                pass
        except OSError as exc:
            got["err"] = str(exc)
        finally:
            try:
                loop.remove_reader(sock.fileno())
            except Exception:  # noqa: BLE001
                pass
            sock.close()

        hops.append(got)
        if got.get("final"):
            break

    return {"hops": hops, "err": None, "target": ip}


async def iperf3(host: str, port: int = 5201, duration: int = 5, reverse: bool = False) -> dict:
    """Throughput test against an `iperf3 -s` on the far end."""
    if not shutil.which("iperf3"):
        return {"mbps": None, "err": "iperf3 not installed in the container"}

    cmd = ["iperf3", "-c", host, "-p", str(port), "-t", str(duration), "-J"]
    if reverse:
        cmd.append("-R")

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        out, err = await asyncio.wait_for(proc.communicate(), timeout=duration + 20)
    except asyncio.TimeoutError:
        return {"mbps": None, "err": "iperf3 timed out"}
    except OSError as exc:
        return {"mbps": None, "err": str(exc)}

    try:
        data = json.loads(out.decode(errors="replace"))
    except ValueError:
        return {"mbps": None, "err": (err.decode(errors="replace") or "unparseable output")[:300]}

    if data.get("error"):
        return {"mbps": None, "err": str(data["error"])[:300]}

    end = data.get("end", {})
    stream = end.get("sum_received") or end.get("sum_sent") or {}
    bps = stream.get("bits_per_second")
    retrans = (end.get("sum_sent") or {}).get("retransmits")
    return {
        "mbps": round(bps / 1e6, 2) if bps else None,
        "retrans": retrans,
        "err": None,
    }
