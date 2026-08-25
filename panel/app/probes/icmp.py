"""Asyncio ICMP echo prober.

Prefers unprivileged datagram sockets (SOCK_DGRAM/IPPROTO_ICMP, gated by
net.ipv4.ping_group_range) and falls back to raw sockets when the container
holds CAP_NET_RAW. Raw sockets hand us the full IP packet, datagram sockets
only the ICMP message, and the kernel rewrites the identifier on datagram
sockets — so replies are matched on sequence number plus a payload magic
rather than on the id field.
"""
from __future__ import annotations

import asyncio
import os
import random
import socket
import struct
import time

ICMP_ECHO_REQUEST = 8
ICMP_ECHO_REPLY = 0
ICMPV6_ECHO_REQUEST = 128
ICMPV6_ECHO_REPLY = 129

MAGIC = b"TNLMON01"

# Linux path-MTU-discovery socket options (absent from the socket module on
# some builds). The v4 and v6 option numbers differ and live under different
# protocol levels.
IP_MTU_DISCOVER = 10
IP_PMTUDISC_DO = 2
IP_MTU = 14
IPV6_MTU_DISCOVER = 23
IPV6_PMTUDISC_DO = 2

# Bytes of header ahead of the ICMP payload we control, per family.
# IPv4: 20 IP + 8 ICMP. IPv6: 40 fixed header + 8 ICMPv6.
OVERHEAD = {socket.AF_INET: 28, socket.AF_INET6: 48}


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return ~total & 0xFFFF


def _build_packet(ident: int, seq: int, size: int, v6: bool) -> bytes:
    payload = MAGIC + struct.pack("!d", time.time())
    pad = max(0, size - len(payload))
    payload += bytes((i & 0xFF) for i in range(pad))

    etype = ICMPV6_ECHO_REQUEST if v6 else ICMP_ECHO_REQUEST
    header = struct.pack("!BBHHH", etype, 0, 0, ident, seq)
    if v6:
        # The kernel computes the ICMPv6 checksum (it needs the pseudo-header).
        return header + payload
    chk = _checksum(header + payload)
    return struct.pack("!BBHHH", etype, 0, chk, ident, seq) + payload


def resolve(host: str, family: str = "auto") -> tuple[str, int]:
    """Return (ip, socket_family). Raises socket.gaierror on failure."""
    want = 0
    if family == "ipv4":
        want = socket.AF_INET
    elif family == "ipv6":
        want = socket.AF_INET6
    infos = socket.getaddrinfo(host, None, want, socket.SOCK_DGRAM)
    if not infos:
        raise socket.gaierror(f"cannot resolve {host}")
    af, _, _, _, sockaddr = infos[0]
    return sockaddr[0], af


def open_socket(af: int) -> tuple[socket.socket, bool]:
    """Open an ICMP socket. Returns (sock, is_raw)."""
    proto = socket.IPPROTO_ICMPV6 if af == socket.AF_INET6 else socket.IPPROTO_ICMP
    try:
        s = socket.socket(af, socket.SOCK_DGRAM, proto)
        s.setblocking(False)
        return s, False
    except (PermissionError, OSError):
        pass
    s = socket.socket(af, socket.SOCK_RAW, proto)
    s.setblocking(False)
    return s, True


def strip_ip_header(data: bytes, af: int) -> bytes:
    """Remove a leading IPv4 header if one is present.

    Whether the kernel hands us the IP header depends on the platform, not
    just the socket type: Linux strips it on SOCK_DGRAM but macOS/BSD keeps
    it. Sniffing the first nibble works on both. No ICMP type in use has a
    high nibble of 4, so a leading 0x4X can only be an IPv4 header.
    """
    if af == socket.AF_INET6 or len(data) < 20:
        return data
    if (data[0] >> 4) != 4:
        return data
    ihl = (data[0] & 0x0F) * 4
    if ihl < 20 or len(data) < ihl + 8:
        return data
    return data[ihl:]


def _parse_reply(data: bytes, af: int) -> tuple[int, int, bytes] | None:
    """Return (icmp_type, seq, payload) or None if the packet isn't parseable."""
    data = strip_ip_header(data, af)
    if len(data) < 8:
        return None
    itype, _code, _chk, _ident, seq = struct.unpack("!BBHHH", data[:8])
    return itype, seq, data[8:]


async def ping(
    host: str,
    count: int = 10,
    timeout: float = 2.0,
    interval: float = 0.2,
    size: int = 64,
    family: str = "auto",
    df: bool = False,
) -> dict:
    """Send `count` echo requests and collect replies.

    Returns {"rtts": [ms...], "sent": n, "ip": str, "err": str|None}.
    Probes are spaced by `interval` so the RTT spread reflects the link's
    real behaviour over time rather than one instantaneous burst.
    """
    loop = asyncio.get_running_loop()

    try:
        ip, af = resolve(host, family)
    except socket.gaierror as exc:
        return {"rtts": [], "sent": 0, "ip": host, "err": f"dns: {exc}"}

    v6 = af == socket.AF_INET6
    try:
        sock, _is_raw = open_socket(af)
    except OSError as exc:
        return {
            "rtts": [],
            "sent": 0,
            "ip": ip,
            "err": f"socket: {exc} (need CAP_NET_RAW or net.ipv4.ping_group_range)",
        }

    if df:
        # Refuse to fragment, so an oversized probe fails with EMSGSIZE instead
        # of being silently split — that failure is the PMTU signal.
        try:
            if v6:
                sock.setsockopt(
                    socket.IPPROTO_IPV6, IPV6_MTU_DISCOVER, IPV6_PMTUDISC_DO
                )
            else:
                sock.setsockopt(socket.IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_DO)
        except OSError:
            pass

    ident = os.getpid() & 0xFFFF or random.randint(1, 0xFFFF)
    sent_at: dict[int, float] = {}
    rtts: list[float] = []
    seen: set[int] = set()
    err: str | None = None
    done = loop.create_future()

    def _on_readable() -> None:
        try:
            while True:
                try:
                    data, _addr = sock.recvfrom(2048)
                except BlockingIOError:
                    return
                except OSError:
                    return
                now = time.perf_counter()
                parsed = _parse_reply(data, af)
                if not parsed:
                    continue
                itype, seq, payload = parsed
                if itype not in (ICMP_ECHO_REPLY, ICMPV6_ECHO_REPLY):
                    continue
                if not payload.startswith(MAGIC):
                    continue
                if seq in seen or seq not in sent_at:
                    continue
                seen.add(seq)
                rtts.append((now - sent_at[seq]) * 1000.0)
                if len(seen) == count and not done.done():
                    done.set_result(True)
        except Exception:  # noqa: BLE001 - reader must never kill the loop
            return

    loop.add_reader(sock.fileno(), _on_readable)
    sent = 0
    try:
        for seq in range(count):
            pkt = _build_packet(ident, seq, size, v6)
            try:
                sock.sendto(pkt, (ip, 0))
                sent_at[seq] = time.perf_counter()
                sent += 1
            except OSError as exc:
                # EMSGSIZE with DF set is the signal PMTU discovery is looking for.
                err = f"send: {exc}"
                break
            if seq < count - 1:
                await asyncio.sleep(interval)

        if sent:
            try:
                await asyncio.wait_for(asyncio.shield(done), timeout=timeout)
            except asyncio.TimeoutError:
                pass
    finally:
        try:
            loop.remove_reader(sock.fileno())
        except Exception:  # noqa: BLE001
            pass
        sock.close()

    if not rtts and not err:
        err = "no reply"

    return {"rtts": rtts, "sent": sent, "ip": ip, "err": err}


async def ping_once_df(host: str, size: int, timeout: float = 1.5) -> bool:
    """One don't-fragment echo of `size` payload bytes. True if it made it."""
    res = await ping(host, count=1, timeout=timeout, size=size, df=True, interval=0)
    return bool(res["rtts"])


def overhead_for(host: str, family: str = "auto") -> int:
    """Header bytes that sit in front of the payload we control."""
    try:
        _ip, af = resolve(host, family)
    except socket.gaierror:
        return OVERHEAD[socket.AF_INET]
    return OVERHEAD.get(af, 28)
