"""Tunnel interface state and counters, read straight from sysfs.

Rates are derived by differencing against the previous poll, which also lets
us spot counter resets (an interface that bounced) and report link flaps.
"""
from __future__ import annotations

import os
import time

# Overridable so the Linux sysfs layout can be exercised in tests, and so an
# unusual mount point can be pointed at without rebuilding the image.
SYS = os.environ.get("SYS_NET_PATH", "/sys/class/net")

COUNTERS = (
    "rx_bytes",
    "tx_bytes",
    "rx_packets",
    "tx_packets",
    "rx_errors",
    "tx_errors",
    "rx_dropped",
    "tx_dropped",
)


def exists(name: str) -> bool:
    return os.path.isdir(os.path.join(SYS, name))


def _read_int(path: str) -> int | None:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return int(fh.read().strip())
    except (OSError, ValueError):
        return None


def _read_str(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return ""


def snapshot(name: str) -> dict:
    """Raw counters and link state for one interface."""
    base = os.path.join(SYS, name)
    if not os.path.isdir(base):
        return {"exists": False, "up": 0, "err": f"interface {name} not found"}

    operstate = _read_str(os.path.join(base, "operstate"))
    carrier = _read_int(os.path.join(base, "carrier"))

    # Point-to-point tunnels (gre/ipip/sit) frequently report "unknown"
    # rather than "up" — treat that as up when carrier agrees.
    up = 1 if operstate == "up" or (operstate == "unknown" and carrier == 1) else 0

    out: dict = {
        "exists": True,
        "ts": int(time.time()),
        "up": up,
        "operstate": operstate or "unknown",
        "mtu": _read_int(os.path.join(base, "mtu")),
        "err": None,
    }
    stats = os.path.join(base, "statistics")
    for c in COUNTERS:
        out[c] = _read_int(os.path.join(stats, c))
    return out


class IfaceTracker:
    """Turns successive sysfs snapshots into per-second rates."""

    def __init__(self, name: str):
        self.name = name
        self._prev: dict | None = None
        self._prev_t: float = 0.0
        self.flaps: int = 0
        self.last_up: int | None = None
        self.last_change: int = int(time.time())

    def poll(self) -> dict:
        now = time.monotonic()
        snap = snapshot(self.name)

        if snap.get("up") is not None and self.last_up is not None:
            if snap["up"] != self.last_up:
                self.flaps += 1
                self.last_change = int(time.time())
        if snap.get("exists"):
            self.last_up = snap["up"]

        rates = {"rx_bps": None, "tx_bps": None, "rx_pps": None, "tx_pps": None}
        if self._prev and snap.get("exists"):
            dt = now - self._prev_t
            if dt > 0:
                for src, dst, mult in (
                    ("rx_bytes", "rx_bps", 8),   # bytes/s -> bits/s
                    ("tx_bytes", "tx_bps", 8),
                    ("rx_packets", "rx_pps", 1),
                    ("tx_packets", "tx_pps", 1),
                ):
                    a, b = self._prev.get(src), snap.get(src)
                    if a is None or b is None:
                        continue
                    delta = b - a
                    if delta < 0:  # counter reset — interface bounced
                        continue
                    rates[dst] = round(delta * mult / dt, 2)

        if snap.get("exists"):
            self._prev = snap
            self._prev_t = now

        snap.update(rates)
        snap["flaps"] = self.flaps
        snap["last_change"] = self.last_change
        return snap
