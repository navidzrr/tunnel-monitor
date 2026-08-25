"""Probe orchestration: one independent loop per target, plus interface,
IPsec, PMTU and throughput pollers. Also serves as the data provider that
backs both the HTTP API and the Telegram command handlers.
"""
from __future__ import annotations

import asyncio
import logging
import time
from typing import Any

from . import metrics
from .alerts import AlertEngine
from .probes import iface as ifprobe
from .probes import icmp, pathtools, tcp, tunnel

log = logging.getLogger("tunnelmon.scheduler")


class Monitor:
    def __init__(self, cfg, store):
        self.cfg = cfg
        self.store = store
        self.stop = asyncio.Event()
        self.tasks: list[asyncio.Task] = []
        self.bot = None  # injected by main

        self.live: dict[str, dict[str, Any]] = {}   # target_id -> newest sample
        self.iface_live: dict[str, dict[str, Any]] = {}
        self.trackers = {i.name: ifprobe.IfaceTracker(i.name) for i in cfg.interfaces}
        self.tunnel_info: dict[str, dict] = {}
        self.ipsec: dict[str, Any] = {}
        self.routes: dict[str, dict] = {}
        self.started = time.time()
        self.subscribers: set[asyncio.Queue] = set()

        self.engine = AlertEngine(cfg, store, self._notify)

    # ------------------------------------------------------------ lifecycle

    def start(self) -> None:
        for idx, t in enumerate(self.cfg.targets):
            self.tasks.append(
                asyncio.create_task(self._target_loop(t, idx), name=f"probe:{t.id}")
            )
        if self.cfg.interfaces:
            self.tasks.append(asyncio.create_task(self._iface_loop(), name="iface"))
        if self.cfg.ipsec_enabled:
            self.tasks.append(asyncio.create_task(self._ipsec_loop(), name="ipsec"))
        if self.cfg.pmtu_enabled and self.cfg.pmtu_target:
            self.tasks.append(asyncio.create_task(self._pmtu_loop(), name="pmtu"))
        if self.cfg.iperf_enabled and self.cfg.iperf_interval > 0:
            self.tasks.append(asyncio.create_task(self._iperf_loop(), name="iperf"))
        self.tasks.append(asyncio.create_task(self._maintenance_loop(), name="maintenance"))
        if self.cfg.tg_digest_hour >= 0:
            self.tasks.append(asyncio.create_task(self._digest_loop(), name="digest"))
        log.info("started %d background tasks", len(self.tasks))

    async def shutdown(self) -> None:
        self.stop.set()
        for t in self.tasks:
            t.cancel()
        await asyncio.gather(*self.tasks, return_exceptions=True)

    async def _notify(self, text: str, severity: str = "info") -> None:
        if self.bot is not None:
            await self.bot.send(text, severity)

    # ------------------------------------------------------------ pub/sub

    def subscribe(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=20)
        self.subscribers.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue) -> None:
        self.subscribers.discard(q)

    def _publish(self, kind: str, payload: dict) -> None:
        dead = []
        for q in self.subscribers:
            try:
                q.put_nowait({"type": kind, "data": payload})
            except asyncio.QueueFull:
                dead.append(q)
        for q in dead:
            self.subscribers.discard(q)

    # ------------------------------------------------------------ loops

    async def _target_loop(self, t, index: int = 0) -> None:
        # Stagger start-up so every target doesn't fire in the same instant and
        # skew each other's timings by competing for the socket layer.
        await _sleep_or_stop(self.stop, 0.5 + 0.4 * index)
        while not self.stop.is_set():
            begin = time.monotonic()
            try:
                await self.probe_target(t)
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001
                log.exception("probe loop error for %s", t.id)
            elapsed = time.monotonic() - begin
            await _sleep_or_stop(self.stop, max(1.0, t.interval - elapsed))

    async def probe_target(self, t) -> dict[str, Any]:
        """One probe round: ICMP, plus an optional TCP handshake."""
        # Spread the echo requests across ~60% of the interval so the RTT
        # spread reflects the link over time, not one instantaneous burst.
        spacing = min(0.5, max(0.05, (t.interval * 0.6) / max(1, t.count)))
        res = await icmp.ping(
            t.host,
            count=t.count,
            timeout=t.timeout,
            interval=spacing,
            size=t.packet_size,
            family=t.family,
        )
        row = metrics.summarize(res["rtts"], res["sent"])
        row["ts"] = int(time.time())
        row["err"] = res.get("err")
        row["ip"] = res.get("ip")

        if t.tcp_port:
            tr = await tcp.connect_ms(t.host, t.tcp_port, timeout=min(5.0, t.timeout * 2))
            row["tcp_ms"] = tr["ms"]
            row["tcp_ok"] = tr["ok"]
            row["tcp_err"] = tr["err"]

        row["target_id"] = t.id
        row["name"] = t.name
        row["host"] = t.host
        row["kind"] = t.kind
        row["grade"] = metrics.grade(row["loss"], row["rtt_avg"], row["jitter"])

        self.store.add_sample(t.id, row)
        self.live[t.id] = row
        self._publish("sample", row)
        await self.engine.evaluate(t.id, row)
        return row

    async def _iface_loop(self) -> None:
        poll = min((i.poll for i in self.cfg.interfaces), default=5)
        first = True
        while not self.stop.is_set():
            for spec in self.cfg.interfaces:
                tracker = self.trackers[spec.name]
                try:
                    snap = tracker.poll()
                except Exception:  # noqa: BLE001
                    log.exception("iface poll failed for %s", spec.name)
                    continue
                snap["label"] = spec.label or spec.name
                snap["iface"] = spec.name
                self.iface_live[spec.name] = snap
                if snap.get("exists") and not first:
                    self.store.add_iface(spec.name, snap)
                self._publish("iface", snap)

                if snap.get("exists") and spec.name not in self.tunnel_info:
                    try:
                        detail = await tunnel.link_detail(spec.name)
                        detail["addresses"] = await tunnel.addresses(spec.name)
                        self.tunnel_info[spec.name] = detail
                    except Exception:  # noqa: BLE001
                        pass
            first = False
            await _sleep_or_stop(self.stop, poll)

    async def _ipsec_loop(self) -> None:
        while not self.stop.is_set():
            try:
                state = await tunnel.xfrm_state()
                state["policies"] = await tunnel.xfrm_policy_count()
                if self.cfg.ipsec_swanctl:
                    state["swanctl"] = await tunnel.swanctl_sas()
                self.ipsec = state
            except Exception:  # noqa: BLE001
                log.exception("ipsec poll failed")

            # Confirm tunnel traffic actually leaves via the tunnel device.
            for t in self.cfg.targets:
                if t.kind == "tunnel":
                    try:
                        self.routes[t.id] = await tunnel.route_to(t.host)
                    except Exception:  # noqa: BLE001
                        pass
            await _sleep_or_stop(self.stop, self.cfg.ipsec_poll)

    async def _pmtu_loop(self) -> None:
        await _sleep_or_stop(self.stop, 15)
        while not self.stop.is_set():
            try:
                await self.run_pmtu()
            except Exception:  # noqa: BLE001
                log.exception("pmtu failed")
            await _sleep_or_stop(self.stop, self.cfg.pmtu_interval)

    async def run_pmtu(self, target_id: str | None = None) -> dict:
        tid = target_id or self.cfg.pmtu_target
        t = self.cfg.target(tid)
        if not t:
            return {"mtu": None, "err": f"unknown target {tid}"}
        res = await pathtools.discover_pmtu(t.host, self.cfg.pmtu_low, self.cfg.pmtu_high)
        if res.get("mtu"):
            self.store.add_pmtu(tid, res["mtu"], res.get("note") or "")
        res["target"] = tid
        self._publish("pmtu", res)
        return res

    async def _iperf_loop(self) -> None:
        await _sleep_or_stop(self.stop, 30)
        while not self.stop.is_set():
            try:
                await self.run_iperf()
            except Exception:  # noqa: BLE001
                log.exception("iperf failed")
            await _sleep_or_stop(self.stop, self.cfg.iperf_interval)

    async def run_iperf(self) -> dict:
        if not self.cfg.iperf_host:
            return {"err": "iperf host not configured"}
        up = await pathtools.iperf3(
            self.cfg.iperf_host, self.cfg.iperf_port, self.cfg.iperf_duration, reverse=False
        )
        down = await pathtools.iperf3(
            self.cfg.iperf_host, self.cfg.iperf_port, self.cfg.iperf_duration, reverse=True
        )
        res = {
            "up_mbps": up.get("mbps"),
            "down_mbps": down.get("mbps"),
            "retrans": up.get("retrans"),
            "err": up.get("err") or down.get("err"),
        }
        if res["up_mbps"] or res["down_mbps"]:
            self.store.add_throughput(
                self.cfg.iperf_host,
                res["up_mbps"] or 0,
                res["down_mbps"] or 0,
                res["retrans"] or 0,
            )
        self._publish("throughput", res)
        return res

    async def _maintenance_loop(self) -> None:
        while not self.stop.is_set():
            await _sleep_or_stop(self.stop, 3600)
            if self.stop.is_set():
                break
            try:
                self.store.rollup_and_prune(
                    self.cfg.retention_days, self.cfg.rollup_retention_days
                )
                log.info("rollup + prune complete")
            except Exception:  # noqa: BLE001
                log.exception("maintenance failed")

    async def _digest_loop(self) -> None:
        while not self.stop.is_set():
            await _sleep_or_stop(self.stop, 300)
            if self.stop.is_set():
                break
            now = time.localtime()
            key = f"digest:{now.tm_year}-{now.tm_yday}"
            if now.tm_hour != self.cfg.tg_digest_hour:
                continue
            if self.store.meta_get(key):
                continue
            self.store.meta_set(key, "1")
            try:
                await self._notify(await self.digest_text(), "info")
            except Exception:  # noqa: BLE001
                log.exception("digest failed")

    # ------------------------------------------------- data for API + bot

    def status(self) -> dict[str, Any]:
        targets = []
        for t in self.cfg.targets:
            row = dict(self.live.get(t.id) or {})
            row.setdefault("target_id", t.id)
            row.setdefault("name", t.name)
            row.setdefault("host", t.host)
            row.setdefault("kind", t.kind)
            row.setdefault("grade", "unknown")
            row["interval"] = t.interval
            row["tcp_port"] = t.tcp_port
            row["route"] = self.routes.get(t.id)
            pm = self.store.latest_pmtu(t.id)
            row["pmtu"] = pm["mtu"] if pm else None
            targets.append(row)

        ifaces = []
        for spec in self.cfg.interfaces:
            snap = dict(self.iface_live.get(spec.name) or {})
            snap.setdefault("iface", spec.name)
            snap.setdefault("label", spec.label or spec.name)
            snap["detail"] = self.tunnel_info.get(spec.name)
            ifaces.append(snap)

        return {
            "title": self.cfg.title,
            "now": int(time.time()),
            "uptime": int(time.time() - self.started),
            "targets": targets,
            "interfaces": ifaces,
            "ipsec": self.ipsec,
            "alerts": self.engine.snapshot(),
            "muted": self.engine.is_muted,
            "muted_until": int(self.engine.muted_until) or None,
            "telegram": {
                "enabled": bool(self.bot and self.bot.enabled),
                "api_base": self.cfg.tg_api_base,
                "proxy": bool(self.cfg.tg_proxy),
                "last_error": self.bot.last_error if self.bot else None,
                "last_ok": int(self.bot.last_ok) if (self.bot and self.bot.last_ok) else None,
                "queued": len(self.bot.queue) if self.bot else 0,
                "sent": self.bot.sent_count if self.bot else 0,
            },
        }

    # --------------------------------------------------- telegram renderers

    async def status_text(self) -> str:
        s = self.status()
        lines = [f"<b>{_e(s['title'])}</b> — status", ""]
        for t in s["targets"]:
            icon = {"good": "🟢", "warn": "🟡", "bad": "🟠", "down": "🔴"}.get(
                t.get("grade"), "⚪"
            )
            lines.append(f"{icon} <b>{_e(t.get('name'))}</b> <code>{_e(t.get('host'))}</code>")
            if t.get("rtt_avg") is not None:
                lines.append(
                    f"    rtt {t['rtt_avg']:.1f} ms (min {t.get('rtt_min', 0):.1f} / "
                    f"max {t.get('rtt_max', 0):.1f})"
                )
                lines.append(
                    f"    loss {t.get('loss', 0):.1f}%  jitter {t.get('jitter') or 0:.1f} ms"
                    f"  MOS {t.get('mos')}"
                )
                if t.get("tcp_ms"):
                    lines.append(f"    tcp/{t.get('tcp_port')} {t['tcp_ms']:.1f} ms")
            else:
                lines.append(f"    <i>no reply — {_e(t.get('err') or 'unknown')}</i>")
            if t.get("pmtu"):
                lines.append(f"    path MTU {t['pmtu']}")
            lines.append("")

        for i in s["interfaces"]:
            if not i.get("exists"):
                lines.append(f"🔴 <b>{_e(i.get('label'))}</b> — interface missing")
                continue
            state = "up" if i.get("up") else "DOWN"
            lines.append(
                f"{'🟢' if i.get('up') else '🔴'} <b>{_e(i.get('label'))}</b> ({_e(i.get('iface'))}) {state}"
            )
            lines.append(
                f"    ↓ {_bps(i.get('rx_bps'))}  ↑ {_bps(i.get('tx_bps'))}  mtu {i.get('mtu')}"
            )
            if i.get("flaps"):
                lines.append(f"    flaps since start: {i['flaps']}")

        ips = s.get("ipsec") or {}
        if ips.get("available"):
            lines.append(f"\n🔐 IPsec SAs: <b>{ips.get('count', 0)}</b>")

        firing = [a for a in s["alerts"] if a["firing"]]
        if firing:
            lines.append("\n<b>Active alerts</b>")
            for a in firing:
                lines.append(f"  🚨 {_e(a['message'] or a['id'])}")
        else:
            lines.append("\n✅ No active alerts")

        if s["muted"]:
            lines.append("🔕 <i>Alerts are muted</i>")
        return "\n".join(lines)

    async def stats_text(self, target_id: str, hours: int = 24) -> str:
        t = self.cfg.target(target_id)
        if not t:
            return f"Unknown target <code>{_e(target_id)}</code>. Try /targets"
        since = int(time.time()) - hours * 3600
        st = self.store.stats(target_id, since)
        if not st.get("rounds"):
            return f"No samples for <code>{_e(target_id)}</code> in the last {hours}h."
        return (
            f"<b>{_e(t.name)}</b> — last {hours}h\n\n"
            f"Availability: <b>{st.get('availability')}%</b>\n"
            f"Packet loss: <b>{st.get('loss')}%</b>\n"
            f"Latency avg/min/max: <b>{st.get('rtt_avg')}</b> / {st.get('rtt_min')} / "
            f"{st.get('rtt_max')} ms\n"
            f"Jitter avg: <b>{st.get('jitter')}</b> ms\n"
            f"MOS avg: <b>{st.get('mos')}</b>\n"
            f"Probe rounds: {st.get('rounds')} ({st.get('down_rounds')} with no reply)\n"
            f"Packets: {st.get('recv')}/{st.get('sent')} received"
        )

    async def events_text(self, n: int = 10) -> str:
        rows = self.store.events(limit=n)
        if not rows:
            return "No events recorded."
        lines = [f"<b>Last {len(rows)} events</b>", ""]
        for r in rows:
            icon = {"critical": "🚨", "warning": "⚠️", "info": "✅"}.get(r["severity"], "•")
            when = time.strftime("%m-%d %H:%M", time.localtime(r["ts"]))
            lines.append(f"{icon} <code>{when}</code> {_e(r['message'])}")
        return "\n".join(lines)

    async def ping_text(self, target_id: str) -> str:
        t = self.cfg.target(target_id)
        if not t:
            return f"Unknown target <code>{_e(target_id)}</code>"
        row = await self.probe_target(t)
        if row.get("rtt_avg") is None:
            return (
                f"🔴 <b>{_e(t.name)}</b> — no reply\n"
                f"<code>{_e(row.get('err') or 'timeout')}</code>"
            )
        return (
            f"<b>{_e(t.name)}</b> <code>{_e(t.host)}</code>\n\n"
            f"rtt min/avg/max: <b>{row['rtt_min']} / {row['rtt_avg']} / {row['rtt_max']}</b> ms\n"
            f"p95: {row['rtt_p95']} ms   mdev: {row['rtt_mdev']} ms\n"
            f"loss: <b>{row['loss']}%</b> ({row['recv']}/{row['sent']})\n"
            f"jitter: <b>{row['jitter']}</b> ms (rfc3550 {row['jitter_rfc']})\n"
            f"MOS: <b>{row['mos']}</b>"
            + (f"\ntcp/{t.tcp_port}: {row.get('tcp_ms')} ms" if t.tcp_port else "")
        )

    async def mtu_text(self, target_id: str) -> str:
        res = await self.run_pmtu(target_id)
        if not res.get("mtu"):
            return f"⚠️ PMTU discovery failed: <code>{_e(res.get('err'))}</code>"
        note = f"\n<i>{_e(res['note'])}</i>" if res.get("note") else ""
        advice = ""
        if res["mtu"] < 1400:
            advice = (
                "\n\n⚠️ Below 1400 — make sure MSS clamping is set on the tunnel, "
                "or large TCP flows will stall."
            )
        return f"<b>Path MTU to {_e(target_id)}: {res['mtu']} bytes</b>{note}{advice}"

    async def trace_text(self, target_id: str) -> str:
        t = self.cfg.target(target_id)
        if not t:
            return f"Unknown target <code>{_e(target_id)}</code>"
        res = await pathtools.traceroute(t.host)
        if res.get("err"):
            return f"⚠️ {_e(res['err'])}"
        lines = [f"<b>Traceroute to {_e(t.host)}</b>", "<pre>"]
        for h in res["hops"]:
            ip = h.get("ip") or "*"
            ms = f"{h['ms']:.1f} ms" if h.get("ms") is not None else "*"
            lines.append(f"{h['ttl']:2d}  {ip:<16} {ms}")
        lines.append("</pre>")
        return "\n".join(lines)

    async def iperf_text(self) -> str:
        if not self.cfg.iperf_enabled:
            return "iperf3 testing is disabled in config."
        res = await self.run_iperf()
        if res.get("err"):
            return f"⚠️ iperf3 failed: <code>{_e(res['err'])}</code>"
        return (
            f"<b>Throughput over tunnel</b>\n\n"
            f"↑ upload: <b>{res.get('up_mbps')}</b> Mbps\n"
            f"↓ download: <b>{res.get('down_mbps')}</b> Mbps\n"
            f"retransmits: {res.get('retrans')}"
        )

    async def iface_text(self) -> str:
        lines = ["<b>Tunnel interfaces</b>", ""]
        for spec in self.cfg.interfaces:
            snap = self.iface_live.get(spec.name) or {}
            if not snap.get("exists"):
                lines.append(f"🔴 <code>{_e(spec.name)}</code> — not present on this host")
                continue
            d = self.tunnel_info.get(spec.name) or {}
            lines.append(
                f"{'🟢' if snap.get('up') else '🔴'} <b>{_e(spec.label or spec.name)}</b> "
                f"<code>{_e(spec.name)}</code>"
            )
            if d.get("kind"):
                lines.append(
                    f"    type {_e(d['kind'])}  {_e(d.get('local'))} → {_e(d.get('remote'))}"
                )
            if d.get("addresses"):
                lines.append(f"    addr {_e(', '.join(d['addresses']))}")
            lines.append(f"    mtu {snap.get('mtu')}  state {_e(snap.get('operstate'))}")
            lines.append(f"    ↓ {_bps(snap.get('rx_bps'))}   ↑ {_bps(snap.get('tx_bps'))}")
            lines.append(
                f"    total ↓ {_bytes(snap.get('rx_bytes'))}  ↑ {_bytes(snap.get('tx_bytes'))}"
            )
            lines.append(
                f"    errors rx/tx {snap.get('rx_errors')}/{snap.get('tx_errors')}  "
                f"dropped {snap.get('rx_dropped')}/{snap.get('tx_dropped')}"
            )
            lines.append(f"    flaps since start: {snap.get('flaps', 0)}")
            lines.append("")

        ips = self.ipsec or {}
        if ips.get("available"):
            lines.append(f"🔐 <b>IPsec</b>: {ips.get('count', 0)} SAs, {ips.get('policies', 0)} policies")
            for sa in (ips.get("sas") or [])[:6]:
                lines.append(
                    f"    {_e(sa.get('src'))} → {_e(sa.get('dst'))} spi {_e(sa.get('spi'))} "
                    f"({_bytes(sa.get('bytes'))})"
                )
        return "\n".join(lines)

    async def digest_text(self) -> str:
        lines = ["<b>📊 Daily tunnel digest</b> — last 24h", ""]
        for t in self.cfg.targets:
            st = self.store.stats(t.id, int(time.time()) - 86400)
            if not st.get("rounds"):
                continue
            lines.append(
                f"<b>{_e(t.name)}</b>\n"
                f"  availability {st.get('availability')}%  loss {st.get('loss')}%\n"
                f"  rtt {st.get('rtt_avg')} ms  jitter {st.get('jitter')} ms  MOS {st.get('mos')}"
            )
        evs = self.store.events(limit=200, since=int(time.time()) - 86400)
        alerts = [e for e in evs if e["kind"] == "alert"]
        lines.append(f"\nAlerts in the last 24h: <b>{len(alerts)}</b>")
        return "\n".join(lines)


# ---------------------------------------------------------------- helpers


def _e(s: Any) -> str:
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _bps(v: float | None) -> str:
    if not v:
        return "0 bps"
    for unit in ("bps", "Kbps", "Mbps", "Gbps"):
        if v < 1000:
            return f"{v:.1f} {unit}"
        v /= 1000
    return f"{v:.1f} Tbps"


def _bytes(v: int | None) -> str:
    if not v:
        return "0 B"
    f = float(v)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if f < 1024:
            return f"{f:.1f} {unit}"
        f /= 1024
    return f"{f:.1f} PiB"


async def _sleep_or_stop(stop: asyncio.Event, seconds: float) -> None:
    try:
        await asyncio.wait_for(stop.wait(), timeout=max(0.1, seconds))
    except asyncio.TimeoutError:
        pass

