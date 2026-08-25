"""Telegram bot: alert delivery plus an interactive command interface.

Egress note for restricted deployments
--------------------------------------
Server A cannot reach api.telegram.org directly. Two supported routes, both
of which keep Server A from ever talking to Telegram itself:

  1. `api_base` -> an HTTP relay on Server B, reached over the tunnel
     (relay/docker-compose.yml). Requests go to
     http://<B-tunnel-ip>:8081/bot<TOKEN>/<method>, and B forwards to
     api.telegram.org over its clean transit. Preferred: no SOCKS stack,
     and it fails loudly when the tunnel is down.

  2. `proxy` -> a SOCKS5/HTTP proxy on Server B.

Either way, if the tunnel is down the alert cannot be delivered. Undelivered
alerts are queued and flushed on the next successful send, so a tunnel
outage still gets reported once connectivity returns.
"""
from __future__ import annotations

import asyncio
import html
import logging
import time
from collections import deque
from typing import Any, Callable, Awaitable

import httpx

log = logging.getLogger("tunnelmon.telegram")

MAX_QUEUE = 50
MAX_MSG = 3900  # Telegram's hard limit is 4096

# getUpdates is meant to block for POLL_TIMEOUT seconds when idle. If
# something in the path answers immediately instead — a relay that buffers,
# a proxy that does not support long polling — an unguarded loop would spin
# at full speed and hammer Server B. Never cycle faster than this.
POLL_TIMEOUT = 25
MIN_POLL_CYCLE = 2.0


def esc(s: Any) -> str:
    return html.escape(str(s), quote=False)


class TelegramBot:
    def __init__(self, cfg, store, provider):
        self.cfg = cfg
        self.store = store
        self.provider = provider          # supplies live data for commands
        self.enabled = cfg.tg_enabled
        self.base = f"{cfg.tg_api_base}/bot{cfg.tg_token}"
        self.chat_id = cfg.tg_chat_id
        self.allowed = set(cfg.tg_allowed or ([cfg.tg_chat_id] if cfg.tg_chat_id else []))
        self.queue: deque[tuple[float, str]] = deque(maxlen=MAX_QUEUE)
        self.offset: int | None = None
        self.last_error: str | None = None
        self.last_ok: float | None = None
        self.sent_count = 0
        self._client: httpx.AsyncClient | None = None

    # ------------------------------------------------------------------ http

    def _make_client(self) -> httpx.AsyncClient:
        kwargs: dict[str, Any] = {"timeout": httpx.Timeout(40.0, connect=15.0)}
        if self.cfg.tg_proxy:
            kwargs["proxy"] = self.cfg.tg_proxy
        return httpx.AsyncClient(**kwargs)

    async def client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = self._make_client()
        return self._client

    async def close(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def _call(self, method: str, payload: dict | None = None, timeout: float | None = None):
        cli = await self.client()
        url = f"{self.base}/{method}"
        try:
            r = await cli.post(url, json=payload or {}, timeout=timeout)
            data = r.json()
            if not data.get("ok"):
                self.last_error = str(data.get("description", "unknown"))[:300]
                return None
            self.last_error = None
            self.last_ok = time.time()
            return data.get("result")
        except (httpx.HTTPError, ValueError) as exc:
            self.last_error = f"{type(exc).__name__}: {exc}"[:300]
            return None

    # ------------------------------------------------------------- sending

    async def send(self, text: str, severity: str = "info", chat_id: str | None = None) -> bool:
        """Send a message, queueing it for retry if the path is down."""
        if not self.enabled:
            return False
        target = chat_id or self.chat_id
        if not target:
            return False

        if len(text) > MAX_MSG:
            text = text[:MAX_MSG] + "\n…(truncated)"

        # Drain the backlog first. Sending the new message ahead of it would
        # deliver "tunnel recovered" before the outage alert that caused it,
        # which reads as nonsense in the middle of an incident.
        if self.queue and chat_id is None:
            await self._flush_queue(target)

        ok = await self._call(
            "sendMessage",
            {
                "chat_id": target,
                "text": text,
                "parse_mode": "HTML",
                "disable_web_page_preview": True,
            },
        ) is not None

        if ok:
            self.sent_count += 1
        elif chat_id is None:
            # Only queue broadcast alerts, not command replies.
            self.queue.append((time.time(), text))
            log.warning("telegram send failed (%s) — queued (%d)", self.last_error, len(self.queue))
        return ok

    async def _flush_queue(self, target: str) -> None:
        if not self.queue:
            return
        pending = list(self.queue)
        self.queue.clear()
        for idx, (ts, text) in enumerate(pending):
            age = int(time.time() - ts)
            stamped = f"⏳ <i>delayed {_age(age)} (delivery path was down)</i>\n\n{text}"
            res = await self._call(
                "sendMessage",
                {
                    "chat_id": target,
                    "text": stamped[:MAX_MSG],
                    "parse_mode": "HTML",
                    "disable_web_page_preview": True,
                },
            )
            if res is None:
                # Path went down again mid-flush. Restore everything still
                # undelivered, in order — dropping the tail here would lose
                # exactly the alerts an outage was meant to report.
                self.queue.extendleft(reversed(pending[idx:]))
                return
            self.sent_count += 1
            await asyncio.sleep(0.4)

    # ------------------------------------------------------------ polling

    async def poll_loop(self, stop: asyncio.Event) -> None:
        """Long-poll getUpdates and dispatch commands."""
        if not (self.enabled and self.cfg.tg_commands):
            return
        log.info("telegram command polling started via %s", self.cfg.tg_api_base)
        backoff = 2.0
        while not stop.is_set():
            payload: dict[str, Any] = {
                "timeout": POLL_TIMEOUT,
                "allowed_updates": ["message"],
            }
            if self.offset is not None:
                payload["offset"] = self.offset

            started = time.monotonic()
            updates = await self._call("getUpdates", payload, timeout=POLL_TIMEOUT + 15)
            elapsed = time.monotonic() - started

            if updates is None:
                # Path down (tunnel outage) — back off rather than hammering.
                await _sleep_or_stop(stop, backoff)
                backoff = min(backoff * 2, 60.0)
                continue
            backoff = 2.0

            if not updates and elapsed < MIN_POLL_CYCLE:
                # Returned early with nothing — enforce the floor.
                await _sleep_or_stop(stop, MIN_POLL_CYCLE - elapsed)

            for upd in updates:
                self.offset = upd["update_id"] + 1
                msg = upd.get("message") or {}
                text = (msg.get("text") or "").strip()
                chat = str((msg.get("chat") or {}).get("id", ""))
                if not text or not chat:
                    continue
                if self.allowed and chat not in self.allowed:
                    log.warning("ignoring command from unauthorised chat %s", chat)
                    continue
                try:
                    await self.handle(text, chat)
                except Exception as exc:  # noqa: BLE001
                    log.exception("command failed")
                    await self.send(f"⚠️ Command failed: <code>{esc(exc)}</code>", chat_id=chat)

    # ----------------------------------------------------------- commands

    async def handle(self, text: str, chat: str) -> None:
        parts = text.split()
        cmd = parts[0].lower().split("@")[0]
        args = parts[1:]
        p = self.provider

        if cmd in ("/start", "/help"):
            await self.send(HELP, chat_id=chat)

        elif cmd == "/status":
            await self.send(await p.status_text(), chat_id=chat)

        elif cmd == "/targets":
            lines = ["<b>Configured targets</b>"]
            for t in self.cfg.targets:
                lines.append(f"• <code>{esc(t.id)}</code> — {esc(t.name)} ({esc(t.host)})")
            await self.send("\n".join(lines), chat_id=chat)

        elif cmd == "/stats":
            tid = args[0] if args else self._default_target()
            hours = int(args[1]) if len(args) > 1 and args[1].isdigit() else 24
            await self.send(await p.stats_text(tid, hours), chat_id=chat)

        elif cmd == "/events":
            n = int(args[0]) if args and args[0].isdigit() else 10
            await self.send(await p.events_text(n), chat_id=chat)

        elif cmd == "/ping":
            tid = args[0] if args else self._default_target()
            await self.send(f"⏳ Probing <code>{esc(tid)}</code>…", chat_id=chat)
            await self.send(await p.ping_text(tid), chat_id=chat)

        elif cmd == "/mtu":
            tid = args[0] if args else self._default_target()
            await self.send("⏳ Running path MTU discovery…", chat_id=chat)
            await self.send(await p.mtu_text(tid), chat_id=chat)

        elif cmd in ("/trace", "/traceroute"):
            tid = args[0] if args else self._default_target()
            await self.send("⏳ Tracing path…", chat_id=chat)
            await self.send(await p.trace_text(tid), chat_id=chat)

        elif cmd in ("/speed", "/iperf"):
            await self.send("⏳ Running throughput test…", chat_id=chat)
            await self.send(await p.iperf_text(), chat_id=chat)

        elif cmd in ("/iface", "/tunnel"):
            await self.send(await p.iface_text(), chat_id=chat)

        elif cmd == "/mute":
            mins = int(args[0]) if args and args[0].isdigit() else 60
            p.engine.mute(mins)
            await self.send(f"🔕 Alerts muted for <b>{mins}</b> minutes.", chat_id=chat)

        elif cmd == "/unmute":
            p.engine.unmute()
            await self.send("🔔 Alerts unmuted.", chat_id=chat)

        elif cmd == "/id":
            await self.send(f"This chat id: <code>{esc(chat)}</code>", chat_id=chat)

        else:
            await self.send(
                f"Unknown command <code>{esc(cmd)}</code>. Try /help", chat_id=chat
            )

    def _default_target(self) -> str:
        for t in self.cfg.targets:
            if t.kind == "tunnel":
                return t.id
        return self.cfg.targets[0].id if self.cfg.targets else ""


HELP = """<b>Tunnel Monitor bot</b>

/status — live health of every target
/stats [target] [hours] — aggregate stats (default 24h)
/events [n] — recent alerts and recoveries
/ping [target] — run a probe round right now
/mtu [target] — path MTU discovery over the tunnel
/trace [target] — ICMP traceroute
/speed — iperf3 throughput test
/iface — tunnel interface counters and IPsec SAs
/targets — list configured targets
/mute [minutes] — silence alerts (default 60)
/unmute — resume alerts
/id — show this chat id"""


def _age(seconds: int) -> str:
    if seconds < 60:
        return f"{seconds}s"
    if seconds < 3600:
        return f"{seconds // 60}m"
    return f"{seconds // 3600}h {(seconds % 3600) // 60}m"


async def _sleep_or_stop(stop: asyncio.Event, seconds: float) -> None:
    try:
        await asyncio.wait_for(stop.wait(), timeout=seconds)
    except asyncio.TimeoutError:
        pass
