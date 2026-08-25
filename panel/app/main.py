"""FastAPI application: REST API, live WebSocket feed, and the static panel."""
from __future__ import annotations

import asyncio
import logging
import os
import secrets
import time
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.staticfiles import StaticFiles

from . import config as configmod
from .db import Store
from .scheduler import Monitor
from .telegram import TelegramBot

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
)
log = logging.getLogger("tunnelmon")

STATIC_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "static")

cfg = configmod.load()
store = Store(cfg.db_path)
monitor = Monitor(cfg, store)

RANGES = {
    "5m": 300, "15m": 900, "1h": 3600, "6h": 21600,
    "12h": 43200, "24h": 86400, "3d": 259200, "7d": 604800, "30d": 2592000,
}


@asynccontextmanager
async def lifespan(app: FastAPI):
    bot = TelegramBot(cfg, store, monitor)
    monitor.bot = bot
    monitor.start()

    poll_task = None
    if bot.enabled:
        poll_task = asyncio.create_task(bot.poll_loop(monitor.stop))
        boot = (
            f"🟢 <b>Tunnel Monitor started</b>\n"
            f"{_esc(cfg.title)}\n"
            f"Watching {len(cfg.targets)} target(s), "
            f"{len(cfg.interfaces)} interface(s).\n"
            f"Send /help for commands."
        )
        asyncio.create_task(bot.send(boot, "info"))
    else:
        log.warning("Telegram disabled — set token and chat_id to enable alerts")

    log.info("panel ready on port %s", cfg.port)
    try:
        yield
    finally:
        await monitor.shutdown()
        if poll_task:
            poll_task.cancel()
        await bot.close()
        store.close()


app = FastAPI(title="Tunnel Monitor", lifespan=lifespan, docs_url=None, redoc_url=None)
security = HTTPBasic(auto_error=False)


def auth(credentials: HTTPBasicCredentials = Depends(security)):
    """HTTP basic auth, enabled only when a user is configured."""
    if not cfg.auth_user:
        return True
    if credentials is None:
        raise HTTPException(401, "auth required", {"WWW-Authenticate": "Basic"})
    ok_user = secrets.compare_digest(credentials.username, cfg.auth_user)
    ok_pass = secrets.compare_digest(credentials.password, cfg.auth_pass)
    if not (ok_user and ok_pass):
        raise HTTPException(401, "invalid credentials", {"WWW-Authenticate": "Basic"})
    return True


def _window(request: Request) -> tuple[int, int]:
    rng = request.query_params.get("range", "1h")
    span = RANGES.get(rng, 3600)
    until = int(time.time())
    return until - span, until


WS_TOKEN_TTL = 60  # seconds
_ws_tokens: dict[str, float] = {}


def _reap_tokens() -> None:
    now = time.time()
    for k in [k for k, exp in _ws_tokens.items() if exp < now]:
        _ws_tokens.pop(k, None)


# ------------------------------------------------------------------ routes


@app.get("/api/health")
async def health():
    return {"ok": True, "uptime": int(time.time() - monitor.started)}


@app.get("/api/status")
async def api_status(_=Depends(auth)):
    return monitor.status()


@app.get("/api/targets")
async def api_targets(_=Depends(auth)):
    return [
        {
            "id": t.id, "name": t.name, "host": t.host, "kind": t.kind,
            "interval": t.interval, "count": t.count, "tcp_port": t.tcp_port,
        }
        for t in cfg.targets
    ]


@app.get("/api/series/{target_id}")
async def api_series(target_id: str, request: Request, _=Depends(auth)):
    if not cfg.target(target_id):
        raise HTTPException(404, "unknown target")
    since, until = _window(request)
    return {
        "target": target_id,
        "since": since,
        "until": until,
        "points": store.series(target_id, since, until),
    }


@app.get("/api/iface/{name}/series")
async def api_iface_series(name: str, request: Request, _=Depends(auth)):
    since, until = _window(request)
    return {
        "iface": name,
        "since": since,
        "until": until,
        "points": store.iface_series(name, since, until),
    }


@app.get("/api/events")
async def api_events(limit: int = 100, _=Depends(auth)):
    return store.events(limit=min(limit, 500))


@app.get("/api/stats/{target_id}")
async def api_stats(target_id: str, hours: int = 24, _=Depends(auth)):
    if not cfg.target(target_id):
        raise HTTPException(404, "unknown target")
    return store.stats(target_id, int(time.time()) - hours * 3600)


@app.post("/api/probe/{target_id}")
async def api_probe(target_id: str, _=Depends(auth)):
    t = cfg.target(target_id)
    if not t:
        raise HTTPException(404, "unknown target")
    return await monitor.probe_target(t)


@app.post("/api/pmtu/{target_id}")
async def api_pmtu(target_id: str, _=Depends(auth)):
    if not cfg.target(target_id):
        raise HTTPException(404, "unknown target")
    return await monitor.run_pmtu(target_id)


@app.get("/api/traceroute/{target_id}")
async def api_traceroute(target_id: str, _=Depends(auth)):
    from .probes import pathtools

    t = cfg.target(target_id)
    if not t:
        raise HTTPException(404, "unknown target")
    return await pathtools.traceroute(t.host)


@app.post("/api/iperf")
async def api_iperf(_=Depends(auth)):
    if not cfg.iperf_enabled:
        raise HTTPException(400, "iperf disabled in config")
    return await monitor.run_iperf()


@app.post("/api/mute")
async def api_mute(minutes: int = 60, _=Depends(auth)):
    monitor.engine.mute(minutes)
    return {"muted": True, "until": int(monitor.engine.muted_until)}


@app.post("/api/unmute")
async def api_unmute(_=Depends(auth)):
    monitor.engine.unmute()
    return {"muted": False}


@app.post("/api/telegram/test")
async def api_tg_test(_=Depends(auth)):
    """Verify the Telegram egress path (relay on B, or proxy) end to end."""
    if not (monitor.bot and monitor.bot.enabled):
        raise HTTPException(400, "telegram not configured")
    ok = await monitor.bot.send(
        "🧪 <b>Test message</b> from Tunnel Monitor.\n"
        f"Egress path: <code>{_esc(cfg.tg_api_base)}</code>"
        + (f"\nProxy: <code>{_esc(cfg.tg_proxy)}</code>" if cfg.tg_proxy else "")
    )
    return {"ok": ok, "error": monitor.bot.last_error}


@app.get("/api/wstoken")
async def api_wstoken(_=Depends(auth)):
    """Mint a short-lived token for the WebSocket handshake.

    Browsers don't send basic-auth credentials on WebSocket upgrades, so the
    already-authenticated page trades its session for a single-use token
    rather than putting the password in a URL (where it would land in logs).
    """
    if not cfg.auth_user:
        return {"token": ""}
    tok = secrets.token_urlsafe(24)
    _ws_tokens[tok] = time.time() + WS_TOKEN_TTL
    _reap_tokens()
    return {"token": tok, "ttl": WS_TOKEN_TTL}


@app.websocket("/ws")
async def ws(sock: WebSocket):
    if cfg.auth_user:
        tok = sock.query_params.get("token", "")
        expiry = _ws_tokens.pop(tok, None)
        if expiry is None or expiry < time.time():
            await sock.close(code=1008)
            return

    await sock.accept()
    q = monitor.subscribe()
    try:
        await sock.send_json({"type": "status", "data": monitor.status()})
        while True:
            try:
                msg = await asyncio.wait_for(q.get(), timeout=20.0)
                await sock.send_json(msg)
            except asyncio.TimeoutError:
                await sock.send_json({"type": "ping", "data": {"ts": int(time.time())}})
    except (WebSocketDisconnect, RuntimeError):
        pass
    finally:
        monitor.unsubscribe(q)


@app.get("/")
async def index(_=Depends(auth)):
    return FileResponse(os.path.join(STATIC_DIR, "index.html"))


@app.exception_handler(404)
async def not_found(_request: Request, _exc):
    return JSONResponse({"error": "not found"}, status_code=404)


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


def _esc(s) -> str:
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
