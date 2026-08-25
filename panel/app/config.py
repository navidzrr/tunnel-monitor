"""Configuration loading: YAML file + environment overrides."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any

import yaml

DEFAULT_PATH = os.environ.get("CONFIG_PATH", "/config/config.yml")


@dataclass
class Target:
    id: str
    name: str
    host: str
    kind: str = "tunnel"
    interval: int = 10
    count: int = 10
    packet_size: int = 64
    timeout: float = 2.0
    tcp_port: int | None = None
    family: str = "auto"  # auto | ipv4 | ipv6


@dataclass
class Interface:
    name: str
    label: str = ""
    poll: int = 5


@dataclass
class Rule:
    id: str
    target: str
    metric: str
    op: str
    value: float
    for_seconds: int = 60
    severity: str = "warning"
    message: str = ""


@dataclass
class Config:
    raw: dict[str, Any] = field(default_factory=dict)
    targets: list[Target] = field(default_factory=list)
    interfaces: list[Interface] = field(default_factory=list)
    rules: list[Rule] = field(default_factory=list)

    # --- flat accessors, resolved once at load ---
    title: str = "Tunnel Monitor"
    listen: str = "0.0.0.0"
    port: int = 8088
    auth_user: str = ""
    auth_pass: str = ""
    db_path: str = "/data/tunnel.db"
    retention_days: int = 7
    rollup_retention_days: int = 180

    ipsec_enabled: bool = True
    ipsec_poll: int = 30
    ipsec_swanctl: bool = False

    iperf_enabled: bool = False
    iperf_host: str = ""
    iperf_port: int = 5201
    iperf_duration: int = 5
    iperf_interval: int = 0

    pmtu_enabled: bool = True
    pmtu_target: str = ""
    pmtu_interval: int = 900
    pmtu_low: int = 576
    pmtu_high: int = 1500

    alerts_enabled: bool = True
    renotify_seconds: int = 1800

    tg_enabled: bool = False
    tg_token: str = ""
    tg_chat_id: str = ""
    tg_api_base: str = "https://api.telegram.org"
    tg_proxy: str = ""
    tg_commands: bool = True
    tg_allowed: list[str] = field(default_factory=list)
    tg_digest_hour: int = -1

    def target(self, tid: str) -> Target | None:
        return next((t for t in self.targets if t.id == tid), None)


def _env(name: str, current: Any, cast=str) -> Any:
    v = os.environ.get(name)
    if v is None or v == "":
        return current
    if cast is bool:
        return v.strip().lower() in ("1", "true", "yes", "on")
    try:
        return cast(v)
    except (TypeError, ValueError):
        return current


def load(path: str | None = None) -> Config:
    path = path or DEFAULT_PATH
    with open(path, "r", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh) or {}

    cfg = Config(raw=raw)

    panel = raw.get("panel") or {}
    cfg.title = panel.get("title", cfg.title)
    cfg.listen = panel.get("listen", cfg.listen)
    cfg.port = int(panel.get("port", cfg.port))
    cfg.auth_user = panel.get("auth_user", "") or ""
    cfg.auth_pass = panel.get("auth_pass", "") or ""

    db = raw.get("database") or {}
    cfg.db_path = db.get("path", cfg.db_path)
    cfg.retention_days = int(db.get("retention_days", cfg.retention_days))
    cfg.rollup_retention_days = int(
        db.get("rollup_retention_days", cfg.rollup_retention_days)
    )

    for t in raw.get("targets") or []:
        cfg.targets.append(
            Target(
                id=str(t["id"]),
                name=t.get("name", t["id"]),
                host=str(t["host"]),
                kind=t.get("kind", "tunnel"),
                interval=int(t.get("interval", 10)),
                count=int(t.get("count", 10)),
                packet_size=int(t.get("packet_size", 64)),
                timeout=float(t.get("timeout", 2.0)),
                tcp_port=int(t["tcp_port"]) if t.get("tcp_port") else None,
                family=t.get("family", "auto"),
            )
        )

    for i in raw.get("interfaces") or []:
        cfg.interfaces.append(
            Interface(
                name=str(i["name"]),
                label=i.get("label", i["name"]),
                poll=int(i.get("poll", 5)),
            )
        )

    ipsec = raw.get("ipsec") or {}
    cfg.ipsec_enabled = bool(ipsec.get("enabled", True))
    cfg.ipsec_poll = int(ipsec.get("poll", 30))
    cfg.ipsec_swanctl = bool(ipsec.get("swanctl", False))

    ip3 = raw.get("iperf") or {}
    cfg.iperf_enabled = bool(ip3.get("enabled", False))
    cfg.iperf_host = ip3.get("host", "") or ""
    cfg.iperf_port = int(ip3.get("port", 5201))
    cfg.iperf_duration = int(ip3.get("duration", 5))
    cfg.iperf_interval = int(ip3.get("interval", 0))

    pm = raw.get("pmtu") or {}
    cfg.pmtu_enabled = bool(pm.get("enabled", True))
    cfg.pmtu_target = pm.get("target", "") or ""
    cfg.pmtu_interval = int(pm.get("interval", 900))
    cfg.pmtu_low = int(pm.get("low", 576))
    cfg.pmtu_high = int(pm.get("high", 1500))

    al = raw.get("alerts") or {}
    cfg.alerts_enabled = bool(al.get("enabled", True))
    cfg.renotify_seconds = int(al.get("renotify_seconds", 1800))
    for r in al.get("rules") or []:
        cfg.rules.append(
            Rule(
                id=str(r["id"]),
                target=str(r["target"]),
                metric=str(r["metric"]),
                op=str(r["op"]),
                value=float(r["value"]),
                for_seconds=int(r.get("for_seconds", 60)),
                severity=r.get("severity", "warning"),
                message=r.get("message", ""),
            )
        )

    tg = raw.get("telegram") or {}
    cfg.tg_enabled = bool(tg.get("enabled", False))
    cfg.tg_token = tg.get("token", "") or ""
    cfg.tg_chat_id = str(tg.get("chat_id", "") or "")
    cfg.tg_api_base = (tg.get("api_base") or "https://api.telegram.org").rstrip("/")
    cfg.tg_proxy = tg.get("proxy", "") or ""
    cfg.tg_commands = bool(tg.get("commands", True))
    cfg.tg_allowed = [str(x) for x in (tg.get("allowed_chat_ids") or [])]
    cfg.tg_digest_hour = int(tg.get("daily_digest_hour", -1))

    # Environment overrides — these win over the file so secrets can live in .env
    cfg.port = _env("PANEL_PORT", cfg.port, int)
    cfg.auth_user = _env("PANEL_AUTH_USER", cfg.auth_user)
    cfg.auth_pass = _env("PANEL_AUTH_PASS", cfg.auth_pass)
    cfg.db_path = _env("DB_PATH", cfg.db_path)
    cfg.tg_token = _env("TELEGRAM_TOKEN", cfg.tg_token)
    cfg.tg_chat_id = _env("TELEGRAM_CHAT_ID", cfg.tg_chat_id)
    cfg.tg_api_base = _env("TELEGRAM_API_BASE", cfg.tg_api_base).rstrip("/")
    cfg.tg_proxy = _env("TELEGRAM_PROXY", cfg.tg_proxy)
    cfg.tg_enabled = _env("TELEGRAM_ENABLED", cfg.tg_enabled, bool)

    if cfg.tg_enabled and not (cfg.tg_token and cfg.tg_chat_id):
        cfg.tg_enabled = False

    if not cfg.tg_allowed and cfg.tg_chat_id:
        cfg.tg_allowed = [cfg.tg_chat_id]

    return cfg
