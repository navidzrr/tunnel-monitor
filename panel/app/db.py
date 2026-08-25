"""SQLite persistence: raw samples, hourly rollups, interface counters, events."""
from __future__ import annotations

import os
import sqlite3
import threading
import time
from typing import Any

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;

CREATE TABLE IF NOT EXISTS samples (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id  TEXT    NOT NULL,
    ts         INTEGER NOT NULL,
    sent       INTEGER,
    recv       INTEGER,
    loss       REAL,
    rtt_min    REAL,
    rtt_avg    REAL,
    rtt_max    REAL,
    rtt_mdev   REAL,
    rtt_p50    REAL,
    rtt_p95    REAL,
    rtt_p99    REAL,
    jitter     REAL,
    jitter_rfc REAL,
    mos        REAL,
    tcp_ms     REAL,
    up         INTEGER,
    err        TEXT
);
CREATE INDEX IF NOT EXISTS ix_samples_target_ts ON samples(target_id, ts);

CREATE TABLE IF NOT EXISTS samples_hourly (
    target_id  TEXT    NOT NULL,
    ts         INTEGER NOT NULL,
    rounds     INTEGER,
    sent       INTEGER,
    recv       INTEGER,
    loss       REAL,
    rtt_min    REAL,
    rtt_avg    REAL,
    rtt_max    REAL,
    rtt_p95    REAL,
    jitter     REAL,
    mos        REAL,
    up_ratio   REAL,
    PRIMARY KEY (target_id, ts)
);

CREATE TABLE IF NOT EXISTS iface_samples (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    iface       TEXT    NOT NULL,
    ts          INTEGER NOT NULL,
    up          INTEGER,
    mtu         INTEGER,
    rx_bytes    INTEGER,
    tx_bytes    INTEGER,
    rx_packets  INTEGER,
    tx_packets  INTEGER,
    rx_errors   INTEGER,
    tx_errors   INTEGER,
    rx_dropped  INTEGER,
    tx_dropped  INTEGER,
    rx_bps      REAL,
    tx_bps      REAL,
    rx_pps      REAL,
    tx_pps      REAL
);
CREATE INDEX IF NOT EXISTS ix_iface_ts ON iface_samples(iface, ts);

CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          INTEGER NOT NULL,
    target_id   TEXT,
    rule_id     TEXT,
    kind        TEXT,
    severity    TEXT,
    message     TEXT,
    value       REAL,
    resolved_ts INTEGER
);
CREATE INDEX IF NOT EXISTS ix_events_ts ON events(ts DESC);

CREATE TABLE IF NOT EXISTS pmtu (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    ts     INTEGER NOT NULL,
    target TEXT,
    mtu    INTEGER,
    note   TEXT
);

CREATE TABLE IF NOT EXISTS throughput (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts        INTEGER NOT NULL,
    target    TEXT,
    up_mbps   REAL,
    down_mbps REAL,
    retrans   INTEGER,
    note      TEXT
);

CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT
);
"""

_SAMPLE_COLS = (
    "target_id, ts, sent, recv, loss, rtt_min, rtt_avg, rtt_max, rtt_mdev, "
    "rtt_p50, rtt_p95, rtt_p99, jitter, jitter_rfc, mos, tcp_ms, up, err"
)


class Store:
    def __init__(self, path: str):
        self.path = path
        parent = os.path.dirname(path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._conn.commit()

    # ---------------------------------------------------------- writes

    def add_sample(self, target_id: str, row: dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                f"INSERT INTO samples ({_SAMPLE_COLS}) VALUES "
                "(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    target_id,
                    int(row.get("ts") or time.time()),
                    row.get("sent"),
                    row.get("recv"),
                    row.get("loss"),
                    row.get("rtt_min"),
                    row.get("rtt_avg"),
                    row.get("rtt_max"),
                    row.get("rtt_mdev"),
                    row.get("rtt_p50"),
                    row.get("rtt_p95"),
                    row.get("rtt_p99"),
                    row.get("jitter"),
                    row.get("jitter_rfc"),
                    row.get("mos"),
                    row.get("tcp_ms"),
                    row.get("up"),
                    row.get("err"),
                ),
            )
            self._conn.commit()

    def add_iface(self, iface: str, row: dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO iface_samples (iface, ts, up, mtu, rx_bytes, tx_bytes,"
                " rx_packets, tx_packets, rx_errors, tx_errors, rx_dropped,"
                " tx_dropped, rx_bps, tx_bps, rx_pps, tx_pps)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    iface,
                    int(row.get("ts") or time.time()),
                    row.get("up"),
                    row.get("mtu"),
                    row.get("rx_bytes"),
                    row.get("tx_bytes"),
                    row.get("rx_packets"),
                    row.get("tx_packets"),
                    row.get("rx_errors"),
                    row.get("tx_errors"),
                    row.get("rx_dropped"),
                    row.get("tx_dropped"),
                    row.get("rx_bps"),
                    row.get("tx_bps"),
                    row.get("rx_pps"),
                    row.get("tx_pps"),
                ),
            )
            self._conn.commit()

    def add_event(
        self,
        kind: str,
        severity: str,
        message: str,
        target_id: str = "",
        rule_id: str = "",
        value: float | None = None,
    ) -> int:
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO events (ts, target_id, rule_id, kind, severity, message, value)"
                " VALUES (?,?,?,?,?,?,?)",
                (int(time.time()), target_id, rule_id, kind, severity, message, value),
            )
            self._conn.commit()
            return int(cur.lastrowid or 0)

    def resolve_event(self, event_id: int) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE events SET resolved_ts=? WHERE id=? AND resolved_ts IS NULL",
                (int(time.time()), event_id),
            )
            self._conn.commit()

    def add_pmtu(self, target: str, mtu: int, note: str = "") -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO pmtu (ts, target, mtu, note) VALUES (?,?,?,?)",
                (int(time.time()), target, mtu, note),
            )
            self._conn.commit()

    def add_throughput(
        self, target: str, up_mbps: float, down_mbps: float, retrans: int, note: str = ""
    ) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO throughput (ts, target, up_mbps, down_mbps, retrans, note)"
                " VALUES (?,?,?,?,?,?)",
                (int(time.time()), target, up_mbps, down_mbps, retrans, note),
            )
            self._conn.commit()

    # ---------------------------------------------------------- reads

    def _q(self, sql: str, args: tuple = ()) -> list[dict[str, Any]]:
        with self._lock:
            cur = self._conn.execute(sql, args)
            return [dict(r) for r in cur.fetchall()]

    def latest(self, target_id: str) -> dict[str, Any] | None:
        rows = self._q(
            "SELECT * FROM samples WHERE target_id=? ORDER BY ts DESC LIMIT 1",
            (target_id,),
        )
        return rows[0] if rows else None

    def series(self, target_id: str, since: int, until: int, limit: int = 3000):
        """Raw samples if the window is short, hourly rollups if it is long."""
        span = until - since
        if span > 86400 * 2:
            return self._q(
                "SELECT ts, loss, rtt_min, rtt_avg, rtt_max, rtt_p95, jitter, mos,"
                " up_ratio AS up FROM samples_hourly"
                " WHERE target_id=? AND ts BETWEEN ? AND ? ORDER BY ts",
                (target_id, since, until),
            )
        rows = self._q(
            "SELECT ts, loss, rtt_min, rtt_avg, rtt_max, rtt_p50, rtt_p95, rtt_p99,"
            " jitter, jitter_rfc, mos, tcp_ms, up, sent, recv FROM samples"
            " WHERE target_id=? AND ts BETWEEN ? AND ? ORDER BY ts",
            (target_id, since, until),
        )
        return _decimate(rows, limit)

    def iface_series(self, iface: str, since: int, until: int, limit: int = 3000):
        rows = self._q(
            "SELECT ts, up, rx_bps, tx_bps, rx_pps, tx_pps, rx_errors, tx_errors,"
            " rx_dropped, tx_dropped, rx_bytes, tx_bytes, mtu FROM iface_samples"
            " WHERE iface=? AND ts BETWEEN ? AND ? ORDER BY ts",
            (iface, since, until),
        )
        return _decimate(rows, limit)

    def iface_latest(self, iface: str) -> dict[str, Any] | None:
        rows = self._q(
            "SELECT * FROM iface_samples WHERE iface=? ORDER BY ts DESC LIMIT 1",
            (iface,),
        )
        return rows[0] if rows else None

    def events(self, limit: int = 100, since: int | None = None):
        if since is not None:
            return self._q(
                "SELECT * FROM events WHERE ts>=? ORDER BY ts DESC LIMIT ?",
                (since, limit),
            )
        return self._q("SELECT * FROM events ORDER BY ts DESC LIMIT ?", (limit,))

    def open_events(self):
        return self._q("SELECT * FROM events WHERE resolved_ts IS NULL ORDER BY ts DESC")

    def stats(self, target_id: str, since: int) -> dict[str, Any]:
        """Aggregate summary over a window — what the bot's /stats reports."""
        rows = self._q(
            "SELECT COUNT(*) AS rounds, SUM(sent) AS sent, SUM(recv) AS recv,"
            " AVG(rtt_avg) AS rtt_avg, MIN(rtt_min) AS rtt_min, MAX(rtt_max) AS rtt_max,"
            " AVG(jitter) AS jitter, AVG(mos) AS mos,"
            " AVG(CASE WHEN up=1 THEN 1.0 ELSE 0.0 END) AS availability,"
            " SUM(CASE WHEN up=0 THEN 1 ELSE 0 END) AS down_rounds"
            " FROM samples WHERE target_id=? AND ts>=?",
            (target_id, since),
        )
        r = rows[0] if rows else {}
        sent = r.get("sent") or 0
        recv = r.get("recv") or 0
        r["loss"] = round((1 - recv / sent) * 100, 2) if sent else None
        for k in ("rtt_avg", "rtt_min", "rtt_max", "jitter", "mos"):
            if r.get(k) is not None:
                r[k] = round(r[k], 2)
        if r.get("availability") is not None:
            r["availability"] = round(r["availability"] * 100, 3)
        return r

    def latest_pmtu(self, target: str) -> dict[str, Any] | None:
        rows = self._q(
            "SELECT * FROM pmtu WHERE target=? ORDER BY ts DESC LIMIT 1", (target,)
        )
        return rows[0] if rows else None

    def latest_throughput(self, target: str) -> dict[str, Any] | None:
        rows = self._q(
            "SELECT * FROM throughput WHERE target=? ORDER BY ts DESC LIMIT 1", (target,)
        )
        return rows[0] if rows else None

    def meta_get(self, key: str) -> str | None:
        rows = self._q("SELECT value FROM meta WHERE key=?", (key,))
        return rows[0]["value"] if rows else None

    def meta_set(self, key: str, value: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO meta (key,value) VALUES (?,?)"
                " ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, value),
            )
            self._conn.commit()

    # ---------------------------------------------------------- maintenance

    def rollup_and_prune(self, retention_days: int, rollup_retention_days: int) -> None:
        """Fold aged raw samples into hourly buckets, then drop what's expired."""
        now = int(time.time())
        cutoff = now - retention_days * 86400
        with self._lock:
            self._conn.execute(
                "INSERT INTO samples_hourly"
                " (target_id, ts, rounds, sent, recv, loss, rtt_min, rtt_avg,"
                "  rtt_max, rtt_p95, jitter, mos, up_ratio)"
                " SELECT target_id, (ts/3600)*3600 AS bucket, COUNT(*),"
                "        SUM(sent), SUM(recv),"
                "        ROUND((1.0 - CAST(SUM(recv) AS REAL)/NULLIF(SUM(sent),0))*100, 2),"
                "        MIN(rtt_min), AVG(rtt_avg), MAX(rtt_max), AVG(rtt_p95),"
                "        AVG(jitter), AVG(mos),"
                "        AVG(CASE WHEN up=1 THEN 1.0 ELSE 0.0 END)"
                " FROM samples WHERE ts < ?"
                " GROUP BY target_id, bucket"
                " ON CONFLICT(target_id, ts) DO NOTHING",
                (cutoff,),
            )
            self._conn.execute("DELETE FROM samples WHERE ts < ?", (cutoff,))
            self._conn.execute(
                "DELETE FROM samples_hourly WHERE ts < ?",
                (now - rollup_retention_days * 86400,),
            )
            self._conn.execute("DELETE FROM iface_samples WHERE ts < ?", (cutoff,))
            self._conn.execute(
                "DELETE FROM events WHERE ts < ?", (now - rollup_retention_days * 86400,)
            )
            self._conn.commit()

    def vacuum(self) -> None:
        with self._lock:
            self._conn.execute("VACUUM")

    def close(self) -> None:
        with self._lock:
            self._conn.close()


def _decimate(rows: list[dict[str, Any]], limit: int) -> list[dict[str, Any]]:
    """Thin a series to at most `limit` points, always keeping the newest."""
    if len(rows) <= limit:
        return rows
    step = len(rows) / limit
    out = [rows[int(i * step)] for i in range(limit)]
    if out[-1] is not rows[-1]:
        out[-1] = rows[-1]
    return out
