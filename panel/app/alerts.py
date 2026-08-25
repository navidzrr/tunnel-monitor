"""Threshold engine with hysteresis.

A rule only fires once its condition has held continuously for `for_seconds`,
and only resolves once it has been clear for the same span. Without that, a
single dropped packet on a flaky tunnel produces a night of pager noise.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Callable, Awaitable

from .config import Rule

OPS: dict[str, Callable[[float, float], bool]] = {
    ">": lambda a, b: a > b,
    ">=": lambda a, b: a >= b,
    "<": lambda a, b: a < b,
    "<=": lambda a, b: a <= b,
    "==": lambda a, b: a == b,
    "!=": lambda a, b: a != b,
}

SEVERITY_ICON = {"critical": "\U0001F6A8", "warning": "⚠️", "info": "ℹ️"}


@dataclass
class RuleState:
    rule: Rule
    firing: bool = False
    since: float | None = None        # when the condition first went true
    clear_since: float | None = None  # when it first went false again
    last_notified: float = 0.0
    event_id: int | None = None
    last_value: float | None = None
    history: list[tuple[float, float]] = field(default_factory=list)


class AlertEngine:
    def __init__(self, cfg, store, notify: Callable[[str, str], Awaitable[None]]):
        self.cfg = cfg
        self.store = store
        self.notify = notify
        self.states: dict[str, RuleState] = {r.id: RuleState(rule=r) for r in cfg.rules}
        self.muted_until: float = 0.0

    # ------------------------------------------------------------------

    def mute(self, minutes: int) -> None:
        self.muted_until = time.time() + minutes * 60

    def unmute(self) -> None:
        self.muted_until = 0.0

    @property
    def is_muted(self) -> bool:
        return time.time() < self.muted_until

    def snapshot(self) -> list[dict[str, Any]]:
        return [
            {
                "id": s.rule.id,
                "target": s.rule.target,
                "metric": s.rule.metric,
                "op": s.rule.op,
                "value": s.rule.value,
                "severity": s.rule.severity,
                "firing": s.firing,
                "since": int(s.since) if s.since and s.firing else None,
                "last_value": s.last_value,
                "message": s.rule.message,
            }
            for s in self.states.values()
        ]

    # ------------------------------------------------------------------

    async def evaluate(self, target_id: str, sample: dict[str, Any]) -> None:
        """Feed one fresh sample through every rule bound to this target."""
        if not self.cfg.alerts_enabled:
            return
        now = time.time()

        for state in self.states.values():
            rule = state.rule
            if rule.target != target_id:
                continue

            value = sample.get(rule.metric)
            # A dead target reports None for latency metrics. Treat that as a
            # breach for "greater than" rules so an outage still trips them,
            # instead of silently skipping evaluation.
            if value is None:
                if rule.metric == "loss":
                    value = 100.0
                elif rule.op in (">", ">="):
                    value = float("inf")
                else:
                    continue

            state.last_value = None if value in (float("inf"), float("-inf")) else value
            op = OPS.get(rule.op)
            if op is None:
                continue
            breached = op(float(value), rule.value)

            if breached:
                state.clear_since = None
                if state.since is None:
                    state.since = now
                held = now - state.since
                if not state.firing and held >= rule.for_seconds:
                    await self._fire(state, value, now)
                elif state.firing and (now - state.last_notified) >= self.cfg.renotify_seconds:
                    await self._renotify(state, value, now)
            else:
                state.since = None
                if state.firing:
                    if state.clear_since is None:
                        state.clear_since = now
                    elif (now - state.clear_since) >= rule.for_seconds:
                        await self._resolve(state, value, now)

    # ------------------------------------------------------------------

    async def _fire(self, state: RuleState, value: float, now: float) -> None:
        rule = state.rule
        state.firing = True
        state.last_notified = now
        shown = _fmt(value)
        text = (
            f"{SEVERITY_ICON.get(rule.severity, '')} <b>{_esc(rule.severity.upper())}</b>\n"
            f"<b>{_esc(rule.message or rule.id)}</b>\n\n"
            f"Target: <code>{_esc(rule.target)}</code>\n"
            f"Condition: <code>{_esc(rule.metric)} {_esc(rule.op)} {rule.value}</code>\n"
            f"Current: <b>{shown}</b>\n"
            f"Held for: {int(now - (state.since or now))}s"
        )
        state.event_id = self.store.add_event(
            kind="alert",
            severity=rule.severity,
            message=rule.message or rule.id,
            target_id=rule.target,
            rule_id=rule.id,
            value=None if value == float("inf") else value,
        )
        if not self.is_muted:
            await self.notify(text, rule.severity)

    async def _renotify(self, state: RuleState, value: float, now: float) -> None:
        rule = state.rule
        state.last_notified = now
        mins = int((now - (state.since or now)) / 60)
        text = (
            f"{SEVERITY_ICON.get(rule.severity, '')} <b>STILL FIRING</b> — "
            f"{_esc(rule.message or rule.id)}\n"
            f"Ongoing for {mins} min. Current: <b>{_fmt(value)}</b>"
        )
        if not self.is_muted:
            await self.notify(text, rule.severity)

    async def _resolve(self, state: RuleState, value: float, now: float) -> None:
        rule = state.rule
        duration = int(now - (state.since or now)) if state.since else 0
        if state.clear_since:
            duration = int(state.clear_since - (state.since or state.clear_since))
        state.firing = False
        state.since = None
        state.clear_since = None
        state.last_notified = 0.0

        if state.event_id:
            self.store.resolve_event(state.event_id)
            state.event_id = None

        self.store.add_event(
            kind="resolved",
            severity="info",
            message=f"RESOLVED: {rule.message or rule.id}",
            target_id=rule.target,
            rule_id=rule.id,
            value=None if value == float("inf") else value,
        )
        text = (
            f"✅ <b>RESOLVED</b>\n"
            f"{_esc(rule.message or rule.id)}\n\n"
            f"Target: <code>{_esc(rule.target)}</code>\n"
            f"Now: <b>{_fmt(value)}</b>\n"
            f"Was firing for: {_dur(duration)}"
        )
        if not self.is_muted:
            await self.notify(text, "info")


def _fmt(v: float) -> str:
    if v == float("inf"):
        return "no data"
    return f"{v:.2f}".rstrip("0").rstrip(".")


def _dur(seconds: int) -> str:
    if seconds < 60:
        return f"{seconds}s"
    if seconds < 3600:
        return f"{seconds // 60}m {seconds % 60}s"
    return f"{seconds // 3600}h {(seconds % 3600) // 60}m"


def _esc(s: str) -> str:
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
