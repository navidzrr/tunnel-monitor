"""Statistics derived from a round of RTT samples.

All RTTs are in milliseconds. `rtts` contains only successful replies;
`sent` is the number of echo requests actually transmitted.
"""
from __future__ import annotations

import math
from typing import Any


def percentile(sorted_vals: list[float], pct: float) -> float:
    """Linear-interpolated percentile over an already-sorted list."""
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    k = (len(sorted_vals) - 1) * (pct / 100.0)
    lo = math.floor(k)
    hi = math.ceil(k)
    if lo == hi:
        return sorted_vals[int(k)]
    return sorted_vals[lo] * (hi - k) + sorted_vals[hi] * (k - lo)


def jitter_mean_abs(rtts: list[float]) -> float:
    """Mean absolute difference between consecutive RTTs (PDV).

    This is what most people mean by "jitter" when they look at a graph:
    how much each packet's delay differs from the one before it.
    """
    if len(rtts) < 2:
        return 0.0
    diffs = [abs(rtts[i] - rtts[i - 1]) for i in range(1, len(rtts))]
    return sum(diffs) / len(diffs)


def jitter_rfc3550(rtts: list[float]) -> float:
    """RTP-style smoothed interarrival jitter (RFC 3550 §6.4.1).

    J += (|D(i-1,i)| - J) / 16 — an exponential moving average that reacts
    to sustained instability while shrugging off single outliers.
    """
    if len(rtts) < 2:
        return 0.0
    j = 0.0
    for i in range(1, len(rtts)):
        d = abs(rtts[i] - rtts[i - 1])
        j += (d - j) / 16.0
    return j


def mdev(rtts: list[float], avg: float) -> float:
    """Mean deviation, matching what iputils `ping` reports."""
    if not rtts:
        return 0.0
    return sum(abs(r - avg) for r in rtts) / len(rtts)


def mos_score(rtt_avg: float, jitter: float, loss_pct: float) -> float:
    """ITU E-model (simplified) -> Mean Opinion Score, 1.0 to 4.5.

    A single number for "how usable is this link", which is far easier to
    alert on than three separate thresholds. Below 3.0 voice/video suffers;
    below 2.5 interactive traffic is painful.
    """
    # One-way delay approximation with a jitter-buffer penalty.
    eff_latency = (rtt_avg / 2.0) + (jitter * 2.0) + 10.0

    if eff_latency < 160:
        r = 93.2 - (eff_latency / 40.0)
    else:
        r = 93.2 - ((eff_latency - 120) / 10.0)

    # Each 1% of loss costs ~2.5 R-factor points.
    r -= loss_pct * 2.5

    if r < 0:
        return 1.0
    if r > 100:
        r = 100.0

    mos = 1.0 + (0.035 * r) + (7.0e-6 * r * (r - 60.0) * (100.0 - r))
    return max(1.0, min(4.5, round(mos, 2)))


def summarize(rtts: list[float], sent: int) -> dict[str, Any]:
    """Collapse one probe round into the row we persist."""
    recv = len(rtts)
    loss = 100.0 if sent == 0 else round((1.0 - recv / sent) * 100.0, 2)

    if not rtts:
        return {
            "sent": sent,
            "recv": 0,
            "loss": 100.0,
            "rtt_min": None,
            "rtt_avg": None,
            "rtt_max": None,
            "rtt_mdev": None,
            "rtt_p50": None,
            "rtt_p95": None,
            "rtt_p99": None,
            "jitter": None,
            "jitter_rfc": None,
            "mos": 1.0,
            "up": 0,
        }

    ordered = sorted(rtts)
    avg = sum(rtts) / recv
    jit = jitter_mean_abs(rtts)

    return {
        "sent": sent,
        "recv": recv,
        "loss": loss,
        "rtt_min": round(ordered[0], 3),
        "rtt_avg": round(avg, 3),
        "rtt_max": round(ordered[-1], 3),
        "rtt_mdev": round(mdev(rtts, avg), 3),
        "rtt_p50": round(percentile(ordered, 50), 3),
        "rtt_p95": round(percentile(ordered, 95), 3),
        "rtt_p99": round(percentile(ordered, 99), 3),
        "jitter": round(jit, 3),
        "jitter_rfc": round(jitter_rfc3550(rtts), 3),
        "mos": mos_score(avg, jit, loss),
        "up": 1,
    }


def grade(loss: float | None, rtt: float | None, jitter: float | None) -> str:
    """Coarse health label used for colouring the UI."""
    if loss is None or loss >= 100:
        return "down"
    if loss > 5 or (jitter or 0) > 60:
        return "bad"
    if loss > 1 or (jitter or 0) > 25 or (rtt or 0) > 250:
        return "warn"
    return "good"
