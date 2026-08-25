"""TCP handshake timing — the RTT a real service actually sees.

ICMP can be deprioritised or policed independently of data traffic, so a
tunnel that pings fine can still be slow for TCP. Measuring connect() time
to a real port catches that divergence.
"""
from __future__ import annotations

import asyncio
import time


async def connect_ms(host: str, port: int, timeout: float = 3.0) -> dict:
    start = time.perf_counter()
    writer = None
    try:
        fut = asyncio.open_connection(host, port)
        _reader, writer = await asyncio.wait_for(fut, timeout=timeout)
        elapsed = (time.perf_counter() - start) * 1000.0
        return {"ms": round(elapsed, 3), "ok": True, "err": None}
    except asyncio.TimeoutError:
        return {"ms": None, "ok": False, "err": f"timeout after {timeout}s"}
    except OSError as exc:
        return {"ms": None, "ok": False, "err": str(exc)}
    finally:
        if writer is not None:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:  # noqa: BLE001
                pass
