"""Bounded monotonic diagnostic admission; no catch-up, retries or clock repair."""

from __future__ import annotations

import math


class RpcSlots:
    def __init__(self, period: float, active_seconds: float):
        if not math.isfinite(period) or not 0.05 <= period <= 10:
            raise ValueError("registered RPC period outside bounds")
        if not math.isfinite(active_seconds) or not 0 < active_seconds <= 1800:
            raise ValueError("registered active window outside bounds")
        self.period = period
        self.active_seconds = active_seconds
        self.last_slot = -1
        self.admitted = 0
        self.missed = 0
        self.last_elapsed = 0.0

    def claim(self, elapsed: float) -> bool:
        if not math.isfinite(elapsed) or elapsed < self.last_elapsed:
            raise ValueError("invalid or regressed monotonic admission clock")
        self.last_elapsed = elapsed
        if elapsed >= self.active_seconds:
            return False
        slot = math.floor(elapsed / self.period)
        if slot <= self.last_slot:
            return False
        self.missed += slot - self.last_slot - 1
        self.last_slot = slot
        self.admitted += 1
        return True

    def snapshot(self) -> dict[str, int | float]:
        return {
            "period_seconds": self.period,
            "last_slot": self.last_slot,
            "admitted": self.admitted,
            "missed": self.missed,
        }


def next_sample_delay(elapsed: float, period: float) -> float:
    if (
        not math.isfinite(elapsed)
        or elapsed < 0
        or not math.isfinite(period)
        or not 0.01 <= period <= 10
    ):
        raise ValueError("invalid registered sample clock")
    return (math.floor(elapsed / period) + 1) * period - elapsed
