"""Admission and ordering are separate. A high score cannot waive a threshold."""

from dataclasses import dataclass, fields
from itertools import pairwise, zip_longest
from math import isfinite
from statistics import fmean, median, pstdev


@dataclass(frozen=True)
class Policy:
    priority_ms: float = 150
    max_ms: float = 250
    min_down: float = 30
    min_up: float = 10
    max_jitter: float = 30
    min_success: float = 0.98
    max_cv: float = 0.30
    switch_margin: float = 3
    limit: int = 8
    quick: int = 3
    samples: int = 8
    rounds: int = 3
    download_bytes: int = 2**21
    upload_bytes: int = 2**19
    budget_mib: int = 120
    workers: int = 4
    timeout: float = 5
    history_size: int = 20
    ttl_hours: float = 12

    def __post_init__(self):
        for field in fields(self):
            value = getattr(self, field.name)
            if (
                type(value) not in (int, float)
                or not isfinite(value)
                or value <= 0
                or (field.type is int and type(value) is not int)
            ):
                raise ValueError(f"Invalid setting {field.name}")
        if not (
            self.priority_ms <= self.max_ms
            and self.min_success <= 1
            and 2 <= self.quick <= self.samples <= 100
            and 2 <= self.rounds <= 10
            and 2 <= self.history_size <= 100
            and self.workers <= 12
            and self.limit <= 64
            and self.budget_mib <= 1024
            and self.timeout <= 30
            and 65536 <= min(self.download_bytes, self.upload_bytes)
            and max(self.download_bytes, self.upload_bytes) <= 8 * 2**20
        ):
            raise ValueError("Invalid quality limits")

    def check_budget(self, count):
        if (
            count * self.rounds * (self.download_bytes + self.upload_bytes)
            > self.budget_mib * 2**20
        ):
            raise ValueError(
                "Inventory exceeds payload budget. Reduce the inventory or change quality.toml"
            )


@dataclass
class Sample:
    cold: list[float | None]
    warm: list[float | None]
    down: list[float | None]
    up: list[float | None]


def valid(values):
    return [v for v in values if v is not None and isfinite(v) and v > 0]


def health(s):
    cold, warm = valid(s.cold), valid(s.warm)
    pairs = [bool(valid([c]) and valid([w])) for c, w in zip_longest(s.cold, s.warm)]
    attempts = len(pairs)
    return {
        "attempts": attempts,
        "successes": sum(pairs),
        "errors": attempts - sum(pairs),
        "success": sum(pairs) / max(1, attempts),
        "reconnect_success": sum(pairs[1:]) / max(1, attempts - 1),
        "cold_ms": median(cold) if cold else None,
        "latency_ms": median(warm) if warm else None,
        "jitter_ms": fmean(abs(a - b) for a, b in pairwise(warm)) if len(warm) > 1 else None,
    }


HEAD_LIMIT_MS = 400


def evaluate_head(s, count):
    """Strict threshold on each raw measurement, including TLS setup and the warm request."""
    row = health(s)
    cold, warm = valid(s.cold), valid(s.warm)
    errors = []
    if row["successes"] != count or row["attempts"] != count:
        errors.append("incomplete")
    if cold and max(cold) >= HEAD_LIMIT_MS:
        errors.append("cold")
    if warm and max(warm) >= HEAD_LIMIT_MS:
        errors.append("keepalive")
    row.update(
        qualified=not errors,
        rejected=errors,
        cold_max_ms=max(cold, default=None),
        head_max_ms=max(warm, default=None),
        limit_exclusive_ms=HEAD_LIMIT_MS,
    )
    return row


def reachable(row, p):
    """A spare outside the published set cannot make the active subscription healthy."""
    return (
        row["success"] >= p.min_success
        and row["reconnect_success"] >= p.min_success
        and row["latency_ms"] is not None
        and row["latency_ms"] <= p.max_ms
        and row["jitter_ms"] is not None
        and row["jitter_ms"] <= p.max_jitter
    )


def evaluate(s, p, prior=()):
    row = health(s)
    down, up = valid(s.down), valid(s.up)
    history = [*prior, row]
    availability = sum(r["successes"] for r in history) / max(
        1, sum(r["attempts"] for r in history)
    )
    cv = max((pstdev(v) / fmean(v) for v in (down, up) if v), default=0)
    latency, jitter = row["latency_ms"], row["jitter_ms"]
    checks = {
        "samples": row["attempts"] == p.samples and len(valid(s.warm)) >= 2,
        "success": row["success"] >= p.min_success and row["reconnect_success"] >= p.min_success,
        "history": availability >= p.min_success,
        "latency": latency is not None and latency <= p.max_ms,
        "jitter": jitter is not None and jitter <= p.max_jitter,
        "download": len(down) == p.rounds and min(down) >= p.min_down,
        "upload": len(up) == p.rounds and min(up) >= p.min_up,
        "variation": cv <= p.max_cv,
    }
    rejected = [key for key, passed in checks.items() if not passed]
    # Saturate at 3x the speed requirement. Keep raw values until admission is decided.
    speed_down = median(down) if down else 0
    speed_up = median(up) if up else 0
    latency_component = max(0, 1 - (latency or 2 * p.max_ms) / (2 * p.max_ms))
    stability = (
        row["success"]
        + row["reconnect_success"]
        + (max(0, 1 - jitter / p.max_jitter) if jitter is not None else 0)
        + (max(0, 1 - cv / p.max_cv) if down and up else 0)
    ) / 4
    performance = (
        35 * min(1, speed_down / (3 * p.min_down))
        + 10 * min(1, speed_up / (3 * p.min_up))
        + 25 * latency_component
        + 20 * stability
    )
    previous = [r["performance"] for r in prior if r.get("qualified")]
    smoothed = 0.75 * performance + 0.25 * fmean(previous) if previous else performance
    row.update(
        qualified=not rejected,
        rejected=rejected,
        availability=availability,
        priority=latency is not None and latency <= p.priority_ms,
        download_mbps=speed_down,
        upload_mbps=speed_up,
        download_min=min(down, default=None),
        upload_min=min(up, default=None),
        transfer_cv=cv,
        transfer_errors=len(s.down) + len(s.up) - len(down) - len(up),
        transfer_rounds=min(len(down), len(up)),
        performance=performance,
        score=round(smoothed + 10 * availability, 2),
    )
    return row


def rank(rows, incumbent, p):
    # Preserve ordering within the margin even at the last slot of the list.
    positions = {k: i for i, k in enumerate(incumbent)}
    pool = [k for k, r in rows.items() if r["qualified"]]
    result = []
    while pool and len(result) < p.limit:
        best = max(rows[k]["score"] for k in pool)
        close = [k for k in pool if best - rows[k]["score"] < p.switch_margin]
        pick = min(
            close,
            key=lambda k: (
                not rows[k]["priority"],
                positions.get(k, len(positions)),
                -rows[k]["score"],
                k,
            ),
        )
        result.append(pick)
        pool.remove(pick)
    return result
