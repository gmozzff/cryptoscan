"""Sliding-window Shannon entropy calculation and ASCII sparkline generation."""

from __future__ import annotations

import math
from collections import Counter

from .models import EntropyRegion

_SPARK_CHARS = " .:-=+*#%@"


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits/byte (0.0..8.0)."""
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    ent = 0.0
    for c in counts.values():
        p = c / length
        ent -= p * math.log2(p)
    return ent


def sliding_entropy_regions(
    data: bytes,
    *,
    window_size: int = 1024,
    step: int = 512,
    threshold: float = 7.2,
) -> tuple[list[EntropyRegion], str]:
    """Return merged high-entropy regions and a compact entropy sparkline."""
    if window_size < 16:
        raise ValueError("window_size must be >= 16")
    if step < 1:
        raise ValueError("step must be >= 1")
    if not (0.0 <= threshold <= 8.0):
        raise ValueError("threshold must be between 0.0 and 8.0")
    if not data:
        return [], ""

    samples: list[tuple[int, int, float]] = []
    n = len(data)
    if n <= window_size:
        ent = shannon_entropy(data)
        samples.append((0, n, ent))
    else:
        for start in range(0, n, step):
            end = min(n, start + window_size)
            samples.append((start, end, shannon_entropy(data[start:end])))
            if end == n:
                break

    # Downsample to at most 48 columns for a readable terminal sparkline.
    values = [s[2] for s in samples]
    max_cols = 48
    if len(values) > max_cols:
        bucket = len(values) / max_cols
        compact = [
            sum(values[int(i * bucket) : max(int(i * bucket) + 1, int((i + 1) * bucket))])
            / max(1, int((i + 1) * bucket) - int(i * bucket))
            for i in range(max_cols)
        ]
    else:
        compact = values

    sparkline = "".join(_SPARK_CHARS[min(len(_SPARK_CHARS) - 1, int((v / 8.0) * len(_SPARK_CHARS)))] for v in compact)

    # Merge overlapping/adjacent high-entropy windows.
    regions: list[EntropyRegion] = []
    cur_start: int | None = None
    cur_end = 0
    cur_vals: list[float] = []

    for start, end, ent in samples:
        if ent >= threshold:
            if cur_start is None:
                cur_start, cur_end, cur_vals = start, end, [ent]
            elif start <= cur_end:
                cur_end = max(cur_end, end)
                cur_vals.append(ent)
            else:
                regions.append(
                    EntropyRegion(cur_start, cur_end, max(cur_vals), sum(cur_vals) / len(cur_vals))
                )
                cur_start, cur_end, cur_vals = start, end, [ent]
        elif cur_start is not None:
            regions.append(
                EntropyRegion(cur_start, cur_end, max(cur_vals), sum(cur_vals) / len(cur_vals))
            )
            cur_start = None
            cur_vals = []

    if cur_start is not None:
        regions.append(
            EntropyRegion(cur_start, cur_end, max(cur_vals), sum(cur_vals) / len(cur_vals))
        )

    return regions, sparkline
