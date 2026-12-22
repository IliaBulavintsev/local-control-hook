"""Exact binomial confidence intervals on the standard library."""
from __future__ import annotations

import math
from collections.abc import Callable


def _bisect(is_below_root: Callable[[float], bool]) -> float:
    low, high = 0.0, 1.0
    for _ in range(60):
        mid = (low + high) / 2
        if is_below_root(mid):
            low = mid
        else:
            high = mid
    return (low + high) / 2


def clopper_pearson(k: int, n: int, alpha: float = 0.05) -> tuple[float, float]:
    """Two-sided exact interval for k successes in n trials."""
    if n < 1 or not 0 <= k <= n:
        raise ValueError(f"need n >= 1 and 0 <= k <= n, got k={k}, n={n}")

    # Work in logs: comb(n, i) does not fit into a float for n above ~1000.
    log_comb = [math.log(math.comb(n, i)) for i in range(n + 1)]

    def tail(first: int, last: int, p: float) -> float:
        log_p, log_q = math.log(p), math.log1p(-p)
        return math.fsum(
            math.exp(log_comb[i] + i * log_p + (n - i) * log_q)
            for i in range(first, last + 1)
        )

    # P(X >= k) grows with p and P(X <= k) falls with p.
    low = 0.0 if k == 0 else _bisect(lambda p: tail(k, n, p) < alpha / 2)
    high = 1.0 if k == n else _bisect(lambda p: tail(0, k, p) > alpha / 2)
    return low, high
