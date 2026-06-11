"""
Connection Rate Limiter
Sliding window rate limiting per IP to prevent resource exhaustion.
"""

import time
from collections import defaultdict, deque
from typing import Dict, Tuple


class ConnectionRateLimiter:
    """Sliding window rate limiter per IP address, plus an optional global
    flood backstop across all IPs.

    The per-IP limits stop a single source from hammering the honeypot. The
    global cap (``max_global_per_minute``) is a separate safety net: a botnet
    spread over thousands of IPs can stay under every per-IP limit while still
    exhausting file descriptors, so the global cap bounds total accept rate
    regardless of source. Set it to 0 to disable.
    """

    # Run a full sweep of stale IPs once every this many calls, so IPs that
    # connect once and never return do not accumulate forever.
    _SWEEP_INTERVAL = 1000

    def __init__(
        self,
        max_per_minute: int = 30,
        max_per_hour: int = 200,
        max_global_per_minute: int = 600,
    ):
        self.max_per_minute = max_per_minute
        self.max_per_hour = max_per_hour
        self.max_global_per_minute = max_global_per_minute
        # ip -> list of timestamps
        self._connections: Dict[str, list] = defaultdict(list)
        # Timestamps of all recently accepted connections (any IP).
        self._global: deque = deque()
        self._calls_since_sweep = 0

    def _sweep(self, cutoff_hour: float):
        """Drop IPs whose every recorded connection is older than one hour."""
        stale = [
            ip
            for ip, ts in self._connections.items()
            if not any(t > cutoff_hour for t in ts)
        ]
        for ip in stale:
            del self._connections[ip]

    def is_allowed(self, ip: str) -> bool:
        """Check if a connection from this IP should be allowed."""
        now = time.monotonic()
        cutoff_hour = now - 3600

        self._calls_since_sweep += 1
        if self._calls_since_sweep >= self._SWEEP_INTERVAL:
            self._calls_since_sweep = 0
            self._sweep(cutoff_hour)

        cutoff_minute = now - 60

        # Global flood backstop, checked before the per-IP limits so a
        # high-cardinality botnet cannot bypass it.
        if self.max_global_per_minute > 0:
            while self._global and self._global[0] <= cutoff_minute:
                self._global.popleft()
            if len(self._global) >= self.max_global_per_minute:
                return False

        timestamps = self._connections[ip]

        # Prune entries older than 1 hour
        self._connections[ip] = timestamps = [t for t in timestamps if t > cutoff_hour]

        # Check hourly limit
        if len(timestamps) >= self.max_per_hour:
            return False

        # Check per-minute limit
        recent = sum(1 for t in timestamps if t > cutoff_minute)
        if recent >= self.max_per_minute:
            return False

        # Record this connection
        timestamps.append(now)
        if self.max_global_per_minute > 0:
            self._global.append(now)
        return True

    def get_stats(self, ip: str) -> Dict[str, int]:
        """Get connection stats for an IP."""
        now = time.monotonic()
        timestamps = self._connections.get(ip, [])
        cutoff_minute = now - 60
        cutoff_hour = now - 3600
        return {
            "last_minute": sum(1 for t in timestamps if t > cutoff_minute),
            "last_hour": sum(1 for t in timestamps if t > cutoff_hour),
        }

    def reset(self, ip: str = None):
        """Reset rate limits. If ip is None, reset all."""
        if ip:
            self._connections.pop(ip, None)
        else:
            self._connections.clear()
