"""
Connection Rate Limiter
Sliding window rate limiting per IP to prevent resource exhaustion.
"""

import time
from collections import defaultdict
from typing import Dict, Tuple


class ConnectionRateLimiter:
    """Sliding window rate limiter per IP address."""

    def __init__(self, max_per_minute: int = 30, max_per_hour: int = 200):
        self.max_per_minute = max_per_minute
        self.max_per_hour = max_per_hour
        # ip -> list of timestamps
        self._connections: Dict[str, list] = defaultdict(list)

    def is_allowed(self, ip: str) -> bool:
        """Check if a connection from this IP should be allowed."""
        now = time.monotonic()
        timestamps = self._connections[ip]

        # Prune entries older than 1 hour
        cutoff_hour = now - 3600
        self._connections[ip] = timestamps = [t for t in timestamps if t > cutoff_hour]

        # Check hourly limit
        if len(timestamps) >= self.max_per_hour:
            return False

        # Check per-minute limit
        cutoff_minute = now - 60
        recent = sum(1 for t in timestamps if t > cutoff_minute)
        if recent >= self.max_per_minute:
            return False

        # Record this connection
        timestamps.append(now)
        return True

    def get_stats(self, ip: str) -> Dict[str, int]:
        """Get connection stats for an IP."""
        now = time.monotonic()
        timestamps = self._connections.get(ip, [])
        cutoff_minute = now - 60
        cutoff_hour = now - 3600
        return {
            'last_minute': sum(1 for t in timestamps if t > cutoff_minute),
            'last_hour': sum(1 for t in timestamps if t > cutoff_hour),
        }

    def reset(self, ip: str = None):
        """Reset rate limits. If ip is None, reset all."""
        if ip:
            self._connections.pop(ip, None)
        else:
            self._connections.clear()
