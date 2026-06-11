"""Tests for the ConnectionRateLimiter."""

import sys
import os
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from core.rate_limiter import ConnectionRateLimiter


def test_allows_under_per_minute_limit():
    rl = ConnectionRateLimiter(max_per_minute=5, max_per_hour=100)
    assert all(rl.is_allowed("1.2.3.4") for _ in range(5))


def test_blocks_over_per_minute_limit():
    rl = ConnectionRateLimiter(max_per_minute=3, max_per_hour=100)
    for _ in range(3):
        assert rl.is_allowed("1.2.3.4")
    assert rl.is_allowed("1.2.3.4") is False


def test_per_ip_limits_are_independent():
    rl = ConnectionRateLimiter(max_per_minute=1, max_per_hour=100)
    assert rl.is_allowed("1.1.1.1")
    assert rl.is_allowed("2.2.2.2")
    assert rl.is_allowed("1.1.1.1") is False


def test_global_cap_blocks_distributed_flood():
    # Per-IP limits are generous; the global cap is what must trip when many
    # distinct IPs each connect once.
    rl = ConnectionRateLimiter(
        max_per_minute=100, max_per_hour=1000, max_global_per_minute=10
    )
    allowed = sum(1 for i in range(50) if rl.is_allowed(f"10.0.0.{i}"))
    assert allowed == 10


def test_global_cap_disabled_when_zero():
    rl = ConnectionRateLimiter(
        max_per_minute=100, max_per_hour=1000, max_global_per_minute=0
    )
    allowed = sum(1 for i in range(50) if rl.is_allowed(f"10.0.0.{i}"))
    assert allowed == 50


def test_reset_clears_state():
    rl = ConnectionRateLimiter(max_per_minute=1, max_per_hour=100)
    assert rl.is_allowed("1.2.3.4")
    assert rl.is_allowed("1.2.3.4") is False
    rl.reset("1.2.3.4")
    assert rl.is_allowed("1.2.3.4")
