"""Tests for the SessionCorrelator."""

import sys
import os
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from analysis.correlator import SessionCorrelator


@pytest.fixture
def correlator():
    return SessionCorrelator(time_window_minutes=60)


def _make_session(session_id, ip, service="ssh", commands=None, credentials=None):
    return {
        "session_id": session_id,
        "source_ip": ip,
        "target_service": service,
        "commands_executed": [
            {"command": c, "timestamp": "2024-01-01T00:00:00"} for c in (commands or [])
        ],
        "credentials_attempted": [
            {"username": u, "password": p, "timestamp": "2024-01-01T00:00:00"}
            for u, p in (credentials or [])
        ],
        "threat_score": 5,
    }


# --- Same-IP linking ---


def test_same_ip_sessions_linked(correlator):
    correlator.correlate_session(_make_session("s1", "10.0.0.1", "ssh"))
    result = correlator.correlate_session(_make_session("s2", "10.0.0.1", "http"))

    assert result["ip_correlation"]["total_sessions"] == 2
    assert result["ip_correlation"]["multi_service"] is True
    assert "ssh" in result["ip_correlation"]["services"]
    assert "http" in result["ip_correlation"]["services"]


def test_different_ips_not_linked(correlator):
    correlator.correlate_session(_make_session("s1", "10.0.0.1"))
    result = correlator.correlate_session(_make_session("s2", "10.0.0.2"))

    assert result["ip_correlation"]["total_sessions"] == 1
    assert len(result["related_sessions"]) == 0


def test_same_ip_same_service(correlator):
    correlator.correlate_session(_make_session("s1", "10.0.0.1", "ssh"))
    result = correlator.correlate_session(_make_session("s2", "10.0.0.1", "ssh"))

    assert result["ip_correlation"]["session_count"] == 2
    assert result["ip_correlation"]["multi_service"] is False


# --- Campaign detection ---


def test_campaign_detected_shared_credentials(correlator):
    creds = [("root", "root"), ("admin", "admin")]

    # Create sessions from multiple IPs with same credentials
    for i in range(5):
        correlator.correlate_session(
            _make_session(f"s{i}", f"10.0.0.{i}", credentials=creds)
        )

    campaigns = correlator.detect_campaigns()
    assert len(campaigns) >= 1
    campaign = campaigns[0]
    assert len(campaign["ip_addresses"]) >= 2
    assert len(campaign["session_ids"]) >= 3


def test_no_campaign_with_few_sessions(correlator):
    creds = [("root", "root")]
    correlator.correlate_session(_make_session("s1", "10.0.0.1", credentials=creds))
    correlator.correlate_session(_make_session("s2", "10.0.0.2", credentials=creds))

    campaigns = correlator.detect_campaigns()
    assert len(campaigns) == 0


def test_campaign_detected_shared_commands(correlator):
    commands = ["whoami", "cat /etc/passwd", "uname -a", "id", "netstat"]

    for i in range(5):
        correlator.correlate_session(
            _make_session(f"s{i}", f"10.0.0.{i}", commands=commands)
        )

    campaigns = correlator.detect_campaigns()
    assert len(campaigns) >= 1


# --- Time windows ---


def test_ip_history(correlator):
    correlator.correlate_session(_make_session("s1", "10.0.0.1", "ssh"))
    correlator.correlate_session(_make_session("s2", "10.0.0.1", "http"))

    history = correlator.get_ip_history("10.0.0.1")
    assert len(history) == 2
    assert history[0]["session_id"] == "s1"


def test_get_all_campaigns(correlator):
    assert correlator.get_campaigns() == []

    # Create enough for a campaign
    creds = [("root", "password")]
    for i in range(5):
        correlator.correlate_session(
            _make_session(f"s{i}", f"10.0.0.{i}", credentials=creds)
        )
    correlator.detect_campaigns()

    all_campaigns = correlator.get_campaigns()
    assert isinstance(all_campaigns, list)
