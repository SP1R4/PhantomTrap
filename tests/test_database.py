"""Tests for the SessionDatabase."""

import sys
import os
import pytest
import pytest_asyncio

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from core.database import SessionDatabase


@pytest_asyncio.fixture
async def db(tmp_path):
    """Create an in-memory-like SQLite database in temp dir."""
    db_path = str(tmp_path / "test.db")
    database = SessionDatabase(db_path)
    await database.initialize()
    yield database
    await database.close()


def _make_session_data(
    session_id="test-session-1",
    ip="10.0.0.1",
    service="ssh",
    port=22,
    score=5,
    commands=None,
    credentials=None,
    downloads=None,
):
    return {
        "session_id": session_id,
        "timestamp": "2024-01-15T10:00:00",
        "source_ip": ip,
        "source_port": 12345,
        "target_service": service,
        "target_port": port,
        "duration": 120.5,
        "successful_auth": True,
        "auth_details": {"username": "root", "password": "toor"},
        "threat_level": "HIGH",
        "threat_score": score,
        "attacker_type": "professional",
        "geolocation": {"country": "US", "city": "New York"},
        "tags": ["malicious_command"],
        "commands_executed": commands
        or [
            {"command": "whoami", "timestamp": "2024-01-15T10:00:01"},
            {"command": "cat /etc/passwd", "timestamp": "2024-01-15T10:00:05"},
        ],
        "credentials_attempted": credentials
        or [
            {
                "username": "root",
                "password": "root",
                "success": False,
                "timestamp": "2024-01-15T09:59:55",
            },
            {
                "username": "root",
                "password": "toor",
                "success": True,
                "timestamp": "2024-01-15T09:59:58",
            },
        ],
        "files_downloaded": downloads or [],
    }


# --- Session CRUD ---


@pytest.mark.asyncio
async def test_save_and_get_session(db):
    data = _make_session_data()
    await db.save_session(data)

    session = await db.get_session("test-session-1")
    assert session is not None
    assert session["session_id"] == "test-session-1"
    assert session["source_ip"] == "10.0.0.1"
    assert session["target_service"] == "ssh"
    assert session["threat_score"] == 5


@pytest.mark.asyncio
async def test_get_session_with_commands(db):
    data = _make_session_data()
    await db.save_session(data)

    session = await db.get_session("test-session-1")
    assert len(session["commands"]) == 2
    assert session["commands"][0]["command"] == "whoami"


@pytest.mark.asyncio
async def test_get_session_with_credentials(db):
    data = _make_session_data()
    await db.save_session(data)

    session = await db.get_session("test-session-1")
    assert len(session["credentials"]) == 2
    assert session["credentials"][1]["success"] is True


@pytest.mark.asyncio
async def test_get_nonexistent_session(db):
    session = await db.get_session("does-not-exist")
    assert session is None


@pytest.mark.asyncio
async def test_get_sessions_list(db):
    await db.save_session(_make_session_data("s1", "10.0.0.1"))
    await db.save_session(_make_session_data("s2", "10.0.0.2"))
    await db.save_session(_make_session_data("s3", "10.0.0.3"))

    sessions = await db.get_sessions()
    assert len(sessions) == 3


@pytest.mark.asyncio
async def test_get_sessions_filter_by_ip(db):
    await db.save_session(_make_session_data("s1", "10.0.0.1"))
    await db.save_session(_make_session_data("s2", "10.0.0.2"))

    sessions = await db.get_sessions({"source_ip": "10.0.0.1"})
    assert len(sessions) == 1
    assert sessions[0]["source_ip"] == "10.0.0.1"


@pytest.mark.asyncio
async def test_get_sessions_filter_by_service(db):
    await db.save_session(_make_session_data("s1", service="ssh"))
    await db.save_session(_make_session_data("s2", service="http"))

    sessions = await db.get_sessions({"target_service": "ssh"})
    assert len(sessions) == 1


# --- Attacker profiles ---


@pytest.mark.asyncio
async def test_update_and_get_attacker_profile(db):
    await db.update_attacker_profile(
        "10.0.0.1",
        {
            "total_sessions": 5,
            "services_targeted": ["ssh", "http"],
            "threat_score_avg": 7.5,
            "attacker_type": "professional",
            "geolocation": {"country": "US"},
            "tags": ["known_malicious"],
        },
    )

    profile = await db.get_attacker_profile("10.0.0.1")
    assert profile is not None
    assert profile["total_sessions"] == 5
    assert "ssh" in profile["services_targeted"]


@pytest.mark.asyncio
async def test_attacker_profile_update_existing(db):
    await db.update_attacker_profile("10.0.0.1", {"total_sessions": 1})
    await db.update_attacker_profile("10.0.0.1", {"total_sessions": 5})

    profile = await db.get_attacker_profile("10.0.0.1")
    assert profile["total_sessions"] == 5


@pytest.mark.asyncio
async def test_get_nonexistent_profile(db):
    profile = await db.get_attacker_profile("99.99.99.99")
    assert profile is None


# --- Campaigns ---


@pytest.mark.asyncio
async def test_save_and_get_campaign(db):
    await db.save_campaign(
        {
            "campaign_id": "camp-1",
            "name": "Test Campaign",
            "session_ids": ["s1", "s2"],
            "ip_addresses": ["10.0.0.1", "10.0.0.2"],
            "shared_credentials": [["root", "root"]],
            "shared_commands": ["whoami"],
            "indicators": {"shared_credentials": True},
        }
    )

    campaigns = await db.get_campaigns()
    assert len(campaigns) == 1
    assert campaigns[0]["campaign_id"] == "camp-1"
    assert len(campaigns[0]["session_ids"]) == 2


# --- Pagination ---


@pytest.mark.asyncio
async def test_sessions_pagination(db):
    for i in range(10):
        await db.save_session(_make_session_data(f"s{i}", f"10.0.0.{i}"))

    page1 = await db.get_sessions(limit=3, offset=0)
    page2 = await db.get_sessions(limit=3, offset=3)
    assert len(page1) == 3
    assert len(page2) == 3
    assert page1[0]["session_id"] != page2[0]["session_id"]


# --- Stats ---


@pytest.mark.asyncio
async def test_get_stats(db):
    await db.save_session(_make_session_data("s1", "10.0.0.1", "ssh"))
    await db.save_session(_make_session_data("s2", "10.0.0.2", "http"))

    stats = await db.get_stats()
    assert stats["total_sessions"] == 2
    assert stats["unique_attackers"] == 2
    assert stats["total_commands"] == 4  # 2 per session
    assert "ssh" in stats["services"]
    assert "http" in stats["services"]


@pytest.mark.asyncio
async def test_get_stats_empty_db(db):
    stats = await db.get_stats()
    assert stats["total_sessions"] == 0
    assert stats["unique_attackers"] == 0


# --- Alerts ---


@pytest.mark.asyncio
async def test_save_and_get_alerts(db):
    await db.save_alert("HIGH", "Test alert", source_ip="10.0.0.1")
    await db.save_alert("CRITICAL", "Critical alert")

    alerts = await db.get_alerts()
    assert len(alerts) == 2


@pytest.mark.asyncio
async def test_get_alerts_filter_by_level(db):
    await db.save_alert("HIGH", "High alert")
    await db.save_alert("LOW", "Low alert")

    high_alerts = await db.get_alerts(level="HIGH")
    assert len(high_alerts) == 1
    assert high_alerts[0]["level"] == "HIGH"
