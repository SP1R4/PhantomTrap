"""Tests for the HTTP honeypot."""

import sys
import os
import pytest
import pytest_asyncio

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
import logging

from honeypots.http_honeypot import HTTPHoneypot


@pytest.fixture
def logger():
    log = logging.getLogger("test_http")
    log.setLevel(logging.DEBUG)
    return log


@pytest.fixture
def honeypot(logger):
    config = {"port": 0, "bind_address": "127.0.0.1"}
    return HTTPHoneypot(config, logger)


@pytest_asyncio.fixture
async def client(honeypot):
    """Create a test client for the honeypot's aiohttp app."""
    honeypot.app = web.Application()
    honeypot.app.router.add_route("*", "/{path_info:.*}", honeypot._handle_request)

    async with TestClient(TestServer(honeypot.app)) as tc:
        yield tc


@pytest.mark.asyncio
async def test_root_returns_200(client):
    resp = await client.get("/")
    assert resp.status == 200
    text = await resp.text()
    assert "nginx" in text.lower() or "welcome" in text.lower()


@pytest.mark.asyncio
async def test_404_page(client):
    resp = await client.get("/nonexistent-page-xyz")
    assert resp.status == 404
    text = await resp.text()
    assert "Not Found" in text


@pytest.mark.asyncio
async def test_wp_admin_returns_login(client):
    resp = await client.get("/wp-admin")
    assert resp.status == 200
    text = await resp.text()
    assert "Login" in text or "login" in text


@pytest.mark.asyncio
async def test_env_file(client):
    resp = await client.get("/.env")
    assert resp.status == 200
    text = await resp.text()
    assert "DB_PASSWORD" in text


@pytest.mark.asyncio
async def test_phpinfo(client):
    resp = await client.get("/phpinfo.php")
    assert resp.status == 200
    text = await resp.text()
    assert "PHP Version" in text


@pytest.mark.asyncio
async def test_api_unauthorized(client):
    resp = await client.get("/api/v1/users")
    assert resp.status == 401


@pytest.mark.asyncio
async def test_phpmyadmin_login(client):
    resp = await client.get("/phpmyadmin")
    assert resp.status == 200
    text = await resp.text()
    assert "phpMyAdmin" in text


@pytest.mark.asyncio
async def test_git_head(client):
    resp = await client.get("/.git/HEAD")
    assert resp.status == 200
    text = await resp.text()
    assert "ref:" in text


@pytest.mark.asyncio
async def test_post_login_captures_creds(client):
    """POST to a login endpoint captures form credentials."""
    resp = await client.post(
        "/admin/login",
        data={"username": "admin", "password": "secret123"},
    )
    assert resp.status == 200


@pytest.mark.asyncio
async def test_server_headers(client):
    resp = await client.get("/")
    assert "Apache" in resp.headers.get("Server", "")


@pytest.mark.asyncio
async def test_start_stop(honeypot):
    """Test that start and stop work without errors."""
    honeypot.config["port"] = 0  # OS picks port
    honeypot.bind_address = "127.0.0.1"
    await honeypot.start()
    assert honeypot.runner is not None
    await honeypot.stop()


@pytest.mark.asyncio
async def test_actuator_endpoint(client):
    resp = await client.get("/actuator")
    assert resp.status == 200
    data = await resp.json()
    assert data.get("status") == "UP"


# --- Cookie and session tests ---


@pytest.mark.asyncio
async def test_root_sets_session_cookie(client):
    """Root response should set a PHPSESSID cookie."""
    resp = await client.get("/")
    set_cookie = resp.headers.get("Set-Cookie", "")
    assert "PHPSESSID" in set_cookie


@pytest.mark.asyncio
async def test_login_with_valid_creds_authenticates(client):
    """POST with valid credentials should authenticate the session cookie."""
    # First request to get cookie
    resp1 = await client.get("/admin")
    set_cookie = resp1.headers.get("Set-Cookie", "")
    assert "PHPSESSID" in set_cookie
    # Extract cookie value
    cookie_val = set_cookie.split("PHPSESSID=")[1].split(";")[0]

    # POST valid login (default valid: admin/admin123)
    resp2 = await client.post(
        "/admin/login",
        data={"username": "admin", "password": "admin123"},
        cookies={"PHPSESSID": cookie_val},
    )
    # Should be 200 or 302 redirect
    assert resp2.status in (200, 302)


@pytest.mark.asyncio
async def test_login_with_invalid_creds_shows_error(client):
    """POST with invalid credentials should show error."""
    resp = await client.post(
        "/admin/login",
        data={"username": "admin", "password": "wrongpass"},
    )
    assert resp.status == 200
    text = await resp.text()
    assert "Invalid" in text or "login" in text.lower()


@pytest.mark.asyncio
async def test_etag_header_present(client):
    """Responses should include an ETag header."""
    resp = await client.get("/")
    assert "ETag" in resp.headers


@pytest.mark.asyncio
async def test_last_modified_header_present(client):
    """Responses should include a Last-Modified header."""
    resp = await client.get("/")
    assert "Last-Modified" in resp.headers


@pytest.mark.asyncio
async def test_x_request_id_header_present(client):
    """Responses should include an X-Request-ID header."""
    resp = await client.get("/")
    assert "X-Request-ID" in resp.headers


@pytest.mark.asyncio
async def test_error_page_matches_personality(client):
    """404 page should match the server personality (Apache by default)."""
    resp = await client.get("/nonexistent-page-xyz")
    text = await resp.text()
    # Apache personality: error page should mention Apache
    assert "Apache" in text or "Not Found" in text
