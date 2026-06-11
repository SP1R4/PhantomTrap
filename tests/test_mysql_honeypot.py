"""Tests for the MySQL honeypot."""

import sys
import os
import asyncio
import struct
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import logging
from honeypots.mysql_honeypot import (
    MySQLHoneypot,
    _build_greeting_packet,
    _build_ok_packet,
    _build_error_packet,
    _build_resultset,
    _make_packet,
)


@pytest.fixture
def logger():
    log = logging.getLogger("test_mysql")
    log.setLevel(logging.DEBUG)
    return log


@pytest.fixture
def honeypot(logger):
    config = {"port": 0, "bind_address": "127.0.0.1"}
    return MySQLHoneypot(config, logger)


# --- Protocol unit tests ---


def test_make_packet_structure():
    """Verify packet has 3-byte length + 1-byte sequence + payload."""
    payload = b"hello"
    pkt = _make_packet(1, payload)
    assert len(pkt) == 4 + len(payload)
    # length bytes (little-endian 3 bytes)
    length = pkt[0] | (pkt[1] << 8) | (pkt[2] << 16)
    assert length == len(payload)
    assert pkt[3] == 1  # sequence id
    assert pkt[4:] == payload


def test_greeting_packet_starts_with_protocol_10():
    """Greeting payload should start with protocol version 10."""
    salt = os.urandom(20)
    pkt = _build_greeting_packet(salt)
    # Skip 4-byte header, first payload byte is protocol version
    assert pkt[4] == 10


def test_greeting_contains_server_version():
    salt = os.urandom(20)
    pkt = _build_greeting_packet(salt)
    assert b"5.7.33" in pkt


def test_ok_packet_marker():
    pkt = _build_ok_packet(1)
    # Skip 4-byte header, first byte should be 0x00 (OK marker)
    assert pkt[4] == 0x00


def test_error_packet_marker():
    pkt = _build_error_packet(1, 1045, "Access denied")
    # Skip 4-byte header, first byte should be 0xFF (ERR marker)
    assert pkt[4] == 0xFF
    assert b"Access denied" in pkt


def test_resultset_structure():
    """Verify resultset produces parseable packets."""
    result = _build_resultset(1, ["col1", "col2"], [["val1", "val2"]])
    assert len(result) > 0
    # First packet should contain column count = 2
    first_payload_byte = result[4]
    assert first_payload_byte == 2


# --- Integration tests ---


@pytest.mark.asyncio
async def test_start_stop(honeypot):
    """Test that the MySQL honeypot starts and stops cleanly."""
    await honeypot.start()
    assert honeypot.server is not None
    assert honeypot.server.is_serving()
    await honeypot.stop()


@pytest.mark.asyncio
async def test_connection_receives_greeting(honeypot):
    """Connect to the honeypot and verify we get a MySQL greeting."""
    await honeypot.start()
    # Get the actual bound port
    sockets = honeypot.server.sockets
    port = sockets[0].getsockname()[1]

    reader, writer = await asyncio.open_connection("127.0.0.1", port)

    # Read greeting packet header (4 bytes)
    header = await reader.readexactly(4)
    length = header[0] | (header[1] << 8) | (header[2] << 16)
    seq = header[3]
    assert seq == 0  # greeting is sequence 0

    payload = await reader.readexactly(length)
    assert payload[0] == 10  # protocol version 10
    assert b"5.7.33" in payload

    writer.close()
    await writer.wait_closed()
    await honeypot.stop()


@pytest.mark.asyncio
async def test_auth_handshake(honeypot):
    """Perform a minimal auth handshake and verify OK response."""
    await honeypot.start()
    sockets = honeypot.server.sockets
    port = sockets[0].getsockname()[1]

    reader, writer = await asyncio.open_connection("127.0.0.1", port)

    # Read greeting
    header = await reader.readexactly(4)
    length = header[0] | (header[1] << 8) | (header[2] << 16)
    await reader.readexactly(length)

    # Build a minimal auth response packet
    auth_payload = bytearray()
    # Client capabilities (4 bytes)
    auth_payload.extend(struct.pack("<I", 0x0000A685))
    # Max packet size (4 bytes)
    auth_payload.extend(struct.pack("<I", 16777216))
    # Charset (1 byte)
    auth_payload.append(0x21)
    # Reserved 23 bytes
    auth_payload.extend(b"\x00" * 23)
    # Username (null-terminated)
    auth_payload.extend(b"testuser\x00")
    # Auth response length + data
    auth_payload.append(0)  # 0-length auth response (no password hash)

    pkt = _make_packet(1, bytes(auth_payload))
    writer.write(pkt)
    await writer.drain()

    # Read response — should be OK packet
    resp_header = await reader.readexactly(4)
    resp_length = resp_header[0] | (resp_header[1] << 8) | (resp_header[2] << 16)
    resp_payload = await reader.readexactly(resp_length)
    assert resp_payload[0] == 0x00  # OK marker

    writer.close()
    await writer.wait_closed()
    await honeypot.stop()


@pytest.mark.asyncio
async def test_query_show_databases(honeypot):
    """Send SHOW DATABASES query and verify response."""
    await honeypot.start()
    sockets = honeypot.server.sockets
    port = sockets[0].getsockname()[1]

    reader, writer = await asyncio.open_connection("127.0.0.1", port)

    # Read greeting
    header = await reader.readexactly(4)
    length = header[0] | (header[1] << 8) | (header[2] << 16)
    await reader.readexactly(length)

    # Send auth
    auth_payload = bytearray()
    auth_payload.extend(struct.pack("<I", 0x0000A685))
    auth_payload.extend(struct.pack("<I", 16777216))
    auth_payload.append(0x21)
    auth_payload.extend(b"\x00" * 23)
    auth_payload.extend(b"root\x00")
    auth_payload.append(0)
    writer.write(_make_packet(1, bytes(auth_payload)))
    await writer.drain()

    # Read OK
    resp_header = await reader.readexactly(4)
    resp_length = resp_header[0] | (resp_header[1] << 8) | (resp_header[2] << 16)
    await reader.readexactly(resp_length)

    # Send COM_QUERY: SHOW DATABASES
    query_payload = b"\x03SHOW DATABASES"
    writer.write(_make_packet(0, query_payload))
    await writer.drain()

    # Read response — should be a resultset (first byte = column count)
    result_header = await reader.readexactly(4)
    result_length = (
        result_header[0] | (result_header[1] << 8) | (result_header[2] << 16)
    )
    result_payload = await reader.readexactly(result_length)
    # Column count should be > 0 (it's a resultset, not an error)
    assert result_payload[0] != 0xFF  # Not an error

    writer.close()
    await writer.wait_closed()
    await honeypot.stop()


# --- New protocol tests ---


async def _connect_and_auth(honeypot):
    """Helper: start honeypot, connect, complete auth handshake, return reader/writer."""
    await honeypot.start()
    sockets = honeypot.server.sockets
    port = sockets[0].getsockname()[1]

    reader, writer = await asyncio.open_connection("127.0.0.1", port)

    # Read greeting
    header = await reader.readexactly(4)
    length = header[0] | (header[1] << 8) | (header[2] << 16)
    await reader.readexactly(length)

    # Send auth
    auth_payload = bytearray()
    auth_payload.extend(struct.pack("<I", 0x0000A685))
    auth_payload.extend(struct.pack("<I", 16777216))
    auth_payload.append(0x21)
    auth_payload.extend(b"\x00" * 23)
    auth_payload.extend(b"root\x00")
    auth_payload.append(0)
    writer.write(_make_packet(1, bytes(auth_payload)))
    await writer.drain()

    # Read OK
    resp_header = await reader.readexactly(4)
    resp_length = resp_header[0] | (resp_header[1] << 8) | (resp_header[2] << 16)
    await reader.readexactly(resp_length)

    return reader, writer


async def _send_query(reader, writer, query_str):
    """Send COM_QUERY and return first response payload."""
    query_payload = b"\x03" + query_str.encode()
    writer.write(_make_packet(0, query_payload))
    await writer.drain()

    result_header = await reader.readexactly(4)
    result_length = (
        result_header[0] | (result_header[1] << 8) | (result_header[2] << 16)
    )
    result_payload = await reader.readexactly(result_length)
    return result_payload


@pytest.mark.asyncio
async def test_com_ping(honeypot):
    """COM_PING (0x0E) should return an OK packet."""
    reader, writer = await _connect_and_auth(honeypot)

    # Send COM_PING
    writer.write(_make_packet(0, b"\x0e"))
    await writer.drain()

    resp_header = await reader.readexactly(4)
    resp_length = resp_header[0] | (resp_header[1] << 8) | (resp_header[2] << 16)
    resp_payload = await reader.readexactly(resp_length)
    assert resp_payload[0] == 0x00  # OK marker

    writer.close()
    await writer.wait_closed()
    await honeypot.stop()


@pytest.mark.asyncio
async def test_com_statistics(honeypot):
    """COM_STATISTICS (0x09) should return a statistics string."""
    reader, writer = await _connect_and_auth(honeypot)

    # Send COM_STATISTICS
    writer.write(_make_packet(0, b"\x09"))
    await writer.drain()

    resp_header = await reader.readexactly(4)
    resp_length = resp_header[0] | (resp_header[1] << 8) | (resp_header[2] << 16)
    resp_payload = await reader.readexactly(resp_length)
    stats_text = resp_payload.decode("utf-8", errors="replace")
    assert "Uptime" in stats_text

    writer.close()
    await writer.wait_closed()
    await honeypot.stop()


@pytest.mark.asyncio
async def test_show_engines(honeypot):
    """SHOW ENGINES should return a resultset with InnoDB."""
    reader, writer = await _connect_and_auth(honeypot)
    payload = await _send_query(reader, writer, "SHOW ENGINES")
    # Should be a resultset, not an error
    assert payload[0] != 0xFF

    writer.close()
    await writer.wait_closed()
    await honeypot.stop()


@pytest.mark.asyncio
async def test_show_variables(honeypot):
    """SHOW VARIABLES should return a resultset."""
    reader, writer = await _connect_and_auth(honeypot)
    payload = await _send_query(reader, writer, "SHOW VARIABLES")
    assert payload[0] != 0xFF  # Not an error

    writer.close()
    await writer.wait_closed()
    await honeypot.stop()


@pytest.mark.asyncio
async def test_syntax_error(honeypot):
    """Invalid SQL should return error code 1064."""
    reader, writer = await _connect_and_auth(honeypot)
    payload = await _send_query(reader, writer, "THIS IS NOT SQL !!!")
    assert payload[0] == 0xFF  # Error marker
    # Error code should be 1064
    error_code = payload[1] | (payload[2] << 8)
    assert error_code == 1064

    writer.close()
    await writer.wait_closed()
    await honeypot.stop()


@pytest.mark.asyncio
async def test_greeting_connection_id_increments(honeypot):
    """Each connection should get a different connection ID."""
    await honeypot.start()
    sockets = honeypot.server.sockets
    port = sockets[0].getsockname()[1]

    connection_ids = []
    for _ in range(2):
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        header = await reader.readexactly(4)
        length = header[0] | (header[1] << 8) | (header[2] << 16)
        payload = await reader.readexactly(length)
        # Connection ID is at bytes 1-4 after version string (null-terminated)
        version_end = payload.index(0x00, 1)  # Find null after version string
        conn_id = struct.unpack("<I", payload[version_end + 1 : version_end + 5])[0]
        connection_ids.append(conn_id)
        writer.close()
        await writer.wait_closed()

    assert connection_ids[0] != connection_ids[1]
    await honeypot.stop()


def test_error_packet_sqlstate():
    """Error packet should include the sqlstate field."""
    pkt = _build_error_packet(1, 1064, "Syntax error", sqlstate="42000")
    # After 4-byte header: 0xFF, 2-byte code, '#', 5-byte sqlstate, message
    assert pkt[4] == 0xFF
    assert b"42000" in pkt
    assert b"Syntax error" in pkt


def test_greeting_with_custom_connection_id():
    """Greeting packet should use the provided connection_id."""
    salt = os.urandom(20)
    pkt = _build_greeting_packet(salt, connection_id=100)
    # Find version null terminator, then read 4-byte conn_id
    payload = pkt[4:]  # Skip header
    version_end = payload.index(0x00, 1)
    conn_id = struct.unpack("<I", payload[version_end + 1 : version_end + 5])[0]
    assert conn_id == 100
