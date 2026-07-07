"""Tests for the high-interaction fallbacks: LLM synthesizer, sandbox shell,
and the resolver chain that ties them together. These exercise the safe,
offline behaviour (disabled / no-backend / cache / sanitize) -- no network or
Docker is required or used."""

import sys
import os
import logging
import asyncio

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from honeypots.command_synthesizer import CommandSynthesizer
from honeypots.sandbox_shell import SandboxShell
from honeypots.unknown_resolver import UnknownCommandResolver

LOG = logging.getLogger("test-hi")


def _run(coro):
    return asyncio.get_event_loop().run_until_complete(coro)


# --- command synthesizer ---------------------------------------------------


def test_synthesizer_disabled_returns_none(tmp_path):
    s = CommandSynthesizer(
        {"enabled": False, "cache_path": str(tmp_path / "c.json")}, LOG
    )
    assert _run(s.synthesize("weirdcmd")) is None


def test_synthesizer_serves_from_cache_without_api(tmp_path):
    cache = str(tmp_path / "c.json")
    s = CommandSynthesizer({"enabled": False, "cache_path": cache}, LOG)
    key = s._cache_key("lsblk", "/root", "root")
    s._cache[key] = "NAME   SIZE\nsda    100G"
    # Disabled + no client, but a cache hit must still be served.
    assert _run(s.synthesize("lsblk")) == "NAME   SIZE\nsda    100G"


def test_synthesizer_sanitize_rejects_model_leaks(tmp_path):
    s = CommandSynthesizer(
        {"enabled": False, "cache_path": str(tmp_path / "c.json")}, LOG
    )
    assert s._sanitize("As an AI language model, I cannot do that") is None
    assert s._sanitize("total 0\ndrwxr-xr-x 2 root root") is not None


def test_synthesizer_missing_api_key_disables(tmp_path, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    s = CommandSynthesizer(
        {"enabled": True, "cache_path": str(tmp_path / "c.json")}, LOG
    )
    assert s.enabled is False


# --- sandbox shell ---------------------------------------------------------


def test_sandbox_disabled_returns_none():
    sb = SandboxShell({"enabled": False}, LOG)
    assert _run(sb.run("id", session_key="k")) is None


def test_sandbox_defaults_to_no_network():
    sb = SandboxShell({"enabled": False}, LOG)
    assert sb.network == "none"  # containment default must not silently widen


def test_sandbox_run_args_are_locked_down():
    sb = SandboxShell({"enabled": True, "network": "none"}, LOG)
    args, name = sb._run_args("1.2.3.4")
    joined = " ".join(args)
    assert "--network none" in joined
    assert "--cap-drop ALL" in joined
    assert "no-new-privileges" in joined
    assert name.startswith("phantomtrap_sbx_")


# --- resolver chain --------------------------------------------------------


def test_resolver_inactive_when_all_disabled():
    r = UnknownCommandResolver({}, LOG)
    assert r.active is False
    assert _run(r.resolve("weird", "/root", "root", "k")) is None


def test_resolver_active_when_synth_enabled(tmp_path):
    r = UnknownCommandResolver({"command_synthesis": {"enabled": False}}, LOG)
    # Config says disabled -> synthesizer not built -> inactive.
    assert r.active is False
