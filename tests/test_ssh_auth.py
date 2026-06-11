"""Tests for SSH honeypot credential evaluation."""

import sys
import os
import logging
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from honeypots.ssh_honeypot import SSHHoneypot, DEFAULT_CREDENTIALS


def _make_honeypot(tmp_path, **extra):
    config = {
        "port": 2222,
        "host_key_path": str(tmp_path / "ssh_host_key"),
        **extra,
    }
    return SSHHoneypot(config, logging.getLogger("test-ssh"))


def test_accepts_configured_credentials(tmp_path):
    hp = _make_honeypot(tmp_path, credentials=[["alice", "s3cret"]])
    assert hp._evaluate_auth("alice", "s3cret") is True
    assert hp._evaluate_auth("alice", "wrong") is False


def test_falls_back_to_default_credentials(tmp_path):
    hp = _make_honeypot(tmp_path)
    user, password = DEFAULT_CREDENTIALS[0]
    assert hp._evaluate_auth(user, password) is True


def test_rejects_unknown_credentials(tmp_path):
    hp = _make_honeypot(tmp_path, credentials=[["alice", "s3cret"]])
    assert hp._evaluate_auth("bob", "hunter2") is False


def test_accept_after_failures(tmp_path):
    hp = _make_honeypot(
        tmp_path, credentials=[["alice", "s3cret"]], accept_after_failures=3
    )
    # First three wrong attempts are rejected and counted.
    assert hp._evaluate_auth("mallory", "x") is False
    assert hp._evaluate_auth("mallory", "y") is False
    assert hp._evaluate_auth("mallory", "z") is False
    # Threshold reached: subsequent attempts are accepted regardless of password.
    assert hp._evaluate_auth("mallory", "anything") is True


def test_accept_after_failures_is_per_user(tmp_path):
    hp = _make_honeypot(tmp_path, credentials=[], accept_after_failures=2)
    hp._evaluate_auth("alice", "x")
    hp._evaluate_auth("alice", "y")
    assert hp._evaluate_auth("alice", "z") is True
    # A different user has not hit the threshold yet.
    assert hp._evaluate_auth("bob", "z") is False
