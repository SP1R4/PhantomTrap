"""Adversarial tests: known honeypot/sandbox fingerprinting probes must not
reveal the honeypot, and common Ubuntu binaries must not report 'not found'."""

import sys
import os
import asyncio

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from honeypots.ssh_honeypot import HoneypotSSHServerSession
from honeypots.fake_filesystem import RealisticFilesystem
from honeypots.anti_detection import AntiDetection, KNOWN_BINARIES
from core.system_profile import generate_profile


class _FakeChannel:
    def __init__(self):
        self.buffer = []

    def write(self, data):
        self.buffer.append(data)

    def close(self):
        pass


@pytest.fixture
def session():
    profile = generate_profile()
    fs = RealisticFilesystem(profile)
    sess = HoneypotSSHServerSession(None, fs, system_profile=profile, username="root")
    sess._chan = _FakeChannel()
    return sess


def _run(session, line):
    return asyncio.get_event_loop().run_until_complete(
        session._execute_shell_line(line)
    )


# --- the loudest tell: unknown common binaries -----------------------------


@pytest.mark.parametrize(
    "cmd", ["python3", "apt", "dpkg", "gcc", "make", "git", "vim", "sudo", "docker"]
)
def test_common_binaries_are_not_command_not_found(session, cmd):
    out = _run(session, cmd)
    assert "command not found" not in out


def test_truly_unknown_command_still_not_found(session):
    out = _run(session, "definitelynotarealbinary123")
    assert "command not found" in out


# --- container / virt detection --------------------------------------------


def test_systemd_detect_virt_reports_none(session):
    assert _run(session, "systemd-detect-virt").strip() == "none"


def test_proc_1_cgroup_has_no_docker(session):
    out = _run(session, "cat /proc/1/cgroup")
    assert "docker" not in out.lower()
    assert "lxc" not in out.lower()
    assert "init.scope" in out


def test_proc_self_status_tracerpid_zero(session):
    out = _run(session, "cat /proc/self/status")
    assert "TracerPid:\t0" in out


def test_dockerenv_absent(session):
    # A direct AntiDetection check: /.dockerenv would exist only in a container.
    ad = AntiDetection(None)
    assert ad.read_path("/.dockerenv") is None  # not a special-cased real-host file


def test_dmi_identity_looks_like_bare_metal(session):
    assert "Dell" in _run(session, "cat /sys/class/dmi/id/sys_vendor")
    assert _run(session, "cat /sys/class/dmi/id/product_name").strip() != ""


def test_hostnamectl_consistent_with_profile(session):
    out = _run(session, "hostnamectl")
    assert session._hostname in out
    assert "Chassis: server" in out


# --- consistency guarantee -------------------------------------------------


def test_known_binary_set_nontrivial():
    # Guard against an accidental truncation of the binary allow-list.
    assert len(KNOWN_BINARIES) > 80
    assert {"python3", "apt", "gcc"}.issubset(KNOWN_BINARIES)
