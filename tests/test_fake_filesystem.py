"""Tests for the RealisticFilesystem."""

import sys
import os
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from honeypots.fake_filesystem import RealisticFilesystem
from core.system_profile import generate_profile


@pytest.fixture
def profile():
    return generate_profile()


@pytest.fixture
def fs(profile):
    return RealisticFilesystem(profile)


# --- /proc content ---


def test_proc_cpuinfo_contains_model(fs, profile):
    content = fs.read_file("/proc/cpuinfo")
    assert profile.cpu_model in content
    assert "processor" in content


def test_proc_meminfo_contains_total(fs, profile):
    content = fs.read_file("/proc/meminfo")
    total_kb = profile.memory_mb * 1024
    assert str(total_kb) in content
    assert "MemTotal" in content


def test_proc_version_contains_kernel(fs, profile):
    content = fs.read_file("/proc/version")
    assert profile.kernel_version in content


def test_proc_uptime_is_numeric(fs):
    content = fs.read_file("/proc/uptime")
    parts = content.strip().split()
    assert len(parts) == 2
    float(parts[0])  # Should not raise
    float(parts[1])


def test_proc_loadavg_format(fs):
    content = fs.read_file("/proc/loadavg")
    parts = content.strip().split()
    assert len(parts) >= 3
    float(parts[0])


# --- ls -la format ---


def test_ls_la_root_has_total(fs):
    output = fs.list_dir_long("/")
    lines = output.split("\n")
    assert lines[0].startswith("total")


def test_ls_la_root_has_etc(fs):
    output = fs.list_dir_long("/", show_all=True)
    assert "etc" in output


def test_ls_la_permissions_format(fs):
    output = fs.list_dir_long("/etc")
    # Should have lines like "drwxr-xr-x  2 root     root     ..."
    lines = output.split("\n")[1:]  # Skip "total" line
    for line in lines:
        if line.strip():
            assert line[0] in "drwxcbl-"


# --- Globs ---


def test_glob_star(fs):
    results = fs.glob("/etc/*.conf")
    assert any("resolv.conf" in r for r in results)


def test_glob_no_match(fs):
    results = fs.glob("/etc/*.xyz_nonexistent")
    assert results == []


# --- Path normalization ---


def test_normalize_relative_path(fs):
    fs.cwd = "/root"
    assert fs._normalize_path("scripts") == "/root/scripts"


def test_normalize_tilde(fs):
    assert fs._normalize_path("~") == "/root"
    assert fs._normalize_path("~/scripts") == "/root/scripts"


def test_normalize_absolute(fs):
    assert fs._normalize_path("/etc/passwd") == "/etc/passwd"


def test_normalize_dotdot(fs):
    assert fs._normalize_path("/etc/../root") == "/root"


# --- Permissions / existence ---


def test_file_exists_etc_passwd(fs):
    assert fs.file_exists("/etc/passwd")


def test_file_exists_nonexistent(fs):
    assert not fs.file_exists("/etc/nonexistent_file_xyz")


def test_directory_exists(fs):
    assert fs.is_directory("/etc")
    assert not fs.is_directory("/etc/passwd")


def test_read_nonexistent_returns_error(fs):
    content = fs.read_file("/no/such/file")
    assert "No such file" in content


# --- Filesystem operations ---


def test_change_dir(fs):
    success, _ = fs.change_dir("/tmp")
    assert success
    assert fs.cwd == "/tmp"


def test_change_dir_nonexistent(fs):
    success, msg = fs.change_dir("/nonexistent")
    assert not success
    assert "No such file" in msg


def test_write_and_read_file(fs):
    fs.write_file("/tmp/test.txt", "hello world")
    content = fs.read_file("/tmp/test.txt")
    assert content == "hello world"


def test_mkdir(fs):
    success, _ = fs.make_dir("/tmp/newdir")
    assert success
    assert fs.is_directory("/tmp/newdir")


def test_remove_file(fs):
    fs.write_file("/tmp/removeme.txt", "data")
    success, _ = fs.remove_file("/tmp/removeme.txt")
    assert success
    assert not fs.file_exists("/tmp/removeme.txt")


def test_touch_creates_file(fs):
    fs.touch_file("/tmp/touched")
    assert fs.file_exists("/tmp/touched")


def test_bash_history_grows(fs):
    original = fs.read_file("/root/.bash_history")
    fs.add_history("whoami")
    updated = fs.read_file("/root/.bash_history")
    assert "whoami" in updated
    assert len(updated) > len(original)


# --- Content checks ---


def test_etc_passwd_has_root(fs):
    content = fs.read_file("/etc/passwd")
    assert "root:x:0:0" in content


def test_etc_passwd_has_multiple_users(fs):
    content = fs.read_file("/etc/passwd")
    lines = [l for l in content.strip().split("\n") if l]
    assert len(lines) >= 10


def test_etc_hostname_matches_profile(fs, profile):
    content = fs.read_file("/etc/hostname")
    assert profile.hostname in content


def test_etc_hosts_contains_localhost(fs):
    content = fs.read_file("/etc/hosts")
    assert "127.0.0.1" in content
    assert "localhost" in content


def test_os_release_has_ubuntu(fs):
    content = fs.read_file("/etc/os-release")
    assert "Ubuntu" in content
