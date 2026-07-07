"""
Anti-honeypot-detection hardening.

Attackers and automated sandbox/honeypot detectors probe for a handful of
specific tells before trusting a shell. This module answers those probes the way
a real, non-containerized Ubuntu host would, and knows the set of binaries such a
host actually ships so the emulator stops emitting ``command not found`` for
things every real box has (the single loudest tell).

It is consulted by the SSH shell right before it would fall back to
``command not found``. All output is derived from the same ``SystemProfile`` the
rest of the honeypot uses, so a probe over SSH agrees with what HTTP/MySQL
advertise -- the cross-service consistency guarantee extends to these checks.
"""

from __future__ import annotations

from typing import List, Optional


# Binaries a stock Ubuntu 22.04 server has. When one of these is invoked with no
# emulated handler, we return empty success (exit 0, no output) rather than
# "command not found" -- matching a real box for commands that legitimately
# print nothing or whose absence would betray the honeypot.
KNOWN_BINARIES = {
    # shells / core
    "bash",
    "sh",
    "dash",
    "env",
    "true",
    "false",
    "sleep",
    "clear",
    "reset",
    "sync",
    "stty",
    "tset",
    "setsid",
    "nohup",
    "timeout",
    "watch",
    "yes",
    # package mgmt
    "apt",
    "apt-get",
    "dpkg",
    "dpkg-query",
    "snap",
    "add-apt-repository",
    "update-alternatives",
    "ldconfig",
    # editors / pagers
    "vi",
    "vim",
    "nano",
    "less",
    "more",
    "ed",
    "view",
    # dev toolchain
    "gcc",
    "g++",
    "cc",
    "make",
    "cmake",
    "ld",
    "as",
    "ar",
    "strip",
    "gdb",
    "git",
    "python",
    "python3",
    "python2",
    "pip",
    "pip3",
    "node",
    "npm",
    "go",
    "rustc",
    "cargo",
    "javac",
    "java",
    "ruby",
    "gem",
    # net tools
    "ping",
    "ping6",
    "traceroute",
    "dig",
    "host",
    "nslookup",
    "telnet",
    "ftp",
    "scp",
    "rsync",
    "iptables",
    "route",
    "arp",
    "tcpdump",
    "ethtool",
    "nmcli",
    "ip6tables",
    # sys admin
    "sudo",
    "su",
    "passwd",
    "useradd",
    "userdel",
    "usermod",
    "groupadd",
    "chown",
    "chgrp",
    "ln",
    "readlink",
    "realpath",
    "stat",
    "du",
    "lsblk",
    "lscpu",
    "lsusb",
    "lspci",
    "dmidecode",
    "hdparm",
    "sysctl",
    "modprobe",
    "lsmod",
    "insmod",
    "rmmod",
    "journalctl",
    "dmesg",
    "hostnamectl",
    "timedatectl",
    "loginctl",
    "update-grub",
    "kill",
    "killall",
    "pkill",
    "pgrep",
    "nice",
    "renice",
    "ionice",
    "taskset",
    "strace",
    "ltrace",
    "crontab",
    "at",
    "logrotate",
    "getent",
    # archive / compression
    "tar",
    "gzip",
    "gunzip",
    "bzip2",
    "xz",
    "zip",
    "unzip",
    "zcat",
    "7z",
    # text
    "sed",
    "tr",
    "tee",
    "xargs",
    "diff",
    "cmp",
    "md5sum",
    "sha1sum",
    "sha256sum",
    "base32",
    "od",
    "hexdump",
    "xxd",
    "nl",
    "paste",
    "join",
    "column",
    "fold",
    "expand",
    "rev",
    "comm",
    "split",
    "csplit",
    # containers / virt (present, but answer 'not containerized')
    "docker",
    "podman",
    "runc",
    "kubectl",
    "systemd-detect-virt",
}


class AntiDetection:
    """Answers honeypot/sandbox fingerprinting probes as a real host would."""

    def __init__(self, system_profile=None):
        self.profile = system_profile

    # -- binary presence ---------------------------------------------------

    @staticmethod
    def is_known_binary(cmd: str) -> bool:
        return cmd in KNOWN_BINARIES

    # -- file-based probes (consulted by `cat`) ----------------------------

    def read_path(self, path: str) -> Optional[str]:
        """Return canned content for sensitive fingerprinting paths, else None.

        These are the files honeypot/container detectors read directly; a real
        non-containerized host answers them in a specific way.
        """
        path = path.rstrip("/")
        if path in ("/proc/1/cgroup", "/proc/self/cgroup"):
            return "0::/init.scope"
        if path == "/proc/self/status":
            return self._proc_self_status()
        if path == "/sys/class/dmi/id/product_name":
            return "PowerEdge R640"
        if path in ("/sys/class/dmi/id/sys_vendor", "/sys/class/dmi/id/board_vendor"):
            return "Dell Inc."
        if path == "/proc/self/mountinfo":
            # No overlay/docker mounts -- looks like a plain host root.
            return (
                "22 28 0:21 / / rw,relatime shared:1 - ext4 /dev/sda1 "
                "rw,errors=remount-ro"
            )
        return None

    # -- specific probes ---------------------------------------------------

    def respond(self, cmd: str, args: List[str], full_command: str) -> Optional[str]:
        """Return canned output for a known detection probe, else ``None``.

        ``full_command`` is the raw line so we can match multi-token checks like
        ``cat /proc/1/cgroup``.
        """
        low = full_command.strip().lower()

        # Virtualization / container detection ----------------------------
        if cmd == "systemd-detect-virt":
            # A bare-metal-looking answer; "-q" affects only exit code.
            return "" if ("-q" in args) else "none"

        if cmd == "hostnamectl":
            return self._hostnamectl()

        # /proc-based container checks ------------------------------------
        if low in ("cat /proc/1/cgroup", "cat /proc/self/cgroup"):
            # Real init cgroup on a non-container host -- no docker/lxc scope.
            return "0::/init.scope"

        if low == "cat /proc/self/status" or low.startswith("cat /proc/self/status"):
            return self._proc_self_status()

        if "docker" in low and low.startswith("cat") and ".dockerenv" in low:
            # /.dockerenv would exist only inside a container.
            return "cat: /.dockerenv: No such file or directory"

        if low in ("ls -la /", "ls /.dockerenv", "ls /.dockerenv 2>/dev/null"):
            if ".dockerenv" in low:
                return "ls: cannot access '/.dockerenv': No such file or directory"

        # DMI / hardware identity -----------------------------------------
        if low.startswith("cat /sys/class/dmi/id/product_name"):
            return "PowerEdge R640"
        if low.startswith("cat /sys/class/dmi/id/sys_vendor"):
            return "Dell Inc."
        if low.startswith("cat /sys/class/dmi/id/board_vendor"):
            return "Dell Inc."

        return None

    # -- helpers -----------------------------------------------------------

    def _hostname(self) -> str:
        return self.profile.hostname if self.profile else "server"

    def _hostnamectl(self) -> str:
        p = self.profile
        kernel = p.kernel_version if p else "5.15.0-56-generic"
        distro = f"{p.distro_name} {p.distro_version}" if p else "Ubuntu 22.04.3 LTS"
        return (
            f"   Static hostname: {self._hostname()}\n"
            f"         Icon name: computer-server\n"
            f"           Chassis: server\n"
            f"        Machine ID: 3a1f9c2b4d5e6f708192a3b4c5d6e7f8\n"
            f"           Boot ID: b2c3d4e5f6071829a3b4c5d6e7f80912\n"
            f"  Operating System: {distro}\n"
            f"            Kernel: Linux {kernel}\n"
            f"      Architecture: x86-64"
        )

    def _proc_self_status(self) -> str:
        # TracerPid: 0 is the important line -- a debugger/monitor would be
        # non-zero and is a classic sandbox tell.
        return (
            "Name:\tbash\n"
            "State:\tS (sleeping)\n"
            "Tgid:\t2417\n"
            "Pid:\t2417\n"
            "PPid:\t2416\n"
            "TracerPid:\t0\n"
            "Uid:\t0\t0\t0\t0\n"
            "Gid:\t0\t0\t0\t0\n"
            "Threads:\t1"
        )
