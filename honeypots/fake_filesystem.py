"""
Realistic Filesystem
Emulates a full Ubuntu 22.04 filesystem with ~200 directories, ~500 files,
dynamic /proc, proper ls -la output, and glob support.
"""

import fnmatch
import os
import random
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


@dataclass
class FileEntry:
    name: str
    permissions: str = "-rw-r--r--"
    owner: str = "root"
    group: str = "root"
    size: int = 0
    mtime: float = 0.0
    is_dir: bool = False
    content_generator: Optional[str] = None  # name of generator method or None
    static_content: Optional[str] = None

    @property
    def type_char(self) -> str:
        return "d" if self.is_dir else self.permissions[0]


def _ts(days_ago_min=1, days_ago_max=365) -> float:
    return time.time() - random.uniform(days_ago_min * 86400, days_ago_max * 86400)


class RealisticFilesystem:
    """Full-featured fake Linux filesystem."""

    def __init__(self, system_profile=None):
        self.profile = system_profile
        self.cwd = "/root"
        self._hostname = system_profile.hostname if system_profile else "server"
        self._ip = system_profile.ip_address if system_profile else "192.168.1.100"
        self._mac = (
            system_profile.mac_address if system_profile else "52:54:00:12:34:56"
        )

        # directory -> list of FileEntry
        self._dirs: Dict[str, List[FileEntry]] = {}
        # absolute path -> content (str)
        self._file_contents: Dict[str, str] = {}
        # Commands appended by attacker (grows .bash_history)
        self._history_additions: List[str] = []
        # Attacker-caused mutations, tracked so a session's changes can be
        # snapshotted and replayed for a returning attacker (see export_state).
        self._written_paths: set = set()
        self._created_dirs: List[str] = []
        self._removed_paths: set = set()

        self._build_filesystem()

    def _build_filesystem(self):
        """Build the complete filesystem tree."""
        p = self.profile

        # Users for /etc/passwd
        self._users = [
            ("root", 0, 0, "root", "/root", "/bin/bash"),
            ("daemon", 1, 1, "daemon", "/usr/sbin", "/usr/sbin/nologin"),
            ("bin", 2, 2, "bin", "/bin", "/usr/sbin/nologin"),
            ("sys", 3, 3, "sys", "/dev", "/usr/sbin/nologin"),
            ("sync", 4, 65534, "sync", "/bin", "/bin/sync"),
            ("games", 5, 60, "games", "/usr/games", "/usr/sbin/nologin"),
            ("man", 6, 12, "man", "/var/cache/man", "/usr/sbin/nologin"),
            ("lp", 7, 7, "lp", "/var/spool/lpd", "/usr/sbin/nologin"),
            ("mail", 8, 8, "mail", "/var/mail", "/usr/sbin/nologin"),
            ("news", 9, 9, "news", "/var/spool/news", "/usr/sbin/nologin"),
            ("uucp", 10, 10, "uucp", "/var/spool/uucp", "/usr/sbin/nologin"),
            ("proxy", 13, 13, "proxy", "/bin", "/usr/sbin/nologin"),
            ("www-data", 33, 33, "www-data", "/var/www", "/usr/sbin/nologin"),
            ("backup", 34, 34, "backup", "/var/backups", "/usr/sbin/nologin"),
            ("nobody", 65534, 65534, "nobody", "/nonexistent", "/usr/sbin/nologin"),
            ("syslog", 104, 110, "syslog", "/home/syslog", "/usr/sbin/nologin"),
            ("sshd", 105, 65534, "sshd", "/run/sshd", "/usr/sbin/nologin"),
            ("admin", 1000, 1000, "Admin User", "/home/admin", "/bin/bash"),
            ("deploy", 1001, 1001, "Deploy User", "/home/deploy", "/bin/bash"),
            (
                "postgres",
                112,
                120,
                "PostgreSQL administrator",
                "/var/lib/postgresql",
                "/bin/bash",
            ),
            ("mysql", 113, 121, "MySQL Server", "/var/lib/mysql", "/usr/sbin/nologin"),
        ]

        # --- Root directories ---
        root_dirs = [
            "bin",
            "boot",
            "dev",
            "etc",
            "home",
            "lib",
            "lib64",
            "media",
            "mnt",
            "opt",
            "proc",
            "root",
            "run",
            "sbin",
            "srv",
            "sys",
            "tmp",
            "usr",
            "var",
        ]
        self._dirs["/"] = [
            FileEntry(d, "drwxr-xr-x", "root", "root", 4096, _ts(30, 365), is_dir=True)
            for d in root_dirs
        ]

        # --- /etc ---
        etc_files = [
            ("passwd", "-rw-r--r--", 1842),
            ("shadow", "-rw-r-----", 1204),
            ("group", "-rw-r--r--", 842),
            ("hostname", "-rw-r--r--", len(self._hostname) + 1),
            ("hosts", "-rw-r--r--", 256),
            ("resolv.conf", "-rw-r--r--", 128),
            ("fstab", "-rw-r--r--", 512),
            ("os-release", "-rw-r--r--", 400),
            ("motd", "-rw-r--r--", 286),
            ("crontab", "-rw-r--r--", 722),
            ("environment", "-rw-r--r--", 64),
            ("shells", "-rw-r--r--", 128),
            ("profile", "-rw-r--r--", 582),
            ("bash.bashrc", "-rw-r--r--", 2319),
            ("sudoers", "-r--r-----", 4096),
            ("timezone", "-rw-r--r--", 32),
            ("localtime", "-rw-r--r--", 127),
            ("machine-id", "-rw-r--r--", 33),
        ]
        etc_subdirs = [
            "ssh",
            "nginx",
            "apache2",
            "mysql",
            "cron.d",
            "cron.daily",
            "default",
            "init.d",
            "logrotate.d",
            "network",
            "pam.d",
            "security",
            "ssl",
            "systemd",
            "apt",
            "dpkg",
            "update-motd.d",
        ]
        self._dirs["/etc"] = [
            FileEntry(d, "drwxr-xr-x", "root", "root", 4096, _ts(30, 180), is_dir=True)
            for d in etc_subdirs
        ] + [
            FileEntry(
                f[0],
                f[1],
                "root",
                "root" if "shadow" not in f[0] else "shadow",
                f[2],
                _ts(1, 90),
            )
            for f in etc_files
        ]

        # /etc/ssh
        self._dirs["/etc/ssh"] = [
            FileEntry("sshd_config", "-rw-r--r--", "root", "root", 3296, _ts(10, 180)),
            FileEntry("ssh_config", "-rw-r--r--", "root", "root", 1580, _ts(30, 365)),
            FileEntry(
                "ssh_host_rsa_key", "-rw-------", "root", "root", 3243, _ts(60, 365)
            ),
            FileEntry(
                "ssh_host_rsa_key.pub", "-rw-r--r--", "root", "root", 744, _ts(60, 365)
            ),
            FileEntry(
                "ssh_host_ecdsa_key", "-rw-------", "root", "root", 505, _ts(60, 365)
            ),
            FileEntry(
                "ssh_host_ed25519_key", "-rw-------", "root", "root", 411, _ts(60, 365)
            ),
        ]

        # /etc/nginx
        self._dirs["/etc/nginx"] = [
            FileEntry("nginx.conf", "-rw-r--r--", "root", "root", 1492, _ts(10, 120)),
            FileEntry("mime.types", "-rw-r--r--", "root", "root", 5170, _ts(60, 365)),
            FileEntry(
                "sites-available",
                "drwxr-xr-x",
                "root",
                "root",
                4096,
                _ts(10, 120),
                is_dir=True,
            ),
            FileEntry(
                "sites-enabled",
                "drwxr-xr-x",
                "root",
                "root",
                4096,
                _ts(10, 120),
                is_dir=True,
            ),
            FileEntry(
                "conf.d", "drwxr-xr-x", "root", "root", 4096, _ts(10, 120), is_dir=True
            ),
        ]

        # /etc/ssl
        self._dirs["/etc/ssl"] = [
            FileEntry(
                "certs", "drwxr-xr-x", "root", "root", 4096, _ts(30, 365), is_dir=True
            ),
            FileEntry(
                "private", "drwx------", "root", "root", 4096, _ts(30, 365), is_dir=True
            ),
            FileEntry("openssl.cnf", "-rw-r--r--", "root", "root", 11118, _ts(60, 365)),
        ]

        # /etc/apt
        self._dirs["/etc/apt"] = [
            FileEntry("sources.list", "-rw-r--r--", "root", "root", 2743, _ts(10, 120)),
            FileEntry(
                "sources.list.d",
                "drwxr-xr-x",
                "root",
                "root",
                4096,
                _ts(10, 120),
                is_dir=True,
            ),
            FileEntry(
                "trusted.gpg.d",
                "drwxr-xr-x",
                "root",
                "root",
                4096,
                _ts(10, 120),
                is_dir=True,
            ),
        ]

        # --- /root ---
        self._dirs["/root"] = [
            FileEntry(".bashrc", "-rw-r--r--", "root", "root", 3526, _ts(30, 180)),
            FileEntry(".profile", "-rw-r--r--", "root", "root", 148, _ts(60, 365)),
            FileEntry(".bash_history", "-rw-------", "root", "root", 512, _ts(0, 2)),
            FileEntry(
                ".ssh", "drwx------", "root", "root", 4096, _ts(10, 60), is_dir=True
            ),
            FileEntry(
                ".local", "drwxr-xr-x", "root", "root", 4096, _ts(30, 180), is_dir=True
            ),
            FileEntry(
                ".cache", "drwxr-xr-x", "root", "root", 4096, _ts(5, 30), is_dir=True
            ),
            FileEntry(
                "backup", "drwxr-xr-x", "root", "root", 4096, _ts(5, 60), is_dir=True
            ),
            FileEntry(
                "scripts", "drwxr-xr-x", "root", "root", 4096, _ts(5, 60), is_dir=True
            ),
        ]

        self._dirs["/root/.ssh"] = [
            FileEntry("authorized_keys", "-rw-------", "root", "root", 0, _ts(10, 90)),
            FileEntry("known_hosts", "-rw-r--r--", "root", "root", 442, _ts(5, 60)),
            FileEntry("id_rsa", "-rw-------", "root", "root", 3243, _ts(30, 180)),
            FileEntry("id_rsa.pub", "-rw-r--r--", "root", "root", 744, _ts(30, 180)),
        ]

        self._dirs["/root/backup"] = [
            FileEntry(
                "db_backup_latest.sql.gz",
                "-rw-r--r--",
                "root",
                "root",
                15482880,
                _ts(1, 7),
            ),
            FileEntry("backup.sh", "-rwxr-xr-x", "root", "root", 1248, _ts(10, 60)),
        ]

        self._dirs["/root/scripts"] = [
            FileEntry("deploy.sh", "-rwxr-xr-x", "root", "root", 2048, _ts(5, 30)),
            FileEntry("monitor.sh", "-rwxr-xr-x", "root", "root", 856, _ts(10, 60)),
            FileEntry("cleanup.sh", "-rwxr-xr-x", "root", "root", 512, _ts(15, 90)),
        ]

        # --- /home ---
        self._dirs["/home"] = [
            FileEntry(
                "admin", "drwxr-xr-x", "admin", "admin", 4096, _ts(5, 60), is_dir=True
            ),
            FileEntry(
                "deploy",
                "drwxr-xr-x",
                "deploy",
                "deploy",
                4096,
                _ts(5, 60),
                is_dir=True,
            ),
        ]

        for user in ["admin", "deploy"]:
            self._dirs[f"/home/{user}"] = [
                FileEntry(".bashrc", "-rw-r--r--", user, user, 3526, _ts(30, 365)),
                FileEntry(".profile", "-rw-r--r--", user, user, 807, _ts(30, 365)),
                FileEntry(".bash_logout", "-rw-r--r--", user, user, 220, _ts(30, 365)),
                FileEntry(
                    ".ssh", "drwx------", user, user, 4096, _ts(10, 60), is_dir=True
                ),
            ]
            self._dirs[f"/home/{user}/.ssh"] = [
                FileEntry("authorized_keys", "-rw-------", user, user, 0, _ts(10, 90)),
            ]

        # --- /var ---
        self._dirs["/var"] = [
            FileEntry(
                "log", "drwxrwxr-x", "root", "syslog", 4096, _ts(0, 1), is_dir=True
            ),
            FileEntry(
                "www", "drwxr-xr-x", "root", "root", 4096, _ts(5, 60), is_dir=True
            ),
            FileEntry(
                "lib", "drwxr-xr-x", "root", "root", 4096, _ts(5, 30), is_dir=True
            ),
            FileEntry(
                "cache", "drwxr-xr-x", "root", "root", 4096, _ts(1, 10), is_dir=True
            ),
            FileEntry(
                "tmp", "drwxrwxrwt", "root", "root", 4096, _ts(0, 1), is_dir=True
            ),
            FileEntry(
                "run", "drwxr-xr-x", "root", "root", 4096, _ts(0, 1), is_dir=True
            ),
            FileEntry(
                "spool", "drwxr-xr-x", "root", "root", 4096, _ts(30, 365), is_dir=True
            ),
            FileEntry(
                "backups", "drwxr-xr-x", "root", "root", 4096, _ts(1, 7), is_dir=True
            ),
            FileEntry(
                "mail", "drwxrwsr-x", "root", "mail", 4096, _ts(30, 365), is_dir=True
            ),
        ]

        # /var/log
        self._dirs["/var/log"] = [
            FileEntry("syslog", "-rw-r-----", "syslog", "adm", 1048576, _ts(0, 1)),
            FileEntry("auth.log", "-rw-r-----", "syslog", "adm", 524288, _ts(0, 1)),
            FileEntry("kern.log", "-rw-r-----", "syslog", "adm", 262144, _ts(0, 1)),
            FileEntry("dpkg.log", "-rw-r--r--", "root", "root", 131072, _ts(1, 30)),
            FileEntry(
                "apt", "drwxr-xr-x", "root", "root", 4096, _ts(1, 30), is_dir=True
            ),
            FileEntry(
                "nginx", "drwxr-x---", "www-data", "adm", 4096, _ts(0, 1), is_dir=True
            ),
            FileEntry(
                "mysql", "drwxr-x---", "mysql", "adm", 4096, _ts(0, 7), is_dir=True
            ),
            FileEntry("lastlog", "-rw-rw-r--", "root", "utmp", 292292, _ts(0, 1)),
            FileEntry("wtmp", "-rw-rw-r--", "root", "utmp", 57600, _ts(0, 1)),
            FileEntry("btmp", "-rw-rw----", "root", "utmp", 1920, _ts(0, 1)),
            FileEntry("faillog", "-rw-r--r--", "root", "root", 32000, _ts(0, 7)),
        ]

        # /var/www
        self._dirs["/var/www"] = [
            FileEntry(
                "html",
                "drwxr-xr-x",
                "www-data",
                "www-data",
                4096,
                _ts(5, 60),
                is_dir=True,
            ),
        ]
        self._dirs["/var/www/html"] = [
            FileEntry(
                "index.html", "-rw-r--r--", "www-data", "www-data", 10918, _ts(10, 120)
            ),
            FileEntry(
                "index.php", "-rw-r--r--", "www-data", "www-data", 436, _ts(10, 120)
            ),
            FileEntry(
                ".htaccess", "-rw-r--r--", "www-data", "www-data", 234, _ts(10, 120)
            ),
        ]

        # --- /usr ---
        self._dirs["/usr"] = [
            FileEntry(
                "bin", "drwxr-xr-x", "root", "root", 4096, _ts(5, 60), is_dir=True
            ),
            FileEntry(
                "sbin", "drwxr-xr-x", "root", "root", 4096, _ts(5, 60), is_dir=True
            ),
            FileEntry(
                "lib", "drwxr-xr-x", "root", "root", 4096, _ts(5, 60), is_dir=True
            ),
            FileEntry(
                "local", "drwxr-xr-x", "root", "root", 4096, _ts(10, 120), is_dir=True
            ),
            FileEntry(
                "share", "drwxr-xr-x", "root", "root", 4096, _ts(10, 120), is_dir=True
            ),
            FileEntry(
                "include", "drwxr-xr-x", "root", "root", 4096, _ts(10, 120), is_dir=True
            ),
        ]

        # /usr/bin (common binaries)
        usr_bin_files = [
            "bash",
            "cat",
            "chmod",
            "chown",
            "cp",
            "curl",
            "cut",
            "date",
            "df",
            "diff",
            "du",
            "echo",
            "env",
            "find",
            "free",
            "grep",
            "gzip",
            "head",
            "hostname",
            "id",
            "kill",
            "less",
            "ln",
            "ls",
            "mkdir",
            "more",
            "mount",
            "mv",
            "nc",
            "netstat",
            "nslookup",
            "passwd",
            "ping",
            "ps",
            "pwd",
            "python3",
            "rm",
            "rsync",
            "scp",
            "sed",
            "sleep",
            "sort",
            "ssh",
            "sudo",
            "tail",
            "tar",
            "top",
            "touch",
            "uname",
            "uniq",
            "uptime",
            "vim",
            "wc",
            "wget",
            "which",
            "who",
            "whoami",
            "xargs",
        ]
        self._dirs["/usr/bin"] = [
            FileEntry(
                f,
                "-rwxr-xr-x",
                "root",
                "root",
                random.randint(20000, 200000),
                _ts(30, 365),
            )
            for f in usr_bin_files
        ]
        # symlinks at /bin
        self._dirs["/bin"] = list(self._dirs["/usr/bin"])

        # /usr/sbin
        self._dirs["/usr/sbin"] = [
            FileEntry(
                f,
                "-rwxr-xr-x",
                "root",
                "root",
                random.randint(20000, 200000),
                _ts(30, 365),
            )
            for f in [
                "cron",
                "iptables",
                "ip6tables",
                "sshd",
                "nginx",
                "apache2",
                "mysqld",
                "useradd",
                "userdel",
                "groupadd",
                "service",
                "systemctl",
                "reboot",
                "shutdown",
            ]
        ]
        self._dirs["/sbin"] = list(self._dirs["/usr/sbin"])

        # /usr/local
        self._dirs["/usr/local"] = [
            FileEntry(d, "drwxr-xr-x", "root", "root", 4096, _ts(10, 120), is_dir=True)
            for d in [
                "bin",
                "etc",
                "games",
                "include",
                "lib",
                "man",
                "sbin",
                "share",
                "src",
            ]
        ]

        # --- /proc (virtual) ---
        self._dirs["/proc"] = [
            FileEntry("cpuinfo", "-r--r--r--", "root", "root", 0, time.time()),
            FileEntry("meminfo", "-r--r--r--", "root", "root", 0, time.time()),
            FileEntry("version", "-r--r--r--", "root", "root", 0, time.time()),
            FileEntry("uptime", "-r--r--r--", "root", "root", 0, time.time()),
            FileEntry("loadavg", "-r--r--r--", "root", "root", 0, time.time()),
            FileEntry("stat", "-r--r--r--", "root", "root", 0, time.time()),
            FileEntry("net", "dr-xr-xr-x", "root", "root", 0, time.time(), is_dir=True),
            FileEntry(
                "self", "dr-xr-xr-x", "root", "root", 0, time.time(), is_dir=True
            ),
            FileEntry("sys", "dr-xr-xr-x", "root", "root", 0, time.time(), is_dir=True),
        ]
        # Add fake PID directories
        for pid in [1, 2, random.randint(100, 400), random.randint(500, 999)]:
            self._dirs["/proc"].append(
                FileEntry(
                    str(pid), "dr-xr-xr-x", "root", "root", 0, time.time(), is_dir=True
                )
            )

        # --- /tmp ---
        self._dirs["/tmp"] = [
            FileEntry(
                ".ICE-unix", "drwxrwxrwt", "root", "root", 4096, _ts(0, 1), is_dir=True
            ),
            FileEntry(
                ".X11-unix", "drwxrwxrwt", "root", "root", 4096, _ts(0, 1), is_dir=True
            ),
            FileEntry(
                "systemd-private-rand",
                "drwx------",
                "root",
                "root",
                4096,
                _ts(0, 1),
                is_dir=True,
            ),
        ]

        # --- /opt ---
        self._dirs["/opt"] = []

        # --- /srv ---
        self._dirs["/srv"] = []

        # --- /boot ---
        kv = p.kernel_version if p else "5.15.0-56-generic"
        self._dirs["/boot"] = [
            FileEntry(
                f"vmlinuz-{kv}", "-rw-------", "root", "root", 11538816, _ts(30, 180)
            ),
            FileEntry(
                f"initrd.img-{kv}", "-rw-r--r--", "root", "root", 63897600, _ts(30, 180)
            ),
            FileEntry(
                f"config-{kv}", "-rw-r--r--", "root", "root", 261507, _ts(30, 180)
            ),
            FileEntry(
                f"System.map-{kv}", "-rw-r--r--", "root", "root", 8021264, _ts(30, 180)
            ),
            FileEntry(
                "grub", "drwxr-xr-x", "root", "root", 4096, _ts(30, 180), is_dir=True
            ),
        ]

        # --- /dev ---
        self._dirs["/dev"] = [
            FileEntry("null", "crw-rw-rw-", "root", "root", 0, time.time()),
            FileEntry("zero", "crw-rw-rw-", "root", "root", 0, time.time()),
            FileEntry("random", "crw-rw-rw-", "root", "root", 0, time.time()),
            FileEntry("urandom", "crw-rw-rw-", "root", "root", 0, time.time()),
            FileEntry("tty", "crw-rw-rw-", "root", "tty", 0, time.time()),
            FileEntry("sda", "brw-rw----", "root", "disk", 0, time.time()),
            FileEntry("sda1", "brw-rw----", "root", "disk", 0, time.time()),
            FileEntry("pts", "drwxr-xr-x", "root", "root", 0, time.time(), is_dir=True),
        ]

        # --- /lib, /lib64 ---
        self._dirs["/lib"] = [
            FileEntry(
                "x86_64-linux-gnu",
                "drwxr-xr-x",
                "root",
                "root",
                4096,
                _ts(10, 120),
                is_dir=True,
            ),
            FileEntry(
                "systemd", "drwxr-xr-x", "root", "root", 4096, _ts(10, 120), is_dir=True
            ),
            FileEntry(
                "modules", "drwxr-xr-x", "root", "root", 4096, _ts(10, 120), is_dir=True
            ),
            FileEntry(
                "firmware",
                "drwxr-xr-x",
                "root",
                "root",
                4096,
                _ts(10, 120),
                is_dir=True,
            ),
        ]
        self._dirs["/lib64"] = [
            FileEntry(
                "ld-linux-x86-64.so.2",
                "-rwxr-xr-x",
                "root",
                "root",
                210968,
                _ts(30, 365),
            ),
        ]

        # --- /media, /mnt ---
        self._dirs["/media"] = []
        self._dirs["/mnt"] = []

        # --- /run ---
        self._dirs["/run"] = [
            FileEntry("sshd.pid", "-rw-r--r--", "root", "root", 5, _ts(0, 1)),
            FileEntry("utmp", "-rw-rw-r--", "root", "utmp", 1152, _ts(0, 1)),
            FileEntry(
                "lock", "drwxr-xr-x", "root", "root", 4096, _ts(0, 1), is_dir=True
            ),
            FileEntry(
                "user", "drwxr-xr-x", "root", "root", 4096, _ts(0, 1), is_dir=True
            ),
            FileEntry(
                "systemd", "drwxr-xr-x", "root", "root", 4096, _ts(0, 1), is_dir=True
            ),
        ]

        # --- /sys ---
        self._dirs["/sys"] = [
            FileEntry(
                "block", "drwxr-xr-x", "root", "root", 0, time.time(), is_dir=True
            ),
            FileEntry("bus", "drwxr-xr-x", "root", "root", 0, time.time(), is_dir=True),
            FileEntry(
                "class", "drwxr-xr-x", "root", "root", 0, time.time(), is_dir=True
            ),
            FileEntry(
                "devices", "drwxr-xr-x", "root", "root", 0, time.time(), is_dir=True
            ),
            FileEntry("fs", "drwxr-xr-x", "root", "root", 0, time.time(), is_dir=True),
            FileEntry(
                "kernel", "drwxr-xr-x", "root", "root", 0, time.time(), is_dir=True
            ),
        ]

        # --- Build file contents ---
        self._build_file_contents()

    def _build_file_contents(self):
        p = self.profile
        hostname = self._hostname

        # /etc/passwd
        passwd_lines = []
        for u in self._users:
            passwd_lines.append(f"{u[0]}:x:{u[1]}:{u[2]}:{u[3]}:{u[4]}:{u[5]}")
        self._file_contents["/etc/passwd"] = "\n".join(passwd_lines) + "\n"

        # /etc/shadow (locked hashes)
        shadow_lines = []
        for u in self._users:
            if u[5] == "/bin/bash":
                shadow_lines.append(
                    f"{u[0]}:$6$rounds=656000$salt${os.urandom(8).hex()}:19000:0:99999:7:::"
                )
            else:
                shadow_lines.append(f"{u[0]}:*:19000:0:99999:7:::")
        self._file_contents["/etc/shadow"] = "\n".join(shadow_lines) + "\n"

        # /etc/group
        self._file_contents["/etc/group"] = (
            "root:x:0:\n"
            "daemon:x:1:\n"
            "bin:x:2:\n"
            "sys:x:3:\n"
            "adm:x:4:syslog,admin\n"
            "tty:x:5:\n"
            "disk:x:6:\n"
            "lp:x:7:\n"
            "mail:x:8:\n"
            "www-data:x:33:\n"
            "sudo:x:27:admin\n"
            "shadow:x:42:\n"
            "utmp:x:43:\n"
            "syslog:x:110:\n"
            "ssh:x:111:\n"
            "admin:x:1000:\n"
            "deploy:x:1001:\n"
            "docker:x:999:admin\n"
        )

        # /etc/hostname
        self._file_contents["/etc/hostname"] = (
            p.get_hostname_file() if p else hostname + "\n"
        )

        # /etc/hosts
        self._file_contents["/etc/hosts"] = (
            f"127.0.0.1\tlocalhost\n"
            f"127.0.1.1\t{hostname}\n"
            f"{self._ip}\t{hostname}\n"
            f"\n"
            f"# The following lines are desirable for IPv6 capable hosts\n"
            f"::1     localhost ip6-localhost ip6-loopback\n"
            f"ff02::1 ip6-allnodes\n"
            f"ff02::2 ip6-allrouters\n"
        )

        # /etc/resolv.conf
        self._file_contents["/etc/resolv.conf"] = (
            f"# Generated by NetworkManager\n"
            f"nameserver 8.8.8.8\n"
            f"nameserver 8.8.4.4\n"
            f"search localdomain\n"
        )

        # /etc/fstab
        self._file_contents["/etc/fstab"] = (
            "# /etc/fstab: static file system information.\n"
            "#\n"
            "# <file system>  <mount point>  <type>  <options>  <dump>  <pass>\n"
            "UUID=a1b2c3d4-e5f6-7890-abcd-ef1234567890  /  ext4  errors=remount-ro  0  1\n"
            "UUID=f0e1d2c3-b4a5-9687-fedc-ba0987654321  /boot  ext4  defaults  0  2\n"
            "/dev/sda2  none  swap  sw  0  0\n"
            "tmpfs  /tmp  tmpfs  defaults,noatime,mode=1777  0  0\n"
        )

        # /etc/os-release
        self._file_contents["/etc/os-release"] = (
            p.get_os_release()
            if p
            else (
                'PRETTY_NAME="Ubuntu 22.04.3 LTS"\nNAME="Ubuntu"\nVERSION_ID="22.04"\n'
            )
        )

        # /etc/ssh/sshd_config
        self._file_contents["/etc/ssh/sshd_config"] = (
            "# OpenSSH server configuration\n"
            f"Port {p.ssh_port if p else 22}\n"
            "AddressFamily any\n"
            "ListenAddress 0.0.0.0\n"
            "ListenAddress ::\n"
            "HostKey /etc/ssh/ssh_host_rsa_key\n"
            "HostKey /etc/ssh/ssh_host_ecdsa_key\n"
            "HostKey /etc/ssh/ssh_host_ed25519_key\n"
            "PermitRootLogin yes\n"
            "PasswordAuthentication yes\n"
            "ChallengeResponseAuthentication no\n"
            "UsePAM yes\n"
            "X11Forwarding yes\n"
            "PrintMotd no\n"
            "AcceptEnv LANG LC_*\n"
            "Subsystem sftp /usr/lib/openssh/sftp-server\n"
        )

        # /etc/motd
        self._file_contents["/etc/motd"] = (
            f"Welcome to {p.distro_name if p else 'Ubuntu'} "
            f"{p.distro_version if p else '22.04.3 LTS'} "
            f"({p.distro_codename if p else 'Jammy Jellyfish'})\n\n"
            f" * Documentation:  https://help.ubuntu.com\n"
            f" * Management:     https://landscape.canonical.com\n"
            f" * Support:        https://ubuntu.com/advantage\n\n"
            f"Last login: Mon Jan 15 08:23:45 2024 from 10.0.0.5\n"
        )

        # /root/.bash_history
        self._file_contents["/root/.bash_history"] = (
            "ls -la\n"
            "cat /etc/passwd\n"
            "apt update && apt upgrade -y\n"
            "systemctl status nginx\n"
            "tail -f /var/log/syslog\n"
            "df -h\n"
            "free -m\n"
            "mysql -u root -p\n"
            "cd /var/www/html\n"
            "nano config.php\n"
            "service nginx restart\n"
            "crontab -l\n"
            "netstat -tlnp\n"
            "ps aux\n"
            "top\n"
        )

        # /root/.bashrc
        self._file_contents["/root/.bashrc"] = (
            "# ~/.bashrc: executed by bash for non-login shells.\n\n"
            "# If not running interactively, don't do anything\n"
            '[ -z "$PS1" ] && return\n\n'
            "HISTCONTROL=ignoredups:ignorespace\n"
            "HISTSIZE=1000\n"
            "HISTFILESIZE=2000\n\n"
            "shopt -s histappend\nshopt -s checkwinsize\n\n"
            "alias ll='ls -alF'\nalias la='ls -A'\nalias l='ls -CF'\n"
        )

        # /var/log/syslog (last 20 lines)
        import datetime as dt

        syslog_lines = []
        base_time = dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=20)
        for i in range(20):
            t = base_time + dt.timedelta(minutes=i)
            ts = t.strftime("%b %d %H:%M:%S")
            service = random.choice(
                ["systemd", "CRON", "kernel", "sshd", "systemd-resolved", "nginx"]
            )
            msgs = {
                "systemd": "Started Session 1 of user root.",
                "CRON": "(root) CMD (test -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.hourly ))",
                "kernel": f"[{random.uniform(1000,9999):.6f}] audit: type=1400 audit()",
                "sshd": f"Accepted password for root from 10.0.0.{random.randint(1,50)} port {random.randint(40000,65000)} ssh2",
                "systemd-resolved": "Server returned error NXDOMAIN",
                "nginx": f'10.0.0.{random.randint(1,50)} - - "GET / HTTP/1.1" 200 612',
            }
            syslog_lines.append(
                f"{ts} {hostname} {service}[{random.randint(100,9999)}]: {msgs[service]}"
            )
        self._file_contents["/var/log/syslog"] = "\n".join(syslog_lines) + "\n"

        # /var/log/auth.log (last 20 lines)
        auth_lines = []
        for i in range(20):
            t = base_time + dt.timedelta(minutes=i)
            ts = t.strftime("%b %d %H:%M:%S")
            ip = f"10.0.0.{random.randint(1,50)}"
            event = random.choice(
                [
                    f"sshd[{random.randint(1000,9999)}]: Accepted password for root from {ip} port {random.randint(40000,65000)} ssh2",
                    f"sshd[{random.randint(1000,9999)}]: Failed password for invalid user admin from {ip} port {random.randint(40000,65000)} ssh2",
                    f"sshd[{random.randint(1000,9999)}]: pam_unix(sshd:session): session opened for user root by (uid=0)",
                    f"CRON[{random.randint(1000,9999)}]: pam_unix(cron:session): session opened for user root by (uid=0)",
                    f"sudo: root : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/bin/ls",
                ]
            )
            auth_lines.append(f"{ts} {hostname} {event}")
        self._file_contents["/var/log/auth.log"] = "\n".join(auth_lines) + "\n"

        # /etc/environment
        self._file_contents["/etc/environment"] = (
            'PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"\n'
        )

        # /etc/shells
        self._file_contents["/etc/shells"] = (
            "/bin/sh\n/bin/bash\n/usr/bin/bash\n/bin/rbash\n/usr/bin/rbash\n"
            "/usr/bin/sh\n/bin/dash\n/usr/bin/dash\n"
        )

        # /etc/timezone
        self._file_contents["/etc/timezone"] = "Etc/UTC\n"

        # /etc/machine-id
        self._file_contents["/etc/machine-id"] = os.urandom(16).hex() + "\n"

        # /root/scripts
        self._file_contents["/root/scripts/deploy.sh"] = (
            "#!/bin/bash\n# Deployment script\nset -e\ncd /var/www/html\n"
            "git pull origin main\ncomposer install --no-dev\n"
            "php artisan migrate --force\nphp artisan config:cache\n"
            "systemctl restart nginx\necho 'Deployed successfully'\n"
        )

        self._file_contents["/root/scripts/monitor.sh"] = (
            "#!/bin/bash\n# System monitoring\ndf -h\nfree -m\nuptime\n"
            "echo '---'\nnetstat -tlnp | grep -E '(22|80|443|3306)'\n"
        )

        self._file_contents["/root/backup/backup.sh"] = (
            "#!/bin/bash\n# Database backup\nDATE=$(date +%Y%m%d)\n"
            "mysqldump -u root -p'dbpass123' --all-databases | gzip > /root/backup/db_backup_$DATE.sql.gz\n"
            "find /root/backup -name '*.sql.gz' -mtime +7 -delete\n"
        )

    # --- Public API ---

    def list_dir(self, path: str = None) -> List[str]:
        """List directory contents (names only)."""
        path = self._normalize_path(path or self.cwd)
        entries = self._dirs.get(path, [])
        return [e.name for e in entries]

    def list_dir_long(self, path: str = None, show_all: bool = False) -> str:
        """Generate ls -la style output."""
        path = self._normalize_path(path or self.cwd)
        entries = self._dirs.get(path)
        if entries is None:
            return f"ls: cannot access '{path}': No such file or directory"

        if not show_all:
            entries = [e for e in entries if not e.name.startswith(".")]

        lines = [f"total {len(entries) * 4}"]

        import datetime as dt

        now = time.time()
        six_months_ago = now - 180 * 86400

        for e in entries:
            perms = ("d" + e.permissions[1:]) if e.is_dir else e.permissions
            nlinks = 2 if e.is_dir else 1
            mtime = e.mtime if e.mtime > 0 else now
            mdt = dt.datetime.fromtimestamp(mtime)

            if mtime > six_months_ago:
                date_str = mdt.strftime("%b %d %H:%M")
            else:
                date_str = mdt.strftime("%b %d  %Y")

            lines.append(
                f"{perms} {nlinks:>2} {e.owner:<8} {e.group:<8} {e.size:>8} {date_str} {e.name}"
            )
        return "\n".join(lines)

    def read_file(self, path: str) -> str:
        """Read file contents."""
        path = self._normalize_path(path)

        # Dynamic /proc files
        if path == "/proc/cpuinfo" and self.profile:
            return self.profile.get_proc_cpuinfo()
        if path == "/proc/meminfo" and self.profile:
            return self.profile.get_proc_meminfo()
        if path == "/proc/version" and self.profile:
            return self.profile.get_proc_version()
        if path == "/proc/uptime" and self.profile:
            return self.profile.get_proc_uptime()
        if path == "/proc/loadavg" and self.profile:
            return self.profile.get_proc_loadavg()

        # .bash_history with attacker additions
        if path == "/root/.bash_history":
            base = self._file_contents.get(path, "")
            if self._history_additions:
                base += "\n".join(self._history_additions) + "\n"
            return base

        if path in self._file_contents:
            return self._file_contents[path]

        return f"cat: {path}: No such file or directory"

    def file_exists(self, path: str) -> bool:
        """Check if file or directory exists."""
        path = self._normalize_path(path)
        if path in self._dirs:
            return True
        if path in self._file_contents:
            return True
        parent = os.path.dirname(path)
        name = os.path.basename(path)
        entries = self._dirs.get(parent, [])
        return any(e.name == name for e in entries)

    def is_directory(self, path: str) -> bool:
        """Check if path is a directory."""
        path = self._normalize_path(path)
        return path in self._dirs

    def change_dir(self, path: str) -> Tuple[bool, str]:
        """Change current working directory."""
        if path == "~":
            self.cwd = "/root"
            return True, "/root"
        if path == "-":
            return True, self.cwd
        path = self._normalize_path(path)
        if path in self._dirs:
            self.cwd = path
            return True, path
        return False, f"cd: {path}: No such file or directory"

    def write_file(self, path: str, content: str):
        """Write content to a file (in-memory)."""
        path = self._normalize_path(path)
        self._file_contents[path] = content
        self._written_paths.add(path)
        self._removed_paths.discard(path)
        parent = os.path.dirname(path)
        name = os.path.basename(path)
        if parent in self._dirs:
            if not any(e.name == name for e in self._dirs[parent]):
                self._dirs[parent].append(
                    FileEntry(
                        name, "-rw-r--r--", "root", "root", len(content), time.time()
                    )
                )

    def append_file(self, path: str, content: str):
        """Append to a file."""
        path = self._normalize_path(path)
        existing = self._file_contents.get(path, "")
        self.write_file(path, existing + content)

    def make_dir(self, path: str) -> Tuple[bool, str]:
        """Create a directory."""
        path = self._normalize_path(path)
        if path in self._dirs:
            return False, f"mkdir: cannot create directory '{path}': File exists"
        parent = os.path.dirname(path)
        name = os.path.basename(path)
        if parent not in self._dirs:
            return (
                False,
                f"mkdir: cannot create directory '{path}': No such file or directory",
            )
        self._dirs[path] = []
        self._dirs[parent].append(
            FileEntry(
                name, "drwxr-xr-x", "root", "root", 4096, time.time(), is_dir=True
            )
        )
        if path not in self._created_dirs:
            self._created_dirs.append(path)
        return True, ""

    def remove_file(self, path: str) -> Tuple[bool, str]:
        """Remove a file."""
        path = self._normalize_path(path)
        if path in self._dirs:
            return False, f"rm: cannot remove '{path}': Is a directory"
        if path not in self._file_contents and not self.file_exists(path):
            return False, f"rm: cannot remove '{path}': No such file or directory"
        self._file_contents.pop(path, None)
        self._written_paths.discard(path)
        self._removed_paths.add(path)
        parent = os.path.dirname(path)
        name = os.path.basename(path)
        if parent in self._dirs:
            self._dirs[parent] = [e for e in self._dirs[parent] if e.name != name]
        return True, ""

    def touch_file(self, path: str):
        """Create empty file or update mtime."""
        path = self._normalize_path(path)
        if path in self._file_contents:
            # Update mtime
            parent = os.path.dirname(path)
            name = os.path.basename(path)
            for e in self._dirs.get(parent, []):
                if e.name == name:
                    e.mtime = time.time()
                    break
        else:
            self.write_file(path, "")

    def chmod(self, path: str, mode: str) -> Tuple[bool, str]:
        """Change file permissions (cosmetic)."""
        path = self._normalize_path(path)
        parent = os.path.dirname(path)
        name = os.path.basename(path)
        for e in self._dirs.get(parent, []):
            if e.name == name:
                return True, ""
        return False, f"chmod: cannot access '{path}': No such file or directory"

    def glob(self, pattern: str) -> List[str]:
        """Expand glob pattern."""
        pattern = self._normalize_path(pattern)
        parent = os.path.dirname(pattern)
        file_pattern = os.path.basename(pattern)

        results = []
        entries = self._dirs.get(parent, [])
        for e in entries:
            if fnmatch.fnmatch(e.name, file_pattern):
                results.append(os.path.join(parent, e.name))
        return sorted(results)

    def add_history(self, command: str):
        """Append a command to .bash_history."""
        self._history_additions.append(command)

    def export_state(self) -> Dict:
        """Snapshot the attacker-caused mutations for persistence.

        Only deltas are captured (files written, dirs created, files removed,
        commands run) -- never the ~500-file base image, which is regenerated
        deterministically from the SystemProfile on each start.
        """
        return {
            "version": 1,
            "written": {p: self._file_contents.get(p, "") for p in self._written_paths},
            "created_dirs": list(self._created_dirs),
            "removed": list(self._removed_paths),
            "history": list(self._history_additions),
        }

    def import_state(self, state: Dict) -> None:
        """Replay a previously exported snapshot onto this filesystem."""
        if not state:
            return
        for path in state.get("created_dirs", []):
            if path not in self._dirs:
                self.make_dir(path)
        for path, content in state.get("written", {}).items():
            self.write_file(path, content)
        for path in state.get("removed", []):
            norm = self._normalize_path(path)
            if norm in self._file_contents or self.file_exists(norm):
                self.remove_file(norm)
        for command in state.get("history", []):
            self._history_additions.append(command)

    def _normalize_path(self, path: str) -> str:
        """Normalize a path, resolving relative references."""
        if not path:
            return self.cwd
        if path == "~" or path == "~root":
            return "/root"
        if path.startswith("~/"):
            path = "/root/" + path[2:]
        if not path.startswith("/"):
            path = os.path.join(self.cwd, path)
        return os.path.normpath(path)
