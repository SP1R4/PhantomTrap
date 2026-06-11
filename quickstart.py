#!/usr/bin/env python3
"""
PhantomTrap — quick start helper.

Prepares a fresh checkout to run: verifies dependencies, creates the runtime
data directories, generates an SSH host key, and confirms the committed config
is present and valid. It does NOT write its own config — config/honeypot_config.json
is the single source of truth.
"""

import json
import os
import subprocess
import sys

REPO_ROOT = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(REPO_ROOT, "config", "honeypot_config.json")
SSH_HOST_KEY = os.path.join(REPO_ROOT, "data", "ssh_host_key")

BANNER = r"""
+==============================================================+
|                                                              |
|   PhantomTrap - Quick Start                                  |
|   High-interaction honeypot framework                        |
|                                                              |
+==============================================================+
"""

REQUIRED_MODULES = [
    ("asyncssh", "SSH honeypot"),
    ("aiohttp", "HTTP honeypot / threat intel"),
    ("sqlalchemy", "session database"),
    ("aiosqlite", "async SQLite driver"),
]

DATA_DIRS = [
    "data",
    "data/malware",
    "data/signatures",
    "data/sessions",
    "data/logs",
]


def check_requirements() -> bool:
    """Verify the core runtime dependencies are importable."""
    print("[*] Checking requirements...")
    missing = []
    for module, purpose in REQUIRED_MODULES:
        try:
            __import__(module)
            print(f"  [ok] {module} ({purpose})")
        except ImportError:
            print(f"  [!!] {module} not found ({purpose})")
            missing.append(module)

    if missing:
        print("\n[!] Missing dependencies. Install everything with:")
        print("    pip install -r requirements.txt")
        return False
    return True


def setup_directories() -> None:
    """Create the runtime data directories."""
    print("\n[*] Creating data directories...")
    for directory in DATA_DIRS:
        os.makedirs(os.path.join(REPO_ROOT, directory), exist_ok=True)
        print(f"  [ok] {directory}")


def generate_ssh_host_key() -> None:
    """Generate the SSH host key the SSH honeypot needs, if absent."""
    print("\n[*] Checking SSH host key...")
    if os.path.exists(SSH_HOST_KEY):
        print(f"  [ok] host key already present: {SSH_HOST_KEY}")
        return
    try:
        subprocess.run(
            ["ssh-keygen", "-t", "rsa", "-b", "2048", "-f", SSH_HOST_KEY, "-N", ""],
            check=True,
            capture_output=True,
        )
        print(f"  [ok] generated host key: {SSH_HOST_KEY}")
    except (subprocess.CalledProcessError, FileNotFoundError) as e:
        print(f"  [!!] could not generate host key ({e}).")
        print("       The honeypot will generate one on first run instead.")


def check_config() -> bool:
    """Confirm the committed config exists and is valid JSON."""
    print("\n[*] Checking configuration...")
    if not os.path.isfile(CONFIG_PATH):
        print(f"  [!!] config not found: {CONFIG_PATH}")
        return False
    try:
        with open(CONFIG_PATH) as f:
            config = json.load(f)
    except json.JSONDecodeError as e:
        print(f"  [!!] config is not valid JSON: {e}")
        return False

    enabled = [
        hp.get("type") for hp in config.get("honeypots", []) if hp.get("enabled")
    ]
    print(f"  [ok] config valid: {CONFIG_PATH}")
    print(f"  [ok] enabled honeypots: {', '.join(enabled) or 'none'}")

    dash = config.get("dashboard", {})
    if dash.get("password") == "changeme123":
        print(
            "  [!!] dashboard is using the default password — change "
            "'dashboard.password' before exposing it."
        )
    return True


def show_instructions() -> None:
    print(
        """
+==============================================================+
|   Setup complete. Next steps:                                |
+==============================================================+

  1. Review config/honeypot_config.json
       - enable/disable services, change ports
       - set the dashboard password (default is insecure)
       - add alerting / threat-intel API keys

  2. Run the full system (SSH on port 22 needs root):
       sudo python3 core/manager.py

     For unprivileged testing, set the SSH port to 2222 in the
     config and run without sudo:
       python3 core/manager.py

  3. Open the dashboard:
       http://127.0.0.1:8080   (default user: admin)

  Captured data:
       data/sessions.db   sessions, commands, credentials
       data/malware/      captured payloads (if fetch_downloads is on)
       data/signatures/   generated YARA rules
       data/alerts.log    alert history

  WARNING: deploy only on infrastructure you own or are
  authorized to monitor, and ensure proper network isolation.
"""
    )


def main() -> None:
    print(BANNER)
    if not check_requirements():
        sys.exit(1)
    setup_directories()
    generate_ssh_host_key()
    if not check_config():
        sys.exit(1)
    show_instructions()


if __name__ == "__main__":
    main()
