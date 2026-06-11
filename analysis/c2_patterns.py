"""
C2 Pattern Database
Known Command & Control framework signatures for detection.
Data-only module — no side effects.
"""

from typing import Optional, List, Dict

# C2 Framework Signatures
C2_SIGNATURES: Dict[str, Dict] = {
    "cobalt_strike": {
        "name": "Cobalt Strike",
        "uri_patterns": [
            "/pixel",
            "/pixel.gif",
            "/__utm.gif",
            "/submit.php",
            "/visit.js",
            "/ca",
            "/dpixel",
            "/ptj",
            "/updates.rss",
            "/load",
            "/j.ad",
            "/fwlink",
            "/cm",
            "/cx",
            "/push",
            "/match",
        ],
        "beacon_intervals": [(60, 90), (300, 600)],
        "user_agents": [
            "Mozilla/5.0 (compatible; MSIE 9.0; Windows NT 6.1; Trident/5.0)",
            "Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 5.1)",
        ],
        "http_headers": ["X-Malware-Header"],
        "command_patterns": [
            r"powershell.*-nop.*-w\s+hidden",
            r"powershell.*IEX.*\(New-Object",
            r"rundll32\.exe.*,Start",
        ],
    },
    "metasploit": {
        "name": "Metasploit / Meterpreter",
        "uri_patterns": [
            "/4wCb",
            "/INITM",
            "/EriB",
        ],
        "command_patterns": [
            r"meterpreter",
            r"msfvenom",
            r"msfconsole",
            r"reverse_tcp",
            r"reverse_https",
            r"payload.*windows/meterpreter",
            r"payload.*linux/x64/meterpreter",
        ],
        "payload_signatures": [
            b"\xfc\x48\x83\xe4\xf0",  # x64 staged
            b"\xfc\xe8\x82\x00\x00\x00",  # x86 staged
        ],
    },
    "empire": {
        "name": "Empire / PowerShell Empire",
        "command_patterns": [
            r"powershell.*-enc\s+[A-Za-z0-9+/=]{50,}",
            r"Invoke-Empire",
            r"New-Object\s+System\.Net\.WebClient.*DownloadString",
            r"IEX\s*\(\s*\(New-Object",
            r"powershell.*-exec\s+bypass",
        ],
        "uri_patterns": [
            "/login/process.php",
            "/admin/get.php",
            "/news.php",
        ],
    },
    "covenant": {
        "name": "Covenant",
        "command_patterns": [
            r"GruntHTTP",
            r"GruntSMB",
            r"Covenant",
        ],
        "uri_patterns": ["/en-us/test.html", "/en-us/docs.html"],
    },
    "sliver": {
        "name": "Sliver",
        "command_patterns": [
            r"sliver-client",
            r"sliver-server",
        ],
        "uri_patterns": [],
    },
    "brute_ratel": {
        "name": "Brute Ratel C4",
        "command_patterns": [
            r"brc4",
            r"badger",
        ],
    },
    "poshc2": {
        "name": "PoshC2",
        "command_patterns": [
            r"PoshC2",
            r"Invoke-PoshC2",
        ],
        "uri_patterns": ["/homepage/", "/images/static/"],
    },
}

# Known scanner/botnet signatures
SCANNER_SIGNATURES: Dict[str, Dict] = {
    "mirai": {
        "name": "Mirai Botnet",
        "commands": [
            "busybox",
            "/bin/busybox",
            "enable",
            "system",
            "shell",
            "sh",
            "cat /proc/mounts",
            "/bin/busybox MIRAI",
            "cd /tmp; wget",
            "cd /tmp || cd /var/run || cd /mnt",
        ],
        "credentials": [
            ("root", "vizxv"),
            ("root", "admin"),
            ("root", "xc3511"),
            ("root", "888888"),
            ("root", "54321"),
            ("root", "root"),
            ("admin", "admin"),
            ("root", "default"),
            ("root", "juantech"),
        ],
    },
    "hajime": {
        "name": "Hajime Botnet",
        "commands": [
            "wget",
            "tftp",
            "/bin/busybox",
            "echo -ne",
        ],
    },
    "muhstik": {
        "name": "Muhstik Botnet",
        "commands": [
            "curl.*muhstik",
            "wget.*muhstik",
            "ldm",
        ],
    },
}


def match_c2_framework(indicators: Dict) -> Optional[str]:
    """
    Match indicators against known C2 frameworks.

    Args:
        indicators: Dict with keys like 'uris', 'commands', 'user_agents', 'payloads'

    Returns:
        Framework name if matched, None otherwise.
    """
    import re

    uris = indicators.get("uris", [])
    commands = indicators.get("commands", [])
    user_agents = indicators.get("user_agents", [])
    payloads = indicators.get("payloads", [])

    for framework_id, sig in C2_SIGNATURES.items():
        score = 0

        # Check URI patterns
        for uri in uris:
            if uri in sig.get("uri_patterns", []):
                score += 3

        # Check command patterns
        for cmd in commands:
            for pattern in sig.get("command_patterns", []):
                if re.search(pattern, cmd, re.IGNORECASE):
                    score += 2

        # Check user agents
        for ua in user_agents:
            if ua in sig.get("user_agents", []):
                score += 2

        # Check payload signatures
        for payload in payloads:
            for sig_bytes in sig.get("payload_signatures", []):
                if sig_bytes in payload:
                    score += 5

        if score >= 3:
            return sig["name"]

    return None


def match_scanner(
    commands: List[str], credentials: List[tuple] = None
) -> Optional[str]:
    """
    Match against known scanner/botnet signatures.

    Args:
        commands: List of executed commands
        credentials: List of (username, password) tuples attempted

    Returns:
        Scanner name if matched, None otherwise.
    """
    import re

    for scanner_id, sig in SCANNER_SIGNATURES.items():
        cmd_matches = 0
        for cmd in commands:
            for known_cmd in sig.get("commands", []):
                if known_cmd.lower() in cmd.lower():
                    cmd_matches += 1

        cred_matches = 0
        if credentials and "credentials" in sig:
            known_creds = set(sig["credentials"])
            for cred in credentials:
                if tuple(cred) in known_creds:
                    cred_matches += 1

        if (
            cmd_matches >= 2
            or cred_matches >= 2
            or (cmd_matches >= 1 and cred_matches >= 1)
        ):
            return sig["name"]

    return None
