"""
Threat Analyzer
Pattern-based threat analysis, C2 detection, and advanced scoring.
"""

import re
import hashlib
from typing import List, Dict, Any, Optional
from core.manager import HoneypotSession, AttackerType, ThreatLevel


class ThreatAnalyzer:
    """Analyzes threats and classifies attackers."""

    def __init__(self, logger, ml_config=None):
        self.logger = logger

        # Optional ML scorer. Always available (built-in fallback model), but
        # only consulted when ml_config enables it. It raises the rule score;
        # it never lowers it, so the regex signal remains a floor.
        self.ml_scorer = None
        if (ml_config or {}).get("enabled", False):
            try:
                from analysis.ml_scorer import MLThreatScorer

                self.ml_scorer = MLThreatScorer(ml_config, logger)
            except Exception as exc:  # pragma: no cover - defensive
                self.logger.warning(f"ML scorer unavailable: {exc}")

        # Known malicious patterns (~35 patterns)
        self.malicious_commands = [
            # Download & execute
            r"wget.*\.sh",
            r"curl.*\|.*bash",
            r"curl.*\|.*sh",
            r"wget.*\|.*bash",
            r"wget.*\|.*sh",
            # Destructive
            r"rm\s+-rf\s+/",
            r":\(\)\{\s*:\|:&\s*\};:",  # Fork bomb
            r"mkfs\.",
            r"dd\s+if=/dev/zero",
            # Reverse shells
            r"/dev/tcp/",
            r"nc.*-e",
            r"ncat.*-e",
            r"python.*socket.*connect",
            r"python.*pty.*spawn",
            r"python\d?\s+-c\s+.*import.*socket",
            r"perl.*socket.*INET",
            r"ruby.*TCPSocket",
            r"php.*fsockopen",
            r"bash\s+-i",
            r"socat.*exec",
            # PowerShell download cradles
            r"powershell.*-enc\s+",
            r"powershell.*DownloadString",
            r"powershell.*IEX",
            r"powershell.*Invoke-Expression",
            r"powershell.*-nop.*-w\s+hidden",
            # Base64 encoded commands
            r"base64\s+-d",
            r"echo.*\|\s*base64\s+-d\s*\|\s*bash",
            # Data exfiltration
            r"tar.*\|.*nc\s+",
            r"tar.*\|.*ncat\s+",
            r"tar.*czf.*-\s+.*\|",
            # Privilege escalation
            r"sudo\s+-l",
            r"find.*-perm.*4000",
            r"find.*-perm.*-u=s",
            r"getcap\s+-r\s+/",
            # Lateral movement
            r"ssh-keygen.*-t",
            r"ssh-copy-id",
            r"sshpass",
            # Container escape
            r"mount.*cgroup",
            r"nsenter.*--target\s+1",
            r"docker\.sock",
            # Persistence
            r"crontab\s+-[el]",
            r"/etc/cron\.",
            r"\.ssh/authorized_keys",
            r"systemctl.*enable",
            # Scanning / enumeration
            r"chmod\s+\+x",
            r"/tmp/.*\.sh",
            r"cryptominer",
            r"masscan",
            r"nmap",
        ]

        self.malicious_patterns = [
            re.compile(pattern, re.IGNORECASE) for pattern in self.malicious_commands
        ]

    async def analyze_command(self, command: str) -> List[str]:
        """
        Analyze command for threats.
        Returns list of threat indicators.
        """
        indicators = []

        # Pattern matching
        for pattern in self.malicious_patterns:
            if pattern.search(command):
                indicators.append("malicious_command")
                break

        # Category checks
        if "wget" in command or "curl" in command:
            indicators.append("download_attempt")

        if any(
            word in command.lower() for word in ["miner", "xmrig", "crypto", "stratum"]
        ):
            indicators.append("cryptominer")

        if any(word in command.lower() for word in ["ddos", "flood", "attack"]):
            indicators.append("ddos_tool")

        if "/dev/tcp/" in command or "nc -e" in command or "ncat -e" in command:
            indicators.append("reverse_shell")

        if any(
            word in command.lower()
            for word in ["powershell", "invoke-expression", "iex"]
        ):
            indicators.append("powershell_abuse")

        if "base64" in command.lower() and ("|" in command or "bash" in command):
            indicators.append("encoded_payload")

        if any(
            word in command.lower() for word in ["sudo -l", "find / -perm", "getcap"]
        ):
            indicators.append("privesc_attempt")

        if (
            any(word in command.lower() for word in ["tar", "zip", "gzip"])
            and "nc " in command
        ):
            indicators.append("data_exfiltration")

        if any(
            word in command.lower()
            for word in ["ssh-keygen", "authorized_keys", "ssh-copy-id"]
        ):
            indicators.append("lateral_movement")

        if any(
            word in command.lower()
            for word in ["docker.sock", "nsenter", "mount.*cgroup"]
        ):
            indicators.append("container_escape")

        return indicators

    async def analyze_malware(self, file_data: bytes, file_hash: str) -> Dict[str, Any]:
        """Analyze malware sample."""
        analysis = {
            "hash": file_hash,
            "size": len(file_data),
            "type": None,
            "family": None,
            "capabilities": [],
        }

        if file_data.startswith(b"\x7fELF"):
            analysis["type"] = "elf_executable"
        elif file_data.startswith(b"MZ"):
            analysis["type"] = "pe_executable"
        elif file_data.startswith(b"#!"):
            analysis["type"] = "script"

        strings = self._extract_strings(file_data)

        if any("xmrig" in s.lower() for s in strings):
            analysis["family"] = "xmrig_miner"
            analysis["capabilities"].append("cryptocurrency_mining")

        if any("mirai" in s.lower() for s in strings):
            analysis["family"] = "mirai_botnet"
            analysis["capabilities"].append("botnet")

        if any("/dev/tcp/" in s for s in strings):
            analysis["capabilities"].append("network_communication")

        if any(s in strings for s in ["wget", "curl", "download"]):
            analysis["capabilities"].append("file_download")

        return analysis

    def _extract_strings(self, data: bytes, min_length: int = 4) -> List[str]:
        """Extract printable strings from binary data."""
        result = []
        current_string = b""
        for byte in data:
            if 32 <= byte <= 126:
                current_string += bytes([byte])
            else:
                if len(current_string) >= min_length:
                    try:
                        result.append(current_string.decode("ascii"))
                    except Exception:
                        pass
                current_string = b""
        return result

    async def classify_attacker(self, session: HoneypotSession) -> AttackerType:
        """Classify attacker based on behavior."""
        command_count = len(session.commands_executed)
        unique_commands = len(set(cmd["command"] for cmd in session.commands_executed))
        malware_count = len(session.malware_samples)

        if command_count <= 2:
            return AttackerType.AUTOMATED_BOT

        if malware_count > 0:
            if command_count > 10:
                return AttackerType.APT_GROUP
            else:
                return AttackerType.PROFESSIONAL

        if unique_commands > 10:
            return AttackerType.PROFESSIONAL

        if command_count > 5 and unique_commands < 3:
            return AttackerType.SCRIPT_KIDDIE

        return AttackerType.UNKNOWN

    async def calculate_threat_score(self, session: HoneypotSession) -> int:
        """Calculate threat score (0-10)."""
        score = 0

        if session.successful_auth:
            score += 2

        score += min(len(session.commands_executed) * 0.5, 3)

        score += len(session.malware_samples) * 3

        if "known_malicious" in session.tags:
            score += 2

        return min(int(score), 10)

    async def calculate_advanced_threat_score(
        self,
        session: HoneypotSession,
        attacker_profile: Dict = None,
        campaign: Dict = None,
    ) -> int:
        """
        Advanced scoring incorporating cross-session data.

        Args:
            session: Current session
            attacker_profile: Attacker's behavioral profile
            campaign: Campaign info if session belongs to one
        """
        base_score = await self.calculate_threat_score(session)
        bonus = 0

        # Multi-service attack bonus
        if attacker_profile:
            services = attacker_profile.get("services_targeted", [])
            if len(services) > 1:
                bonus += 1
            if attacker_profile.get("total_sessions", 0) > 5:
                bonus += 1

        # Campaign membership bonus
        if campaign:
            bonus += 1

        # Exploit signatures bonus
        for tag in session.tags:
            if tag in ("reverse_shell", "container_escape", "privesc_attempt"):
                bonus += 1
                break

        rule_score = min(base_score + bonus, 10)

        # ML lift: take the higher of the rule score and the learned model, so a
        # novel campaign that dodges the regexes can still be flagged while the
        # rule signal remains a floor.
        if self.ml_scorer is not None:
            try:
                ml_result = self.ml_scorer.score(session.to_dict())
                return max(rule_score, int(ml_result.get("score", 0)))
            except Exception as exc:  # pragma: no cover - defensive
                self.logger.debug(f"ML scoring failed: {exc}")

        return rule_score

    async def detect_c2_patterns(self, session: HoneypotSession) -> Optional[str]:
        """
        Detect C2 framework patterns in a session.
        Returns framework name or None.
        """
        try:
            from analysis.c2_patterns import match_c2_framework
        except ImportError:
            return None

        indicators = {
            "commands": [cmd["command"] for cmd in session.commands_executed],
            "uris": [],
            "user_agents": [],
            "payloads": [],
        }

        # Extract URIs from HTTP commands
        for cmd in session.commands_executed:
            command = cmd.get("command", "")
            if command.startswith(("GET ", "POST ", "PUT ", "DELETE ")):
                parts = command.split()
                if len(parts) >= 2:
                    indicators["uris"].append(parts[1])

        return match_c2_framework(indicators)
