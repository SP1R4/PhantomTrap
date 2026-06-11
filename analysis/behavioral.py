"""
Behavioral Fingerprinting
Classifies attacker behavior through timing analysis, command fingerprinting,
credential pattern analysis, and tool identification.
"""

import hashlib
import math
from collections import Counter
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Optional, Tuple
from datetime import datetime


@dataclass
class AttackerProfile:
    """Complete behavioral profile of an attacker."""

    ip_address: str = ""
    timing_class: str = "unknown"  # 'automated', 'semi_automated', 'human', 'unknown'
    avg_inter_command_ms: float = 0.0
    timing_regularity: float = 0.0  # 0=irregular(human), 1=regular(bot)
    command_ngram_hash: str = ""
    credential_pattern: str = "unknown"  # 'dictionary', 'spray', 'targeted', 'random'
    tool_identification: str = "unknown"
    tool_confidence: float = 0.0
    session_count: int = 0
    services_targeted: List[str] = field(default_factory=list)
    total_commands: int = 0
    total_credentials: int = 0
    tags: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict:
        return asdict(self)


class BehavioralFingerprinter:
    """Analyzes attacker behavior across sessions."""

    def __init__(self, logger=None):
        self.logger = logger
        # IP -> list of session fingerprints
        self._profiles: Dict[str, AttackerProfile] = {}
        # Known tool command signatures
        self._tool_signatures = self._build_tool_signatures()

    def fingerprint_session(self, session_data: Dict) -> AttackerProfile:
        """
        Analyze a session and update the attacker's behavioral profile.

        Args:
            session_data: Session dict with commands_executed, credentials_attempted, etc.

        Returns:
            Updated AttackerProfile
        """
        ip = session_data.get("source_ip", "unknown")
        profile = self._profiles.get(ip, AttackerProfile(ip_address=ip))

        commands = session_data.get("commands_executed", [])
        credentials = session_data.get("credentials_attempted", [])
        service = session_data.get("target_service", "")

        # Update counts
        profile.session_count += 1
        profile.total_commands += len(commands)
        profile.total_credentials += len(credentials)
        if service and service not in profile.services_targeted:
            profile.services_targeted.append(service)

        # Timing analysis
        if len(commands) >= 2:
            timing = self.analyze_timing(commands)
            profile.timing_class = timing["classification"]
            profile.avg_inter_command_ms = timing["avg_interval_ms"]
            profile.timing_regularity = timing["regularity"]

        # Command fingerprint
        if commands:
            cmd_texts = [c.get("command", "") for c in commands]
            profile.command_ngram_hash = self.compute_ngram_hash(cmd_texts)

        # Credential pattern
        if credentials:
            cred_tuples = [
                (c.get("username", ""), c.get("password", "")) for c in credentials
            ]
            profile.credential_pattern = self.classify_credential_pattern(cred_tuples)

        # Tool identification
        if commands:
            cmd_texts = [c.get("command", "") for c in commands]
            tool, confidence = self.identify_tool(cmd_texts, credentials)
            profile.tool_identification = tool
            profile.tool_confidence = confidence

        self._profiles[ip] = profile
        return profile

    def analyze_timing(self, commands: List[Dict]) -> Dict:
        """
        Analyze inter-command timing to classify as automated vs human.

        Returns:
            Dict with 'classification', 'avg_interval_ms', 'regularity'
        """
        if len(commands) < 2:
            return {"classification": "unknown", "avg_interval_ms": 0, "regularity": 0}

        intervals = []
        for i in range(1, len(commands)):
            try:
                t1 = datetime.fromisoformat(commands[i - 1].get("timestamp", ""))
                t2 = datetime.fromisoformat(commands[i].get("timestamp", ""))
                delta_ms = (t2 - t1).total_seconds() * 1000
                if 0 < delta_ms < 300000:  # 0 to 5 minutes
                    intervals.append(delta_ms)
            except (ValueError, TypeError):
                continue

        if not intervals:
            return {"classification": "unknown", "avg_interval_ms": 0, "regularity": 0}

        avg = sum(intervals) / len(intervals)

        # Calculate coefficient of variation (lower = more regular = more automated)
        if avg > 0 and len(intervals) > 1:
            variance = sum((x - avg) ** 2 for x in intervals) / len(intervals)
            std_dev = math.sqrt(variance)
            cv = std_dev / avg
        else:
            cv = 0

        # Regularity: 1 = perfectly regular, 0 = very irregular
        regularity = max(0, min(1, 1 - cv))

        # Classification
        if avg < 100:  # Less than 100ms avg
            classification = "automated"
        elif regularity > 0.8:
            classification = "automated"
        elif regularity > 0.5:
            classification = "semi_automated"
        elif avg > 2000:  # More than 2s avg
            classification = "human"
        else:
            classification = "semi_automated"

        return {
            "classification": classification,
            "avg_interval_ms": round(avg, 1),
            "regularity": round(regularity, 3),
        }

    def compute_ngram_hash(self, commands: List[str], n: int = 3) -> str:
        """
        Compute an n-gram hash of a command sequence for similarity matching.
        """
        if len(commands) < n:
            # Use individual commands
            ngrams = [tuple(commands)]
        else:
            ngrams = [tuple(commands[i : i + n]) for i in range(len(commands) - n + 1)]

        # Hash the sorted set of ngrams for order-independent matching
        ngram_strs = sorted(set(str(ng) for ng in ngrams))
        combined = "|".join(ngram_strs)
        return hashlib.md5(combined.encode()).hexdigest()

    def compute_similarity(
        self, hash1: str, commands1: List[str], commands2: List[str], n: int = 3
    ) -> float:
        """
        Compute Jaccard similarity between two command sequences.
        """
        if not commands1 or not commands2:
            return 0.0

        def get_ngrams(cmds):
            if len(cmds) < n:
                return {tuple(cmds)}
            return {tuple(cmds[i : i + n]) for i in range(len(cmds) - n + 1)}

        set1 = get_ngrams(commands1)
        set2 = get_ngrams(commands2)

        intersection = len(set1 & set2)
        union = len(set1 | set2)

        return intersection / union if union > 0 else 0.0

    def classify_credential_pattern(self, credentials: List[Tuple[str, str]]) -> str:
        """
        Classify credential attack pattern.

        Returns:
            'dictionary', 'spray', 'targeted', 'random'
        """
        if not credentials:
            return "unknown"

        usernames = [c[0] for c in credentials]
        passwords = [c[1] for c in credentials]
        unique_users = set(usernames)
        unique_passwords = set(passwords)

        # Spray: many usernames, few passwords
        if len(unique_users) > 3 and len(unique_passwords) <= 3:
            return "spray"

        # Dictionary: few usernames, many passwords
        if len(unique_users) <= 2 and len(unique_passwords) > 5:
            return "dictionary"

        # Targeted: very few attempts, specific credentials
        if len(credentials) <= 3:
            return "targeted"

        # Check for common password lists
        common_passwords = {
            "password",
            "123456",
            "admin",
            "root",
            "toor",
            "test",
            "letmein",
            "qwerty",
            "12345678",
            "abc123",
            "password1",
            "iloveyou",
            "1234567",
            "monkey",
            "dragon",
        }
        common_count = sum(1 for p in passwords if p.lower() in common_passwords)
        if common_count > len(passwords) * 0.5:
            return "dictionary"

        return "random"

    def identify_tool(
        self, commands: List[str], credentials: List[Dict] = None
    ) -> Tuple[str, float]:
        """
        Identify the tool/malware used based on command patterns.

        Returns:
            (tool_name, confidence_score)
        """
        best_match = "unknown"
        best_score = 0.0

        cmd_text = " ".join(commands).lower()

        for tool_name, signatures in self._tool_signatures.items():
            score = 0
            max_possible = len(signatures["commands"]) + len(
                signatures.get("keywords", [])
            )

            for pattern in signatures["commands"]:
                if pattern.lower() in cmd_text:
                    score += 1

            for keyword in signatures.get("keywords", []):
                if keyword.lower() in cmd_text:
                    score += 0.5

            # Check credential patterns
            if credentials and "credentials" in signatures:
                cred_tuples = set(
                    (c.get("username", ""), c.get("password", "")) for c in credentials
                )
                known_creds = set(signatures["credentials"])
                overlap = len(cred_tuples & known_creds)
                score += overlap

            if max_possible > 0:
                confidence = min(score / max_possible, 1.0)
            else:
                confidence = 0

            if confidence > best_score and confidence >= 0.3:
                best_score = confidence
                best_match = tool_name

        return best_match, round(best_score, 2)

    def get_profile(self, ip: str) -> Optional[AttackerProfile]:
        """Get the behavioral profile for an IP."""
        return self._profiles.get(ip)

    def get_all_profiles(self) -> Dict[str, AttackerProfile]:
        """Get all profiles."""
        return dict(self._profiles)

    def _build_tool_signatures(self) -> Dict[str, Dict]:
        """Build tool identification signatures."""
        return {
            "Mirai": {
                "commands": [
                    "/bin/busybox",
                    "busybox MIRAI",
                    "busybox ECCHI",
                    "cat /proc/mounts",
                    "echo -ne",
                    "cd /tmp; wget",
                    "cd /tmp || cd /var/run",
                ],
                "keywords": ["busybox", "mirai", "dvrHelper"],
                "credentials": [
                    ("root", "vizxv"),
                    ("root", "admin"),
                    ("root", "xc3511"),
                    ("root", "888888"),
                    ("root", "54321"),
                ],
            },
            "Hajime": {
                "commands": [
                    "wget",
                    "tftp",
                    "/bin/busybox",
                    "echo -ne",
                    "cat /proc/mounts",
                ],
                "keywords": ["hajime", ".i."],
            },
            "Generic Scanner": {
                "commands": [
                    "uname -a",
                    "cat /etc/passwd",
                    "id",
                    "whoami",
                ],
                "keywords": ["nmap", "masscan", "zmap", "shodan"],
            },
            "Cryptominer": {
                "commands": [
                    "wget",
                    "curl",
                    "chmod +x",
                    "./miner",
                    "xmrig",
                    "nohup",
                    "stratum+tcp",
                ],
                "keywords": ["xmrig", "minergate", "monero", "cryptonight", "stratum"],
            },
            "Manual Operator": {
                "commands": [
                    "ls -la",
                    "cat /etc/passwd",
                    "netstat",
                    "ps aux",
                    "find",
                    "grep",
                    "history",
                    "last",
                ],
                "keywords": [],
            },
        }
