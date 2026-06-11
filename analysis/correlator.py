"""
Session Correlator
Cross-session intelligence: IP correlation, campaign detection,
and multi-service attack tracking.
"""

import uuid
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional

from core.timeutil import utcnow


class SessionCorrelator:
    """Correlates sessions across IPs, services, and time windows."""

    def __init__(self, time_window_minutes: int = 60, logger=None):
        self.time_window = timedelta(minutes=time_window_minutes)
        self.logger = logger

        # IP -> list of session summaries
        self._ip_sessions: Dict[str, List[Dict]] = defaultdict(list)
        # campaign_id -> campaign data
        self._campaigns: Dict[str, Dict] = {}
        # Credential set hash -> list of session_ids
        self._credential_clusters: Dict[str, List[str]] = defaultdict(list)
        # Command sequence hash -> list of session_ids
        self._command_clusters: Dict[str, List[str]] = defaultdict(list)

    def correlate_session(self, session_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Correlate a session with previous data.
        Returns correlation results.
        """
        ip = session_data.get("source_ip", "")
        session_id = session_data.get("session_id", "")
        service = session_data.get("target_service", "")
        timestamp = utcnow()

        summary = {
            "session_id": session_id,
            "service": service,
            "timestamp": timestamp,
            "commands": [
                c.get("command", "") for c in session_data.get("commands_executed", [])
            ],
            "credentials": [
                (c.get("username", ""), c.get("password", ""))
                for c in session_data.get("credentials_attempted", [])
            ],
            "user_agents": session_data.get("user_agents", []),
            "threat_score": session_data.get("threat_score", 0),
        }

        self._ip_sessions[ip].append(summary)

        # Index by credentials
        if summary["credentials"]:
            cred_key = self._hash_credentials(summary["credentials"])
            self._credential_clusters[cred_key].append(session_id)

        # Index by command sequence
        if summary["commands"]:
            cmd_key = self._hash_commands(summary["commands"])
            self._command_clusters[cmd_key].append(session_id)

        # Build correlation result
        result = {
            "ip_correlation": self._get_ip_correlation(ip, timestamp),
            "related_sessions": [],
            "campaign_id": None,
        }

        # Check for multi-service attack from same IP within time window
        recent_sessions = [
            s
            for s in self._ip_sessions[ip]
            if (timestamp - s["timestamp"]) < self.time_window
        ]
        if len(recent_sessions) > 1:
            services_hit = set(s["service"] for s in recent_sessions)
            result["ip_correlation"]["multi_service"] = len(services_hit) > 1
            result["ip_correlation"]["services"] = list(services_hit)
            result["ip_correlation"]["session_count"] = len(recent_sessions)
            result["related_sessions"] = [
                s["session_id"]
                for s in recent_sessions
                if s["session_id"] != session_id
            ]

        return result

    def detect_campaigns(self) -> List[Dict]:
        """
        Detect campaigns by clustering sessions with shared indicators.
        Returns list of newly detected campaigns.
        """
        new_campaigns = []

        # Credential-based campaigns
        for cred_key, session_ids in self._credential_clusters.items():
            if len(session_ids) < 3:
                continue

            # Check if these sessions span multiple IPs
            ips = set()
            for ip, sessions in self._ip_sessions.items():
                for s in sessions:
                    if s["session_id"] in session_ids:
                        ips.add(ip)

            if len(ips) >= 2:
                campaign_id = self._find_or_create_campaign(
                    session_ids, list(ips), "shared_credentials"
                )
                if campaign_id:
                    new_campaigns.append(self._campaigns[campaign_id])

        # Command-sequence-based campaigns
        for cmd_key, session_ids in self._command_clusters.items():
            if len(session_ids) < 3:
                continue

            ips = set()
            for ip, sessions in self._ip_sessions.items():
                for s in sessions:
                    if s["session_id"] in session_ids:
                        ips.add(ip)

            if len(ips) >= 2:
                campaign_id = self._find_or_create_campaign(
                    session_ids, list(ips), "shared_commands"
                )
                if campaign_id:
                    new_campaigns.append(self._campaigns[campaign_id])

        return new_campaigns

    def get_campaigns(self) -> List[Dict]:
        """Get all detected campaigns."""
        return list(self._campaigns.values())

    def get_ip_history(self, ip: str) -> List[Dict]:
        """Get session history for an IP."""
        sessions = self._ip_sessions.get(ip, [])
        return [
            {
                "session_id": s["session_id"],
                "service": s["service"],
                "timestamp": s["timestamp"].isoformat(),
                "command_count": len(s["commands"]),
                "credential_count": len(s["credentials"]),
                "threat_score": s["threat_score"],
            }
            for s in sessions
        ]

    def _get_ip_correlation(self, ip: str, now: datetime) -> Dict:
        """Get correlation data for an IP."""
        sessions = self._ip_sessions.get(ip, [])
        recent = [s for s in sessions if (now - s["timestamp"]) < self.time_window]
        return {
            "total_sessions": len(sessions),
            "recent_sessions": len(recent),
            "services": list(set(s["service"] for s in sessions)),
            "multi_service": len(set(s["service"] for s in recent)) > 1,
            "session_count": len(recent),
        }

    def _hash_credentials(self, credentials: List[tuple]) -> str:
        """Create a deterministic hash for a credential set."""
        sorted_creds = sorted(set(credentials))
        return str(hash(tuple(sorted_creds)))

    def _hash_commands(self, commands: List[str]) -> str:
        """Create a hash for a command sequence (first 5 commands)."""
        key_commands = tuple(commands[:5])
        return str(hash(key_commands))

    def _find_or_create_campaign(
        self, session_ids: List[str], ips: List[str], indicator_type: str
    ) -> Optional[str]:
        """Find an existing campaign or create a new one."""
        session_set = set(session_ids)

        # Check if any existing campaign overlaps significantly
        for cid, campaign in self._campaigns.items():
            existing_sessions = set(campaign["session_ids"])
            overlap = len(session_set & existing_sessions)
            if overlap > len(session_set) * 0.5:
                # Update existing campaign
                campaign["session_ids"] = list(existing_sessions | session_set)
                campaign["ip_addresses"] = list(
                    set(campaign["ip_addresses"]) | set(ips)
                )
                campaign["last_seen"] = utcnow().isoformat()
                campaign["indicators"][indicator_type] = True
                return cid

        # Create new campaign
        campaign_id = str(uuid.uuid4())
        self._campaigns[campaign_id] = {
            "campaign_id": campaign_id,
            "name": f"Campaign-{campaign_id[:8]}",
            "first_seen": utcnow().isoformat(),
            "last_seen": utcnow().isoformat(),
            "session_ids": session_ids,
            "ip_addresses": ips,
            "shared_credentials": [],
            "shared_commands": [],
            "indicators": {indicator_type: True},
        }

        if self.logger:
            self.logger.info(
                f"New campaign detected: {campaign_id[:8]} "
                f"({len(session_ids)} sessions, {len(ips)} IPs)"
            )

        return campaign_id
