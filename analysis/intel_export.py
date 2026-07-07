"""
Threat-intelligence export.

Turns captured sessions and attacker profiles into standards-based intel that
other defensive tooling can actually consume, rather than leaving findings
locked in the dashboard:

  * STIX 2.1 bundles (indicators + observed-data + attack-pattern).
  * MISP events (attributes for IPs, URLs, hashes, commands).
  * Suricata/Snort rules (network IOCs: C2 IPs, download URLs, user-agents).

Serialization has no third-party dependencies -- objects are built as plain
dicts with deterministic IDs so output is stable and testable. Optional network
push to a TAXII 2.1 collection or a MISP instance is config-gated and off by
default; with no push configured this module is a pure formatter.
"""

from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


# Stable namespace so the same IOC always maps to the same STIX/MISP id.
_NS = uuid.UUID("6ba7b811-9dad-11d1-80b4-00c04fd430c8")

_IPV4 = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")
_URL = re.compile(r"https?://[^\s'\"]+", re.IGNORECASE)


def _now_iso(ts: Optional[datetime] = None) -> str:
    ts = ts or datetime.now(timezone.utc)
    return ts.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _det_id(prefix: str, seed: str) -> str:
    return f"{prefix}--{uuid.uuid5(_NS, seed)}"


class IntelExporter:
    """Formats and (optionally) pushes threat intel in STIX / MISP / Suricata."""

    def __init__(self, config: Dict[str, Any] = None, logger=None):
        cfg = config or {}
        self.logger = logger
        self.enabled: bool = bool(cfg.get("enabled", False))
        self.identity_name: str = cfg.get("identity_name", "PhantomTrap")
        self.taxii: Dict[str, Any] = cfg.get("taxii", {})
        self.misp: Dict[str, Any] = cfg.get("misp", {})
        self._sid_base: int = int(cfg.get("suricata_sid_base", 3000000))

    def _log(self, level: str, msg: str, *args) -> None:
        if self.logger:
            getattr(self.logger, level)(msg, *args)

    # -- extraction --------------------------------------------------------

    @staticmethod
    def _commands(session: Dict[str, Any]) -> List[str]:
        out = []
        for c in session.get("commands_executed") or session.get("commands") or []:
            out.append(c.get("command", "") if isinstance(c, dict) else str(c))
        return out

    def _iocs(self, session: Dict[str, Any]) -> Dict[str, List[str]]:
        """Pull IPs, URLs and file hashes out of a session dict."""
        ips, urls = set(), set()
        src = session.get("source_ip")
        if src and _IPV4.match(src):
            ips.add(src)
        for cmd in self._commands(session):
            for m in _URL.findall(cmd):
                urls.add(m.rstrip(".,;'\""))
        for f in session.get("files_downloaded", []) or []:
            if isinstance(f, dict) and f.get("url"):
                urls.add(f["url"])
        hashes = [h for h in (session.get("malware_samples") or []) if h]
        return {"ips": sorted(ips), "urls": sorted(urls), "hashes": sorted(hashes)}

    # -- STIX 2.1 ----------------------------------------------------------

    def to_stix_bundle(
        self, sessions: List[Dict[str, Any]], now: Optional[datetime] = None
    ) -> Dict[str, Any]:
        stamp = _now_iso(now)
        identity_id = _det_id("identity", self.identity_name)
        objects: List[Dict[str, Any]] = [
            {
                "type": "identity",
                "spec_version": "2.1",
                "id": identity_id,
                "created": stamp,
                "modified": stamp,
                "name": self.identity_name,
                "identity_class": "system",
            }
        ]
        seen = set()

        for session in sessions:
            iocs = self._iocs(session)
            patterns = []
            for ip in iocs["ips"]:
                patterns.append((f"ipv4:{ip}", f"[ipv4-addr:value = '{ip}']"))
            for url in iocs["urls"]:
                esc = url.replace("'", "\\'")
                patterns.append((f"url:{url}", f"[url:value = '{esc}']"))
            for h in iocs["hashes"]:
                patterns.append((f"sha256:{h}", f"[file:hashes.'SHA-256' = '{h}']"))

            for seed, pattern in patterns:
                if seed in seen:
                    continue
                seen.add(seed)
                objects.append(
                    {
                        "type": "indicator",
                        "spec_version": "2.1",
                        "id": _det_id("indicator", seed),
                        "created_by_ref": identity_id,
                        "created": stamp,
                        "modified": stamp,
                        "name": f"PhantomTrap observed {seed}",
                        "indicator_types": ["malicious-activity"],
                        "pattern": pattern,
                        "pattern_type": "stix",
                        "valid_from": stamp,
                        "labels": [t for t in session.get("tags", []) if t],
                    }
                )

        return {
            "type": "bundle",
            "id": _det_id("bundle", stamp + str(len(objects))),
            "objects": objects,
        }

    # -- MISP --------------------------------------------------------------

    def to_misp_event(
        self, session: Dict[str, Any], now: Optional[datetime] = None
    ) -> Dict[str, Any]:
        iocs = self._iocs(session)
        attributes: List[Dict[str, Any]] = []
        for ip in iocs["ips"]:
            attributes.append(
                {"type": "ip-src", "category": "Network activity", "value": ip}
            )
        for url in iocs["urls"]:
            attributes.append(
                {"type": "url", "category": "Network activity", "value": url}
            )
        for h in iocs["hashes"]:
            attributes.append(
                {"type": "sha256", "category": "Payload delivery", "value": h}
            )
        for cmd in self._commands(session):
            if cmd:
                attributes.append(
                    {
                        "type": "text",
                        "category": "Artifacts dropped",
                        "value": cmd,
                        "to_ids": False,
                    }
                )
        return {
            "Event": {
                "info": f"PhantomTrap session from {session.get('source_ip', 'unknown')}",
                "date": (now or datetime.now(timezone.utc)).strftime("%Y-%m-%d"),
                "threat_level_id": self._misp_threat_level(session),
                "analysis": "2",
                "distribution": str(self.misp.get("distribution", 0)),
                "Attribute": attributes,
                "Tag": [{"name": t} for t in session.get("tags", []) if t],
            }
        }

    @staticmethod
    def _misp_threat_level(session: Dict[str, Any]) -> str:
        score = session.get("threat_score", 0) or 0
        if score >= 8:
            return "1"  # high
        if score >= 5:
            return "2"  # medium
        if score >= 2:
            return "3"  # low
        return "4"  # undefined

    # -- Suricata / Snort --------------------------------------------------

    def to_suricata_rules(self, sessions: List[Dict[str, Any]]) -> List[str]:
        rules: List[str] = []
        seen = set()
        sid = self._sid_base

        for session in sessions:
            iocs = self._iocs(session)
            for ip in iocs["ips"]:
                key = ("ip", ip)
                if key in seen:
                    continue
                seen.add(key)
                rules.append(
                    f"alert ip {ip} any -> $HOME_NET any "
                    f'(msg:"PhantomTrap: traffic from honeypot-observed host {ip}"; '
                    f"classtype:trojan-activity; sid:{sid}; rev:1;)"
                )
                sid += 1
            for url in iocs["urls"]:
                m = re.match(r"https?://([^/]+)(/[^\s]*)?", url)
                if not m:
                    continue
                host = m.group(1)
                path = m.group(2) or "/"
                key = ("url", host, path)
                if key in seen:
                    continue
                seen.add(key)
                host_c = host.replace('"', "")
                path_c = path.replace('"', "")
                rules.append(
                    f"alert http $HOME_NET any -> any any "
                    f'(msg:"PhantomTrap: request to malware host {host_c}"; '
                    f'flow:established,to_server; http.host; content:"{host_c}"; '
                    f'http.uri; content:"{path_c}"; '
                    f"classtype:trojan-activity; sid:{sid}; rev:1;)"
                )
                sid += 1
        return rules

    # -- push (optional) ---------------------------------------------------

    async def push_stix_to_taxii(self, bundle: Dict[str, Any]) -> bool:
        """POST a STIX bundle to a TAXII 2.1 collection. Off unless configured."""
        if not self.taxii.get("enabled"):
            return False
        url = self.taxii.get("collection_url")
        if not url:
            self._log("warning", "TAXII push enabled but collection_url missing")
            return False
        try:
            import aiohttp

            headers = {
                "Content-Type": "application/taxii+json;version=2.1",
                "Accept": "application/taxii+json;version=2.1",
            }
            token = self.taxii.get("token")
            if token:
                headers["Authorization"] = f"Bearer {token}"
            timeout = aiohttp.ClientTimeout(total=self.taxii.get("timeout", 20))
            async with aiohttp.ClientSession(timeout=timeout) as http:
                async with http.post(url, json=bundle, headers=headers) as resp:
                    ok = resp.status in (200, 202)
                    if not ok:
                        self._log("warning", "TAXII push failed: HTTP %s", resp.status)
                    return ok
        except Exception as exc:
            self._log("warning", "TAXII push error: %s", exc)
            return False

    async def push_event_to_misp(self, event: Dict[str, Any]) -> bool:
        """POST an event to a MISP instance. Off unless configured."""
        if not self.misp.get("enabled"):
            return False
        base = self.misp.get("url")
        key = self.misp.get("api_key")
        if not (base and key):
            self._log("warning", "MISP push enabled but url/api_key missing")
            return False
        try:
            import aiohttp

            headers = {
                "Authorization": key,
                "Accept": "application/json",
                "Content-Type": "application/json",
            }
            endpoint = base.rstrip("/") + "/events/add"
            verify = self.misp.get("verify_tls", True)
            timeout = aiohttp.ClientTimeout(total=self.misp.get("timeout", 20))
            async with aiohttp.ClientSession(timeout=timeout) as http:
                async with http.post(
                    endpoint, json=event, headers=headers, ssl=verify
                ) as resp:
                    ok = resp.status in (200, 201)
                    if not ok:
                        self._log("warning", "MISP push failed: HTTP %s", resp.status)
                    return ok
        except Exception as exc:
            self._log("warning", "MISP push error: %s", exc)
            return False

    # -- convenience -------------------------------------------------------

    def write_bundle(self, sessions: List[Dict[str, Any]], path: str) -> None:
        with open(path, "w") as fh:
            json.dump(self.to_stix_bundle(sessions), fh, indent=2)

    def write_suricata(self, sessions: List[Dict[str, Any]], path: str) -> None:
        rules = self.to_suricata_rules(sessions)
        with open(path, "w") as fh:
            fh.write("\n".join(rules) + ("\n" if rules else ""))
