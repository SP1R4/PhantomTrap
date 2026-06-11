"""
Threat Intelligence
IP reputation, geolocation, and threat feed integration.

All network calls are fully async (aiohttp) so they never block the event
loop — important because lookups run on every new honeypot connection.
Geolocation prefers a local MaxMind GeoLite2 database when configured and
falls back to the free ip-api.com service otherwise.
"""

import json
from collections import OrderedDict
from typing import Dict, Any, Optional

import aiohttp

try:
    import geoip2.database
    import geoip2.errors

    _GEOIP2_AVAILABLE = True
except ImportError:  # pragma: no cover - optional dependency
    _GEOIP2_AVAILABLE = False


# Upper bound on cached IPs to prevent unbounded memory growth on a
# long-running honeypot exposed to high connection volume.
_CACHE_MAX_ENTRIES = 10_000


class ThreatIntelligence:
    """
    Threat intelligence integration.
    Provides geolocation, IP reputation, and threat data.
    """

    def __init__(self, config: Dict[str, Any], logger):
        """
        Initialize threat intelligence.

        Args:
            config: Configuration dictionary
            logger: Logger instance
        """
        self.config = config
        self.logger = logger

        # Bounded LRU-style cache (insertion-ordered, oldest evicted first).
        self.ip_cache: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()

        # API configurations
        self.apis = config.get("reputation_apis", {})

        # Lazily created shared aiohttp session.
        self._session: Optional[aiohttp.ClientSession] = None

        # Optional offline GeoLite2 database reader.
        self._geoip_reader = None
        if config.get("enable_geolocation", True):
            self._open_geoip_database(config.get("geoip_database"))

        self.logger.info("Threat intelligence initialized")

    def _open_geoip_database(self, db_path: Optional[str]):
        """Open the local GeoLite2 database if it is available."""
        if not db_path:
            return
        if not _GEOIP2_AVAILABLE:
            self.logger.warning(
                "geoip2 package not installed; falling back to online geolocation"
            )
            return
        try:
            self._geoip_reader = geoip2.database.Reader(db_path)
            self.logger.info(f"GeoLite2 database loaded: {db_path}")
        except (FileNotFoundError, OSError, ValueError) as e:
            self.logger.warning(
                f"GeoLite2 database unavailable ({e}); falling back to online geolocation"
            )

    async def _get_session(self) -> aiohttp.ClientSession:
        """Return the shared aiohttp session, creating it on first use."""
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession()
        return self._session

    def _cache_get(self, ip_address: str, key: str) -> Optional[Any]:
        """Read a sub-key from the cache and mark the entry as recently used."""
        entry = self.ip_cache.get(ip_address)
        if entry is None:
            return None
        self.ip_cache.move_to_end(ip_address)
        return entry.get(key)

    def _cache_put(self, ip_address: str, key: str, value: Any):
        """Store a sub-key in the cache, evicting the oldest entry if full."""
        entry = self.ip_cache.get(ip_address)
        if entry is None:
            entry = {}
            self.ip_cache[ip_address] = entry
        entry[key] = value
        self.ip_cache.move_to_end(ip_address)
        while len(self.ip_cache) > _CACHE_MAX_ENTRIES:
            self.ip_cache.popitem(last=False)

    async def get_geolocation(self, ip_address: str) -> Dict[str, Any]:
        """
        Get geolocation for an IP address.

        Args:
            ip_address: IP to lookup

        Returns:
            Geolocation data
        """
        cached = self._cache_get(ip_address, "geolocation")
        if cached is not None:
            return cached

        geolocation = self._geolocation_from_database(ip_address)
        if geolocation is None:
            geolocation = await self._geolocation_from_api(ip_address)

        if geolocation:
            self._cache_put(ip_address, "geolocation", geolocation)
            return geolocation
        return {}

    def _geolocation_from_database(self, ip_address: str) -> Optional[Dict[str, Any]]:
        """Look up geolocation in the local GeoLite2 database."""
        if self._geoip_reader is None:
            return None
        try:
            r = self._geoip_reader.city(ip_address)
            return {
                "country": r.country.name,
                "country_code": r.country.iso_code,
                "region": r.subdivisions.most_specific.name,
                "city": r.city.name,
                "latitude": r.location.latitude,
                "longitude": r.location.longitude,
                "isp": None,
                "org": None,
                "timezone": r.location.time_zone,
            }
        except geoip2.errors.AddressNotFoundError:
            return {}
        except (ValueError, geoip2.errors.GeoIP2Error) as e:
            self.logger.error(f"GeoLite2 lookup failed for {ip_address}: {e}")
            return None

    async def _geolocation_from_api(self, ip_address: str) -> Dict[str, Any]:
        """Look up geolocation via the free ip-api.com service."""
        try:
            url = f"http://ip-api.com/json/{ip_address}"
            session = await self._get_session()
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=5)) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    return {
                        "country": data.get("country"),
                        "country_code": data.get("countryCode"),
                        "region": data.get("regionName"),
                        "city": data.get("city"),
                        "latitude": data.get("lat"),
                        "longitude": data.get("lon"),
                        "isp": data.get("isp"),
                        "org": data.get("org"),
                        "timezone": data.get("timezone"),
                    }
        except (aiohttp.ClientError, json.JSONDecodeError) as e:
            self.logger.error(f"Geolocation lookup failed for {ip_address}: {e}")
        except Exception as e:  # network timeouts surface as asyncio.TimeoutError
            self.logger.error(f"Geolocation lookup failed for {ip_address}: {e}")
        return {}

    async def check_ip(self, ip_address: str) -> Dict[str, Any]:
        """
        Check IP reputation across multiple sources.

        Args:
            ip_address: IP to check

        Returns:
            Reputation data
        """
        cached = self._cache_get(ip_address, "reputation")
        if cached:
            return cached

        reputation = {"ip": ip_address, "is_malicious": False, "sources": []}

        # Check AbuseIPDB
        if self.apis.get("abuseipdb", {}).get("enabled"):
            abuse_data = await self._check_abuseipdb(ip_address)
            if abuse_data:
                reputation["sources"].append("abuseipdb")
                if abuse_data.get("abuseConfidenceScore", 0) > 50:
                    reputation["is_malicious"] = True
                reputation["abuseipdb"] = abuse_data

        # Check VirusTotal
        if self.apis.get("virustotal", {}).get("enabled"):
            vt_data = await self._check_virustotal(ip_address)
            if vt_data:
                reputation["sources"].append("virustotal")
                if vt_data.get("malicious", 0) > 0:
                    reputation["is_malicious"] = True
                reputation["virustotal"] = vt_data

        self._cache_put(ip_address, "reputation", reputation)
        return reputation

    async def _check_abuseipdb(self, ip_address: str) -> Optional[Dict]:
        """Check AbuseIPDB."""
        try:
            api_key = self.apis["abuseipdb"].get("api_key")
            if not api_key:
                return None

            url = "https://api.abuseipdb.com/api/v2/check"
            headers = {"Accept": "application/json", "Key": api_key}
            params = {"ipAddress": ip_address, "maxAgeInDays": 90, "verbose": True}

            session = await self._get_session()
            async with session.get(
                url,
                headers=headers,
                params=params,
                timeout=aiohttp.ClientTimeout(total=10),
            ) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    return data.get("data", {})
        except (aiohttp.ClientError, json.JSONDecodeError) as e:
            self.logger.error(f"AbuseIPDB check failed: {e}")
        except Exception as e:
            self.logger.error(f"AbuseIPDB check failed: {e}")
        return None

    async def _check_virustotal(self, ip_address: str) -> Optional[Dict]:
        """Check VirusTotal."""
        try:
            api_key = self.apis["virustotal"].get("api_key")
            if not api_key:
                return None

            url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip_address}"
            headers = {"x-apikey": api_key}

            session = await self._get_session()
            async with session.get(
                url,
                headers=headers,
                timeout=aiohttp.ClientTimeout(total=10),
            ) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    stats = (
                        data.get("data", {})
                        .get("attributes", {})
                        .get("last_analysis_stats", {})
                    )
                    return {
                        "malicious": stats.get("malicious", 0),
                        "suspicious": stats.get("suspicious", 0),
                        "harmless": stats.get("harmless", 0),
                    }
        except (aiohttp.ClientError, json.JSONDecodeError) as e:
            self.logger.error(f"VirusTotal check failed: {e}")
        except Exception as e:
            self.logger.error(f"VirusTotal check failed: {e}")
        return None

    def clear_cache(self):
        """Clear the IP cache."""
        self.ip_cache.clear()
        self.logger.info("IP cache cleared")

    async def close(self):
        """Release the aiohttp session and GeoLite2 database handle."""
        if self._session is not None and not self._session.closed:
            await self._session.close()
            self._session = None
        if self._geoip_reader is not None:
            self._geoip_reader.close()
            self._geoip_reader = None


if __name__ == "__main__":
    # Test threat intelligence
    import asyncio
    import logging

    logging.basicConfig(level=logging.INFO)
    logger = logging.getLogger("ThreatIntel")

    config = {
        "reputation_apis": {
            "abuseipdb": {
                "enabled": False,  # Set to True with real API key
                "api_key": "YOUR_KEY",
            }
        }
    }

    async def test():
        intel = ThreatIntelligence(config, logger)
        try:
            print("\n[*] Testing geolocation...")
            geo = await intel.get_geolocation("8.8.8.8")
            print(f"Google DNS (8.8.8.8): {json.dumps(geo, indent=2)}")

            print("\n[*] Testing reputation...")
            rep = await intel.check_ip("8.8.8.8")
            print(f"Reputation: {json.dumps(rep, indent=2)}")
        finally:
            await intel.close()

    asyncio.run(test())
