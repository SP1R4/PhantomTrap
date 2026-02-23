"""
Threat Intelligence
IP reputation, geolocation, and threat feed integration
"""

import requests
from typing import Dict, Any, Optional
import json


class ThreatIntelligence:
    """
    Threat intelligence integration
    Provides geolocation, IP reputation, and threat data
    """
    
    def __init__(self, config: Dict[str, Any], logger):
        """
        Initialize threat intelligence
        
        Args:
            config: Configuration dictionary
            logger: Logger instance
        """
        self.config = config
        self.logger = logger
        
        # Cache for performance
        self.ip_cache = {}
        
        # API configurations
        self.apis = config.get('reputation_apis', {})
        
        self.logger.info("Threat intelligence initialized")
    
    async def get_geolocation(self, ip_address: str) -> Dict[str, Any]:
        """
        Get geolocation for IP address
        
        Args:
            ip_address: IP to lookup
            
        Returns:
            Geolocation data
        """
        # Check cache
        if ip_address in self.ip_cache:
            return self.ip_cache[ip_address].get('geolocation', {})
        
        try:
            # Use ip-api.com (free, no key required)
            url = f"http://ip-api.com/json/{ip_address}"
            
            response = requests.get(url, timeout=5)
            
            if response.status_code == 200:
                data = response.json()
                
                geolocation = {
                    'country': data.get('country'),
                    'country_code': data.get('countryCode'),
                    'region': data.get('regionName'),
                    'city': data.get('city'),
                    'latitude': data.get('lat'),
                    'longitude': data.get('lon'),
                    'isp': data.get('isp'),
                    'org': data.get('org'),
                    'timezone': data.get('timezone')
                }
                
                # Cache result
                if ip_address not in self.ip_cache:
                    self.ip_cache[ip_address] = {}
                
                self.ip_cache[ip_address]['geolocation'] = geolocation
                
                return geolocation
        
        except Exception as e:
            self.logger.error(f"Geolocation lookup failed for {ip_address}: {e}")
        
        return {}
    
    async def check_ip(self, ip_address: str) -> Dict[str, Any]:
        """
        Check IP reputation across multiple sources
        
        Args:
            ip_address: IP to check
            
        Returns:
            Reputation data
        """
        # Check cache
        if ip_address in self.ip_cache:
            cached = self.ip_cache[ip_address].get('reputation')
            if cached:
                return cached
        
        reputation = {
            'ip': ip_address,
            'is_malicious': False,
            'sources': []
        }
        
        # Check AbuseIPDB
        if self.apis.get('abuseipdb', {}).get('enabled'):
            abuse_data = await self._check_abuseipdb(ip_address)
            if abuse_data:
                reputation['sources'].append('abuseipdb')
                if abuse_data.get('abuseConfidenceScore', 0) > 50:
                    reputation['is_malicious'] = True
                reputation['abuseipdb'] = abuse_data
        
        # Check VirusTotal
        if self.apis.get('virustotal', {}).get('enabled'):
            vt_data = await self._check_virustotal(ip_address)
            if vt_data:
                reputation['sources'].append('virustotal')
                if vt_data.get('malicious', 0) > 0:
                    reputation['is_malicious'] = True
                reputation['virustotal'] = vt_data
        
        # Cache result
        if ip_address not in self.ip_cache:
            self.ip_cache[ip_address] = {}
        
        self.ip_cache[ip_address]['reputation'] = reputation
        
        return reputation
    
    async def _check_abuseipdb(self, ip_address: str) -> Optional[Dict]:
        """Check AbuseIPDB"""
        try:
            api_key = self.apis['abuseipdb'].get('api_key')
            
            if not api_key:
                return None
            
            url = 'https://api.abuseipdb.com/api/v2/check'
            
            headers = {
                'Accept': 'application/json',
                'Key': api_key
            }
            
            params = {
                'ipAddress': ip_address,
                'maxAgeInDays': 90,
                'verbose': True
            }
            
            response = requests.get(url, headers=headers, params=params, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                return data.get('data', {})
        
        except Exception as e:
            self.logger.error(f"AbuseIPDB check failed: {e}")
        
        return None
    
    async def _check_virustotal(self, ip_address: str) -> Optional[Dict]:
        """Check VirusTotal"""
        try:
            api_key = self.apis['virustotal'].get('api_key')
            
            if not api_key:
                return None
            
            url = f'https://www.virustotal.com/api/v3/ip_addresses/{ip_address}'
            
            headers = {
                'x-apikey': api_key
            }
            
            response = requests.get(url, headers=headers, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                stats = data.get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
                
                return {
                    'malicious': stats.get('malicious', 0),
                    'suspicious': stats.get('suspicious', 0),
                    'harmless': stats.get('harmless', 0)
                }
        
        except Exception as e:
            self.logger.error(f"VirusTotal check failed: {e}")
        
        return None
    
    def clear_cache(self):
        """Clear IP cache"""
        self.ip_cache.clear()
        self.logger.info("IP cache cleared")


if __name__ == "__main__":
    # Test threat intelligence
    import asyncio
    import logging
    
    logging.basicConfig(level=logging.INFO)
    logger = logging.getLogger('ThreatIntel')
    
    config = {
        'reputation_apis': {
            'abuseipdb': {
                'enabled': False,  # Set to True with real API key
                'api_key': 'YOUR_KEY'
            }
        }
    }
    
    async def test():
        intel = ThreatIntelligence(config, logger)
        
        # Test geolocation
        print("\n[*] Testing geolocation...")
        geo = await intel.get_geolocation('8.8.8.8')
        print(f"Google DNS (8.8.8.8): {json.dumps(geo, indent=2)}")
        
        # Test reputation
        print("\n[*] Testing reputation...")
        rep = await intel.check_ip('8.8.8.8')
        print(f"Reputation: {json.dumps(rep, indent=2)}")
    
    asyncio.run(test())
