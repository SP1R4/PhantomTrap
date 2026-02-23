"""
Signature Generator
Automatically generates detection signatures from captured malware
"""

import hashlib
import re
from typing import List, Dict, Any
from datetime import datetime


class SignatureGenerator:
    """
    Generates YARA, Snort, and Suricata signatures
    """
    
    def __init__(self, logger):
        """
        Initialize signature generator
        
        Args:
            logger: Logger instance
        """
        self.logger = logger
    
    async def generate_yara_rule(self, file_data: bytes, file_hash: str) -> str:
        """
        Generate YARA rule from malware sample
        
        Args:
            file_data: Malware bytes
            file_hash: SHA256 hash
            
        Returns:
            YARA rule string
        """
        self.logger.info(f"Generating YARA rule for {file_hash[:16]}...")
        
        # Extract strings
        strings = self._extract_strings(file_data)
        
        # Find interesting strings
        interesting = self._find_interesting_strings(strings)
        
        # Generate rule
        rule = f'''rule Honeypot_Malware_{file_hash[:16]}
{{
    meta:
        description = "Malware captured by honeypot"
        author = "Advanced Honeypot Network"
        date = "{datetime.utcnow().strftime('%Y-%m-%d')}"
        sha256 = "{file_hash}"
        sample_size = "{len(file_data)}"
    
    strings:
'''
        
        # Add string patterns
        for i, string in enumerate(interesting[:30]):  # Max 30 strings
            # Escape special characters
            safe = string.replace('\\', '\\\\').replace('"', '\\"')
            rule += f'        $s{i} = "{safe}" ascii wide\n'
        
        # Add hex patterns for binary signatures
        hex_patterns = self._extract_hex_patterns(file_data)
        for i, pattern in enumerate(hex_patterns[:5]):  # Max 5 hex patterns
            rule += f'        $h{i} = {{{pattern}}}\n'
        
        rule += '''
    condition:
        uint32(0) == 0x464c457f or  // ELF
        uint16(0) == 0x5a4d or       // PE (MZ)
        $s0 or
        any of ($s*) or
        any of ($h*)
}}
'''
        
        self.logger.info(f"✓ YARA rule generated ({len(interesting)} strings)")
        return rule
    
    async def generate_snort_rule(self, 
                                   protocol: str,
                                   source_ip: str,
                                   dest_port: int,
                                   payload_pattern: str) -> str:
        """
        Generate Snort/Suricata rule
        
        Args:
            protocol: Protocol (tcp, udp, etc.)
            source_ip: Source IP or "any"
            dest_port: Destination port
            payload_pattern: Hex pattern from payload
            
        Returns:
            Snort rule string
        """
        sid = abs(hash(payload_pattern)) % 1000000 + 1000000  # Generate unique SID
        
        rule = f'''alert {protocol} {source_ip} any -> any {dest_port} (
    msg:"Honeypot: Malicious payload detected";
    content:"{payload_pattern}";
    classtype:trojan-activity;
    sid:{sid};
    rev:1;
)'''
        
        self.logger.info(f"✓ Snort rule generated (SID: {sid})")
        return rule
    
    def _extract_strings(self, data: bytes, min_length: int = 4) -> List[str]:
        """Extract ASCII strings from binary data"""
        strings = []
        current = b''
        
        for byte in data:
            if 32 <= byte <= 126:  # Printable ASCII
                current += bytes([byte])
            else:
                if len(current) >= min_length:
                    try:
                        strings.append(current.decode('ascii'))
                    except:
                        pass
                current = b''
        
        # Don't forget last string
        if len(current) >= min_length:
            try:
                strings.append(current.decode('ascii'))
            except:
                pass
        
        return strings
    
    def _find_interesting_strings(self, strings: List[str]) -> List[str]:
        """Filter for interesting strings (URLs, IPs, commands, etc.)"""
        interesting = []
        
        # Patterns for interesting strings
        patterns = {
            'url': re.compile(r'https?://[^\s]+'),
            'ip': re.compile(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b'),
            'domain': re.compile(r'[a-z0-9-]+\.[a-z]{2,}'),
            'email': re.compile(r'[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}'),
            'command': re.compile(r'(wget|curl|chmod|bash|sh|python|perl|nc|nmap)'),
            'crypto': re.compile(r'(bitcoin|wallet|mining|xmrig|monero)'),
            'path': re.compile(r'/[a-z0-9/_-]+'),
        }
        
        seen = set()
        
        for string in strings:
            # Skip very common/generic strings
            if len(string) < 4 or string in seen:
                continue
            
            # Check if matches interesting pattern
            for pattern_type, pattern in patterns.items():
                if pattern.search(string.lower()):
                    interesting.append(string)
                    seen.add(string)
                    break
            
            # Add unique strings that are not too common
            if len(string) > 8 and string not in seen:
                if not all(c in '0123456789abcdef' for c in string.lower()):
                    interesting.append(string)
                    seen.add(string)
        
        return interesting[:50]  # Return top 50
    
    def _extract_hex_patterns(self, data: bytes) -> List[str]:
        """Extract interesting hex patterns"""
        patterns = []
        
        # Look for repeating patterns
        if len(data) > 100:
            # First 16 bytes
            pattern1 = ' '.join(f'{b:02x}' for b in data[:16])
            patterns.append(pattern1)
            
            # Look for specific signatures
            # ELF header
            if data[:4] == b'\x7fELF':
                patterns.append('7f 45 4c 46')
            
            # PE header
            if data[:2] == b'MZ':
                patterns.append('4d 5a')
        
        return patterns


if __name__ == "__main__":
    # Test signature generator
    import asyncio
    import logging
    
    logging.basicConfig(level=logging.INFO)
    logger = logging.getLogger('SigGen')
    
    async def test():
        gen = SignatureGenerator(logger)
        
        # Test malware
        test_malware = b'\x7fELF' + b'xmrig cryptominer http://pool.example.com:3333 wget http://malware.com/miner.sh ' * 10
        test_hash = hashlib.sha256(test_malware).hexdigest()
        
        # Generate YARA rule
        print("\n" + "="*70)
        print("YARA Rule:")
        print("="*70)
        yara_rule = await gen.generate_yara_rule(test_malware, test_hash)
        print(yara_rule)
        
        # Generate Snort rule
        print("\n" + "="*70)
        print("Snort Rule:")
        print("="*70)
        snort_rule = await gen.generate_snort_rule('tcp', 'any', 22, '|7f 45 4c 46|')
        print(snort_rule)
    
    asyncio.run(test())
