#!/usr/bin/env python3
"""
MemPhantom - Advanced Memory Forensics & Anti-Forensics Toolkit
Author: Varun Goradhiya
License: GPL-3.0

DISCLAIMER: Educational and authorized testing only.
"""

import sys
import os
import struct
import argparse
import hashlib
from typing import List, Dict, Optional
import re

class MemoryDumper:
    """Handles memory acquisition from various sources"""
    
    def __init__(self, pid: Optional[int] = None):
        self.pid = pid
        self.memory_regions = []
        
    def dump_process(self, output_file: str) -> bool:
        """Dump process memory to file"""
        if not self.pid:
            print("[!] Error: No PID specified")
            return False
            
        try:
            print(f"[+] Dumping memory from PID {self.pid}")
            maps_file = f"/proc/{self.pid}/maps"
            mem_file = f"/proc/{self.pid}/mem"
            
            with open(maps_file, 'r') as maps:
                regions = maps.readlines()
                
            total_size = 0
            with open(output_file, 'wb') as out:
                with open(mem_file, 'rb') as mem:
                    for region in regions:
                        parts = region.split()
                        if len(parts) < 1:
                            continue
                            
                        addr_range = parts[0]
                        start, end = addr_range.split('-')
                        start_addr = int(start, 16)
                        end_addr = int(end, 16)
                        size = end_addr - start_addr
                        
                        try:
                            mem.seek(start_addr)
                            data = mem.read(size)
                            out.write(data)
                            total_size += len(data)
                        except:
                            continue
                            
            print(f"[+] Dumped {total_size // 1024 // 1024} MB to {output_file}")
            return True
            
        except PermissionError:
            print("[!] Error: Requires root/sudo access")
            return False
        except FileNotFoundError:
            print(f"[!] Error: Process {self.pid} not found")
            return False
        except Exception as e:
            print(f"[!] Error: {e}")
            return False


class SecretExtractor:
    """Extracts credentials and cryptographic material from memory"""
    
    # Common password patterns
    PASSWORD_PATTERNS = [
        rb'password["\']?\s*[:=]\s*["\']?([^"\'\s]{8,})',
        rb'passwd["\']?\s*[:=]\s*["\']?([^"\'\s]{8,})',
        rb'pwd["\']?\s*[:=]\s*["\']?([^"\'\s]{8,})',
    ]
    
    # AES key patterns (128/192/256-bit)
    AES_KEY_SIZES = [16, 24, 32]
    
    def __init__(self, memory_data: bytes):
        self.memory = memory_data
        self.secrets = []
        
    def find_passwords(self) -> List[Dict]:
        """Search for password-like strings"""
        print("[+] Searching for passwords...")
        found = []
        
        for pattern in self.PASSWORD_PATTERNS:
            matches = re.finditer(pattern, self.memory, re.IGNORECASE)
            for match in matches:
                password = match.group(1).decode('utf-8', errors='ignore')
                if len(password) >= 8:
                    found.append({
                        'type': 'password',
                        'value': password,
                        'offset': match.start()
                    })
                    
        print(f"[+] Found {len(found)} potential passwords")
        return found
        
    def find_aes_keys(self) -> List[Dict]:
        """Search for AES encryption keys using entropy analysis"""
        print("[+] Searching for AES keys...")
        found = []
        
        for key_size in self.AES_KEY_SIZES:
            for i in range(0, len(self.memory) - key_size, 16):
                chunk = self.memory[i:i + key_size]
                
                # Check entropy (AES keys have high entropy)
                if self._calculate_entropy(chunk) > 7.0:
                    found.append({
                        'type': f'AES-{key_size * 8}',
                        'value': chunk.hex(),
                        'offset': i
                    })
                    
        print(f"[+] Found {len(found)} potential AES keys")
        return found
        
    def find_rsa_keys(self) -> List[Dict]:
        """Search for RSA private key headers"""
        print("[+] Searching for RSA private keys...")
        found = []
        
        # PEM format header
        pem_pattern = rb'-----BEGIN RSA PRIVATE KEY-----'
        
        offset = 0
        while True:
            offset = self.memory.find(pem_pattern, offset)
            if offset == -1:
                break
                
            # Find end marker
            end_marker = rb'-----END RSA PRIVATE KEY-----'
            end_offset = self.memory.find(end_marker, offset)
            
            if end_offset != -1:
                key_data = self.memory[offset:end_offset + len(end_marker)]
                found.append({
                    'type': 'RSA Private Key',
                    'value': key_data.decode('utf-8', errors='ignore')[:100] + '...',
                    'offset': offset,
                    'size': len(key_data)
                })
                
            offset += len(pem_pattern)
            
        print(f"[+] Found {len(found)} RSA private keys")
        return found
        
    def _calculate_entropy(self, data: bytes) -> float:
        """Calculate Shannon entropy of data"""
        if not data:
            return 0.0
            
        entropy = 0.0
        for i in range(256):
            freq = data.count(bytes([i])) / len(data)
            if freq > 0:
                entropy -= freq * (freq.bit_length() - 1)
                
        return entropy


class MalwareDetector:
    """Detects in-memory malware and anomalies"""
    
    def __init__(self, pid: int):
        self.pid = pid
        
    def detect_injection(self) -> List[Dict]:
        """Detect code injection in process"""
        print(f"[+] Scanning PID {self.pid} for code injection...")
        findings = []
        
        try:
            maps_file = f"/proc/{self.pid}/maps"
            with open(maps_file, 'r') as f:
                regions = f.readlines()
                
            for region in regions:
                parts = region.split()
                if len(parts) < 6:
                    continue
                    
                perms = parts[1]
                path = parts[5] if len(parts) > 5 else '[anonymous]'
                
                # Suspicious: Executable + Writable memory
                if 'x' in perms and 'w' in perms:
                    findings.append({
                        'type': 'Suspicious Memory',
                        'permissions': perms,
                        'region': parts[0],
                        'path': path,
                        'severity': 'HIGH'
                    })
                    
        except Exception as e:
            print(f"[!] Error: {e}")
            
        print(f"[!] Found {len(findings)} suspicious regions")
        return findings


class AntiForensics:
    """Anti-forensics and secure deletion"""
    
    @staticmethod
    def secure_wipe(pid: int, address: int, size: int) -> bool:
        """Securely wipe memory region"""
        print(f"[+] Wiping {size} bytes at 0x{address:x} in PID {pid}")
        
        try:
            mem_file = f"/proc/{pid}/mem"
            with open(mem_file, 'r+b') as mem:
                mem.seek(address)
                # Overwrite with random data
                import os
                random_data = os.urandom(size)
                mem.write(random_data)
                mem.flush()
                
                # Overwrite with zeros
                mem.seek(address)
                mem.write(b'\x00' * size)
                mem.flush()
                
            print("[+] Memory wiped successfully")
            return True
            
        except Exception as e:
            print(f"[!] Error: {e}")
            return False
            
    @staticmethod
    def secure_kill(pid: int) -> bool:
        """Wipe process memory then terminate"""
        print(f"[+] Secure kill: PID {pid}")
        
        # TODO: Implement full memory scrubbing
        
        import signal
        try:
            os.kill(pid, signal.SIGKILL)
            print("[+] Process terminated")
            return True
        except:
            print("[!] Failed to terminate process")
            return False


def main():
    parser = argparse.ArgumentParser(
        description='MemPhantom - Advanced Memory Forensics Toolkit',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  Dump process memory:
    sudo python memphantom.py --dump --pid 1234 --output dump.raw
    
  Extract secrets:
    python memphantom.py --analyze dump.raw --find-secrets
    
  Detect malware:
    sudo python memphantom.py --scan-injection --pid 1234
    
  Anti-forensics:
    sudo python memphantom.py --wipe --pid 1234 --address 0x400000 --size 4096
        '''
    )
    
    parser.add_argument('--dump', action='store_true', help='Dump process memory')
    parser.add_argument('--pid', type=int, help='Process ID')
    parser.add_argument('--output', type=str, help='Output file')
    parser.add_argument('--analyze', type=str, help='Analyze memory dump file')
    parser.add_argument('--find-secrets', action='store_true', help='Extract credentials and keys')
    parser.add_argument('--scan-injection', action='store_true', help='Detect code injection')
    parser.add_argument('--wipe', action='store_true', help='Secure memory wipe')
    parser.add_argument('--address', type=lambda x: int(x, 0), help='Memory address')
    parser.add_argument('--size', type=int, help='Size in bytes')
    
    args = parser.parse_args()
    
    print("""
╔═══════════════════════════════════════════════════════╗
║  MemPhantom v2.0 - Advanced Memory Forensics         ║
║  Author: Varun Goradhiya                              ║
║  ⚠️  EDUCATIONAL USE ONLY - REQUIRES AUTHORIZATION  ║
╚═══════════════════════════════════════════════════════╝
    """)
    
    if args.dump:
        if not args.pid or not args.output:
            print("[!] Error: --dump requires --pid and --output")
            return
            
        dumper = MemoryDumper(args.pid)
        dumper.dump_process(args.output)
        
    elif args.analyze:
        if not os.path.exists(args.analyze):
            print(f"[!] Error: File not found: {args.analyze}")
            return
            
        print(f"[+] Analyzing {args.analyze}")
        with open(args.analyze, 'rb') as f:
            memory = f.read()
            
        extractor = SecretExtractor(memory)
        
        if args.find_secrets:
            passwords = extractor.find_passwords()
            aes_keys = extractor.find_aes_keys()
            rsa_keys = extractor.find_rsa_keys()
            
            print(f"\n[+] Summary:")
            print(f"    Passwords: {len(passwords)}")
            print(f"    AES Keys: {len(aes_keys)}")
            print(f"    RSA Keys: {len(rsa_keys)}")
            
    elif args.scan_injection:
        if not args.pid:
            print("[!] Error: --scan-injection requires --pid")
            return
            
        detector = MalwareDetector(args.pid)
        findings = detector.detect_injection()
        
        for finding in findings[:10]:  # Show first 10
            print(f"\n[!] {finding['type']}")
            print(f"    Region: {finding['region']}")
            print(f"    Permissions: {finding['permissions']}")
            print(f"    Severity: {finding['severity']}")
            
    elif args.wipe:
        if not all([args.pid, args.address, args.size]):
            print("[!] Error: --wipe requires --pid, --address, and --size")
            return
            
        AntiForensics.secure_wipe(args.pid, args.address, args.size)
        
    else:
        parser.print_help()


if __name__ == '__main__':
    if os.geteuid() != 0 and '--analyze' not in sys.argv:
        print("[!] Warning: This tool typically requires root/sudo access")
        print("[!] Run with: sudo python memphantom.py <args>")
        
    main()
