#!/usr/bin/env python3

import argparse
import concurrent.futures
import ipaddress
import os
import random
import select
import socket
import struct
import sys
import time
from typing import List, Tuple, Dict, Optional

def require_root():
    if os.geteuid() != 0:
        print("This feature requires root priviliges. Please run with sudo.")
        sys.exit(1)

SERVICE_SIGNATURES = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    993: "IMAPS",
    995: "POP3S"
}

class PortScanner:
    def __init__(self, target: str, ports: List[int], scan_type: str = "connect", timeout: float = 1.0, threads: int = 100):
        self.target = target
        self.ports = ports
        self.scan_type = scan_type
        self.timeout = timeout
        self.threads = threads
        self.open_ports = []
        self.services = {}
    
    def scan_port(self, port: int) -> Optional[Tuple[int, str]]:
        if self.scan_type == "connect":
            return self._connect_scan(port)
        elif self.scan_type == "syn":
            return self._syn_scan(port)
        elif self.scan_type == "udp":
            return self._udp_scan(port)
        else:
            raise ValueError(f"Unsupported scan type: {self.scan_type}")
    
    def _connect_scan(self, port: int) -> Optional[Tuple[int, str]]:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((self.target, port))
            sock.close()
            if result == 0:
                return (port, "open")
            return None
        except Exception:
            return None
    
    def _syn_scan(self, port: int) -> Optional[Tuple[int, str]]:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
            sock.settimeout(self.timeout)

            src_port = random.randint(1024, 65535)
            seq_num = random.randint(1000, 99999)

            ip_header = struct.pack('!BBHHHBBH4s4s',
                                    69,
                                    0,
                                    40,
                                    0,
                                    0,
                                    64,
                                    socket.IPPROTO_TCP,
                                    0,
                                    socket.inet_aton(socket.gethostbyname(socket.gethostname())),
                                    socket.inet_aton(self.target))
            
            tcp_header = struct.pack('!HHLLBBHHH',
                                     src_port,              
                                     port,                  
                                     seq_num,               
                                     0,                     
                                     80,                    
                                     64,                    
                                     0,                     
                                     0,                     
                                     0)
            tcp_checksum = self._checksum(ip_header[12:20] + struct.pack('!H', 6) + struct.pack('!H', 20) + tcp_header)
            tcp_header = struct.pack('!HHLLBBH',
                                     src_port,
                                     port,
                                     seq_num,
                                     0,
                                     80,
                                     64,
                                     tcp_checksum) + struct.pack('H', 0)
            packet = ip_header + tcp_header
            sock.sendto(packet, (self.target, 0))

            ready = select.select([sock], [], [], self.timeout)
            if ready[0]:
                response = sock.recv(1024)
                if len(response) >= 40:
                    tcp_flags = response[33] & 0x1F
                    if tcp_flags == 18:
                        return (port, "open")
                    elif tcp_flags == 20:
                        return (port, "closed")
            return None
        except Exception:
            return None
        finally:
            sock.close()
    
    def _udp_scan(self, port: int) -> Optional[Tuple[int, str]]:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(self.timeout)

            sock.sendto(b"", (self.target, port))

            try:
                data, _ = sock.recvfrom(1024)
                sock.close()
                return (port, "open")
            except socket.timeout:
                sock.close()
                return (port, "open|filtered")
        except Exception:
            return None
        
    def _checksum(self, data: bytes) -> int:
        if len(data) % 2:
            data += b'\0'
        checksum = 0
        for i in range(0, len(data), 2):
            checksum += (data[i] << 8) + data[i+1]
        checksum = (checksum >> 16) + (checksum & 0xFFFF)
        checksum += checksum >> 16
        return ~checksum & 0xFFFF
    
    def detect_services(self, port: int) -> str:
        if port in SERVICE_SIGNATURES:
            return SERVICE_SIGNATURES[port]
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2)
            sock.connect((self.target, port))

            if port in [21, 22, 23, 25, 80, 110, 143]:
                banner = sock.recv(1024).decode(errors='ignore').strip()
                if banner:
                    return banner.split()[0] if banner else "Unknown"
            
            sock.close()
        except Exception:
            pass

        return "Unknown"
    
    def os_fingerprint(self) -> str:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2)
            sock.connect((self.target, 80))

            ttl = sock.getsockopt(socket.SOL_IP, socket.IP_TTL)
            sock.close()

            if ttl <= 64:
                return "Linux/Unix"
            elif ttl <= 128:
                return "Windows"
            else:
                return "Cisco/Network"
        except Exception:
            return "Unknown"
        
    def scan(self):
        print(f"Starting {self.scan_type} scan on {self.target}")

        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as executor:
            future_to_port = {executor.submit(self.scan_port, port): port for port in self.ports}

            for future in concurrent.futures.as_completed(future_to_port):
                result = future.result()
                if result:
                    port, status = result
                    self.open_ports.append(port)
                    print(f"Port {port}: {status}")

                    if status == "open":
                        service = self.detect_services(port)
                        self.services[port] = service
                        print(f"  Service: {service}")
    
    def report(self):
        print("\n" + "="*50)
        print("SCAN REPORT")
        print("="*50)
        print(f"Target: {self.target}")
        print(f"Scan Type: {self.scan_type}")
        print(f"Ports Scanned: {len(self.ports)}")
        print(f"Open Ports: {len(self.open_ports)}")

        if self.open_ports:
            print("\nOpen Ports:")
            for port in sorted(self.open_ports):
                service = self.services.get(port, "Unknown")
                print(f"    {port}/tcp  {service}")
        
        os_guess = self.os_fingerprint()
        print(f"\nOs Fingerprint: {os_guess}")

def parse_ports(port_arg: str) -> List[int]:
    ports = set()
    for part in port_arg.split(','):
        if '-' in part:
            start, end = map(int, part.split('-'))
            ports.update(range(start, end+1))
        else:
            ports.add(int(part))
    return sorted(list(ports))

def main():
    parser = argparse.ArgumentParser(description="Advanced Port Scanner")
    parser.add_argument("target", help="Target IP address or hostname")
    parser.add_argument("-p", "--ports", default="1-1000", help="Ports to scan (e.g., '80', '22-25', '80,443,8080')")
    parser.add_argument("-s", "--scan-type", choices=["connect", "syn", "udp"], default="connect", help="Scan type")
    parser.add_argument("-t", "--timeout", type=float, default=1.0, help="Timeout for each port (seconds)")
    parser.add_argument("--threads", type=int, default=100, help="Number of concurrent threads")

    args = parser.parse_args()

    try:
        ipaddress.ip_address(args.target)
    except ValueError:
        print("Error: Invalid port specification")
        sys.exit(1)
    
    if args.scan_type in ["syn", "udp"]:
        require_root()

    scanner = PortScanner(
        target=args.target,
        ports=ports,
        scan_type=args.scan_type,
        timeout=args.timeout,
        threads=args.threads
    )

    start_time = time.time()
    scanner.scan()
    scanner.report()
    print(f"\nScan completed in {time.time() - start_time:.2f} seconds")

if __name__ == "__main__":
    main()