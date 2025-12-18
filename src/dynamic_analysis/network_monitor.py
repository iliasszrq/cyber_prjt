#!/usr/bin/env python3
"""
Network Monitor for Malware Dynamic Analysis
Monitors network connections and traffic patterns.
Part of the Malware Static & Dynamic Analysis Sandbox Project.
"""

import os
import sys
import time
import json
import socket
import subprocess
from datetime import datetime
from threading import Thread, Event


class NetworkMonitor:
    """Monitor network activity during dynamic analysis."""

    # Known suspicious ports
    SUSPICIOUS_PORTS = {
        20, 21,      # FTP
        22,          # SSH (suspicious if unexpected)
        23,          # Telnet
        25, 587,     # SMTP
        110, 995,    # POP3
        143, 993,    # IMAP
        445,         # SMB
        1433, 1434,  # MSSQL
        3306,        # MySQL
        3389,        # RDP
        4444,        # Metasploit default
        5900, 5901,  # VNC
        6666, 6667,  # IRC
        8080, 8443,  # Alternative HTTP
    }

    # Known C2 ports (commonly used by malware)
    C2_PORTS = {4444, 5555, 6666, 7777, 8888, 9999, 31337}

    def __init__(self, log_dir=None):
        self.log_dir = log_dir or os.getcwd()
        self.monitoring = False
        self.stop_event = Event()
        self.baseline_connections = set()
        self.network_events = []
        self.monitor_thread = None
        self.dns_queries = []

    def get_connections(self):
        """Get current network connections using /proc/net."""
        connections = []

        # Parse TCP connections
        try:
            with open('/proc/net/tcp', 'r') as f:
                lines = f.readlines()[1:]  # Skip header
                for line in lines:
                    parts = line.split()
                    if len(parts) >= 4:
                        local_addr = self._parse_address(parts[1])
                        remote_addr = self._parse_address(parts[2])
                        state = self._get_tcp_state(parts[3])

                        if remote_addr[0] != '0.0.0.0':  # Skip listening
                            connections.append({
                                'protocol': 'TCP',
                                'local_ip': local_addr[0],
                                'local_port': local_addr[1],
                                'remote_ip': remote_addr[0],
                                'remote_port': remote_addr[1],
                                'state': state
                            })
        except (PermissionError, FileNotFoundError):
            pass

        # Parse UDP connections
        try:
            with open('/proc/net/udp', 'r') as f:
                lines = f.readlines()[1:]
                for line in lines:
                    parts = line.split()
                    if len(parts) >= 4:
                        local_addr = self._parse_address(parts[1])
                        remote_addr = self._parse_address(parts[2])

                        if remote_addr[0] != '0.0.0.0':
                            connections.append({
                                'protocol': 'UDP',
                                'local_ip': local_addr[0],
                                'local_port': local_addr[1],
                                'remote_ip': remote_addr[0],
                                'remote_port': remote_addr[1],
                                'state': 'N/A'
                            })
        except (PermissionError, FileNotFoundError):
            pass

        return connections

    def _parse_address(self, addr_hex):
        """Parse hex address from /proc/net/tcp format."""
        try:
            ip_hex, port_hex = addr_hex.split(':')
            # Convert little-endian hex IP to dotted decimal
            ip_int = int(ip_hex, 16)
            ip = '.'.join(str((ip_int >> i) & 0xFF) for i in [0, 8, 16, 24])
            port = int(port_hex, 16)
            return (ip, port)
        except:
            return ('0.0.0.0', 0)

    def _get_tcp_state(self, state_hex):
        """Convert TCP state hex to string."""
        states = {
            '01': 'ESTABLISHED',
            '02': 'SYN_SENT',
            '03': 'SYN_RECV',
            '04': 'FIN_WAIT1',
            '05': 'FIN_WAIT2',
            '06': 'TIME_WAIT',
            '07': 'CLOSE',
            '08': 'CLOSE_WAIT',
            '09': 'LAST_ACK',
            '0A': 'LISTEN',
            '0B': 'CLOSING'
        }
        return states.get(state_hex.upper(), 'UNKNOWN')

    def _check_suspicious(self, connection):
        """Check if connection is suspicious."""
        suspicious = []
        remote_port = connection['remote_port']
        remote_ip = connection['remote_ip']

        if remote_port in self.SUSPICIOUS_PORTS:
            suspicious.append(f"Connection to suspicious port {remote_port}")

        if remote_port in self.C2_PORTS:
            suspicious.append(f"Potential C2 port {remote_port}")

        # Check for connections to non-routable addresses
        if remote_ip.startswith('10.') or remote_ip.startswith('192.168.'):
            pass  # Internal, usually OK
        elif remote_ip.startswith('172.'):
            octets = remote_ip.split('.')
            if 16 <= int(octets[1]) <= 31:
                pass  # Internal

        # High ports
        if remote_port > 10000:
            suspicious.append(f"High port number: {remote_port}")

        return suspicious

    def capture_baseline(self):
        """Capture baseline of network connections."""
        self.baseline_connections = set()
        connections = self.get_connections()

        for conn in connections:
            key = (conn['remote_ip'], conn['remote_port'])
            self.baseline_connections.add(key)

        return {
            'timestamp': datetime.now().isoformat(),
            'connection_count': len(connections),
            'connections': connections
        }

    def _monitor_loop(self, interval):
        """Main monitoring loop."""
        known_connections = self.baseline_connections.copy()

        while not self.stop_event.is_set():
            current_connections = self.get_connections()
            current_set = set()

            for conn in current_connections:
                key = (conn['remote_ip'], conn['remote_port'])
                current_set.add(key)

                if key not in known_connections:
                    suspicious = self._check_suspicious(conn)
                    event = {
                        'timestamp': datetime.now().isoformat(),
                        'event_type': 'NEW_CONNECTION',
                        'protocol': conn['protocol'],
                        'local': f"{conn['local_ip']}:{conn['local_port']}",
                        'remote': f"{conn['remote_ip']}:{conn['remote_port']}",
                        'state': conn['state'],
                        'suspicious_indicators': suspicious
                    }
                    self.network_events.append(event)
                    severity = "[!]" if suspicious else "[+]"
                    print(f"{severity} NEW CONNECTION: {conn['protocol']} "
                          f"{conn['local_ip']}:{conn['local_port']} -> "
                          f"{conn['remote_ip']}:{conn['remote_port']}")

            known_connections = current_set
            self.stop_event.wait(interval)

    def start_monitoring(self, interval=1.0):
        """Start network monitoring."""
        if self.monitoring:
            print("Already monitoring")
            return

        self.stop_event.clear()
        self.network_events = []
        self.monitoring = True
        self.monitor_thread = Thread(target=self._monitor_loop, args=(interval,))
        self.monitor_thread.daemon = True
        self.monitor_thread.start()
        print(f"Network monitoring started (interval: {interval}s)")

    def stop_monitoring(self):
        """Stop network monitoring."""
        if not self.monitoring:
            return

        self.stop_event.set()
        if self.monitor_thread:
            self.monitor_thread.join(timeout=5)
        self.monitoring = False
        print("Network monitoring stopped")

    def get_events(self):
        """Get all captured network events."""
        return self.network_events

    def save_log(self, filename=None):
        """Save network events to log file."""
        if not filename:
            filename = f"network_log_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"

        filepath = os.path.join(self.log_dir, filename)

        log_data = {
            'log_type': 'network_monitor',
            'start_time': self.network_events[0]['timestamp'] if self.network_events else None,
            'end_time': datetime.now().isoformat(),
            'total_events': len(self.network_events),
            'events': self.network_events
        }

        with open(filepath, 'w') as f:
            json.dump(log_data, indent=2, fp=f)

        print(f"Log saved to: {filepath}")
        return filepath

    def extract_iocs(self):
        """Extract network IOCs from captured events."""
        iocs = {
            'ip_addresses': set(),
            'ports': set(),
            'suspicious_connections': []
        }

        for event in self.network_events:
            remote = event.get('remote', '')
            if ':' in remote:
                ip, port = remote.rsplit(':', 1)
                iocs['ip_addresses'].add(ip)
                iocs['ports'].add(int(port))

            if event.get('suspicious_indicators'):
                iocs['suspicious_connections'].append({
                    'remote': remote,
                    'indicators': event['suspicious_indicators']
                })

        return {
            'ip_addresses': list(iocs['ip_addresses']),
            'ports': list(iocs['ports']),
            'suspicious_connections': iocs['suspicious_connections']
        }

    def generate_report(self):
        """Generate summary report of network activity."""
        report = []
        report.append("=" * 70)
        report.append("NETWORK MONITORING REPORT")
        report.append("=" * 70)
        report.append(f"Total Events: {len(self.network_events)}")

        # Extract unique destinations
        destinations = set()
        for event in self.network_events:
            destinations.add(event.get('remote', ''))

        report.append(f"Unique Destinations: {len(destinations)}")

        # Suspicious connections
        suspicious = [e for e in self.network_events if e.get('suspicious_indicators')]
        if suspicious:
            report.append("\n" + "-" * 70)
            report.append("SUSPICIOUS CONNECTIONS:")
            for event in suspicious:
                report.append(f"\n  [{event['timestamp']}]")
                report.append(f"    {event['protocol']}: {event['local']} -> {event['remote']}")
                for indicator in event['suspicious_indicators']:
                    report.append(f"    [!] {indicator}")

        # All connections
        if self.network_events:
            report.append("\n" + "-" * 70)
            report.append("ALL CONNECTIONS:")
            for event in self.network_events[:30]:
                report.append(f"  {event['protocol']:4s} {event['remote']:30s} ({event['state']})")

        # IOCs
        iocs = self.extract_iocs()
        report.append("\n" + "-" * 70)
        report.append("NETWORK IOCs:")
        report.append(f"  IP Addresses: {', '.join(iocs['ip_addresses'][:10])}")
        report.append(f"  Ports: {', '.join(map(str, sorted(iocs['ports'])[:10]))}")

        report.append("=" * 70)
        return "\n".join(report)


def main():
    if len(sys.argv) > 1 and sys.argv[1] == '--baseline':
        monitor = NetworkMonitor()
        baseline = monitor.capture_baseline()
        print(json.dumps(baseline, indent=2))
        return

    print("Network Monitor - Interactive Mode")
    print("Commands: start, stop, events, report, iocs, save, quit")

    monitor = NetworkMonitor()

    while True:
        try:
            cmd = input("\n> ").strip().lower()

            if cmd == 'start':
                monitor.capture_baseline()
                monitor.start_monitoring()
            elif cmd == 'stop':
                monitor.stop_monitoring()
            elif cmd == 'events':
                events = monitor.get_events()
                print(json.dumps(events, indent=2))
            elif cmd == 'report':
                print(monitor.generate_report())
            elif cmd == 'iocs':
                iocs = monitor.extract_iocs()
                print(json.dumps(iocs, indent=2))
            elif cmd == 'save':
                monitor.save_log()
            elif cmd in ('quit', 'exit', 'q'):
                monitor.stop_monitoring()
                break
            else:
                print("Unknown command")

        except KeyboardInterrupt:
            monitor.stop_monitoring()
            break


if __name__ == "__main__":
    main()
