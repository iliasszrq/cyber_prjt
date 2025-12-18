#!/usr/bin/env python3
"""
Unified Dynamic Analyzer for Malware Analysis
Combines all dynamic analysis tools into a comprehensive monitoring system.
Part of the Malware Static & Dynamic Analysis Sandbox Project.
"""

import os
import sys
import time
import json
import subprocess
import signal
from datetime import datetime
from threading import Thread

# Import local modules
from process_monitor import ProcessMonitor
from filesystem_monitor import FilesystemMonitor
from network_monitor import NetworkMonitor


class DynamicAnalyzer:
    """Unified dynamic analysis for malware samples."""

    def __init__(self, log_dir=None):
        self.log_dir = log_dir or os.path.join(os.getcwd(), 'logs')
        os.makedirs(self.log_dir, exist_ok=True)

        self.process_monitor = ProcessMonitor(log_dir=self.log_dir)
        self.filesystem_monitor = FilesystemMonitor(log_dir=self.log_dir)
        self.network_monitor = NetworkMonitor(log_dir=self.log_dir)

        self.sample_process = None
        self.analysis_start = None
        self.analysis_end = None

    def capture_baseline(self):
        """Capture system baseline before analysis."""
        print("[*] Capturing system baseline...")

        baselines = {
            'timestamp': datetime.now().isoformat(),
            'process': self.process_monitor.capture_baseline(),
            'filesystem': self.filesystem_monitor.capture_baseline(),
            'network': self.network_monitor.capture_baseline()
        }

        # Save baseline
        baseline_file = os.path.join(self.log_dir, 'baseline.json')
        with open(baseline_file, 'w') as f:
            json.dump(baselines, indent=2, fp=f)

        print(f"[+] Baseline captured and saved to {baseline_file}")
        return baselines

    def start_monitoring(self):
        """Start all monitoring components."""
        print("[*] Starting monitoring...")
        self.analysis_start = datetime.now()

        self.process_monitor.start_monitoring(interval=0.5)
        self.filesystem_monitor.start_monitoring(interval=1.0)
        self.network_monitor.start_monitoring(interval=0.5)

        print("[+] All monitors started")

    def stop_monitoring(self):
        """Stop all monitoring components."""
        print("[*] Stopping monitoring...")
        self.analysis_end = datetime.now()

        self.process_monitor.stop_monitoring()
        self.filesystem_monitor.stop_monitoring()
        self.network_monitor.stop_monitoring()

        print("[+] All monitors stopped")

    def execute_sample(self, sample_path, timeout=60, args=None):
        """Execute a sample for analysis."""
        if not os.path.exists(sample_path):
            print(f"[!] Sample not found: {sample_path}")
            return False

        print(f"[*] Executing sample: {sample_path}")
        print(f"[*] Timeout: {timeout} seconds")

        cmd = [sample_path]
        if args:
            cmd.extend(args)

        try:
            self.sample_process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.PIPE
            )

            # Wait for completion or timeout
            try:
                stdout, stderr = self.sample_process.communicate(timeout=timeout)
                print(f"[+] Sample completed with return code: {self.sample_process.returncode}")
            except subprocess.TimeoutExpired:
                print(f"[!] Sample execution timed out after {timeout}s")
                self.sample_process.kill()
                stdout, stderr = self.sample_process.communicate()

            return True

        except PermissionError:
            print(f"[!] Permission denied executing sample")
            return False
        except Exception as e:
            print(f"[!] Error executing sample: {e}")
            return False

    def analyze(self, sample_path, timeout=60, args=None):
        """Perform complete dynamic analysis of a sample."""
        print("=" * 70)
        print("DYNAMIC ANALYSIS SESSION")
        print("=" * 70)
        print(f"Sample: {sample_path}")
        print(f"Time: {datetime.now().isoformat()}")
        print("=" * 70)

        # Capture baseline
        self.capture_baseline()

        # Wait briefly for baseline to settle
        time.sleep(1)

        # Start monitoring
        self.start_monitoring()

        # Wait for monitors to initialize
        time.sleep(1)

        # Execute sample
        success = self.execute_sample(sample_path, timeout=timeout, args=args)

        # Continue monitoring for additional activity
        print("[*] Continuing to monitor for post-execution activity...")
        time.sleep(5)

        # Stop monitoring
        self.stop_monitoring()

        # Generate results
        results = self.generate_results(sample_path)

        return results

    def generate_results(self, sample_path):
        """Generate comprehensive analysis results."""
        results = {
            'analysis_type': 'dynamic',
            'sample': {
                'path': os.path.abspath(sample_path),
                'name': os.path.basename(sample_path)
            },
            'timing': {
                'start': self.analysis_start.isoformat() if self.analysis_start else None,
                'end': self.analysis_end.isoformat() if self.analysis_end else None,
                'duration_seconds': (self.analysis_end - self.analysis_start).total_seconds()
                    if self.analysis_start and self.analysis_end else None
            },
            'process_activity': {
                'events': self.process_monitor.get_events(),
                'summary': {
                    'total_events': len(self.process_monitor.get_events()),
                    'new_processes': len([e for e in self.process_monitor.get_events()
                                         if e['event_type'] == 'PROCESS_CREATED'])
                }
            },
            'filesystem_activity': {
                'events': self.filesystem_monitor.get_events(),
                'summary': {
                    'total_events': len(self.filesystem_monitor.get_events()),
                    'files_created': len([e for e in self.filesystem_monitor.get_events()
                                         if e['event_type'] == 'FILE_CREATED']),
                    'files_modified': len([e for e in self.filesystem_monitor.get_events()
                                          if e['event_type'] == 'FILE_MODIFIED']),
                    'files_deleted': len([e for e in self.filesystem_monitor.get_events()
                                         if e['event_type'] == 'FILE_DELETED'])
                }
            },
            'network_activity': {
                'events': self.network_monitor.get_events(),
                'iocs': self.network_monitor.extract_iocs(),
                'summary': {
                    'total_connections': len(self.network_monitor.get_events()),
                    'suspicious_connections': len([e for e in self.network_monitor.get_events()
                                                   if e.get('suspicious_indicators')])
                }
            },
            'iocs': self._extract_all_iocs()
        }

        # Calculate risk assessment
        results['risk_assessment'] = self._calculate_risk(results)

        return results

    def _extract_all_iocs(self):
        """Extract all IOCs from analysis."""
        iocs = {
            'network': {
                'ip_addresses': [],
                'domains': [],
                'urls': []
            },
            'filesystem': {
                'created_files': [],
                'modified_files': [],
                'file_hashes': []
            },
            'process': {
                'spawned_processes': [],
                'command_lines': []
            },
            'behavioral': []
        }

        # Network IOCs
        network_iocs = self.network_monitor.extract_iocs()
        iocs['network']['ip_addresses'] = network_iocs.get('ip_addresses', [])

        # Filesystem IOCs
        for event in self.filesystem_monitor.get_events():
            if event['event_type'] == 'FILE_CREATED':
                iocs['filesystem']['created_files'].append(event['path'])
                if event.get('hash'):
                    iocs['filesystem']['file_hashes'].append({
                        'path': event['path'],
                        'sha256': event['hash']
                    })
            elif event['event_type'] == 'FILE_MODIFIED':
                iocs['filesystem']['modified_files'].append(event['path'])

        # Process IOCs
        for event in self.process_monitor.get_events():
            if event['event_type'] == 'PROCESS_CREATED':
                iocs['process']['spawned_processes'].append(event['name'])
                if event.get('details', {}).get('cmdline'):
                    iocs['process']['command_lines'].append(event['details']['cmdline'])

        return iocs

    def _calculate_risk(self, results):
        """Calculate risk assessment based on dynamic analysis."""
        risk_score = 0
        risk_factors = []

        # Process activity
        proc_summary = results['process_activity']['summary']
        if proc_summary['new_processes'] > 5:
            risk_score += 20
            risk_factors.append(f"Created {proc_summary['new_processes']} new processes")

        # Filesystem activity
        fs_summary = results['filesystem_activity']['summary']
        if fs_summary['files_created'] > 0:
            risk_score += 10
            risk_factors.append(f"Created {fs_summary['files_created']} files")

        # Check for executable creation
        for event in results['filesystem_activity']['events']:
            if event['event_type'] == 'FILE_CREATED':
                if any(event['path'].endswith(ext) for ext in ['.exe', '.dll', '.sh', '.py']):
                    risk_score += 30
                    risk_factors.append(f"Created executable: {event['path']}")
                    break

        # Network activity
        net_summary = results['network_activity']['summary']
        if net_summary['total_connections'] > 0:
            risk_score += 15
            risk_factors.append(f"Made {net_summary['total_connections']} network connections")

        if net_summary['suspicious_connections'] > 0:
            risk_score += 30
            risk_factors.append(f"{net_summary['suspicious_connections']} suspicious network connections")

        # Determine risk level
        if risk_score >= 70:
            risk_level = "CRITICAL"
        elif risk_score >= 50:
            risk_level = "HIGH"
        elif risk_score >= 30:
            risk_level = "MEDIUM"
        elif risk_score >= 10:
            risk_level = "LOW"
        else:
            risk_level = "MINIMAL"

        return {
            'score': min(risk_score, 100),
            'level': risk_level,
            'factors': risk_factors
        }

    def save_results(self, results, filename=None):
        """Save analysis results to file."""
        if not filename:
            filename = f"dynamic_analysis_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"

        filepath = os.path.join(self.log_dir, filename)

        with open(filepath, 'w') as f:
            json.dump(results, indent=2, fp=f)

        print(f"[+] Results saved to: {filepath}")
        return filepath

    def generate_report(self, results):
        """Generate human-readable analysis report."""
        report = []
        report.append("=" * 80)
        report.append("DYNAMIC ANALYSIS REPORT")
        report.append("=" * 80)
        report.append(f"Sample: {results['sample']['name']}")
        report.append(f"Path: {results['sample']['path']}")
        report.append(f"Analysis Duration: {results['timing']['duration_seconds']:.2f} seconds")

        # Risk Assessment
        risk = results['risk_assessment']
        report.append("\n" + "=" * 80)
        report.append(f"RISK ASSESSMENT: {risk['level']} (Score: {risk['score']}/100)")
        report.append("=" * 80)
        for factor in risk['factors']:
            report.append(f"  [!] {factor}")

        # Process Activity
        report.append("\n" + "-" * 80)
        report.append("PROCESS ACTIVITY:")
        proc = results['process_activity']['summary']
        report.append(f"  Total Events: {proc['total_events']}")
        report.append(f"  New Processes: {proc['new_processes']}")

        for event in results['process_activity']['events'][:10]:
            if event['event_type'] == 'PROCESS_CREATED':
                report.append(f"    + {event['name']} (PID: {event['pid']})")

        # Filesystem Activity
        report.append("\n" + "-" * 80)
        report.append("FILESYSTEM ACTIVITY:")
        fs = results['filesystem_activity']['summary']
        report.append(f"  Files Created: {fs['files_created']}")
        report.append(f"  Files Modified: {fs['files_modified']}")
        report.append(f"  Files Deleted: {fs['files_deleted']}")

        for event in results['filesystem_activity']['events'][:10]:
            symbol = {
                'FILE_CREATED': '+',
                'FILE_MODIFIED': '~',
                'FILE_DELETED': '-'
            }.get(event['event_type'], '?')
            report.append(f"    {symbol} {event['path']}")

        # Network Activity
        report.append("\n" + "-" * 80)
        report.append("NETWORK ACTIVITY:")
        net = results['network_activity']['summary']
        report.append(f"  Total Connections: {net['total_connections']}")
        report.append(f"  Suspicious: {net['suspicious_connections']}")

        for event in results['network_activity']['events'][:10]:
            suspicious = "[!]" if event.get('suspicious_indicators') else "   "
            report.append(f"  {suspicious} {event['protocol']} -> {event['remote']}")

        # IOCs Summary
        report.append("\n" + "=" * 80)
        report.append("INDICATORS OF COMPROMISE (IOCs)")
        report.append("=" * 80)
        iocs = results['iocs']

        if iocs['network']['ip_addresses']:
            report.append("\n  [IP ADDRESSES]")
            for ip in iocs['network']['ip_addresses'][:10]:
                report.append(f"    {ip}")

        if iocs['filesystem']['created_files']:
            report.append("\n  [CREATED FILES]")
            for f in iocs['filesystem']['created_files'][:10]:
                report.append(f"    {f}")

        if iocs['process']['spawned_processes']:
            report.append("\n  [SPAWNED PROCESSES]")
            for p in set(iocs['process']['spawned_processes'][:10]):
                report.append(f"    {p}")

        report.append("\n" + "=" * 80)
        return "\n".join(report)


def main():
    if len(sys.argv) < 2:
        print("Usage: python dynamic_analyzer.py <sample_path> [--timeout N] [--json]")
        print("       python dynamic_analyzer.py --interactive")
        sys.exit(1)

    if sys.argv[1] == '--interactive':
        print("Dynamic Analyzer - Interactive Mode")
        print("Commands: baseline, start, stop, report, save, quit")

        analyzer = DynamicAnalyzer()

        while True:
            try:
                cmd = input("\n> ").strip().lower()

                if cmd == 'baseline':
                    analyzer.capture_baseline()
                elif cmd == 'start':
                    analyzer.capture_baseline()
                    analyzer.start_monitoring()
                elif cmd == 'stop':
                    analyzer.stop_monitoring()
                    results = analyzer.generate_results("interactive")
                    print(analyzer.generate_report(results))
                elif cmd == 'save':
                    results = analyzer.generate_results("interactive")
                    analyzer.save_results(results)
                elif cmd in ('quit', 'exit', 'q'):
                    analyzer.stop_monitoring()
                    break
                else:
                    print("Unknown command")

            except KeyboardInterrupt:
                analyzer.stop_monitoring()
                break
        return

    sample_path = sys.argv[1]
    output_json = '--json' in sys.argv
    timeout = 60

    if '--timeout' in sys.argv:
        idx = sys.argv.index('--timeout')
        if idx + 1 < len(sys.argv):
            timeout = int(sys.argv[idx + 1])

    analyzer = DynamicAnalyzer()
    results = analyzer.analyze(sample_path, timeout=timeout)

    if output_json:
        print(json.dumps(results, indent=2))
    else:
        print(analyzer.generate_report(results))

    analyzer.save_results(results)


if __name__ == "__main__":
    main()
