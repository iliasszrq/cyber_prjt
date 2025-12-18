#!/usr/bin/env python3
"""
Process Monitor for Malware Dynamic Analysis
Monitors process creation, termination, and behavior.
Part of the Malware Static & Dynamic Analysis Sandbox Project.
"""

import os
import sys
import time
import json
import subprocess
from datetime import datetime
from threading import Thread, Event


class ProcessMonitor:
    """Monitor system processes during dynamic analysis."""

    def __init__(self, log_dir=None):
        self.log_dir = log_dir or os.getcwd()
        self.monitoring = False
        self.stop_event = Event()
        self.baseline_processes = set()
        self.process_events = []
        self.monitor_thread = None

    def get_current_processes(self):
        """Get list of current running processes."""
        processes = []
        try:
            # Linux: use /proc filesystem
            for pid in os.listdir('/proc'):
                if pid.isdigit():
                    try:
                        with open(f'/proc/{pid}/comm', 'r') as f:
                            name = f.read().strip()
                        with open(f'/proc/{pid}/cmdline', 'r') as f:
                            cmdline = f.read().replace('\x00', ' ').strip()
                        with open(f'/proc/{pid}/status', 'r') as f:
                            status = f.read()

                        ppid = None
                        uid = None
                        for line in status.split('\n'):
                            if line.startswith('PPid:'):
                                ppid = line.split()[1]
                            if line.startswith('Uid:'):
                                uid = line.split()[1]

                        processes.append({
                            'pid': int(pid),
                            'name': name,
                            'cmdline': cmdline,
                            'ppid': int(ppid) if ppid else None,
                            'uid': uid
                        })
                    except (PermissionError, FileNotFoundError, ProcessLookupError):
                        continue
        except Exception as e:
            print(f"Error getting processes: {e}")

        return processes

    def capture_baseline(self):
        """Capture baseline of running processes before analysis."""
        self.baseline_processes = set()
        processes = self.get_current_processes()
        for proc in processes:
            self.baseline_processes.add((proc['pid'], proc['name']))

        return {
            'timestamp': datetime.now().isoformat(),
            'process_count': len(processes),
            'processes': processes
        }

    def _monitor_loop(self, interval):
        """Main monitoring loop."""
        known_processes = self.baseline_processes.copy()

        while not self.stop_event.is_set():
            current_processes = self.get_current_processes()
            current_set = set((p['pid'], p['name']) for p in current_processes)

            # Detect new processes
            new_procs = current_set - known_processes
            for pid, name in new_procs:
                event = {
                    'timestamp': datetime.now().isoformat(),
                    'event_type': 'PROCESS_CREATED',
                    'pid': pid,
                    'name': name,
                    'details': next((p for p in current_processes if p['pid'] == pid), {})
                }
                self.process_events.append(event)
                print(f"[PROCESS] NEW: {name} (PID: {pid})")

            # Detect terminated processes
            terminated = known_processes - current_set
            for pid, name in terminated:
                if (pid, name) not in self.baseline_processes:  # Only track non-baseline
                    event = {
                        'timestamp': datetime.now().isoformat(),
                        'event_type': 'PROCESS_TERMINATED',
                        'pid': pid,
                        'name': name
                    }
                    self.process_events.append(event)
                    print(f"[PROCESS] TERMINATED: {name} (PID: {pid})")

            known_processes = current_set
            self.stop_event.wait(interval)

    def start_monitoring(self, interval=1.0):
        """Start process monitoring."""
        if self.monitoring:
            print("Already monitoring")
            return

        self.stop_event.clear()
        self.process_events = []
        self.monitoring = True
        self.monitor_thread = Thread(target=self._monitor_loop, args=(interval,))
        self.monitor_thread.daemon = True
        self.monitor_thread.start()
        print(f"Process monitoring started (interval: {interval}s)")

    def stop_monitoring(self):
        """Stop process monitoring."""
        if not self.monitoring:
            return

        self.stop_event.set()
        if self.monitor_thread:
            self.monitor_thread.join(timeout=5)
        self.monitoring = False
        print("Process monitoring stopped")

    def get_events(self):
        """Get all captured process events."""
        return self.process_events

    def save_log(self, filename=None):
        """Save process events to log file."""
        if not filename:
            filename = f"process_log_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"

        filepath = os.path.join(self.log_dir, filename)

        log_data = {
            'log_type': 'process_monitor',
            'start_time': self.process_events[0]['timestamp'] if self.process_events else None,
            'end_time': datetime.now().isoformat(),
            'total_events': len(self.process_events),
            'events': self.process_events
        }

        with open(filepath, 'w') as f:
            json.dump(log_data, indent=2, fp=f)

        print(f"Log saved to: {filepath}")
        return filepath

    def generate_report(self):
        """Generate summary report of process activity."""
        report = []
        report.append("=" * 60)
        report.append("PROCESS MONITORING REPORT")
        report.append("=" * 60)
        report.append(f"Total Events: {len(self.process_events)}")

        created = [e for e in self.process_events if e['event_type'] == 'PROCESS_CREATED']
        terminated = [e for e in self.process_events if e['event_type'] == 'PROCESS_TERMINATED']

        report.append(f"Processes Created: {len(created)}")
        report.append(f"Processes Terminated: {len(terminated)}")

        if created:
            report.append("\n" + "-" * 60)
            report.append("NEW PROCESSES:")
            for event in created:
                details = event.get('details', {})
                report.append(f"  [{event['timestamp']}]")
                report.append(f"    PID: {event['pid']}")
                report.append(f"    Name: {event['name']}")
                report.append(f"    Command: {details.get('cmdline', 'N/A')}")

        report.append("=" * 60)
        return "\n".join(report)


def main():
    if len(sys.argv) > 1 and sys.argv[1] == '--baseline':
        monitor = ProcessMonitor()
        baseline = monitor.capture_baseline()
        print(json.dumps(baseline, indent=2))
        return

    print("Process Monitor - Interactive Mode")
    print("Commands: start, stop, events, report, save, quit")

    monitor = ProcessMonitor()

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
