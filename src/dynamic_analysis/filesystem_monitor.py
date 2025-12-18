#!/usr/bin/env python3
"""
Filesystem Monitor for Malware Dynamic Analysis
Monitors file creation, modification, and deletion.
Part of the Malware Static & Dynamic Analysis Sandbox Project.
"""

import os
import sys
import time
import json
import hashlib
from datetime import datetime
from threading import Thread, Event
from pathlib import Path


class FilesystemMonitor:
    """Monitor filesystem changes during dynamic analysis."""

    # Directories to monitor by default
    DEFAULT_WATCH_DIRS = [
        '/tmp',
        '/var/tmp',
        os.path.expanduser('~'),
    ]

    # File extensions of interest
    SUSPICIOUS_EXTENSIONS = {
        '.exe', '.dll', '.bat', '.cmd', '.ps1', '.vbs', '.js',
        '.py', '.sh', '.elf', '.so', '.dylib'
    }

    def __init__(self, watch_dirs=None, log_dir=None):
        self.watch_dirs = watch_dirs or self.DEFAULT_WATCH_DIRS
        self.log_dir = log_dir or os.getcwd()
        self.monitoring = False
        self.stop_event = Event()
        self.baseline_files = {}
        self.file_events = []
        self.monitor_thread = None

    def get_file_info(self, filepath):
        """Get file metadata."""
        try:
            stat = os.stat(filepath)
            return {
                'path': filepath,
                'size': stat.st_size,
                'mtime': stat.st_mtime,
                'mode': oct(stat.st_mode),
                'uid': stat.st_uid,
                'gid': stat.st_gid
            }
        except (PermissionError, FileNotFoundError, OSError):
            return None

    def calculate_hash(self, filepath, algorithm='sha256'):
        """Calculate file hash."""
        try:
            h = hashlib.new(algorithm)
            with open(filepath, 'rb') as f:
                for chunk in iter(lambda: f.read(8192), b''):
                    h.update(chunk)
            return h.hexdigest()
        except:
            return None

    def scan_directory(self, directory):
        """Scan directory for files."""
        files = {}
        try:
            for root, dirs, filenames in os.walk(directory):
                # Skip hidden and system directories
                dirs[:] = [d for d in dirs if not d.startswith('.')]

                for filename in filenames:
                    filepath = os.path.join(root, filename)
                    info = self.get_file_info(filepath)
                    if info:
                        files[filepath] = info
        except PermissionError:
            pass
        return files

    def capture_baseline(self):
        """Capture baseline of filesystem state."""
        self.baseline_files = {}

        for directory in self.watch_dirs:
            if os.path.exists(directory):
                files = self.scan_directory(directory)
                self.baseline_files.update(files)

        return {
            'timestamp': datetime.now().isoformat(),
            'directories_monitored': self.watch_dirs,
            'file_count': len(self.baseline_files)
        }

    def _check_suspicious(self, filepath):
        """Check if file has suspicious characteristics."""
        suspicious = []

        ext = os.path.splitext(filepath)[1].lower()
        if ext in self.SUSPICIOUS_EXTENSIONS:
            suspicious.append(f"Suspicious extension: {ext}")

        # Check for hidden files
        if os.path.basename(filepath).startswith('.'):
            suspicious.append("Hidden file")

        # Check if in temp directory
        if '/tmp' in filepath or '/temp' in filepath.lower():
            suspicious.append("File in temporary directory")

        return suspicious

    def _monitor_loop(self, interval):
        """Main monitoring loop."""
        known_files = dict(self.baseline_files)

        while not self.stop_event.is_set():
            current_files = {}

            for directory in self.watch_dirs:
                if os.path.exists(directory):
                    current_files.update(self.scan_directory(directory))

            # Detect new files
            for filepath, info in current_files.items():
                if filepath not in known_files:
                    suspicious = self._check_suspicious(filepath)
                    event = {
                        'timestamp': datetime.now().isoformat(),
                        'event_type': 'FILE_CREATED',
                        'path': filepath,
                        'size': info['size'],
                        'suspicious_indicators': suspicious,
                        'hash': self.calculate_hash(filepath) if info['size'] < 10*1024*1024 else None
                    }
                    self.file_events.append(event)
                    severity = "[!]" if suspicious else "[+]"
                    print(f"{severity} FILE CREATED: {filepath}")

                elif info['mtime'] != known_files[filepath]['mtime']:
                    event = {
                        'timestamp': datetime.now().isoformat(),
                        'event_type': 'FILE_MODIFIED',
                        'path': filepath,
                        'old_size': known_files[filepath]['size'],
                        'new_size': info['size'],
                        'hash': self.calculate_hash(filepath) if info['size'] < 10*1024*1024 else None
                    }
                    self.file_events.append(event)
                    print(f"[~] FILE MODIFIED: {filepath}")

            # Detect deleted files
            for filepath in known_files:
                if filepath not in current_files and filepath not in self.baseline_files:
                    event = {
                        'timestamp': datetime.now().isoformat(),
                        'event_type': 'FILE_DELETED',
                        'path': filepath
                    }
                    self.file_events.append(event)
                    print(f"[-] FILE DELETED: {filepath}")

            known_files = current_files
            self.stop_event.wait(interval)

    def start_monitoring(self, interval=2.0):
        """Start filesystem monitoring."""
        if self.monitoring:
            print("Already monitoring")
            return

        self.stop_event.clear()
        self.file_events = []
        self.monitoring = True
        self.monitor_thread = Thread(target=self._monitor_loop, args=(interval,))
        self.monitor_thread.daemon = True
        self.monitor_thread.start()
        print(f"Filesystem monitoring started")
        print(f"Watching: {', '.join(self.watch_dirs)}")

    def stop_monitoring(self):
        """Stop filesystem monitoring."""
        if not self.monitoring:
            return

        self.stop_event.set()
        if self.monitor_thread:
            self.monitor_thread.join(timeout=5)
        self.monitoring = False
        print("Filesystem monitoring stopped")

    def get_events(self):
        """Get all captured file events."""
        return self.file_events

    def save_log(self, filename=None):
        """Save file events to log file."""
        if not filename:
            filename = f"filesystem_log_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"

        filepath = os.path.join(self.log_dir, filename)

        log_data = {
            'log_type': 'filesystem_monitor',
            'watch_directories': self.watch_dirs,
            'start_time': self.file_events[0]['timestamp'] if self.file_events else None,
            'end_time': datetime.now().isoformat(),
            'total_events': len(self.file_events),
            'events': self.file_events
        }

        with open(filepath, 'w') as f:
            json.dump(log_data, indent=2, fp=f)

        print(f"Log saved to: {filepath}")
        return filepath

    def generate_report(self):
        """Generate summary report of filesystem activity."""
        report = []
        report.append("=" * 70)
        report.append("FILESYSTEM MONITORING REPORT")
        report.append("=" * 70)
        report.append(f"Monitored Directories: {', '.join(self.watch_dirs)}")
        report.append(f"Total Events: {len(self.file_events)}")

        created = [e for e in self.file_events if e['event_type'] == 'FILE_CREATED']
        modified = [e for e in self.file_events if e['event_type'] == 'FILE_MODIFIED']
        deleted = [e for e in self.file_events if e['event_type'] == 'FILE_DELETED']

        report.append(f"Files Created: {len(created)}")
        report.append(f"Files Modified: {len(modified)}")
        report.append(f"Files Deleted: {len(deleted)}")

        # Suspicious files
        suspicious_events = [e for e in self.file_events if e.get('suspicious_indicators')]
        if suspicious_events:
            report.append("\n" + "-" * 70)
            report.append("SUSPICIOUS FILES:")
            for event in suspicious_events:
                report.append(f"\n  Path: {event['path']}")
                for indicator in event['suspicious_indicators']:
                    report.append(f"    [!] {indicator}")
                if event.get('hash'):
                    report.append(f"    SHA256: {event['hash']}")

        # Created files
        if created:
            report.append("\n" + "-" * 70)
            report.append("CREATED FILES:")
            for event in created[:20]:
                report.append(f"  {event['path']} ({event['size']} bytes)")

        report.append("=" * 70)
        return "\n".join(report)


def main():
    import argparse

    parser = argparse.ArgumentParser(description='Filesystem Monitor')
    parser.add_argument('--dirs', nargs='+', help='Directories to monitor')
    parser.add_argument('--baseline', action='store_true', help='Capture baseline only')
    args = parser.parse_args()

    watch_dirs = args.dirs if args.dirs else None
    monitor = FilesystemMonitor(watch_dirs=watch_dirs)

    if args.baseline:
        baseline = monitor.capture_baseline()
        print(json.dumps(baseline, indent=2))
        return

    print("Filesystem Monitor - Interactive Mode")
    print("Commands: start, stop, events, report, save, quit")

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
