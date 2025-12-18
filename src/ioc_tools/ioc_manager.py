#!/usr/bin/env python3
"""
IOC Manager for Malware Analysis
Manages Indicators of Compromise - extraction, storage, and export.
Part of the Malware Static & Dynamic Analysis Sandbox Project.
"""

import os
import sys
import json
import csv
import hashlib
import re
from datetime import datetime
from typing import Dict, List, Optional


class IOCManager:
    """Manage Indicators of Compromise."""

    IOC_TYPES = [
        'file_hash',
        'ip_address',
        'domain',
        'url',
        'email',
        'registry_key',
        'mutex',
        'file_path',
        'filename',
        'command',
        'user_agent',
        'certificate',
        'yara_rule'
    ]

    def __init__(self, database_path=None):
        self.database_path = database_path or 'ioc_database.json'
        self.iocs = self._load_database()

    def _load_database(self):
        """Load IOC database from file."""
        if os.path.exists(self.database_path):
            try:
                with open(self.database_path, 'r') as f:
                    return json.load(f)
            except:
                pass
        return {'iocs': [], 'metadata': {'created': datetime.now().isoformat()}}

    def _save_database(self):
        """Save IOC database to file."""
        self.iocs['metadata']['last_modified'] = datetime.now().isoformat()
        with open(self.database_path, 'w') as f:
            json.dump(self.iocs, indent=2, fp=f)

    def add_ioc(self, ioc_type: str, value: str, source: str = None,
                description: str = None, severity: str = 'medium',
                tags: List[str] = None, metadata: Dict = None):
        """Add a new IOC to the database."""
        if ioc_type not in self.IOC_TYPES:
            raise ValueError(f"Invalid IOC type: {ioc_type}")

        # Check for duplicates
        for existing in self.iocs['iocs']:
            if existing['type'] == ioc_type and existing['value'] == value:
                # Update existing
                existing['last_seen'] = datetime.now().isoformat()
                existing['sightings'] = existing.get('sightings', 1) + 1
                self._save_database()
                return existing['id']

        ioc = {
            'id': hashlib.md5(f"{ioc_type}:{value}".encode()).hexdigest()[:16],
            'type': ioc_type,
            'value': value,
            'source': source or 'manual',
            'description': description,
            'severity': severity,
            'tags': tags or [],
            'metadata': metadata or {},
            'created': datetime.now().isoformat(),
            'last_seen': datetime.now().isoformat(),
            'sightings': 1
        }

        self.iocs['iocs'].append(ioc)
        self._save_database()
        return ioc['id']

    def add_hash(self, hash_value: str, hash_type: str = 'sha256', **kwargs):
        """Add a file hash IOC."""
        return self.add_ioc(
            'file_hash',
            hash_value,
            metadata={'hash_type': hash_type},
            **kwargs
        )

    def add_network_ioc(self, value: str, **kwargs):
        """Automatically detect and add network IOC (IP, domain, or URL)."""
        # URL pattern
        if re.match(r'https?://', value, re.IGNORECASE):
            return self.add_ioc('url', value, **kwargs)

        # IP address pattern
        if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', value):
            return self.add_ioc('ip_address', value, **kwargs)

        # Domain pattern
        if re.match(r'^[a-zA-Z0-9][-a-zA-Z0-9]*(\.[a-zA-Z0-9][-a-zA-Z0-9]*)+$', value):
            return self.add_ioc('domain', value, **kwargs)

        raise ValueError(f"Cannot determine network IOC type for: {value}")

    def search(self, query: str = None, ioc_type: str = None,
               severity: str = None, tags: List[str] = None) -> List[Dict]:
        """Search IOCs in the database."""
        results = []

        for ioc in self.iocs['iocs']:
            # Type filter
            if ioc_type and ioc['type'] != ioc_type:
                continue

            # Severity filter
            if severity and ioc['severity'] != severity:
                continue

            # Tag filter
            if tags:
                if not any(tag in ioc.get('tags', []) for tag in tags):
                    continue

            # Query filter
            if query:
                query_lower = query.lower()
                if not (query_lower in ioc['value'].lower() or
                        query_lower in str(ioc.get('description', '')).lower()):
                    continue

            results.append(ioc)

        return results

    def get_by_id(self, ioc_id: str) -> Optional[Dict]:
        """Get IOC by ID."""
        for ioc in self.iocs['iocs']:
            if ioc['id'] == ioc_id:
                return ioc
        return None

    def delete(self, ioc_id: str) -> bool:
        """Delete IOC by ID."""
        for i, ioc in enumerate(self.iocs['iocs']):
            if ioc['id'] == ioc_id:
                del self.iocs['iocs'][i]
                self._save_database()
                return True
        return False

    def import_from_file(self, filepath: str, ioc_type: str,
                         source: str = None) -> int:
        """Import IOCs from a text file (one per line)."""
        count = 0
        with open(filepath, 'r') as f:
            for line in f:
                value = line.strip()
                if value and not value.startswith('#'):
                    try:
                        self.add_ioc(ioc_type, value, source=source or filepath)
                        count += 1
                    except:
                        pass
        return count

    def import_from_analysis(self, analysis_results: Dict, source: str = None):
        """Import IOCs from analysis results (static or dynamic)."""
        count = 0

        # Handle different result formats
        iocs = analysis_results.get('iocs', analysis_results)

        # File hashes
        hashes = iocs.get('file_hashes', {})
        for hash_type, value in hashes.items():
            if value and not isinstance(value, dict):
                self.add_hash(value, hash_type, source=source)
                count += 1

        # Network IOCs
        network = iocs.get('network', {})
        for ip in network.get('ip_addresses', []):
            self.add_ioc('ip_address', ip, source=source)
            count += 1
        for url in network.get('urls', []):
            self.add_ioc('url', url, source=source)
            count += 1
        for domain in network.get('domains', []):
            self.add_ioc('domain', domain, source=source)
            count += 1

        # Filesystem IOCs
        filesystem = iocs.get('filesystem', {})
        for filepath in filesystem.get('file_paths', []):
            self.add_ioc('file_path', filepath, source=source)
            count += 1

        # Registry IOCs
        for key in iocs.get('registry', []):
            self.add_ioc('registry_key', key, source=source)
            count += 1

        return count

    def export_csv(self, filepath: str, ioc_type: str = None):
        """Export IOCs to CSV format."""
        iocs = self.search(ioc_type=ioc_type) if ioc_type else self.iocs['iocs']

        with open(filepath, 'w', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(['ID', 'Type', 'Value', 'Severity', 'Source',
                           'Description', 'Tags', 'Created', 'Sightings'])

            for ioc in iocs:
                writer.writerow([
                    ioc['id'],
                    ioc['type'],
                    ioc['value'],
                    ioc['severity'],
                    ioc.get('source', ''),
                    ioc.get('description', ''),
                    ','.join(ioc.get('tags', [])),
                    ioc['created'],
                    ioc.get('sightings', 1)
                ])

        return len(iocs)

    def export_stix(self, filepath: str):
        """Export IOCs in STIX 2.1 format (simplified)."""
        stix_bundle = {
            'type': 'bundle',
            'id': f"bundle--{hashlib.md5(str(datetime.now()).encode()).hexdigest()}",
            'objects': []
        }

        type_mapping = {
            'ip_address': 'ipv4-addr',
            'domain': 'domain-name',
            'url': 'url',
            'file_hash': 'file',
            'email': 'email-addr'
        }

        for ioc in self.iocs['iocs']:
            stix_type = type_mapping.get(ioc['type'])
            if not stix_type:
                continue

            indicator = {
                'type': 'indicator',
                'id': f"indicator--{ioc['id']}",
                'created': ioc['created'],
                'modified': ioc['last_seen'],
                'name': f"{ioc['type']}: {ioc['value'][:50]}",
                'description': ioc.get('description', ''),
                'pattern_type': 'stix',
                'valid_from': ioc['created']
            }

            # Create pattern based on type
            if ioc['type'] == 'ip_address':
                indicator['pattern'] = f"[ipv4-addr:value = '{ioc['value']}']"
            elif ioc['type'] == 'domain':
                indicator['pattern'] = f"[domain-name:value = '{ioc['value']}']"
            elif ioc['type'] == 'url':
                indicator['pattern'] = f"[url:value = '{ioc['value']}']"
            elif ioc['type'] == 'file_hash':
                hash_type = ioc.get('metadata', {}).get('hash_type', 'sha256')
                indicator['pattern'] = f"[file:hashes.'{hash_type}' = '{ioc['value']}']"
            else:
                continue

            stix_bundle['objects'].append(indicator)

        with open(filepath, 'w') as f:
            json.dump(stix_bundle, indent=2, fp=f)

        return len(stix_bundle['objects'])

    def export_misp(self, filepath: str):
        """Export IOCs in MISP format."""
        misp_event = {
            'Event': {
                'info': 'Malware Analysis IOCs',
                'date': datetime.now().strftime('%Y-%m-%d'),
                'threat_level_id': '2',
                'analysis': '2',
                'distribution': '0',
                'Attribute': []
            }
        }

        type_mapping = {
            'ip_address': 'ip-dst',
            'domain': 'domain',
            'url': 'url',
            'file_hash': 'sha256',
            'email': 'email-dst',
            'filename': 'filename',
            'registry_key': 'regkey',
            'mutex': 'mutex'
        }

        for ioc in self.iocs['iocs']:
            misp_type = type_mapping.get(ioc['type'])
            if not misp_type:
                continue

            # Adjust type for hash
            if ioc['type'] == 'file_hash':
                hash_type = ioc.get('metadata', {}).get('hash_type', 'sha256')
                misp_type = hash_type

            attribute = {
                'type': misp_type,
                'value': ioc['value'],
                'comment': ioc.get('description', ''),
                'to_ids': True
            }

            misp_event['Event']['Attribute'].append(attribute)

        with open(filepath, 'w') as f:
            json.dump(misp_event, indent=2, fp=f)

        return len(misp_event['Event']['Attribute'])

    def get_statistics(self) -> Dict:
        """Get IOC database statistics."""
        stats = {
            'total_iocs': len(self.iocs['iocs']),
            'by_type': {},
            'by_severity': {},
            'sources': set()
        }

        for ioc in self.iocs['iocs']:
            # By type
            ioc_type = ioc['type']
            stats['by_type'][ioc_type] = stats['by_type'].get(ioc_type, 0) + 1

            # By severity
            severity = ioc['severity']
            stats['by_severity'][severity] = stats['by_severity'].get(severity, 0) + 1

            # Sources
            if ioc.get('source'):
                stats['sources'].add(ioc['source'])

        stats['sources'] = list(stats['sources'])
        return stats

    def generate_report(self) -> str:
        """Generate IOC summary report."""
        stats = self.get_statistics()

        report = []
        report.append("=" * 60)
        report.append("IOC DATABASE REPORT")
        report.append("=" * 60)
        report.append(f"Total IOCs: {stats['total_iocs']}")
        report.append(f"Database: {self.database_path}")

        report.append("\n" + "-" * 60)
        report.append("IOCs BY TYPE:")
        for ioc_type, count in sorted(stats['by_type'].items()):
            report.append(f"  {ioc_type:20s}: {count}")

        report.append("\n" + "-" * 60)
        report.append("IOCs BY SEVERITY:")
        for severity, count in sorted(stats['by_severity'].items()):
            report.append(f"  {severity:10s}: {count}")

        report.append("\n" + "-" * 60)
        report.append("SOURCES:")
        for source in stats['sources'][:10]:
            report.append(f"  - {source}")

        # Recent IOCs
        recent = sorted(self.iocs['iocs'],
                       key=lambda x: x['created'], reverse=True)[:10]
        if recent:
            report.append("\n" + "-" * 60)
            report.append("RECENT IOCs:")
            for ioc in recent:
                report.append(f"  [{ioc['type']:15s}] {ioc['value'][:40]}")

        report.append("=" * 60)
        return "\n".join(report)


def main():
    import argparse

    parser = argparse.ArgumentParser(description='IOC Manager')
    parser.add_argument('--database', '-d', default='ioc_database.json',
                       help='IOC database file')

    subparsers = parser.add_subparsers(dest='command')

    # Add command
    add_parser = subparsers.add_parser('add', help='Add an IOC')
    add_parser.add_argument('type', choices=IOCManager.IOC_TYPES)
    add_parser.add_argument('value')
    add_parser.add_argument('--source', '-s')
    add_parser.add_argument('--description', '-D')
    add_parser.add_argument('--severity', default='medium',
                           choices=['low', 'medium', 'high', 'critical'])
    add_parser.add_argument('--tags', '-t', nargs='+')

    # Search command
    search_parser = subparsers.add_parser('search', help='Search IOCs')
    search_parser.add_argument('query', nargs='?')
    search_parser.add_argument('--type', '-T')
    search_parser.add_argument('--severity', '-S')

    # Export command
    export_parser = subparsers.add_parser('export', help='Export IOCs')
    export_parser.add_argument('format', choices=['csv', 'stix', 'misp', 'json'])
    export_parser.add_argument('output')
    export_parser.add_argument('--type', '-T')

    # Import command
    import_parser = subparsers.add_parser('import', help='Import IOCs')
    import_parser.add_argument('file')
    import_parser.add_argument('type', choices=IOCManager.IOC_TYPES)
    import_parser.add_argument('--source', '-s')

    # Stats command
    subparsers.add_parser('stats', help='Show statistics')

    # Report command
    subparsers.add_parser('report', help='Generate report')

    args = parser.parse_args()

    manager = IOCManager(args.database)

    if args.command == 'add':
        ioc_id = manager.add_ioc(
            args.type, args.value,
            source=args.source,
            description=args.description,
            severity=args.severity,
            tags=args.tags
        )
        print(f"Added IOC: {ioc_id}")

    elif args.command == 'search':
        results = manager.search(
            query=args.query,
            ioc_type=args.type,
            severity=args.severity
        )
        for ioc in results:
            print(f"[{ioc['type']:15s}] {ioc['value']}")

    elif args.command == 'export':
        if args.format == 'csv':
            count = manager.export_csv(args.output, args.type)
        elif args.format == 'stix':
            count = manager.export_stix(args.output)
        elif args.format == 'misp':
            count = manager.export_misp(args.output)
        else:
            with open(args.output, 'w') as f:
                json.dump(manager.iocs, indent=2, fp=f)
            count = len(manager.iocs['iocs'])
        print(f"Exported {count} IOCs to {args.output}")

    elif args.command == 'import':
        count = manager.import_from_file(args.file, args.type, args.source)
        print(f"Imported {count} IOCs")

    elif args.command == 'stats':
        stats = manager.get_statistics()
        print(json.dumps(stats, indent=2))

    elif args.command == 'report':
        print(manager.generate_report())

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
