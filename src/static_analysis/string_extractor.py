#!/usr/bin/env python3
"""
String Extractor for Malware Analysis
Extracts printable strings from binary files to identify suspicious content.
Part of the Malware Static & Dynamic Analysis Sandbox Project.
"""

import os
import sys
import re
import json
from datetime import datetime


class StringExtractor:
    """Extract and analyze strings from binary files."""

    # Patterns for suspicious strings
    SUSPICIOUS_PATTERNS = {
        'urls': re.compile(r'https?://[^\s<>"{}|\\^`\[\]]+', re.IGNORECASE),
        'ip_addresses': re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b'),
        'email_addresses': re.compile(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'),
        'registry_keys': re.compile(r'HKEY_[A-Z_]+\\[^\s]+', re.IGNORECASE),
        'file_paths': re.compile(r'[A-Za-z]:\\(?:[^\\/:*?"<>|\r\n]+\\)*[^\\/:*?"<>|\r\n]*'),
        'commands': re.compile(r'\b(cmd\.exe|powershell|wget|curl|chmod|sh|bash|python|perl|ruby)\b', re.IGNORECASE),
        'crypto_keywords': re.compile(r'\b(encrypt|decrypt|AES|RSA|key|password|hash|md5|sha)\b', re.IGNORECASE),
        'network_keywords': re.compile(r'\b(socket|connect|send|recv|http|ftp|ssh|telnet|port)\b', re.IGNORECASE),
        'persistence_keywords': re.compile(r'\b(startup|autorun|schedule|service|daemon|cron)\b', re.IGNORECASE),
    }

    def __init__(self, min_length=4):
        self.min_length = min_length

    def extract_ascii_strings(self, data):
        """Extract ASCII printable strings."""
        pattern = rb'[\x20-\x7e]{' + str(self.min_length).encode() + rb',}'
        return [s.decode('ascii', errors='ignore') for s in re.findall(pattern, data)]

    def extract_unicode_strings(self, data):
        """Extract Unicode (UTF-16LE) strings."""
        pattern = rb'(?:[\x20-\x7e]\x00){' + str(self.min_length).encode() + rb',}'
        matches = re.findall(pattern, data)
        return [s.decode('utf-16-le', errors='ignore') for s in matches]

    def analyze_strings(self, strings):
        """Analyze strings for suspicious patterns."""
        findings = {category: [] for category in self.SUSPICIOUS_PATTERNS}

        for string in strings:
            for category, pattern in self.SUSPICIOUS_PATTERNS.items():
                matches = pattern.findall(string)
                if matches:
                    for match in matches:
                        if match not in findings[category]:
                            findings[category].append(match)

        return findings

    def extract_from_file(self, filepath):
        """Extract all strings from a file."""
        if not os.path.exists(filepath):
            raise FileNotFoundError(f"File not found: {filepath}")

        with open(filepath, 'rb') as f:
            data = f.read()

        ascii_strings = self.extract_ascii_strings(data)
        unicode_strings = self.extract_unicode_strings(data)
        all_strings = list(set(ascii_strings + unicode_strings))

        return {
            'filename': os.path.basename(filepath),
            'filepath': os.path.abspath(filepath),
            'filesize': len(data),
            'analysis_time': datetime.now().isoformat(),
            'statistics': {
                'total_strings': len(all_strings),
                'ascii_strings': len(ascii_strings),
                'unicode_strings': len(unicode_strings),
            },
            'suspicious_findings': self.analyze_strings(all_strings),
            'all_strings': sorted(all_strings)
        }


def format_report(data):
    """Format extraction results as a readable report."""
    report = []
    report.append("=" * 70)
    report.append("STRING EXTRACTION ANALYSIS REPORT")
    report.append("=" * 70)
    report.append(f"Filename:      {data['filename']}")
    report.append(f"Full Path:     {data['filepath']}")
    report.append(f"File Size:     {data['filesize']} bytes")
    report.append(f"Analysis Time: {data['analysis_time']}")
    report.append("-" * 70)
    report.append("STATISTICS:")
    report.append(f"  Total Unique Strings: {data['statistics']['total_strings']}")
    report.append(f"  ASCII Strings:        {data['statistics']['ascii_strings']}")
    report.append(f"  Unicode Strings:      {data['statistics']['unicode_strings']}")
    report.append("-" * 70)
    report.append("SUSPICIOUS FINDINGS:")

    for category, findings in data['suspicious_findings'].items():
        if findings:
            report.append(f"\n  [{category.upper()}]")
            for finding in findings[:20]:  # Limit output
                report.append(f"    - {finding}")
            if len(findings) > 20:
                report.append(f"    ... and {len(findings) - 20} more")

    report.append("\n" + "-" * 70)
    report.append("EXTRACTED STRINGS (first 50):")
    for string in data['all_strings'][:50]:
        report.append(f"  {string}")
    if len(data['all_strings']) > 50:
        report.append(f"  ... and {len(data['all_strings']) - 50} more strings")

    report.append("=" * 70)
    return "\n".join(report)


def main():
    if len(sys.argv) < 2:
        print("Usage: python string_extractor.py <file_path> [--json] [--min-length N]")
        sys.exit(1)

    filepath = sys.argv[1]
    output_json = '--json' in sys.argv
    min_length = 4

    if '--min-length' in sys.argv:
        idx = sys.argv.index('--min-length')
        if idx + 1 < len(sys.argv):
            min_length = int(sys.argv[idx + 1])

    try:
        extractor = StringExtractor(min_length=min_length)
        data = extractor.extract_from_file(filepath)

        if output_json:
            print(json.dumps(data, indent=2))
        else:
            print(format_report(data))

    except FileNotFoundError as e:
        print(f"Error: {e}")
        sys.exit(1)
    except Exception as e:
        print(f"Error extracting strings: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
