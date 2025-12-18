#!/usr/bin/env python3
"""
YARA Scanner for Malware Analysis
Scans files using YARA rules to detect malware patterns.
Part of the Malware Static & Dynamic Analysis Sandbox Project.
"""

import os
import sys
import json
import re
from datetime import datetime
from typing import List, Dict


class YaraScanner:
    """
    Simple YARA-like scanner for educational purposes.
    For production use, install the yara-python library.
    """

    def __init__(self, rules_dir=None):
        self.rules_dir = rules_dir
        self.rules = []
        self.compiled_rules = []

        if rules_dir:
            self.load_rules_from_directory(rules_dir)

    def load_rules_from_directory(self, directory: str):
        """Load all YARA rules from a directory."""
        if not os.path.exists(directory):
            print(f"Rules directory not found: {directory}")
            return

        for filename in os.listdir(directory):
            if filename.endswith('.yar') or filename.endswith('.yara'):
                filepath = os.path.join(directory, filename)
                self.load_rules_from_file(filepath)

    def load_rules_from_file(self, filepath: str):
        """Load YARA rules from a file."""
        try:
            with open(filepath, 'r') as f:
                content = f.read()

            # Parse rules (simplified parser)
            rules = self._parse_rules(content, filepath)
            self.rules.extend(rules)
            print(f"Loaded {len(rules)} rules from {filepath}")

        except Exception as e:
            print(f"Error loading rules from {filepath}: {e}")

    def _parse_rules(self, content: str, source: str) -> List[Dict]:
        """Parse YARA rules (simplified parser)."""
        rules = []

        # Remove comments
        content = re.sub(r'/\*.*?\*/', '', content, flags=re.DOTALL)
        content = re.sub(r'//.*$', '', content, flags=re.MULTILINE)

        # Find rule blocks
        rule_pattern = r'rule\s+(\w+)\s*(?::\s*(\w+(?:\s+\w+)*))?\s*\{([^}]+(?:\{[^}]*\}[^}]*)*)\}'

        for match in re.finditer(rule_pattern, content, re.DOTALL):
            rule_name = match.group(1)
            tags = match.group(2).split() if match.group(2) else []
            rule_body = match.group(3)

            # Parse meta
            meta = {}
            meta_match = re.search(r'meta\s*:\s*(.*?)(?:strings|condition)', rule_body, re.DOTALL)
            if meta_match:
                for line in meta_match.group(1).split('\n'):
                    line = line.strip()
                    if '=' in line:
                        key, value = line.split('=', 1)
                        key = key.strip()
                        value = value.strip().strip('"').rstrip('"')
                        meta[key] = value

            # Parse strings
            strings = []
            strings_match = re.search(r'strings\s*:\s*(.*?)condition', rule_body, re.DOTALL)
            if strings_match:
                for line in strings_match.group(1).split('\n'):
                    line = line.strip()
                    if line.startswith('$'):
                        # Parse string definition
                        str_match = re.match(r'\$(\w+)\s*=\s*(.+)', line)
                        if str_match:
                            var_name = str_match.group(1)
                            var_value = str_match.group(2).strip()

                            # Handle different string types
                            nocase = 'nocase' in var_value.lower()
                            wide = 'wide' in var_value.lower()

                            # Extract the actual string/pattern
                            if var_value.startswith('"'):
                                # Text string
                                text_match = re.match(r'"([^"]*)"', var_value)
                                if text_match:
                                    strings.append({
                                        'name': var_name,
                                        'type': 'text',
                                        'value': text_match.group(1),
                                        'nocase': nocase,
                                        'wide': wide
                                    })
                            elif var_value.startswith('{'):
                                # Hex string
                                hex_match = re.match(r'\{\s*([^}]+)\s*\}', var_value)
                                if hex_match:
                                    strings.append({
                                        'name': var_name,
                                        'type': 'hex',
                                        'value': hex_match.group(1).strip(),
                                        'nocase': False,
                                        'wide': False
                                    })
                            elif var_value.startswith('/'):
                                # Regex
                                regex_match = re.match(r'/([^/]+)/', var_value)
                                if regex_match:
                                    strings.append({
                                        'name': var_name,
                                        'type': 'regex',
                                        'value': regex_match.group(1),
                                        'nocase': nocase,
                                        'wide': False
                                    })

            # Parse condition (simplified)
            condition = ""
            cond_match = re.search(r'condition\s*:\s*(.+)', rule_body, re.DOTALL)
            if cond_match:
                condition = cond_match.group(1).strip()

            rules.append({
                'name': rule_name,
                'tags': tags,
                'meta': meta,
                'strings': strings,
                'condition': condition,
                'source': source
            })

        return rules

    def scan_file(self, filepath: str) -> List[Dict]:
        """Scan a file with loaded YARA rules."""
        if not os.path.exists(filepath):
            raise FileNotFoundError(f"File not found: {filepath}")

        with open(filepath, 'rb') as f:
            data = f.read()

        matches = []

        for rule in self.rules:
            rule_matches = self._check_rule(rule, data, filepath)
            if rule_matches:
                matches.append({
                    'rule': rule['name'],
                    'tags': rule['tags'],
                    'meta': rule['meta'],
                    'strings': rule_matches,
                    'source': rule['source']
                })

        return matches

    def _check_rule(self, rule: Dict, data: bytes, filepath: str) -> List[Dict]:
        """Check if a rule matches the data."""
        string_matches = []
        matched_strings = {}

        # Check each string
        for string_def in rule['strings']:
            matches = self._find_string(string_def, data)
            if matches:
                matched_strings[string_def['name']] = matches
                string_matches.extend([{
                    'name': f"${string_def['name']}",
                    'offset': m['offset'],
                    'data': m['data'][:50] if len(m['data']) > 50 else m['data']
                } for m in matches])

        # Evaluate condition (simplified)
        condition = rule['condition']

        # Handle simple conditions
        if self._evaluate_condition(condition, matched_strings, data, filepath):
            return string_matches

        return []

    def _find_string(self, string_def: Dict, data: bytes) -> List[Dict]:
        """Find string matches in data."""
        matches = []

        if string_def['type'] == 'text':
            search_value = string_def['value'].encode('latin-1')
            if string_def['nocase']:
                # Case insensitive search
                data_lower = data.lower()
                search_value = search_value.lower()
            else:
                data_lower = data

            offset = 0
            while True:
                pos = data_lower.find(search_value, offset)
                if pos == -1:
                    break
                matches.append({
                    'offset': pos,
                    'data': data[pos:pos+len(search_value)].decode('latin-1', errors='ignore')
                })
                offset = pos + 1

            # Also check wide strings (UTF-16LE)
            if string_def['wide']:
                wide_value = search_value.decode('latin-1').encode('utf-16-le')
                offset = 0
                while True:
                    pos = data.find(wide_value, offset)
                    if pos == -1:
                        break
                    matches.append({
                        'offset': pos,
                        'data': data[pos:pos+len(wide_value)].decode('utf-16-le', errors='ignore')
                    })
                    offset = pos + 1

        elif string_def['type'] == 'hex':
            # Parse hex string
            hex_str = string_def['value'].replace(' ', '')
            try:
                search_bytes = bytes.fromhex(hex_str)
                offset = 0
                while True:
                    pos = data.find(search_bytes, offset)
                    if pos == -1:
                        break
                    matches.append({
                        'offset': pos,
                        'data': search_bytes.hex()
                    })
                    offset = pos + 1
            except:
                pass

        elif string_def['type'] == 'regex':
            try:
                flags = re.IGNORECASE if string_def['nocase'] else 0
                pattern = re.compile(string_def['value'].encode('latin-1'), flags)
                for match in pattern.finditer(data):
                    matches.append({
                        'offset': match.start(),
                        'data': match.group().decode('latin-1', errors='ignore')
                    })
            except:
                pass

        return matches

    def _evaluate_condition(self, condition: str, matched_strings: Dict,
                           data: bytes, filepath: str) -> bool:
        """Evaluate rule condition (simplified)."""
        condition = condition.strip()

        # Handle "any of them"
        if 'any of them' in condition:
            return len(matched_strings) > 0

        # Handle "all of them"
        if 'all of them' in condition:
            return len(matched_strings) == len([s for s in condition.split('$') if s])

        # Handle "N of them"
        n_of_match = re.search(r'(\d+)\s+of\s+them', condition)
        if n_of_match:
            n = int(n_of_match.group(1))
            return len(matched_strings) >= n

        # Handle specific string references
        if '$' in condition:
            # Check if any referenced strings matched
            for name in matched_strings.keys():
                if f'${name}' in condition or f'any of ($' in condition:
                    return True

        # Handle filesize conditions
        if 'filesize' in condition:
            filesize = len(data)
            # Try to evaluate simple filesize conditions
            size_match = re.search(r'filesize\s*([<>=!]+)\s*(\d+)([KMG]?B?)', condition)
            if size_match:
                op = size_match.group(1)
                size = int(size_match.group(2))
                unit = size_match.group(3).upper()
                if 'K' in unit:
                    size *= 1024
                elif 'M' in unit:
                    size *= 1024 * 1024
                elif 'G' in unit:
                    size *= 1024 * 1024 * 1024

                if op == '<':
                    return filesize < size
                elif op == '>':
                    return filesize > size
                elif op in ('==', '='):
                    return filesize == size

        # Handle PE file check
        if 'uint16(0) == 0x5A4D' in condition:
            if len(data) >= 2 and data[:2] != b'MZ':
                return False

        # Default: if we have any string matches, consider it a match
        return len(matched_strings) > 0

    def scan_directory(self, directory: str, recursive: bool = True) -> Dict:
        """Scan all files in a directory."""
        results = {
            'scan_time': datetime.now().isoformat(),
            'directory': directory,
            'files_scanned': 0,
            'files_matched': 0,
            'matches': []
        }

        if recursive:
            for root, dirs, files in os.walk(directory):
                for filename in files:
                    filepath = os.path.join(root, filename)
                    try:
                        matches = self.scan_file(filepath)
                        results['files_scanned'] += 1
                        if matches:
                            results['files_matched'] += 1
                            results['matches'].append({
                                'file': filepath,
                                'matches': matches
                            })
                    except:
                        pass
        else:
            for filename in os.listdir(directory):
                filepath = os.path.join(directory, filename)
                if os.path.isfile(filepath):
                    try:
                        matches = self.scan_file(filepath)
                        results['files_scanned'] += 1
                        if matches:
                            results['files_matched'] += 1
                            results['matches'].append({
                                'file': filepath,
                                'matches': matches
                            })
                    except:
                        pass

        return results

    def generate_report(self, matches: List[Dict], filepath: str = None) -> str:
        """Generate scan report."""
        report = []
        report.append("=" * 70)
        report.append("YARA SCAN REPORT")
        report.append("=" * 70)
        report.append(f"Scan Time: {datetime.now().isoformat()}")
        if filepath:
            report.append(f"Target: {filepath}")
        report.append(f"Rules Loaded: {len(self.rules)}")
        report.append(f"Matches Found: {len(matches)}")

        if matches:
            report.append("\n" + "-" * 70)
            report.append("MATCHES:")

            for match in matches:
                report.append(f"\n  Rule: {match['rule']}")
                if match['tags']:
                    report.append(f"  Tags: {', '.join(match['tags'])}")

                meta = match.get('meta', {})
                if meta.get('description'):
                    report.append(f"  Description: {meta['description']}")
                if meta.get('severity'):
                    report.append(f"  Severity: {meta['severity']}")

                if match.get('strings'):
                    report.append("  Matching Strings:")
                    for s in match['strings'][:10]:
                        report.append(f"    {s['name']} at offset 0x{s['offset']:x}: {s['data']}")

        report.append("\n" + "=" * 70)
        return "\n".join(report)


def main():
    import argparse

    parser = argparse.ArgumentParser(description='YARA Scanner')
    parser.add_argument('target', help='File or directory to scan')
    parser.add_argument('--rules', '-r', required=True,
                       help='YARA rules file or directory')
    parser.add_argument('--recursive', '-R', action='store_true',
                       help='Scan directories recursively')
    parser.add_argument('--json', '-j', action='store_true',
                       help='Output in JSON format')
    parser.add_argument('--output', '-o', help='Output file')

    args = parser.parse_args()

    # Load rules
    scanner = YaraScanner()

    if os.path.isdir(args.rules):
        scanner.load_rules_from_directory(args.rules)
    else:
        scanner.load_rules_from_file(args.rules)

    if not scanner.rules:
        print("No rules loaded!")
        sys.exit(1)

    # Scan target
    if os.path.isdir(args.target):
        results = scanner.scan_directory(args.target, args.recursive)
        if args.json:
            output = json.dumps(results, indent=2)
        else:
            output = f"Scanned {results['files_scanned']} files, {results['files_matched']} matches\n"
            for file_match in results['matches']:
                output += f"\n{file_match['file']}:\n"
                output += scanner.generate_report(file_match['matches'])
    else:
        matches = scanner.scan_file(args.target)
        if args.json:
            output = json.dumps(matches, indent=2)
        else:
            output = scanner.generate_report(matches, args.target)

    # Output results
    if args.output:
        with open(args.output, 'w') as f:
            f.write(output)
        print(f"Results saved to {args.output}")
    else:
        print(output)


if __name__ == "__main__":
    main()
