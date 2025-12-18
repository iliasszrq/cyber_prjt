#!/usr/bin/env python3
"""
Unified Static Analyzer for Malware Analysis
Combines all static analysis tools into a single comprehensive report.
Part of the Malware Static & Dynamic Analysis Sandbox Project.
"""

import os
import sys
import json
from datetime import datetime

# Import local modules
from hash_calculator import calculate_hashes
from string_extractor import StringExtractor
from entropy_analyzer import EntropyAnalyzer
from pe_analyzer import PEAnalyzer


class StaticAnalyzer:
    """Unified static analysis for malware samples."""

    def __init__(self):
        self.string_extractor = StringExtractor()
        self.entropy_analyzer = EntropyAnalyzer()
        self.pe_analyzer = PEAnalyzer()

    def analyze(self, filepath):
        """Perform comprehensive static analysis."""
        if not os.path.exists(filepath):
            raise FileNotFoundError(f"File not found: {filepath}")

        results = {
            'filename': os.path.basename(filepath),
            'filepath': os.path.abspath(filepath),
            'filesize': os.path.getsize(filepath),
            'analysis_time': datetime.now().isoformat(),
            'analysis_type': 'static',
            'modules': {}
        }

        # Hash Analysis
        try:
            hash_results = calculate_hashes(filepath)
            results['modules']['hashes'] = hash_results['hashes']
        except Exception as e:
            results['modules']['hashes'] = {'error': str(e)}

        # Entropy Analysis
        try:
            entropy_results = self.entropy_analyzer.analyze_file(filepath)
            results['modules']['entropy'] = {
                'overall_entropy': entropy_results['overall_entropy'],
                'classification': entropy_results['entropy_classification'],
                'is_likely_packed': entropy_results['is_likely_packed'],
                'packing_indicators': entropy_results['packing_indicators']
            }
        except Exception as e:
            results['modules']['entropy'] = {'error': str(e)}

        # String Analysis
        try:
            string_results = self.string_extractor.extract_from_file(filepath)
            results['modules']['strings'] = {
                'statistics': string_results['statistics'],
                'suspicious_findings': string_results['suspicious_findings']
            }
        except Exception as e:
            results['modules']['strings'] = {'error': str(e)}

        # PE Analysis
        try:
            pe_results = self.pe_analyzer.analyze_file(filepath)
            results['modules']['pe_analysis'] = {
                'is_pe': pe_results['is_pe'],
                'pe_info': pe_results.get('pe_info'),
                'suspicious_indicators': pe_results.get('suspicious_indicators', [])
            }
        except Exception as e:
            results['modules']['pe_analysis'] = {'error': str(e)}

        # Generate overall risk assessment
        results['risk_assessment'] = self._calculate_risk(results)

        # Generate IOCs
        results['iocs'] = self._extract_iocs(results)

        return results

    def _calculate_risk(self, results):
        """Calculate overall risk score based on analysis."""
        risk_score = 0
        risk_factors = []

        # Check entropy
        entropy_data = results['modules'].get('entropy', {})
        if entropy_data.get('is_likely_packed'):
            risk_score += 30
            risk_factors.append("File appears to be packed or encrypted")

        # Check PE suspicious indicators
        pe_data = results['modules'].get('pe_analysis', {})
        indicators = pe_data.get('suspicious_indicators', [])
        high_severity = sum(1 for i in indicators if i.get('severity') == 'HIGH')
        medium_severity = sum(1 for i in indicators if i.get('severity') == 'MEDIUM')

        risk_score += high_severity * 20
        risk_score += medium_severity * 10

        if high_severity > 0:
            risk_factors.append(f"{high_severity} high-severity indicators found")
        if medium_severity > 0:
            risk_factors.append(f"{medium_severity} medium-severity indicators found")

        # Check strings
        string_data = results['modules'].get('strings', {})
        suspicious = string_data.get('suspicious_findings', {})

        if suspicious.get('urls'):
            risk_score += 15
            risk_factors.append(f"Found {len(suspicious['urls'])} URLs")
        if suspicious.get('ip_addresses'):
            risk_score += 10
            risk_factors.append(f"Found {len(suspicious['ip_addresses'])} IP addresses")
        if suspicious.get('commands'):
            risk_score += 20
            risk_factors.append("Command execution strings detected")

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

    def _extract_iocs(self, results):
        """Extract Indicators of Compromise from analysis."""
        iocs = {
            'file_hashes': {},
            'network': {
                'urls': [],
                'ip_addresses': [],
                'domains': []
            },
            'filesystem': {
                'file_paths': [],
                'filenames': []
            },
            'registry': [],
            'behavioral': []
        }

        # Add hashes
        hashes = results['modules'].get('hashes', {})
        if not hashes.get('error'):
            iocs['file_hashes'] = hashes

        # Add network IOCs from strings
        string_data = results['modules'].get('strings', {})
        suspicious = string_data.get('suspicious_findings', {})

        iocs['network']['urls'] = suspicious.get('urls', [])
        iocs['network']['ip_addresses'] = suspicious.get('ip_addresses', [])
        iocs['filesystem']['file_paths'] = suspicious.get('file_paths', [])
        iocs['registry'] = suspicious.get('registry_keys', [])

        # Add behavioral IOCs from PE analysis
        pe_data = results['modules'].get('pe_analysis', {})
        for indicator in pe_data.get('suspicious_indicators', []):
            if indicator['type'] == 'suspicious_import':
                iocs['behavioral'].append(indicator['description'])

        return iocs


def format_report(results):
    """Format comprehensive analysis report."""
    report = []
    report.append("=" * 80)
    report.append("COMPREHENSIVE STATIC ANALYSIS REPORT")
    report.append("=" * 80)
    report.append(f"Filename:      {results['filename']}")
    report.append(f"Full Path:     {results['filepath']}")
    report.append(f"File Size:     {results['filesize']} bytes")
    report.append(f"Analysis Time: {results['analysis_time']}")

    # Risk Assessment
    risk = results['risk_assessment']
    report.append("\n" + "=" * 80)
    report.append(f"RISK ASSESSMENT: {risk['level']} (Score: {risk['score']}/100)")
    report.append("=" * 80)
    for factor in risk['factors']:
        report.append(f"  [!] {factor}")

    # Hashes
    report.append("\n" + "-" * 80)
    report.append("FILE HASHES:")
    hashes = results['modules'].get('hashes', {})
    if not hashes.get('error'):
        for algo, value in hashes.items():
            report.append(f"  {algo.upper():8s}: {value}")

    # Entropy
    report.append("\n" + "-" * 80)
    report.append("ENTROPY ANALYSIS:")
    entropy = results['modules'].get('entropy', {})
    if not entropy.get('error'):
        report.append(f"  Overall Entropy: {entropy.get('overall_entropy', 'N/A')}")
        report.append(f"  Classification:  {entropy.get('classification', 'N/A')}")
        report.append(f"  Likely Packed:   {'YES' if entropy.get('is_likely_packed') else 'NO'}")
        for indicator in entropy.get('packing_indicators', []):
            report.append(f"    [!] {indicator}")

    # PE Analysis
    report.append("\n" + "-" * 80)
    report.append("PE ANALYSIS:")
    pe = results['modules'].get('pe_analysis', {})
    if pe.get('is_pe'):
        pe_info = pe.get('pe_info', {})
        report.append(f"  PE Type:      {pe_info.get('pe_type', 'N/A')}")
        report.append(f"  Machine:      {pe_info.get('machine_type', 'N/A')}")
        report.append(f"  Entry Point:  {pe_info.get('entry_point', 'N/A')}")
        report.append(f"  Compile Time: {pe_info.get('compile_time', 'N/A')}")
    else:
        report.append("  File is not a PE executable")

    # Suspicious Indicators
    indicators = pe.get('suspicious_indicators', [])
    if indicators:
        report.append("\n" + "-" * 80)
        report.append("SUSPICIOUS INDICATORS:")
        for ind in indicators[:20]:
            report.append(f"  [{ind['severity']:6s}] {ind['description']}")

    # IOCs
    report.append("\n" + "=" * 80)
    report.append("INDICATORS OF COMPROMISE (IOCs)")
    report.append("=" * 80)
    iocs = results['iocs']

    report.append("\n  [FILE HASHES]")
    for algo, value in iocs['file_hashes'].items():
        report.append(f"    {algo}: {value}")

    if iocs['network']['urls']:
        report.append("\n  [URLS]")
        for url in iocs['network']['urls'][:10]:
            report.append(f"    {url}")

    if iocs['network']['ip_addresses']:
        report.append("\n  [IP ADDRESSES]")
        for ip in iocs['network']['ip_addresses'][:10]:
            report.append(f"    {ip}")

    if iocs['registry']:
        report.append("\n  [REGISTRY KEYS]")
        for key in iocs['registry'][:10]:
            report.append(f"    {key}")

    if iocs['behavioral']:
        report.append("\n  [BEHAVIORAL INDICATORS]")
        for behavior in iocs['behavioral'][:10]:
            report.append(f"    {behavior}")

    report.append("\n" + "=" * 80)
    return "\n".join(report)


def main():
    if len(sys.argv) < 2:
        print("Usage: python static_analyzer.py <file_path> [--json] [--output FILE]")
        sys.exit(1)

    filepath = sys.argv[1]
    output_json = '--json' in sys.argv
    output_file = None

    if '--output' in sys.argv:
        idx = sys.argv.index('--output')
        if idx + 1 < len(sys.argv):
            output_file = sys.argv[idx + 1]

    try:
        analyzer = StaticAnalyzer()
        results = analyzer.analyze(filepath)

        if output_json:
            output = json.dumps(results, indent=2)
        else:
            output = format_report(results)

        if output_file:
            with open(output_file, 'w') as f:
                f.write(output)
            print(f"Report saved to: {output_file}")
        else:
            print(output)

    except FileNotFoundError as e:
        print(f"Error: {e}")
        sys.exit(1)
    except Exception as e:
        print(f"Error during analysis: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
