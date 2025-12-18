#!/usr/bin/env python3
"""
Entropy Analyzer for Malware Analysis
Calculates entropy to detect packed/encrypted sections in files.
High entropy often indicates compression, encryption, or packing.
Part of the Malware Static & Dynamic Analysis Sandbox Project.
"""

import os
import sys
import math
import json
from datetime import datetime
from collections import Counter


class EntropyAnalyzer:
    """Analyze file entropy to detect packing or encryption."""

    # Entropy thresholds
    LOW_ENTROPY = 4.0      # Plain text, code
    MEDIUM_ENTROPY = 6.0   # Some compression/encoding
    HIGH_ENTROPY = 7.0     # Likely encrypted or packed

    def __init__(self, block_size=256):
        self.block_size = block_size

    def calculate_entropy(self, data):
        """Calculate Shannon entropy of data."""
        if not data:
            return 0.0

        byte_counts = Counter(data)
        data_len = len(data)

        entropy = 0.0
        for count in byte_counts.values():
            if count > 0:
                probability = count / data_len
                entropy -= probability * math.log2(probability)

        return entropy

    def analyze_blocks(self, data):
        """Analyze entropy of file blocks."""
        blocks = []
        for i in range(0, len(data), self.block_size):
            block = data[i:i + self.block_size]
            entropy = self.calculate_entropy(block)
            blocks.append({
                'offset': i,
                'size': len(block),
                'entropy': round(entropy, 4)
            })
        return blocks

    def classify_entropy(self, entropy):
        """Classify entropy level."""
        if entropy < self.LOW_ENTROPY:
            return 'LOW (plain text/code)'
        elif entropy < self.MEDIUM_ENTROPY:
            return 'MEDIUM (some encoding)'
        elif entropy < self.HIGH_ENTROPY:
            return 'HIGH (compressed/encoded)'
        else:
            return 'VERY HIGH (likely encrypted/packed)'

    def analyze_file(self, filepath):
        """Perform complete entropy analysis on a file."""
        if not os.path.exists(filepath):
            raise FileNotFoundError(f"File not found: {filepath}")

        with open(filepath, 'rb') as f:
            data = f.read()

        overall_entropy = self.calculate_entropy(data)
        block_analysis = self.analyze_blocks(data)

        # Find high entropy regions
        high_entropy_blocks = [b for b in block_analysis if b['entropy'] >= self.HIGH_ENTROPY]

        # Calculate entropy distribution
        entropies = [b['entropy'] for b in block_analysis]
        avg_entropy = sum(entropies) / len(entropies) if entropies else 0
        min_entropy = min(entropies) if entropies else 0
        max_entropy = max(entropies) if entropies else 0

        return {
            'filename': os.path.basename(filepath),
            'filepath': os.path.abspath(filepath),
            'filesize': len(data),
            'analysis_time': datetime.now().isoformat(),
            'overall_entropy': round(overall_entropy, 4),
            'entropy_classification': self.classify_entropy(overall_entropy),
            'statistics': {
                'block_size': self.block_size,
                'total_blocks': len(block_analysis),
                'avg_entropy': round(avg_entropy, 4),
                'min_entropy': round(min_entropy, 4),
                'max_entropy': round(max_entropy, 4),
                'high_entropy_blocks': len(high_entropy_blocks)
            },
            'high_entropy_regions': high_entropy_blocks[:20],  # First 20
            'is_likely_packed': overall_entropy >= self.HIGH_ENTROPY,
            'packing_indicators': self._check_packing_indicators(data, overall_entropy)
        }

    def _check_packing_indicators(self, data, entropy):
        """Check for common packing indicators."""
        indicators = []

        if entropy >= self.HIGH_ENTROPY:
            indicators.append("High overall entropy suggests packing or encryption")

        # Check for UPX signature
        if b'UPX' in data[:1024]:
            indicators.append("UPX packer signature detected")

        # Check for common packer signatures
        if b'PECompact' in data:
            indicators.append("PECompact packer signature detected")
        if b'ASPack' in data:
            indicators.append("ASPack packer signature detected")
        if b'Themida' in data:
            indicators.append("Themida protector signature detected")

        # Check for low import table (common in packed files)
        # This is a simplified check
        if data.count(b'.dll') < 3 and len(data) > 10000:
            indicators.append("Very few DLL imports detected (possible packing)")

        return indicators


def format_report(data):
    """Format analysis results as a readable report."""
    report = []
    report.append("=" * 70)
    report.append("ENTROPY ANALYSIS REPORT")
    report.append("=" * 70)
    report.append(f"Filename:      {data['filename']}")
    report.append(f"Full Path:     {data['filepath']}")
    report.append(f"File Size:     {data['filesize']} bytes")
    report.append(f"Analysis Time: {data['analysis_time']}")
    report.append("-" * 70)
    report.append("ENTROPY ANALYSIS:")
    report.append(f"  Overall Entropy:  {data['overall_entropy']:.4f} bits/byte")
    report.append(f"  Classification:   {data['entropy_classification']}")
    report.append(f"  Likely Packed:    {'YES' if data['is_likely_packed'] else 'NO'}")
    report.append("-" * 70)
    report.append("STATISTICS:")
    stats = data['statistics']
    report.append(f"  Block Size:           {stats['block_size']} bytes")
    report.append(f"  Total Blocks:         {stats['total_blocks']}")
    report.append(f"  Average Entropy:      {stats['avg_entropy']:.4f}")
    report.append(f"  Min Entropy:          {stats['min_entropy']:.4f}")
    report.append(f"  Max Entropy:          {stats['max_entropy']:.4f}")
    report.append(f"  High Entropy Blocks:  {stats['high_entropy_blocks']}")

    if data['packing_indicators']:
        report.append("-" * 70)
        report.append("PACKING INDICATORS:")
        for indicator in data['packing_indicators']:
            report.append(f"  [!] {indicator}")

    if data['high_entropy_regions']:
        report.append("-" * 70)
        report.append("HIGH ENTROPY REGIONS (first 10):")
        for region in data['high_entropy_regions'][:10]:
            report.append(f"  Offset: 0x{region['offset']:08x} | "
                         f"Size: {region['size']:4d} | "
                         f"Entropy: {region['entropy']:.4f}")

    report.append("=" * 70)
    return "\n".join(report)


def main():
    if len(sys.argv) < 2:
        print("Usage: python entropy_analyzer.py <file_path> [--json] [--block-size N]")
        sys.exit(1)

    filepath = sys.argv[1]
    output_json = '--json' in sys.argv
    block_size = 256

    if '--block-size' in sys.argv:
        idx = sys.argv.index('--block-size')
        if idx + 1 < len(sys.argv):
            block_size = int(sys.argv[idx + 1])

    try:
        analyzer = EntropyAnalyzer(block_size=block_size)
        data = analyzer.analyze_file(filepath)

        if output_json:
            print(json.dumps(data, indent=2))
        else:
            print(format_report(data))

    except FileNotFoundError as e:
        print(f"Error: {e}")
        sys.exit(1)
    except Exception as e:
        print(f"Error analyzing entropy: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
