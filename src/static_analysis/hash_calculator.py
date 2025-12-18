#!/usr/bin/env python3
"""
Hash Calculator for Malware Analysis
Computes MD5, SHA-1, SHA-256, and SHA-512 hashes of files.
Part of the Malware Static & Dynamic Analysis Sandbox Project.
"""

import hashlib
import os
import sys
import json
from datetime import datetime


def calculate_hashes(filepath):
    """Calculate multiple hash values for a given file."""
    if not os.path.exists(filepath):
        raise FileNotFoundError(f"File not found: {filepath}")

    # Initialize hash objects
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    sha512 = hashlib.sha512()

    # Read file in chunks to handle large files
    chunk_size = 8192

    with open(filepath, 'rb') as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
            sha512.update(chunk)

    return {
        'filename': os.path.basename(filepath),
        'filepath': os.path.abspath(filepath),
        'filesize': os.path.getsize(filepath),
        'analysis_time': datetime.now().isoformat(),
        'hashes': {
            'md5': md5.hexdigest(),
            'sha1': sha1.hexdigest(),
            'sha256': sha256.hexdigest(),
            'sha512': sha512.hexdigest()
        }
    }


def format_report(hash_data):
    """Format hash data as a readable report."""
    report = []
    report.append("=" * 60)
    report.append("FILE HASH ANALYSIS REPORT")
    report.append("=" * 60)
    report.append(f"Filename:      {hash_data['filename']}")
    report.append(f"Full Path:     {hash_data['filepath']}")
    report.append(f"File Size:     {hash_data['filesize']} bytes")
    report.append(f"Analysis Time: {hash_data['analysis_time']}")
    report.append("-" * 60)
    report.append("HASH VALUES:")
    report.append(f"  MD5:    {hash_data['hashes']['md5']}")
    report.append(f"  SHA-1:  {hash_data['hashes']['sha1']}")
    report.append(f"  SHA-256: {hash_data['hashes']['sha256']}")
    report.append(f"  SHA-512: {hash_data['hashes']['sha512']}")
    report.append("=" * 60)
    return "\n".join(report)


def main():
    if len(sys.argv) < 2:
        print("Usage: python hash_calculator.py <file_path> [--json]")
        sys.exit(1)

    filepath = sys.argv[1]
    output_json = '--json' in sys.argv

    try:
        hash_data = calculate_hashes(filepath)

        if output_json:
            print(json.dumps(hash_data, indent=2))
        else:
            print(format_report(hash_data))

    except FileNotFoundError as e:
        print(f"Error: {e}")
        sys.exit(1)
    except Exception as e:
        print(f"Error calculating hashes: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
