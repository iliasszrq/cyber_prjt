#!/usr/bin/env python3
"""
PE File Analyzer for Malware Analysis
Analyzes Portable Executable (PE) files for suspicious characteristics.
Part of the Malware Static & Dynamic Analysis Sandbox Project.
"""

import os
import sys
import struct
import json
from datetime import datetime


class PEAnalyzer:
    """Analyze PE (Portable Executable) files."""

    # Suspicious imports that may indicate malicious behavior
    SUSPICIOUS_IMPORTS = {
        'process_manipulation': [
            'CreateRemoteThread', 'VirtualAllocEx', 'WriteProcessMemory',
            'OpenProcess', 'NtUnmapViewOfSection', 'CreateProcess',
            'TerminateProcess', 'SuspendThread', 'ResumeThread'
        ],
        'code_injection': [
            'SetWindowsHookEx', 'QueueUserAPC', 'SetThreadContext',
            'NtQueueApcThread', 'RtlCreateUserThread'
        ],
        'keylogging': [
            'GetAsyncKeyState', 'GetKeyState', 'SetWindowsHookExA',
            'GetKeyboardState', 'RegisterHotKey'
        ],
        'network': [
            'InternetOpen', 'URLDownloadToFile', 'WinHttpOpen',
            'socket', 'connect', 'send', 'recv', 'WSAStartup'
        ],
        'registry': [
            'RegSetValue', 'RegCreateKey', 'RegDeleteKey',
            'RegOpenKey', 'RegSetValueEx'
        ],
        'file_operations': [
            'CreateFile', 'WriteFile', 'DeleteFile', 'MoveFile',
            'CopyFile', 'GetTempPath'
        ],
        'anti_debug': [
            'IsDebuggerPresent', 'CheckRemoteDebuggerPresent',
            'NtQueryInformationProcess', 'OutputDebugString'
        ],
        'crypto': [
            'CryptEncrypt', 'CryptDecrypt', 'CryptAcquireContext',
            'CryptCreateHash', 'CryptGenKey'
        ]
    }

    def __init__(self):
        self.pe_data = None
        self.filepath = None

    def analyze_file(self, filepath):
        """Perform complete PE analysis."""
        if not os.path.exists(filepath):
            raise FileNotFoundError(f"File not found: {filepath}")

        self.filepath = filepath
        with open(filepath, 'rb') as f:
            self.pe_data = f.read()

        result = {
            'filename': os.path.basename(filepath),
            'filepath': os.path.abspath(filepath),
            'filesize': len(self.pe_data),
            'analysis_time': datetime.now().isoformat(),
            'is_pe': self._is_pe_file(),
            'pe_info': None,
            'suspicious_indicators': []
        }

        if result['is_pe']:
            result['pe_info'] = self._analyze_pe_structure()
            result['suspicious_indicators'] = self._find_suspicious_indicators()
        else:
            # Check for other executable formats
            result['file_type'] = self._detect_file_type()

        return result

    def _is_pe_file(self):
        """Check if file is a valid PE file."""
        if len(self.pe_data) < 64:
            return False

        # Check DOS header magic number (MZ)
        if self.pe_data[:2] != b'MZ':
            return False

        # Get PE header offset
        pe_offset = struct.unpack('<I', self.pe_data[0x3C:0x40])[0]

        # Check PE signature
        if len(self.pe_data) < pe_offset + 4:
            return False

        return self.pe_data[pe_offset:pe_offset+4] == b'PE\x00\x00'

    def _detect_file_type(self):
        """Detect file type based on magic bytes."""
        magic_bytes = {
            b'\x7fELF': 'ELF (Linux/Unix executable)',
            b'\xca\xfe\xba\xbe': 'Mach-O (macOS universal binary)',
            b'\xfe\xed\xfa\xce': 'Mach-O (32-bit)',
            b'\xfe\xed\xfa\xcf': 'Mach-O (64-bit)',
            b'PK\x03\x04': 'ZIP archive (may contain executable)',
            b'\x1f\x8b': 'GZIP compressed',
            b'Rar!': 'RAR archive',
        }

        for magic, file_type in magic_bytes.items():
            if self.pe_data.startswith(magic):
                return file_type

        return 'Unknown file type'

    def _analyze_pe_structure(self):
        """Analyze PE file structure."""
        info = {}

        try:
            # Get PE header offset
            pe_offset = struct.unpack('<I', self.pe_data[0x3C:0x40])[0]

            # COFF Header (after PE signature)
            coff_offset = pe_offset + 4
            machine = struct.unpack('<H', self.pe_data[coff_offset:coff_offset+2])[0]
            num_sections = struct.unpack('<H', self.pe_data[coff_offset+2:coff_offset+4])[0]
            timestamp = struct.unpack('<I', self.pe_data[coff_offset+4:coff_offset+8])[0]

            info['machine_type'] = self._get_machine_type(machine)
            info['number_of_sections'] = num_sections
            info['timestamp'] = timestamp
            info['compile_time'] = datetime.fromtimestamp(timestamp).isoformat() if timestamp else None

            # Optional Header
            opt_offset = coff_offset + 20
            magic = struct.unpack('<H', self.pe_data[opt_offset:opt_offset+2])[0]
            info['pe_type'] = 'PE32+' if magic == 0x20b else 'PE32'

            # Entry point and image base
            if magic == 0x20b:  # PE32+
                entry_point = struct.unpack('<I', self.pe_data[opt_offset+16:opt_offset+20])[0]
                image_base = struct.unpack('<Q', self.pe_data[opt_offset+24:opt_offset+32])[0]
            else:  # PE32
                entry_point = struct.unpack('<I', self.pe_data[opt_offset+16:opt_offset+20])[0]
                image_base = struct.unpack('<I', self.pe_data[opt_offset+28:opt_offset+32])[0]

            info['entry_point'] = hex(entry_point)
            info['image_base'] = hex(image_base)

            # Extract section information
            info['sections'] = self._extract_sections(pe_offset, num_sections)

            # Extract imports (simplified)
            info['imports'] = self._extract_imports_simple()

        except Exception as e:
            info['error'] = f"Error parsing PE: {str(e)}"

        return info

    def _get_machine_type(self, machine):
        """Get machine type string."""
        machines = {
            0x14c: 'i386',
            0x8664: 'AMD64',
            0x1c0: 'ARM',
            0xaa64: 'ARM64',
        }
        return machines.get(machine, f'Unknown (0x{machine:x})')

    def _extract_sections(self, pe_offset, num_sections):
        """Extract section information."""
        sections = []
        coff_header_size = 20
        optional_header_size = struct.unpack('<H',
            self.pe_data[pe_offset+20:pe_offset+22])[0]

        section_offset = pe_offset + 4 + coff_header_size + optional_header_size

        for i in range(num_sections):
            sect_start = section_offset + (i * 40)
            if sect_start + 40 > len(self.pe_data):
                break

            name = self.pe_data[sect_start:sect_start+8].rstrip(b'\x00').decode('ascii', errors='ignore')
            virtual_size = struct.unpack('<I', self.pe_data[sect_start+8:sect_start+12])[0]
            virtual_addr = struct.unpack('<I', self.pe_data[sect_start+12:sect_start+16])[0]
            raw_size = struct.unpack('<I', self.pe_data[sect_start+16:sect_start+20])[0]
            characteristics = struct.unpack('<I', self.pe_data[sect_start+36:sect_start+40])[0]

            sections.append({
                'name': name,
                'virtual_size': virtual_size,
                'virtual_address': hex(virtual_addr),
                'raw_size': raw_size,
                'characteristics': hex(characteristics),
                'flags': self._parse_section_flags(characteristics)
            })

        return sections

    def _parse_section_flags(self, flags):
        """Parse section characteristic flags."""
        flag_names = []
        if flags & 0x20: flag_names.append('CODE')
        if flags & 0x40: flag_names.append('INITIALIZED_DATA')
        if flags & 0x80: flag_names.append('UNINITIALIZED_DATA')
        if flags & 0x20000000: flag_names.append('EXECUTE')
        if flags & 0x40000000: flag_names.append('READ')
        if flags & 0x80000000: flag_names.append('WRITE')
        return flag_names

    def _extract_imports_simple(self):
        """Extract import information using string search (simplified)."""
        imports = {'dlls': [], 'functions': []}

        # Search for common DLL names
        dll_patterns = [b'.dll', b'.DLL']
        for pattern in dll_patterns:
            idx = 0
            while True:
                idx = self.pe_data.find(pattern, idx)
                if idx == -1:
                    break
                # Extract DLL name
                start = idx
                while start > 0 and self.pe_data[start-1:start].isalnum():
                    start -= 1
                dll_name = self.pe_data[start:idx+4].decode('ascii', errors='ignore')
                if dll_name and len(dll_name) > 5:
                    imports['dlls'].append(dll_name)
                idx += 1

        imports['dlls'] = list(set(imports['dlls']))[:50]

        # Search for suspicious API names
        for category, apis in self.SUSPICIOUS_IMPORTS.items():
            for api in apis:
                if api.encode() in self.pe_data:
                    imports['functions'].append({'name': api, 'category': category})

        return imports

    def _find_suspicious_indicators(self):
        """Find suspicious indicators in the PE file."""
        indicators = []

        if not self.pe_data:
            return indicators

        pe_info = self._analyze_pe_structure()

        # Check for suspicious sections
        if 'sections' in pe_info:
            for section in pe_info['sections']:
                # Check for executable and writable section
                if 'EXECUTE' in section.get('flags', []) and 'WRITE' in section.get('flags', []):
                    indicators.append({
                        'type': 'suspicious_section',
                        'severity': 'HIGH',
                        'description': f"Section '{section['name']}' is both executable and writable"
                    })

                # Check for suspicious section names
                suspicious_names = ['UPX', '.packed', '.aspack', '.themida']
                for name in suspicious_names:
                    if name.lower() in section['name'].lower():
                        indicators.append({
                            'type': 'packer_detected',
                            'severity': 'MEDIUM',
                            'description': f"Possible packer detected: {section['name']}"
                        })

        # Check for suspicious imports
        if 'imports' in pe_info and 'functions' in pe_info['imports']:
            for func in pe_info['imports']['functions']:
                indicators.append({
                    'type': 'suspicious_import',
                    'severity': 'MEDIUM',
                    'description': f"Suspicious API: {func['name']} ({func['category']})"
                })

        # Check for strings indicating malicious behavior
        suspicious_strings = [
            (b'cmd.exe', 'Command shell reference'),
            (b'powershell', 'PowerShell reference'),
            (b'<script>', 'Script tag detected'),
            (b'password', 'Password string detected'),
            (b'bitcoin', 'Cryptocurrency reference'),
            (b'ransom', 'Ransom-related string'),
        ]

        for pattern, description in suspicious_strings:
            if pattern.lower() in self.pe_data.lower():
                indicators.append({
                    'type': 'suspicious_string',
                    'severity': 'LOW',
                    'description': description
                })

        return indicators


def format_report(data):
    """Format analysis results as a readable report."""
    report = []
    report.append("=" * 70)
    report.append("PE FILE ANALYSIS REPORT")
    report.append("=" * 70)
    report.append(f"Filename:      {data['filename']}")
    report.append(f"Full Path:     {data['filepath']}")
    report.append(f"File Size:     {data['filesize']} bytes")
    report.append(f"Analysis Time: {data['analysis_time']}")
    report.append(f"Is PE File:    {'YES' if data['is_pe'] else 'NO'}")

    if not data['is_pe']:
        if 'file_type' in data:
            report.append(f"File Type:     {data['file_type']}")
        report.append("=" * 70)
        return "\n".join(report)

    pe_info = data.get('pe_info', {})
    report.append("-" * 70)
    report.append("PE HEADER INFORMATION:")
    report.append(f"  PE Type:         {pe_info.get('pe_type', 'N/A')}")
    report.append(f"  Machine Type:    {pe_info.get('machine_type', 'N/A')}")
    report.append(f"  Entry Point:     {pe_info.get('entry_point', 'N/A')}")
    report.append(f"  Image Base:      {pe_info.get('image_base', 'N/A')}")
    report.append(f"  Compile Time:    {pe_info.get('compile_time', 'N/A')}")
    report.append(f"  Sections:        {pe_info.get('number_of_sections', 'N/A')}")

    if 'sections' in pe_info:
        report.append("-" * 70)
        report.append("SECTIONS:")
        for sect in pe_info['sections']:
            flags = ', '.join(sect.get('flags', []))
            report.append(f"  {sect['name']:8s} | VSize: {sect['virtual_size']:8d} | "
                         f"RSize: {sect['raw_size']:8d} | Flags: {flags}")

    if 'imports' in pe_info:
        report.append("-" * 70)
        report.append("IMPORTED DLLs:")
        for dll in pe_info['imports'].get('dlls', [])[:20]:
            report.append(f"  - {dll}")

    if data.get('suspicious_indicators'):
        report.append("-" * 70)
        report.append("SUSPICIOUS INDICATORS:")
        for indicator in data['suspicious_indicators']:
            report.append(f"  [{indicator['severity']:6s}] {indicator['description']}")

    report.append("=" * 70)
    return "\n".join(report)


def main():
    if len(sys.argv) < 2:
        print("Usage: python pe_analyzer.py <file_path> [--json]")
        sys.exit(1)

    filepath = sys.argv[1]
    output_json = '--json' in sys.argv

    try:
        analyzer = PEAnalyzer()
        data = analyzer.analyze_file(filepath)

        if output_json:
            print(json.dumps(data, indent=2))
        else:
            print(format_report(data))

    except FileNotFoundError as e:
        print(f"Error: {e}")
        sys.exit(1)
    except Exception as e:
        print(f"Error analyzing file: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
