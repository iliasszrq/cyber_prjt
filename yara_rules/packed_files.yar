/*
    YARA Rules for Packed and Obfuscated File Detection
    Part of the Malware Static & Dynamic Analysis Sandbox Project

    These rules detect common packers, crypters, and obfuscation techniques.
*/

rule UPX_Packed
{
    meta:
        description = "Detects UPX packed executables"
        author = "Malware Analysis Sandbox"
        packer = "UPX"
        severity = "low"

    strings:
        $upx1 = "UPX0"
        $upx2 = "UPX1"
        $upx3 = "UPX2"
        $upx4 = "UPX!"
        $upx5 = "This file is packed with the UPX"

    condition:
        uint16(0) == 0x5A4D and (any of them)
}

rule ASPack_Packed
{
    meta:
        description = "Detects ASPack packed executables"
        author = "Malware Analysis Sandbox"
        packer = "ASPack"
        severity = "medium"

    strings:
        $aspack = ".aspack"
        $adata = ".adata"

    condition:
        uint16(0) == 0x5A4D and (any of them)
}

rule PECompact_Packed
{
    meta:
        description = "Detects PECompact packed executables"
        author = "Malware Analysis Sandbox"
        packer = "PECompact"
        severity = "medium"

    strings:
        $pec1 = "PEC2"
        $pec2 = "PECompact2"
        $pec3 = "pec2"

    condition:
        uint16(0) == 0x5A4D and (any of them)
}

rule Themida_Protected
{
    meta:
        description = "Detects Themida/WinLicense protected executables"
        author = "Malware Analysis Sandbox"
        packer = "Themida"
        severity = "high"

    strings:
        $themida1 = "Themida"
        $themida2 = ".themida"
        $winlic = "WinLicense"

    condition:
        uint16(0) == 0x5A4D and (any of them)
}

rule VMProtect_Protected
{
    meta:
        description = "Detects VMProtect protected executables"
        author = "Malware Analysis Sandbox"
        packer = "VMProtect"
        severity = "high"

    strings:
        $vmp1 = ".vmp0"
        $vmp2 = ".vmp1"
        $vmp3 = "VMProtect"

    condition:
        uint16(0) == 0x5A4D and (any of them)
}

rule MPRESS_Packed
{
    meta:
        description = "Detects MPRESS packed executables"
        author = "Malware Analysis Sandbox"
        packer = "MPRESS"
        severity = "medium"

    strings:
        $mpress1 = ".MPRESS1"
        $mpress2 = ".MPRESS2"

    condition:
        uint16(0) == 0x5A4D and (any of them)
}

rule NSPack_Packed
{
    meta:
        description = "Detects NSPack packed executables"
        author = "Malware Analysis Sandbox"
        packer = "NSPack"
        severity = "medium"

    strings:
        $nspack1 = ".nsp0"
        $nspack2 = ".nsp1"
        $nspack3 = "nsPack"

    condition:
        uint16(0) == 0x5A4D and (any of them)
}

rule High_Entropy_Section
{
    meta:
        description = "Detects PE files with suspicious high-entropy sections"
        author = "Malware Analysis Sandbox"
        severity = "medium"

    condition:
        uint16(0) == 0x5A4D and
        filesize < 10MB and
        math.entropy(0, filesize) > 7.0
}

rule Suspicious_Section_Names
{
    meta:
        description = "Detects PE files with suspicious section names"
        author = "Malware Analysis Sandbox"
        severity = "medium"

    strings:
        // Common packer section names
        $s1 = ".packed"
        $s2 = ".crypted"
        $s3 = ".encrypt"
        $s4 = ".obfus"
        $s5 = "UPX"
        $s6 = ".nsp"
        $s7 = ".vmp"

        // Unusual section names (single chars, random)
        $s8 = { 2E 00 00 00 00 00 00 00 }  // Null section name

    condition:
        uint16(0) == 0x5A4D and (any of them)
}

rule Self_Modifying_Code_Indicators
{
    meta:
        description = "Detects indicators of self-modifying code"
        author = "Malware Analysis Sandbox"
        severity = "high"

    strings:
        $api1 = "VirtualProtect" nocase
        $api2 = "VirtualAlloc" nocase
        $api3 = "NtProtectVirtualMemory" nocase
        $api4 = "ZwProtectVirtualMemory" nocase

        // Memory protection constants
        $const1 = { 40 00 00 00 }  // PAGE_EXECUTE_READWRITE

    condition:
        uint16(0) == 0x5A4D and
        2 of ($api*) and
        $const1
}

rule Overlay_Data
{
    meta:
        description = "Detects PE files with overlay data (appended data after PE)"
        author = "Malware Analysis Sandbox"
        severity = "low"

    condition:
        uint16(0) == 0x5A4D and
        filesize > 1KB and
        // Check if file size is significantly larger than mapped size
        // This is a simplified check
        filesize > pe.sections[pe.number_of_sections - 1].raw_data_offset +
                   pe.sections[pe.number_of_sections - 1].raw_data_size + 1024
}

rule Base64_Encoded_PE
{
    meta:
        description = "Detects Base64 encoded PE files"
        author = "Malware Analysis Sandbox"
        severity = "high"

    strings:
        // Base64 encoded "MZ" header
        $b64_mz1 = "TVqQAAMAAAA"  // Standard MZ header
        $b64_mz2 = "TVpQAAIAAAA"
        $b64_mz3 = "TVoAAAAAAAA"

        // Base64 patterns
        $b64_pe = "UEUAAGw"  // "PE\x00\x00l" encoded

    condition:
        any of them
}

rule XOR_Encoded_Strings
{
    meta:
        description = "Detects XOR encoded strings (common obfuscation)"
        author = "Malware Analysis Sandbox"
        severity = "medium"

    strings:
        // Look for XOR decryption loop patterns (x86)
        $xor_loop1 = { 30 ?? 4? E? }  // xor [reg], reg; inc/dec reg; loop
        $xor_loop2 = { 32 ?? 4? E? }  // xor reg, [reg]; inc/dec reg; loop

        // XOR with immediate value
        $xor_imm = { 80 3? ?? ?? ?? ?? 74 }  // cmp [addr], imm; jz

    condition:
        uint16(0) == 0x5A4D and (any of them)
}
