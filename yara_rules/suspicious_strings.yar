/*
    YARA Rules for Suspicious String Detection
    Part of the Malware Static & Dynamic Analysis Sandbox Project

    These rules detect common suspicious strings and patterns
    found in malware samples.
*/

rule Suspicious_PowerShell_Commands
{
    meta:
        description = "Detects suspicious PowerShell command patterns"
        author = "Malware Analysis Sandbox"
        severity = "high"
        category = "execution"

    strings:
        $ps1 = "powershell" nocase
        $ps2 = "pwsh" nocase
        $bypass1 = "-ExecutionPolicy Bypass" nocase
        $bypass2 = "-ep bypass" nocase
        $hidden1 = "-WindowStyle Hidden" nocase
        $hidden2 = "-w hidden" nocase
        $encoded1 = "-EncodedCommand" nocase
        $encoded2 = "-enc " nocase
        $download1 = "DownloadString" nocase
        $download2 = "DownloadFile" nocase
        $download3 = "Invoke-WebRequest" nocase
        $iex1 = "Invoke-Expression" nocase
        $iex2 = "IEX " nocase

    condition:
        ($ps1 or $ps2) and (
            any of ($bypass*) or
            any of ($hidden*) or
            any of ($encoded*) or
            any of ($download*) or
            any of ($iex*)
        )
}

rule Suspicious_Network_Indicators
{
    meta:
        description = "Detects network-related suspicious patterns"
        author = "Malware Analysis Sandbox"
        severity = "medium"
        category = "network"

    strings:
        $http = "http://" nocase
        $https = "https://" nocase
        $ftp = "ftp://" nocase
        $socket = "socket" nocase
        $connect = "connect" nocase
        $wget = "wget " nocase
        $curl = "curl " nocase
        $nc = "netcat" nocase
        $ncat = "ncat" nocase

        // Common C2 patterns
        $beacon = "beacon" nocase
        $callback = "callback" nocase
        $c2 = "/c2/" nocase
        $command = "/cmd" nocase
        $gate = "/gate" nocase
        $panel = "/panel" nocase

    condition:
        3 of them
}

rule Suspicious_File_Operations
{
    meta:
        description = "Detects suspicious file operation patterns"
        author = "Malware Analysis Sandbox"
        severity = "medium"
        category = "filesystem"

    strings:
        $temp1 = "%TEMP%" nocase
        $temp2 = "/tmp/" nocase
        $temp3 = "GetTempPath" nocase
        $appdata = "%APPDATA%" nocase
        $startup = "\\Startup\\" nocase
        $autorun = "autorun" nocase

        $create = "CreateFile" nocase
        $write = "WriteFile" nocase
        $delete = "DeleteFile" nocase
        $copy = "CopyFile" nocase
        $move = "MoveFile" nocase

    condition:
        (any of ($temp*) or $appdata or $startup or $autorun) and
        2 of ($create, $write, $delete, $copy, $move)
}

rule Suspicious_Registry_Access
{
    meta:
        description = "Detects suspicious registry access patterns"
        author = "Malware Analysis Sandbox"
        severity = "high"
        category = "persistence"

    strings:
        $run1 = "\\CurrentVersion\\Run" nocase
        $run2 = "\\CurrentVersion\\RunOnce" nocase
        $services = "\\Services\\" nocase
        $policies = "\\Policies\\" nocase

        $regopen = "RegOpenKey" nocase
        $regset = "RegSetValue" nocase
        $regcreate = "RegCreateKey" nocase

        $hklm = "HKEY_LOCAL_MACHINE" nocase
        $hkcu = "HKEY_CURRENT_USER" nocase

    condition:
        (any of ($run*) or $services) and
        (any of ($regopen, $regset, $regcreate)) and
        (any of ($hklm, $hkcu))
}

rule Suspicious_Process_Injection
{
    meta:
        description = "Detects process injection related API calls"
        author = "Malware Analysis Sandbox"
        severity = "critical"
        category = "injection"

    strings:
        $api1 = "VirtualAllocEx" nocase
        $api2 = "WriteProcessMemory" nocase
        $api3 = "CreateRemoteThread" nocase
        $api4 = "NtUnmapViewOfSection" nocase
        $api5 = "SetThreadContext" nocase
        $api6 = "QueueUserAPC" nocase
        $api7 = "NtQueueApcThread" nocase
        $api8 = "RtlCreateUserThread" nocase
        $api9 = "OpenProcess" nocase
        $api10 = "VirtualProtectEx" nocase

    condition:
        3 of them
}

rule Suspicious_Crypto_Ransomware
{
    meta:
        description = "Detects potential ransomware indicators"
        author = "Malware Analysis Sandbox"
        severity = "critical"
        category = "ransomware"

    strings:
        $ransom1 = "ransom" nocase
        $ransom2 = "decrypt" nocase
        $ransom3 = "bitcoin" nocase
        $ransom4 = "wallet" nocase
        $ransom5 = "payment" nocase
        $ransom6 = "encrypted" nocase

        $ext1 = ".encrypted"
        $ext2 = ".locked"
        $ext3 = ".crypto"
        $ext4 = ".crypt"

        $crypto1 = "CryptEncrypt" nocase
        $crypto2 = "CryptGenKey" nocase
        $crypto3 = "AES" nocase
        $crypto4 = "RSA" nocase

    condition:
        (2 of ($ransom*) and any of ($crypto*)) or
        (any of ($ext*) and 2 of ($crypto*))
}

rule Suspicious_Keylogger_Indicators
{
    meta:
        description = "Detects keylogger related patterns"
        author = "Malware Analysis Sandbox"
        severity = "high"
        category = "spyware"

    strings:
        $api1 = "GetAsyncKeyState" nocase
        $api2 = "GetKeyState" nocase
        $api3 = "GetKeyboardState" nocase
        $api4 = "SetWindowsHookEx" nocase
        $api5 = "RegisterHotKey" nocase

        $hook1 = "WH_KEYBOARD" nocase
        $hook2 = "WH_KEYBOARD_LL" nocase

        $log1 = "keylog" nocase
        $log2 = "keystroke" nocase

    condition:
        2 of ($api*) or any of ($hook*) or any of ($log*)
}

rule Suspicious_Anti_Analysis
{
    meta:
        description = "Detects anti-analysis and anti-debugging techniques"
        author = "Malware Analysis Sandbox"
        severity = "high"
        category = "evasion"

    strings:
        $debug1 = "IsDebuggerPresent" nocase
        $debug2 = "CheckRemoteDebuggerPresent" nocase
        $debug3 = "NtQueryInformationProcess" nocase
        $debug4 = "OutputDebugString" nocase

        $vm1 = "vmware" nocase
        $vm2 = "virtualbox" nocase
        $vm3 = "vbox" nocase
        $vm4 = "qemu" nocase
        $vm5 = "xen" nocase

        $sandbox1 = "sandbox" nocase
        $sandbox2 = "malware" nocase
        $sandbox3 = "sample" nocase
        $sandbox4 = "virus" nocase

    condition:
        any of ($debug*) or 2 of ($vm*) or 2 of ($sandbox*)
}

rule Suspicious_Shell_Commands
{
    meta:
        description = "Detects suspicious shell command patterns"
        author = "Malware Analysis Sandbox"
        severity = "medium"
        category = "execution"

    strings:
        $cmd1 = "cmd.exe" nocase
        $cmd2 = "cmd /c" nocase
        $cmd3 = "/bin/sh" nocase
        $cmd4 = "/bin/bash" nocase

        $danger1 = "rm -rf" nocase
        $danger2 = "del /f" nocase
        $danger3 = "format " nocase
        $danger4 = "shutdown" nocase

        $priv1 = "sudo " nocase
        $priv2 = "runas" nocase
        $priv3 = "net user" nocase
        $priv4 = "net localgroup" nocase

    condition:
        (any of ($cmd*) and any of ($danger*)) or
        2 of ($priv*)
}

rule EICAR_Test_File
{
    meta:
        description = "Detects EICAR antivirus test file"
        author = "Malware Analysis Sandbox"
        severity = "info"
        category = "test"

    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

    condition:
        $eicar
}
