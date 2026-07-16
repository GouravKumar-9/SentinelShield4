/*
 * SentinelShield3 — YARA Rules
 * Malware / Threat Detection
 *
 * Author: Gourav Kumar
 */

rule EICAR_Test_File
{
    meta:
        description = "EICAR antivirus test file"
        author      = "Gourav Kumar"
        severity    = "low"
        reference   = "https://www.eicar.org/"

    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

    condition:
        $eicar
}

rule Webshell_PHP_Generic
{
    meta:
        description = "Detects generic PHP web shell patterns"
        author      = "Gourav Kumar"
        severity    = "critical"
        mitre       = "T1505.003"

    strings:
        $eval      = "eval(" ascii nocase
        $passthru  = "passthru(" ascii nocase
        $shell_exec= "shell_exec(" ascii nocase
        $system    = "system(" ascii nocase
        $base64    = "base64_decode(" ascii nocase
        $cmd       = "$_REQUEST" ascii
        $post      = "$_POST" ascii
        $get       = "$_GET" ascii

    condition:
        (2 of ($eval, $passthru, $shell_exec, $system, $base64))
        and (1 of ($cmd, $post, $get))
}

rule Reverse_Shell_Bash
{
    meta:
        description = "Detects bash reverse shell command patterns"
        author      = "Gourav Kumar"
        severity    = "critical"
        mitre       = "T1059.004"

    strings:
        $bash_tcp  = "bash -i >& /dev/tcp/" ascii
        $bash_tcp2 = "/bin/bash -c 'bash -i" ascii
        $nc_e      = "nc -e /bin/bash" ascii
        $nc_e2     = "nc -e /bin/sh" ascii
        $mkfifo    = "mkfifo" ascii

    condition:
        any of them
}

rule Mimikatz_Indicators
{
    meta:
        description = "Detects Mimikatz credential dumping tool strings"
        author      = "Gourav Kumar"
        severity    = "critical"
        mitre       = "T1003"

    strings:
        $s1 = "sekurlsa::logonpasswords" nocase
        $s2 = "privilege::debug" nocase
        $s3 = "lsadump::sam" nocase
        $s4 = "mimikatz" nocase
        $s5 = "kerberos::golden" nocase

    condition:
        any of them
}

rule Encoded_PowerShell
{
    meta:
        description = "Detects encoded PowerShell execution — common in malware loaders"
        author      = "Gourav Kumar"
        severity    = "high"
        mitre       = "T1059.001"

    strings:
        $enc1 = "powershell" nocase
        $enc2 = "-EncodedCommand" nocase
        $enc3 = "-enc " nocase
        $b64  = /[A-Za-z0-9+\/]{50,}={0,2}/

    condition:
        ($enc1 and ($enc2 or $enc3)) or $b64
}
