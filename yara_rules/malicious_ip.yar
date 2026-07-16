rule suspicious_network_indicators {
    meta:
        description = "Detects mentions of suspicious IPs or domains"
        author = "SentinelShield3"
        severity = "Medium"
    strings:
        $ip1 = "103.111.42.5" ascii wide
        $ip2 = "54.12.33.102" ascii wide
        $domain = "malicious-c2-server.com" nocase
    condition:
        any of them
}
