rule eicar_test_string {
    meta:
        description = "Detects the EICAR test string"
        author = "SentinelShield3"
        severity = "High"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}
