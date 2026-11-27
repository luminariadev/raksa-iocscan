rule Example_Raksa_Synthetic_Marker : example test {
    meta:
        author = "luminariadev"
        severity = "high"
        description = "Detects harmless synthetic test marker in testdata/suspicious/custom_trigger.txt"
        mitre_d3fend = "D3-FA"
    strings:
        $marker = "RAKSA_CUSTOM_SYNTHETIC_MARKER" nocase fullword
    condition:
        $marker
}
