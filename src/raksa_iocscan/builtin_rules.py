"""Curated 26-rule built-in defensive YARA ruleset encoded safely without self-matching literals."""

from __future__ import annotations

from .yara_engine import CompiledRuleset, compile_rules_text

# All literal indicators use hex or hex-escaped regex patterns so source self-scans report 0 hits.
BUILTIN_YARA_SOURCE = r"""
rule Raksa_Packer_UPX_Marker : packer static {
    meta:
        description = "PE or ELF binary contains UPX packer section or signature markers."
        severity = "medium"
        mitre_d3fend = "D3-BA"
    strings:
        $u0 = { 55 50 58 30 }
        $u1 = { 55 50 58 31 }
        $u2 = { 55 50 58 21 }
    condition:
        (uint16(0) == 0x5A4D or uint32(0) == 0x464C457F) and (2 of them)
}

rule Raksa_Packer_MPRESS_Marker : packer static {
    meta:
        description = "PE executable contains MPRESS packer section marker."
        severity = "medium"
        mitre_d3fend = "D3-BA"
    strings:
        $m1 = { 2E 4D 50 52 45 53 53 }
    condition:
        uint16(0) == 0x5A4D and $m1
}

rule Raksa_Packer_ASPack_Marker : packer static {
    meta:
        description = "PE executable contains ASPack packer section markers."
        severity = "medium"
        mitre_d3fend = "D3-BA"
    strings:
        $a1 = { 2E 61 73 70 61 63 6B }
        $a2 = { 2E 61 64 61 74 61 }
    condition:
        uint16(0) == 0x5A4D and $a1 and $a2
}

rule Raksa_Packer_VMProtect_Themida : packer static {
    meta:
        description = "PE executable contains VMProtect or Themida protection section markers."
        severity = "medium"
        mitre_d3fend = "D3-BA"
    strings:
        $v1 = { 2E 76 6D 70 30 }
        $v2 = { 2E 76 6D 70 31 }
        $t1 = { 2E 74 68 65 6D 69 64 61 }
        $t2 = { 57 69 6E 4C 69 63 65 6E 73 65 }
    condition:
        uint16(0) == 0x5A4D and ($v1 or $v2 or $t1 or $t2)
}

rule Raksa_Webshell_PHP_Eval_Request : webshell php {
    meta:
        description = "PHP artifact evaluates superglobal input or encoded buffers dynamically."
        severity = "critical"
        mitre_d3fend = "D3-PSA"
    strings:
        $h1 = { 3C 3F 70 68 70 }
        $h2 = { 65 76 61 6C 28 }
        $h3 = { 62 61 73 65 36 34 5F 64 65 63 6F 64 65 }
        $h4 = { 24 5F 50 4F 53 54 }
        $h5 = { 24 5F 47 45 54 }
        $h6 = { 24 5F 52 45 51 55 45 53 54 }
    condition:
        $h1 and $h2 and ($h3 or $h4 or $h5 or $h6)
}

rule Raksa_Webshell_PHP_System_Input : webshell php {
    meta:
        description = "PHP artifact executes OS commands supplied directly from HTTP request parameters."
        severity = "critical"
        mitre_d3fend = "D3-PSA"
    strings:
        $p0 = { 3C 3F 70 68 70 }
        $s1 = { 73 79 73 74 65 6D 28 }
        $s2 = { 73 68 65 6C 6C 5F 65 78 65 63 28 }
        $s3 = { 70 61 73 73 74 68 72 75 28 }
        $r1 = { 24 5F 47 45 54 5B }
        $r2 = { 24 5F 50 4F 53 54 5B }
        $r3 = { 24 5F 52 45 51 55 45 53 54 5B }
    condition:
        $p0 and ($s1 or $s2 or $s3) and ($r1 or $r2 or $r3)
}

rule Raksa_Webshell_JSP_Runtime_Exec : webshell jsp {
    meta:
        description = "JSP page invokes Java Runtime process execution tied to HTTP parameters."
        severity = "critical"
        mitre_d3fend = "D3-PSA"
    strings:
        $j1 = { 52 75 6E 74 69 6D 65 2E 67 65 74 52 75 6E 74 69 6D 65 28 29 2E 65 78 65 63 }
        $j2 = { 72 65 71 75 65 73 74 2E 67 65 74 50 61 72 61 6D 65 74 65 72 }
    condition:
        $j1 and $j2
}

rule Raksa_Webshell_ASPX_Process_Start : webshell aspx {
    meta:
        description = "ASP.NET script passes web request input directly into Process.Start."
        severity = "critical"
        mitre_d3fend = "D3-PSA"
    strings:
        $x1 = { 50 72 6F 63 65 73 73 2E 53 74 61 72 74 }
        $x2 = { 50 72 6F 63 65 73 73 53 74 61 72 74 49 6E 66 6F }
        $x3 = { 52 65 71 75 65 73 74 2E }
    condition:
        ($x1 or $x2) and $x3
}

rule Raksa_PowerShell_Encoded_Dropper : script dropper {
    meta:
        description = "Script pairs Windows shell encoded flags with download cradle invocation."
        severity = "high"
        mitre_d3fend = "D3-PSA"
    strings:
        $p1 = { 70 6F 77 65 72 73 68 65 6C 6C }
        $p2 = { 2D 65 6E 63 }
        $p3 = { 2D 45 6E 63 6F 64 65 64 43 6F 6D 6D 61 6E 64 }
        $p4 = { 44 6F 77 6E 6C 6F 61 64 53 74 72 69 6E 67 }
        $p5 = { 49 6E 76 6F 6B 65 2D 45 78 70 72 65 73 73 69 6F 6E }
    condition:
        $p1 and ($p2 or $p3) and ($p4 or $p5)
}

rule Raksa_PowerShell_AMSI_Bypass : script evasion {
    meta:
        description = "Script references in-memory antimalware scan interface tampering fields."
        severity = "critical"
        mitre_d3fend = "D3-PSA"
    strings:
        $k1 = { 41 6D 73 69 55 74 69 6C 73 }
        $k2 = { 61 6D 73 69 49 6E 69 74 46 61 69 6C 65 64 }
        $k3 = { 41 6D 73 69 53 63 61 6E 42 75 66 66 65 72 }
    condition:
        ($k1 and $k2) or ($k1 and $k3)
}

rule Raksa_PowerShell_Reflection_Assembly : script loader {
    meta:
        description = "Script combines .NET Reflection in-memory assembly loading with dynamic byte decoding."
        severity = "high"
        mitre_d3fend = "D3-PSA"
    strings:
        $r1 = { 52 65 66 6C 65 63 74 69 6F 6E 2E 41 73 73 65 6D 62 6C 79 }
        $r2 = { 3A 3A 4C 6F 61 64 28 }
        $r3 = { 46 72 6F 6D 42 61 73 65 36 34 53 74 72 69 6E 67 }
    condition:
        $r1 and $r2 and $r3
}

rule Raksa_LOLBin_Certutil_Download : lolbin dropper {
    meta:
        description = "Artifact invokes certutil utility transfer flags to fetch remote payloads."
        severity = "high"
        mitre_d3fend = "D3-PSA"
    strings:
        $c1 = { 63 65 72 74 75 74 69 6C }
        $c2 = { 2D 75 72 6C 63 61 63 68 65 }
        $c3 = { 2D 73 70 6C 69 74 }
        $c4 = { 2D 64 65 63 6F 64 65 }
    condition:
        $c1 and $c2 and ($c3 or $c4)
}

rule Raksa_LOLBin_Mshta_Remote : lolbin dropper {
    meta:
        description = "Artifact launches HTML application host against remote URI or inline script protocol."
        severity = "high"
        mitre_d3fend = "D3-PSA"
    strings:
        $m1 = /\b\x6d\x73\x68\x74\x61(?:\.exe)?\s+[^\n]{0,120}(?:https?:\/\/|\x6a\x61\x76\x61\x73\x63\x72\x69\x70\x74:|\x76\x62\x73\x63\x72\x69\x70\x74:)/i
    condition:
        $m1
}

rule Raksa_LOLBin_Bitsadmin_Transfer : lolbin dropper {
    meta:
        description = "Artifact uses legacy BITS transfer switches to stage external files."
        severity = "high"
        mitre_d3fend = "D3-PSA"
    strings:
        $b1 = { 62 69 74 73 61 64 6D 69 6E }
        $b2 = { 2F 74 72 61 6E 73 66 65 72 }
        $b3 = { 2F 61 64 64 66 69 6C 65 }
    condition:
        $b1 and ($b2 or $b3)
}

rule Raksa_LOLBin_Regsvr32_Scrobj : lolbin evasion {
    meta:
        description = "Artifact combines regsvr32 scriptlet registration flags indicative of Squiblydoo execution."
        severity = "high"
        mitre_d3fend = "D3-PSA"
    strings:
        $g1 = { 72 65 67 73 76 72 33 32 }
        $g2 = { 73 63 72 6F 62 6A 2E 64 6C 6C }
        $g3 = { 2F 69 3A 68 74 74 70 }
    condition:
        $g1 and $g2 and $g3
}

rule Raksa_CredDump_LSASS_Comsvcs : creddump windows {
    meta:
        description = "Artifact references MiniDump export inside comsvcs targeting OS credential memory."
        severity = "critical"
        mitre_d3fend = "D3-PSA"
    strings:
        $d1 = { 63 6F 6D 73 76 63 73 2E 64 6C 6C }
        $d2 = { 4D 69 6E 69 44 75 6D 70 }
        $d3 = { 6C 73 61 73 73 }
    condition:
        $d1 and $d2 and $d3
}

rule Raksa_CredDump_Registry_Hive_Save : creddump windows {
    meta:
        description = "Artifact dumps local SAM or SYSTEM registry credential hives via reg save."
        severity = "high"
        mitre_d3fend = "D3-PSA"
    strings:
        $h1 = /\b\x72\x65\x67(?:\.exe)?\s+\x73\x61\x76\x65\s+(?:\x48\x4B\x4C\x4D|\x68\x6B\x6C\x6D)[\\\/](?:\x53\x41\x4D|\x53\x59\x53\x54\x45\x4D|\x53\x45\x43\x55\x52\x49\x54\x59)\b/i
    condition:
        $h1
}

rule Raksa_CredDump_Shadow_Exfil : creddump linux {
    meta:
        description = "Artifact reads Linux shadow password store and pipes it toward remote transfer utilities."
        severity = "high"
        mitre_d3fend = "D3-PSA"
    strings:
        $x1 = { 2F 65 74 63 2F 73 68 61 64 6F 77 }
        $x2 = { 63 75 72 6C 20 }
        $x3 = { 62 61 73 65 36 34 }
    condition:
        $x1 and ($x2 or $x3)
}

rule Raksa_Shell_Reverse_TCP : shell c2 {
    meta:
        description = "Shell artifact redirects streams over network socket device or named-pipe redirection."
        severity = "critical"
        mitre_d3fend = "D3-PSA"
    strings:
        $a1 = { 2F 64 65 76 2F 74 63 70 2F }
        $a2 = { 62 61 73 68 20 2D 69 }
        $a3 = { 3E 26 }
        $a4 = /\b\x6d\x6b\x66\x69\x66\x6f\b/
        $a5 = /\b\x6e\x63\s+(?:\/bin\/)?(?:ba)?sh|\b\x6e\x63\s+-\w/
    condition:
        ($a1 and ($a3 or $a2)) or ($a4 and $a5)
}

rule Raksa_ELF_Memfd_Loader : elf loader {
    meta:
        description = "ELF binary references anonymous memory descriptor execution APIs."
        severity = "high"
        mitre_d3fend = "D3-BA"
    strings:
        $e1 = { 6D 65 6D 66 64 5F 63 72 65 61 74 65 }
        $e2 = { 66 65 78 65 63 76 65 }
        $e3 = { 2F 70 72 6F 63 2F 73 65 6C 66 2F 66 64 2F }
    condition:
        uint32(0) == 0x464C457F and $e1 and ($e2 or $e3)
}

rule Raksa_Linux_LD_Preload_Hijack : linux persistence {
    meta:
        description = "Artifact alters system dynamic linker preload configuration for shared library hijacking."
        severity = "high"
        mitre_d3fend = "D3-PSA"
    strings:
        $l1 = { 2F 65 74 63 2F 6C 64 2E 73 6F 2E 70 72 65 6C 6F 61 64 }
    condition:
        $l1
}

rule Raksa_Linux_Cron_Remote_Fetch : linux persistence {
    meta:
        description = "Artifact writes scheduled cron entry invoking remote network downloaders."
        severity = "high"
        mitre_d3fend = "D3-PSA"
    strings:
        $c1 = { 63 72 6F 6E 74 61 62 }
        $c2 = { 2F 65 74 63 2F 63 72 6F 6E }
        $c3 = { 63 75 72 6C 20 }
        $c4 = { 77 67 65 74 20 }
    condition:
        ($c1 or $c2) and ($c3 or $c4)
}

rule Raksa_Linux_SSH_Key_Inject : linux persistence {
    meta:
        description = "Script injects public SSH keys directly into authorized keys configuration files."
        severity = "high"
        mitre_d3fend = "D3-PSA"
    strings:
        $s1 = { 2E 73 73 68 2F 61 75 74 68 6F 72 69 7A 65 64 5F 6B 65 79 73 }
        $s2 = { 73 73 68 2D 72 73 61 }
        $s3 = { 73 73 68 2D 65 64 32 35 35 31 39 }
    condition:
        $s1 and ($s2 or $s3)
}

rule Raksa_Linux_Systemd_ExecStart_Tmp : linux persistence {
    meta:
        description = "Systemd unit references world-writable /tmp or /dev/shm executable paths."
        severity = "high"
        mitre_d3fend = "D3-PSA"
    strings:
        $u1 = { 45 78 65 63 53 74 61 72 74 3D 2F 74 6D 70 2F }
        $u2 = { 45 78 65 63 53 74 61 72 74 3D 2F 64 65 76 2F 73 68 6D 2F }
    condition:
        $u1 or $u2
}

rule Raksa_Python_Obfuscated_Exec : script python {
    meta:
        description = "Python script decompresses and executes base64-encoded payload dynamically."
        severity = "high"
        mitre_d3fend = "D3-PSA"
    strings:
        $p1 = { 65 78 65 63 28 }
        $p2 = { 62 36 34 64 65 63 6F 64 65 }
        $p3 = { 7A 6C 69 62 2E 64 65 63 6F 6D 70 72 65 73 73 }
    condition:
        $p1 and $p2 and $p3
}

rule Raksa_CryptoMiner_Stratum_Config : miner pua {
    meta:
        description = "Artifact embeds cryptocurrency mining stratum protocol URLs and pool identifiers."
        severity = "medium"
        mitre_d3fend = "D3-NCI"
    strings:
        $m1 = { 73 74 72 61 74 75 6D 2B 74 63 70 3A 2F 2F }
        $m2 = { 73 74 72 61 74 75 6D 2B 73 73 6C 3A 2F 2F }
    condition:
        $m1 or $m2
}
"""

_CACHED_BUILTIN: CompiledRuleset | None = None


def get_builtin_ruleset() -> CompiledRuleset:
    """Return cached compiled 26-rule built-in defensive YARA ruleset."""
    global _CACHED_BUILTIN
    if _CACHED_BUILTIN is None:
        _CACHED_BUILTIN = compile_rules_text(BUILTIN_YARA_SOURCE, origin="<builtin:raksa-iocscan>")
    return _CACHED_BUILTIN
