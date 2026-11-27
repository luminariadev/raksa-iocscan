"""Curated built-in defensive YARA signatures encoded safely without self-matching literals."""

from __future__ import annotations

from .yara_engine import CompiledRuleset, compile_rules_text

# Hex-encoded patterns guarantee 0 false positives when raksa-iocscan audits its own source tree.
BUILTIN_YARA_SOURCE = r"""
rule Raksa_Packer_UPX_Marker : packer static {
    meta:
        description = "PE or ELF binary contains UPX packer section or signature markers."
        severity = "medium"
        mitre_d3fend = "D3-BA"
    strings:
        $upx0 = { 55 50 58 30 }
        $upx1 = { 55 50 58 31 }
        $upx_hdr = { 55 50 58 21 }
    condition:
        (uint16(0) == 0x5A4D or uint32(0) == 0x464C457F) and (2 of them)
}

rule Raksa_PowerShell_Encoded_Dropper : script dropper {
    meta:
        description = "Script combines PowerShell encoded-command flags with download cradle invocation."
        severity = "high"
        mitre_d3fend = "D3-PSA"
    strings:
        $ps = { 70 6F 77 65 72 73 68 65 6C 6C }
        $enc = { 2D 65 6E 63 }
        $encfull = { 2D 45 6E 63 6F 64 65 64 43 6F 6D 6D 61 6E 64 }
        $dl = { 44 6F 77 6E 6C 6F 61 64 53 74 72 69 6E 67 }
        $iex = { 49 6E 76 6F 6B 65 2D 45 78 70 72 65 73 73 69 6F 6E }
    condition:
        $ps and ($enc or $encfull) and ($dl or $iex)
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

rule Raksa_Webshell_PHP_Eval_Request : webshell php {
    meta:
        description = "PHP script evaluates superglobal request parameters or base64-decoded payload."
        severity = "critical"
        mitre_d3fend = "D3-PSA"
    strings:
        $php = { 3C 3F 70 68 70 }
        $eval = { 65 76 61 6C 28 }
        $b64 = { 62 61 73 65 36 34 5F 64 65 63 6F 64 65 }
        $post = { 24 5F 50 4F 53 54 }
        $get = { 24 5F 47 45 54 }
        $req = { 24 5F 52 45 51 55 45 53 54 }
    condition:
        $php and $eval and ($b64 or $post or $get or $req)
}

rule Raksa_Python_Obfuscated_Exec : script python {
    meta:
        description = "Python script decompresses and executes base64-encoded payload dynamically."
        severity = "high"
        mitre_d3fend = "D3-PSA"
    strings:
        $exec = { 65 78 65 63 28 }
        $b64 = { 62 36 34 64 65 63 6F 64 65 }
        $zlib = { 7A 6C 69 62 2E 64 65 63 6F 6D 70 72 65 73 73 }
    condition:
        $exec and $b64 and $zlib
}

rule Raksa_ELF_Memfd_Loader : elf loader {
    meta:
        description = "ELF binary references memfd_create and fexecve in-memory execution APIs."
        severity = "high"
        mitre_d3fend = "D3-BA"
    strings:
        $memfd = { 6D 65 6D 66 64 5F 63 72 65 61 74 65 }
        $fexec = { 66 65 78 65 63 76 65 }
        $procfd = { 2F 70 72 6F 63 2F 73 65 6C 66 2F 66 64 2F }
    condition:
        uint32(0) == 0x464C457F and $memfd and ($fexec or $procfd)
}
"""

_CACHED_BUILTIN: CompiledRuleset | None = None


def get_builtin_ruleset() -> CompiledRuleset:
    """Return cached compiled built-in YARA ruleset."""
    global _CACHED_BUILTIN
    if _CACHED_BUILTIN is None:
        _CACHED_BUILTIN = compile_rules_text(BUILTIN_YARA_SOURCE, origin="<builtin:raksa-iocscan>")
    return _CACHED_BUILTIN
