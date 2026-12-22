/*
  Evasive Panda / StormBamboo / Daggerfly — MgBot (2024-2025 Campaign) YARA Rules
  License: MIT (Open-Source Defensive Threat Hunting)
  Source: Pure offline static analysis of sanitized x86 PE binaries (0 victim PII)
  Repository: https://github.com/diaomaonoble/mgbot-endpoint-audit-kit
*/

rule APT_EvasivePanda_MgBot_Loader_ClientUdpHead {
    meta:
        description = "Detects MgBot DLL-sideloaded loader (goopdate.dll / ClientUdpHead.dll) that unpacks DPAPI+RC5 perf.dat"
        author = "mgbot-endpoint-audit-kit community"
        date = "2026-12-22"
        malware_family = "MgBot"
        apt_group = "Evasive Panda / StormBamboo / Daggerfly"
        reference_sha256 = "D3EBE7FB46F48025955FF9D5F11B53696C8C1120229292276EB401AFBD91F5F8"
    strings:
        $exp_dll = "ClientUdpHead.dll" ascii
        $exp1 = "GetBlacklistIndex" ascii
        $exp2 = "IsBlacklistInitialized" ascii
        $exp3 = "AddToStreamString" ascii
        $ehome1 = "Microsoft\\eHome\\perf.dat" wide
        $ehome2 = "Microsoft\\eHome\\status.dat" wide
        $rc5_p = { 63 51 E1 B7 }
    condition:
        uint16(0) == 0x5A4D and (
            ($exp_dll and 2 of ($exp1, $exp2, $exp3)) or
            ($ehome1 and $ehome2 and $rc5_p)
        )
}

rule APT_EvasivePanda_MgBot_Core_UDP_Controller {
    meta:
        description = "Detects MgBot unpacked UDT/UDP C2 core module (UDP.dll) with decoy ODBC/LAME exports and Vitual Machine typo"
        author = "mgbot-endpoint-audit-kit community"
        date = "2026-12-22"
        malware_family = "MgBot"
        apt_group = "Evasive Panda / StormBamboo / Daggerfly"
        reference_sha256 = "FB1156071D348AE3C58F63E5772089D8792D54D486E105CC17B77A287C6ACE2C"
    strings:
        $vm1 = "Type:Vitual Machine(VMware)" wide
        $vm2 = "Type:Vitual Machine(VBox)" wide
        $typo = "Folder PATH listing form volume" wide
        $odbc = "Public\\AppData\\Local\\Microsoft\\ODBC\\Plugin" wide
        $decoy1 = "SQLGetCursorNameExW" ascii
        $decoy2 = "lame_set_out_sample" ascii
        $rtti1 = ".?AVCManagerObject@@" ascii
        $rtti2 = ".?AVCUDTCC@@" ascii
        $xor_tag = { 33 39 22 39 3E 3D 31 58 } // "kazafei\0" XOR 0x58
    condition:
        uint16(0) == 0x5A4D and
        (2 of ($vm1, $vm2, $typo, $odbc) or
        ($decoy1 and $decoy2 and ($rtti1 or $rtti2)) or
        ($xor_tag and ($rtti1 or $rtti2)))
}

rule APT_EvasivePanda_MgBot_Plugin_WeChat_wcdbcrk {
    meta:
        description = "Detects MgBot 2024 WeChat WCDB decryptor plugin (wcdbcrk.dll) with misspelled MangerPath export and wow64ext"
        author = "mgbot-endpoint-audit-kit community"
        date = "2026-12-22"
        malware_family = "MgBot"
        reference_sha256 = "A48B69BAB4C85A1AAE4D7D86109760D427EE72D1E0CEFE9182E4D3BC3D08F019"
    strings:
        $dll = "wcdbcrk.dll" ascii
        $typo_exp = "MangerPath" ascii
        $abi1 = "ModuleStart" ascii
        $abi2 = "ModuleStart64" ascii
        $w64_1 = "ReadProcessMemory64" ascii
        $w64_2 = "SetLastErrorFromX64Call" ascii
    condition:
        uint16(0) == 0x5A4D and
        ($dll or $typo_exp) and $abi1 and $abi2 and ($w64_1 or $w64_2)
}

rule APT_EvasivePanda_MgBot_Plugin_AgentPwd_Mycj {
    meta:
        description = "Detects MgBot 2024 credential stealer (agentpwd.dll) with Mycj/GetpwdAndScanlog PDB or hardcoded ZIP password"
        author = "mgbot-endpoint-audit-kit community"
        date = "2026-12-22"
        malware_family = "MgBot"
        reference_sha256 = "14A76E9734AA74C11CBE18D035DCB1D584319F9C9BB3725F59A1A28BB4614CF7"
    strings:
        $pdb1 = "Mycj\\GetpwdAndScanlog" ascii nocase
        $pdb2 = "agentpwd.pdb" ascii nocase
        $pwd  = "45aaAbcee89E_54ddfE" ascii
        $bssl = "pc_jin\\Desktop\\boringssl" ascii nocase
        $abi1 = "ModuleStart" ascii
        $abi2 = "ModuleStart64" ascii
        $lnk  = "LinkStart" ascii
    condition:
        uint16(0) == 0x5A4D and
        ($pwd or $pdb1 or ($pdb2 and $abi1) or ($bssl and $abi1 and $abi2 and $lnk))
}

rule APT_EvasivePanda_MgBot_Plugin_QQ_qmsdp_2025 {
    meta:
        description = "Detects MgBot April 2025 QQ (nt_qq) stealer plugin (qmsdp.dll) combining ModuleStart64, wow64ext, and PEAnalysisFromMemory"
        author = "mgbot-endpoint-audit-kit community"
        date = "2026-12-22"
        malware_family = "MgBot"
        reference_sha256 = "E4DFDFEE9EF1B0AC9555876A45949CA4731D2DF7C4D23330305F47F3BC419788"
    strings:
        $dll = "qmsdp.dll" ascii
        $abi1 = "ModuleStart" ascii
        $abi2 = "ModuleStart64" ascii
        $rtti1 = ".?AVPEAnalysisBase@@" ascii
        $rtti2 = ".?AVPEAnalysisFromMemory@@" ascii
        $w64 = "ReadProcessMemory64" ascii
    condition:
        uint16(0) == 0x5A4D and
        $abi1 and $abi2 and ($dll or ($rtti1 and $rtti2 and $w64))
}

rule APT_EvasivePanda_MgBot_Plugin_USB_sebasek {
    meta:
        description = "Detects MgBot USB/removable-media stealer plugin (sebasek.dll / UsbMovePl.dll)"
        author = "mgbot-endpoint-audit-kit community"
        date = "2026-12-22"
        malware_family = "MgBot"
        reference_sha256 = "0746D65531C221E56E17B5DAC50B6A37571BBE280A1AE0E437867544A792DD9D"
    strings:
        $dll = "UsbMovePl.dll" ascii
        $abi1 = "ModuleStart" ascii
        $abi2 = "ModuleStart64" ascii
        $lnk = "LinkStart" ascii
        $ap = "ibsensoftware.com" ascii
    condition:
        uint16(0) == 0x5A4D and
        $dll and $abi1 and $abi2 and ($lnk or $ap)
}

rule APT_EvasivePanda_MgBot_Plugin_Generic_ABI {
    meta:
        description = "Broad hunter for MgBot plugins sharing ModuleStart/ModuleStart64 exports and known internal DLL names (pRsm, Cbmrpa, Kstrcs, MaGoo, jsontl, mailLFPassword, zydgzww)"
        author = "mgbot-endpoint-audit-kit community"
        date = "2026-12-22"
        malware_family = "MgBot"
    strings:
        $abi1 = "ModuleStart" ascii
        $abi2 = "ModuleStart64" ascii
        $n1 = "pRsm.dll" ascii
        $n2 = "Cbmrpa.dll" ascii
        $n3 = "Kstrcs.dll" ascii
        $n4 = "MaGoo.dll" ascii
        $n5 = "jsontl.dll" ascii
        $n6 = "mailLFPassword.dll" ascii
        $n7 = "zydgzww.dll" ascii
        $r_sky = ".?AVCSkyDbSql@@" ascii
        $r_neb = ".?AVCJsonObject@neb@@" ascii
        $r_cab = ".?AVCCabinet@@" ascii
    condition:
        uint16(0) == 0x5A4D and
        $abi1 and $abi2 and (any of ($n*) or any of ($r_*))
}
