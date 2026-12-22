/*
    This Yara ruleset is under the GNU-GPLv2 license (http://www.gnu.org/licenses/gpl-2.0.html) and open to any user or organization, as    long as you use it under this license.
*/

rule rclone_cloud_sync_tool {
    meta:
        author = "ZweeTy23 (AI-assisted)"
        description = "Detects rclone, a cloud-sync CLI frequently abused by ransomware operators to exfiltrate data"
        reference = "https://github.com/rclone/rclone"
        date = "2026-12-22"
        version = "0.1"
    strings:
        $x1 = "github.com/rclone/rclone/" ascii
        $s1 = "rclone/backend/" ascii
        $s2 = "rclone/fs/operations" ascii
        $s3 = "rclone/fs/sync" ascii
        $s4 = "rclone.conf" ascii
        $fp1 = "<html" ascii
    condition:
        (uint16(0) == 0x5a4d or uint32(0) == 0x464c457f) and filesize < 100MB and
        ($x1 or 3 of ($s*)) and not $fp1
}