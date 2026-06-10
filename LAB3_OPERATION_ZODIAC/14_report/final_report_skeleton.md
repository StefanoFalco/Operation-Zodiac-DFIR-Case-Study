# LAB3 Operation Zodiac - Computer Forensics Report

## 1. Executive Summary

This report documents the forensic analysis of the Operation Zodiac evidence set. The investigation reconstructed a multi-stage compromise involving FTP brute force, FTP data exfiltration, SSH pivoting, host-side command execution, OSINT correlation, steganographic analysis, and ransomware static reverse engineering.

Five flags were confirmed. One steganographic payload was confirmed but remains unresolved because the correct passphrase was not identified.

## 2. Evidence Intake and Integrity

### Artefacts Received

- network.pcap
- auth.log
- syslog
- bash_history.copy
- ransomware
- ransome.jpg

### Integrity

SHA-256 hashes were computed before analysis. Original evidence was preserved and working copies were used for investigation.

Reference files:
- 03_hashes/sha256_original_evidence.txt
- 03_hashes/chain_of_custody_initial.csv

## 3. Network Forensics

### Initial PCAP Survey

The PCAP revealed FTP, SSH and HTTP activity between the main hosts:

- Attacker: 192.168.1.90
- Victim/server: 192.168.1.92

### FTP Brute Force

The FTP analysis identified 207 PASS attempts:
- 205 failed logins
- 2 successful logins as alice

### Flag 1

`CTF{FTP_S3nd_P141nt3xt_Cr3ds}`

This flag was accepted as valid because it corresponds to FTP response code 230 Login successful.

## 4. FTP Post-Authentication and SSH Pivot

After successful FTP authentication, the attacker retrieved:

- id_rsa_backup
- flag2.txt

### Flag 2

`CTF{Bad_B4ckup_Habits_Di3_Hard}`

This was recovered from the FTP data channel.

The later SSH public-key login as alice from 192.168.1.90 is consistent with use of the retrieved SSH key.

## 5. Host Forensics

The bash history reconstructed attacker commands, including download of the ransomware binary and the ransom note image.

### Flag 3

`CTF{y0u_w1ll_n3v3r_c4tch_m3}`

This flag was recovered from bash_history.copy and correlated with the SSH session and HTTP downloads.

## 6. Steganography

The image ransome.jpg contains:

- JPEG comment: Something is HIDEing in the deep...
- XMP/PDF Author: Zero-Day-Zodiac
- embedded steghide file: flag_steghide.txt

The payload is encrypted and compressed. Multiple candidate passphrases were tested, but no successful extraction was obtained.

Status: unresolved/open item.

## 7. OSINT Investigation

The handle Zero-Day-Zodiac led to public OSINT findings, especially the GitHub repository Zodiac-Project.

Git history revealed a deleted Base64 _SYS_BLOCK containing sensitive client-side data.

### Flag 4

`CTF{WH0_V4L1D4T3S_ON_CL1ENT_S1D3}`

This flag was recovered from GitHub history.

## 8. Malware Static Analysis

The ransomware binary is a stripped ELF x86-64 PIE executable dynamically linked against libc.

Important functions:
- getenv
- popen
- fopen
- fread
- fwrite
- strstr
- strcspn

Static analysis showed that the binary:
- reads the USER environment variable;
- builds a find command;
- enumerates files;
- skips paths containing ransomware;
- reads and writes file contents;
- applies a byte-wise XOR transformation.

## 9. Malware Reverse Engineering

The reverse engineering phase identified an XOR-based file transformation using embedded key material.

The inferred transformation is:

`output_byte = input_byte XOR key_A[i] XOR key_B[i % 41]`

### Flag 5

`CTF{X0R_D3crypt10n_K3y_2026_S3cur3_Log1c}`

The closing brace is inferred from the expected CTF format and key-length relationship.

## 10. Final Timeline

See:

- 11_timeline/final_incident_timeline.csv

## 11. Confirmed Flags

| Flag | Domain | Value |
|---|---|---|
| 1 | Network/FTP | CTF{FTP_S3nd_P141nt3xt_Cr3ds} |
| 2 | FTP Data / Host Pivot | CTF{Bad_B4ckup_Habits_Di3_Hard} |
| 3 | Host/Bash History | CTF{y0u_w1ll_n3v3r_c4tch_m3} |
| 4 | OSINT/GitHub History | CTF{WH0_V4L1D4T3S_ON_CL1ENT_S1D3} |
| 5 | Malware/Reverse Engineering | CTF{X0R_D3crypt10n_K3y_2026_S3cur3_Log1c} |

## 12. Open Items

The steghide payload in ransome.jpg is confirmed but unresolved. No stego flag is registered.

## 13. Safety and Limitations

- The ransomware was not executed in CAINE.
- ldd was not used on the untrusted binary.
- No blind steghide brute force was performed.
- OSINT was passive only.
- Replit/OAuth/login-based flows were not authorized.
