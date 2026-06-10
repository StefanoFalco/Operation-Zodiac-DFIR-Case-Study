# Operation Zodiac - DFIR Case Study

Academic Digital Forensics and Incident Response case study developed for the Computer Forensics and Cyber Crime Analysis course at Politecnico di Torino.

The project reconstructs a simulated ransomware-related compromise involving network intrusion, host artefact analysis, passive OSINT, steganography triage, and static malware reverse engineering. The investigation was performed in a CAINE-based forensic environment with a conservative evidence-handling workflow based on hashing, working copies, traceability, and reproducibility.

This is a public portfolio version of the project. Raw evidence files, packet captures, executable malware samples, extracted payloads, and binary artefacts are intentionally excluded for safety, redistribution, and responsible publication reasons.

## Case overview

Operation Zodiac is a forensic laboratory focused on reconstructing a multi-stage compromise from preserved artefacts.

The original case material included network traffic, Linux authentication logs, system logs, shell history, a ransom image, and a ransomware-like executable.

The investigation aimed to answer the following questions:

- how the attacker accessed the environment;
- which services, accounts, and credentials were involved;
- whether network evidence and host evidence were mutually consistent;
- what role OSINT played in reconstructing the compromise;
- whether steganographic or malware artefacts contained additional evidence;
- how to preserve forensic traceability throughout the analysis.

## Investigation scope

The public repository documents the following activities:

- evidence inventory and hash-based integrity verification;
- chain-of-custody oriented workflow;
- network forensics over FTP, SSH, and HTTP activity;
- FTP brute-force and successful login reconstruction;
- host artefact correlation using authentication logs, system logs, and shell history;
- timeline reconstruction of relevant attacker activity;
- passive OSINT analysis of exposed public information;
- steganography triage over the ransom image;
- static analysis and reverse engineering of the ransomware sample;
- final reporting with validated findings and unresolved evidence clearly separated.

## Methodology

The project follows a forensic workflow designed around repeatability and documentation.

| Phase | Description |
|---|---|
| Evidence handling | Hashing, preservation of originals, use of working copies, and integrity checks |
| Network forensics | Protocol hierarchy, endpoint analysis, FTP command extraction, TCP stream reconstruction, SSH and HTTP correlation |
| Host forensics | Authentication-log analysis, bash history reconstruction, syslog correlation, and session-window analysis |
| OSINT | Passive review of public traces and attacker operational mistakes |
| Steganography triage | Metadata inspection, string analysis, steghide checks, and candidate passphrase testing |
| Malware static analysis | ELF inspection, strings, readelf, objdump, control-flow review, and key-material reasoning |
| Reporting | Evidence-backed findings, screenshots, notes, and final forensic report |

## Key findings

The final report documents a coherent compromise chain involving:

- FTP brute-force activity and plaintext credential exposure;
- successful authentication as a valid user;
- post-authentication file retrieval activity;
- subsequent SSH activity correlated with host logs;
- HTTP downloads related to the ransomware stage;
- OSINT evidence from publicly exposed attacker-controlled material;
- static malware analysis showing an XOR-based file transformation routine and embedded recovery-relevant material;
- a steganographic item confirmed as present but not fully resolved due to lack of a validated passphrase.

Sensitive values, raw artefacts, executable samples, and binary payloads are not reproduced in this public README.

## Repository contents

Main files and folders:

    Operation_Zodiac_Forensic_Report_Final.pdf
    Lab_03_Forensics___Group Composition Statement.pdf
    draft_pdfs/
    LAB3_OPERATION_ZODIAC/
        00_admin/
        03_hashes/
        04_file_identification/
        05_network_forensics/
        06_host_forensics/
        07_steganography/
        08_malware_static_analysis/
        10_osint/
        11_timeline/
        12_flags/
        13_screenshots/
        14_report/
        15_scripts/
        16_notes/
    README.md
    .gitignore
    .gitattributes

## Main deliverables

- Operation_Zodiac_Forensic_Report_Final.pdf  
  Final forensic report documenting the complete investigation.

- Lab_03_Forensics___Group Composition Statement.pdf  
  Group composition and role statement.

- LAB3_OPERATION_ZODIAC/03_hashes/  
  Integrity and chain-of-custody related material.

- LAB3_OPERATION_ZODIAC/05_network_forensics/  
  Extracted network-forensics outputs and protocol analysis.

- LAB3_OPERATION_ZODIAC/06_host_forensics/  
  Host-log and bash-history analysis outputs.

- LAB3_OPERATION_ZODIAC/07_steganography/  
  Ransom image triage, metadata checks, and steganography notes.

- LAB3_OPERATION_ZODIAC/08_malware_static_analysis/  
  Static-analysis outputs, reverse-engineering notes, and non-executable analysis artefacts.

- LAB3_OPERATION_ZODIAC/10_osint/  
  Passive OSINT notes, tool outputs, and profile review material.

- LAB3_OPERATION_ZODIAC/11_timeline/  
  Final and preliminary timeline reconstruction.

- LAB3_OPERATION_ZODIAC/13_screenshots/  
  Visual evidence of the analysis workflow and relevant findings.

- LAB3_OPERATION_ZODIAC/15_scripts/  
  Python scripts used to parse, extract, and correlate forensic evidence.

- LAB3_OPERATION_ZODIAC/16_notes/  
  Step-by-step investigative notes and reasoning logs.

## Tools and environment

The investigation used a forensic-oriented Linux environment and common DFIR tooling, including:

- CAINE forensic environment;
- Wireshark and TShark;
- Linux command-line utilities such as sha256sum, md5sum, file, stat, xxd, and strings;
- readelf and objdump for ELF static analysis;
- ExifTool and steghide for image and steganography triage;
- passive OSINT tools and manual public-source review;
- structured documentation through forensic notes, screenshots, and final reporting.

## My role

Stefano Falco  
Student ID: 343739  
Role: Report Manager and Legal Advisor

Main responsibilities:

- forensic report structure and documentation strategy;
- evidence traceability and procedural consistency;
- organization of findings, screenshots, notes, and deliverables;
- support for legal, methodological, and evidentiary framing;
- reconstruction of the investigation into a coherent final report.

The project was carried out in cooperation with Alessio Falco, Student ID 339334, acting as Head of Operations and Lead Forensic Investigator.

## Skills demonstrated

This project demonstrates practical experience in:

- Digital Forensics and Incident Response;
- network traffic analysis;
- Linux host artefact analysis;
- evidence preservation and hash verification;
- forensic reporting and chain-of-custody documentation;
- passive OSINT;
- malware static analysis;
- reverse-engineering reasoning;
- technical documentation for security investigations.

## Safety and publication note

This repository is intended as an academic and professional portfolio project.

The public version deliberately excludes:

- original raw evidence;
- packet capture files;
- executable malware samples;
- binary payloads;
- working copies of sensitive artefacts;
- unnecessary archives and backup material.

The purpose is to document the investigation methodology and results without redistributing potentially unsafe or unnecessary material.

## Disclaimer

Operation Zodiac is an academic laboratory scenario. The repository does not describe or target any real production environment. All content is provided for educational, defensive, and portfolio purposes only.

## License

No open-source license has been selected. Reuse, redistribution, or derivative works should be agreed with the project authors.
