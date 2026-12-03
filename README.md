# Cyberion ThreatShield Detection Engineering & Threat Hunting Platform
**Program:** Internmo Cybersecurity Internship Capstone Project  
**Candidate Name:** Daniel Okonohua | **Intern Candidate ID:** Inter3752  
**Project Code:** CDL-DET-V2 | **Version:** 2.0  
**Organization:** Cyberion Defense Labs — Managed Security Services  
**Track:** Individual Contributor (IC) — Detection Engineering & SOC Operations  
**Final PDF Report:** [**`Internmo_Cybersecurity_Final_Project_Report_Inter3752.pdf`**](Internmo_Cybersecurity_Final_Project_Report_Inter3752.pdf)  

---

## 1. Project Overview

The **Cyberion ThreatShield** project represents the complete operational work product of a Detection Engineer and Threat Hunter assigned to modernize, systematize, and validate the detection posture for Cyberion Defense Labs. 

This repository replaces informal, tribal SOC detection logic with a **defensible, version-controlled library of MITRE ATT&CK-mapped detection rules, empirical threat hunts, forensic incident case reports, and operational incident response playbooks**. Every detection and claim in this repository is mapped to observable telemetry from real-world adversary emulation datasets.

---

## 2. Repository Architecture

```text
├── README.md                           # Master project guide and engagement status
├── docs/                               # Core foundational documentation
│   ├── 01_data_dictionary.md           # Field schemas and detection significance (Sysmon, WinEvent, Zeek)
│   ├── 02_methodology.md               # Empirical research, testing, and telemetry acquisition workflow
│   ├── 02_ioc_research_notes.md        # Indicators of Compromise catalog and operationalization
│   └── 03_executive_summary.md         # Business-oriented posture assessment for leadership
├── rules/                              # 17 Production Sigma Detection Rules (.yml)
│   ├── execution/                      # T1059 (PowerShell), T1047 (WMI), T1218 (Mshta)
│   ├── persistence/                    # T1053 (Scheduled Tasks), T1547 (Run Keys)
│   ├── credential_access/              # T1003 (LSASS Memory), T1558 (Kerberoasting)
│   ├── lateral_movement/               # T1543 (PsExec/Services), T1021 (Admin Shares)
│   ├── defense_evasion/                # T1070 (Log Clearing), T1055 (Process Injection)
│   ├── command_and_control/            # T1071 (DNS Tunneling), T1105 (Certutil Ingress)
│   └── correlation/                    # Multi-stage event correlation rules (3 rules)
├── coverage/                           # ATT&CK Mapping & Assessment
│   ├── attack_navigator_layer.json    # Machine-readable MITRE ATT&CK Navigator Layer
│   └── coverage_matrix.md              # Coverage status (Covered, Partially Covered, Not Covered)
├── hunts/                              # Structured Threat Hunting Campaigns
│   ├── hunt_001_lotl_reconnaissance.md # Hypothesis-driven hunt: Living-off-the-Land post-compromise
│   └── hunt_002_hidden_share_staging.md# Technique hunt: Lateral staging via hidden admin shares
├── incidents/                          # Full-Lifecycle Forensic Incident Case Reports
│   ├── case_001_lsass_credential_theft.md # Case 001: Macro execution to LSASS dumping
│   └── case_002_winrm_lateral_movement.md # Case 002: Pass-the-Hash to C2 beaconing
├── playbooks/                          # Standard Operating Procedures & Response Playbooks
│   ├── ir_playbook_credential_compromise.md
│   ├── ir_playbook_lateral_movement.md
│   └── ir_playbook_c2_beaconing.md
├── tuning/                             # Detection Quality & False Positive Tuning Passes
│   └── fp_tuning_log.md                # Before/After rule adjustments and trade-off analysis
├── presentation/                       # Executive Presentation Deck
│   └── executive_briefing_slides.md    # Summary deck for CISO / Director of SecOps
└── data/                               # Telemetry reference datasets
```

---

## 3. Engagement Deliverables & Milestone Status

| Deliverable | PRD Target | Status | Location |
|---|---|---|---|
| **Data Dictionary** | 3+ Telemetry sources documented | **Completed** | [`docs/01_data_dictionary.md`](file:///c:/Users/okdan/Desktop/Cyber%20Security%20Road%20Map/Internmo_files/Project%20files/Cyberion%20ThreatShield%20Detection%20Engineering%20&%20Threat%20Hunting%20Platform/docs/01_data_dictionary.md) |
| **Detection Rule Library** | 15+ Sigma rules (3+ correlation) | **Completed (17 Rules)** | [`rules/`](file:///c:/Users/okdan/Desktop/Cyber%20Security%20Road%20Map/Internmo_files/Project%20files/Cyberion%20ThreatShield%20Detection%20Engineering%20&%20Threat%20Hunting%20Platform/rules/) |
| **ATT&CK Coverage Matrix** | 20+ techniques across 4+ tactics | **Completed (22 Techniques)** | [`coverage/coverage_matrix.md`](file:///c:/Users/okdan/Desktop/Cyber%20Security%20Road%20Map/Internmo_files/Project%20files/Cyberion%20ThreatShield%20Detection%20Engineering%20&%20Threat%20Hunting%20Platform/coverage/coverage_matrix.md) |
| **Navigator Layer JSON** | Schema-compliant Layer JSON | **Completed** | [`coverage/attack_navigator_layer.json`](file:///c:/Users/okdan/Desktop/Cyber%20Security%20Road%20Map/Internmo_files/Project%20files/Cyberion%20ThreatShield%20Detection%20Engineering%20&%20Threat%20Hunting%20Platform/coverage/attack_navigator_layer.json) |
| **Threat Hunt Reports** | 2+ Hypothesis-driven hunts | **Completed (2 Hunts)** | [`hunts/`](file:///c:/Users/okdan/Desktop/Cyber%20Security%20Road%20Map/Internmo_files/Project%20files/Cyberion%20ThreatShield%20Detection%20Engineering%20&%20Threat%20Hunting%20Platform/hunts/) |
| **IOC Research Notes** | Cataloged CTI & Operationalization | **Completed** | [`docs/02_ioc_research_notes.md`](file:///c:/Users/okdan/Desktop/Cyber%20Security%20Road%20Map/Internmo_files/Project%20files/Cyberion%20ThreatShield%20Detection%20Engineering%20&%20Threat%20Hunting%20Platform/docs/02_ioc_research_notes.md) |
| **Incident Case Reports** | 2+ Full lifecycle forensic reports | **Completed (2 Reports)** | [`incidents/`](file:///c:/Users/okdan/Desktop/Cyber%20Security%20Road%20Map/Internmo_files/Project%20files/Cyberion%20ThreatShield%20Detection%20Engineering%20&%20Threat%20Hunting%20Platform/incidents/) |
| **IR Playbooks** | 3+ Incident response playbooks | **Completed (3 Playbooks)**| [`playbooks/`](file:///c:/Users/okdan/Desktop/Cyber%20Security%20Road%20Map/Internmo_files/Project%20files/Cyberion%20ThreatShield%20Detection%20Engineering%20&%20Threat%20Hunting%20Platform/playbooks/) |
| **FP Tuning Log** | 3+ Documented rule tuning passes | **Completed (3 Passes)** | [`tuning/fp_tuning_log.md`](file:///c:/Users/okdan/Desktop/Cyber%20Security%20Road%20Map/Internmo_files/Project%20files/Cyberion%20ThreatShield%20Detection%20Engineering%20&%20Threat%20Hunting%20Platform/tuning/fp_tuning_log.md) |
| **Executive Summary** | Non-technical business report | **Completed** | [`docs/03_executive_summary.md`](file:///c:/Users/okdan/Desktop/Cyber%20Security%20Road%20Map/Internmo_files/Project%20files/Cyberion%20ThreatShield%20Detection%20Engineering%20&%20Threat%20Hunting%20Platform/docs/03_executive_summary.md) |
| **Methodology Document** | Empirical verification & provenance | **Completed** | [`docs/02_methodology.md`](file:///c:/Users/okdan/Desktop/Cyber%20Security%20Road%20Map/Internmo_files/Project%20files/Cyberion%20ThreatShield%20Detection%20Engineering%20&%20Threat%20Hunting%20Platform/docs/02_methodology.md) |
| **Executive Slide Deck** | 10-slide PowerPoint & Markdown deck | **Completed (`.pptx` + `.md`)** | [`presentation/Cyberion_ThreatShield_Executive_Briefing.pptx`](presentation/Cyberion_ThreatShield_Executive_Briefing.pptx) |
| **Rule Validation Evidence** | 100% of rules tested against logs | **Completed (17/17 PASS, 0 FP)** | [`docs/04_rule_validation_evidence.md`](docs/04_rule_validation_evidence.md) |
| **Severity Rationale** | Separate rationale per rule | **Completed (17 Rules)** | [`docs/05_severity_rationale.md`](docs/05_severity_rationale.md) |
| **Telemetry & Test Harness** | Sample logs + Python/Jupyter | **Completed (39 Events + Notebook)** | [`scripts/validate_rules.py`](scripts/validate_rules.py) & [`notebooks/log_analysis_and_rule_validation.ipynb`](notebooks/log_analysis_and_rule_validation.ipynb) |

---

## 4. Telemetry Datasets Utilized

* **The Mordor Project (OTRF):** Pre-recorded JSON security events simulating APT adversary emulation (APT29 Day 1 & Day 2).
* **EVTX-ATTACK-SAMPLES:** Real Windows Event logs specifically mapped to ATT&CK techniques (LSASS dump, Kerberoasting, Service installation).
* **Splunk BOTS (Boss of the SOC v3):** Multi-telemetry datasets providing realistic enterprise background noise combined with true positive attack threads.
