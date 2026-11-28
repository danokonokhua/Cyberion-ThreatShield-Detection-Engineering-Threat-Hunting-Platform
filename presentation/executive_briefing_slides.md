# Final Executive Presentation Deck: Detection Engineering & Threat Hunting
**Project Code:** CDL-DET-V2 | **Organization:** Cyberion Defense Labs  
**Engagement:** Detection Posture Modernization & Operationalization  
**Audience:** Director of Security Operations, CISO, and SOC Operations Leads  

---

## Slide 1: Title & Purpose
### Cyberion ThreatShield: Detection Engineering & Threat Hunting Modernization
* **Speaker:** Lead Detection Engineer & Threat Hunter
* **Context:** 4-Week Sprint Deliverables (Engagement CDL-DET-V2)
* **Core Message:** Transforming tribal, undocumented detection into an audit-defensible, MITRE ATT&CK-aligned detection and hunting practice.

---

## Slide 2: The Challenge (Where We Started)
* **The Problem:**
  * Detections were ad-hoc, informal, and unversioned.
  * Zero visibility into MITRE ATT&CK coverage gaps.
  * High alert noise and analyst fatigue from untuned heuristics.
  * Incidents investigated reactively without standard response playbooks.
* **The Goal:** A quantifiable, empirically tested detection baseline mapped to real attacker telemetry.

---

## Slide 3: Telemetry Architecture & Data Foundations
* **Three Core Observability Pillars (Data Dictionary Complete):**
  1. **Endpoint Telemetry:** Microsoft Sysmon (Process Creation EID 1, Network Connect EID 3, Injection EID 8, ProcessAccess EID 10).
  2. **Identity & Authentication:** Windows Security Log (Logon Types 4624, Special Privileges 4672, Kerberoasting 4769, Service Installs 7045).
  3. **Network Telemetry:** Zeek (Bro) Protocol Logs (Session tracking `conn.log`, DGA/Tunneling `dns.log`, SSL/JA3 `ssl.log`).
* **Cross-Source Normalization:** Unified schema mapping connecting host process GUIDs to network connections and authentication sessions.

---

## Slide 4: Detection Rule Engineering (17 Production Sigma Rules)
* **Portable, Open-Source Detection Standard:** Sigma Generic YAML Schema.
* **Tactical Breakdown:**
  * *Execution (3 rules):* PowerShell cradles (`T1059.001`), WMI spawning interpreters (`T1047`), Mshta inline scripts (`T1218.005`).
  * *Persistence (2 rules):* Suspicious folder scheduled tasks (`T1053.005`), Registry Run keys (`T1547.001`).
  * *Credential Access (3 rules):* ProcDump/Comsvcs LSASS dump (`T1003.001`), Kerberoasting RC4 (`T1558.003`), Sysmon ProcessAccess `0x1010` (`T1003.001`).
  * *Defense Evasion (2 rules):* Wevtutil log clearing (`T1070.001`), Remote thread injection into svchost (`T1055.001`).
  * *Lateral Movement (2 rules):* PsExec service creation (`T1543.003`), SMB Admin share writes (`T1021.002`).
  * *Command & Control (2 rules):* Zeek DNS TXT tunneling (`T1071.004`), Certutil LOLBin outbound sockets (`T1105`).
* **Multi-Stage Correlation (3 rules):** Macro $\rightarrow$ PowerShell $\rightarrow$ Network; Logon 3 $\rightarrow$ Privileges $\rightarrow$ Service; Certutil $\rightarrow$ Scheduled Task.

---

## Slide 5: MITRE ATT&CK Coverage Matrix
* **Assessed Techniques:** 22 Techniques across 7 Tactics.
* **Current Posture:**
  * **Covered (Score 2 / Green):** 15 Techniques (**68.2%**)
  * **Partially Covered (Score 1 / Yellow):** 4 Techniques (**18.2%**)
  * **Identified Backlog Gaps (Score 0 / Red):** 3 Techniques (**13.6%**)
* **Deliverable:** Live interactive ATT&CK Navigator layer (`attack_navigator_layer.json`) ready for executive audits and client reviews.

---

## Slide 6: Proactive Threat Hunting Campaigns
* **Hunt 001 (Living-off-the-Land Reconnaissance):**
  * *Hypothesis:* Attacker executing rapid sequence of native discovery tools within 5 minutes of logon.
  * *Outcome:* **Confirmed (True Positive)** on `WKSTN-FIN-042`; 7 commands executed in 140s.
* **Hunt 002 (Covert Lateral Staging via Hidden Admin Shares):**
  * *Hypothesis:* Stolen credentials used to stage payloads via `ADMIN$` and `\pipe\svcctl` without PsExec names.
  * *Outcome:* **Confirmed (True Positive)** on `DB-SRV-01`; uncovered randomized dropper `73fba8.exe`. Closed an unruled visibility gap.

---

## Slide 7: Incident Investigations & Forensic Root Cause
* **Case 001 (Phishing to LSASS Dump):**
  * Reconstructed 9-stage forensic timeline from raw Sysmon logs.
  * Root Cause: Unrestricted `.docm` email attachments + disabled Office ASR child process blocking rules.
* **Case 002 (Lateral Movement to Cobalt Strike C2):**
  * Reconstructed network logon to remote service creation to encrypted TLS beaconing.
  * Root Cause: Unsegmented workstation-to-server SMB access + nested Active Directory administrative rights.
* **Business Outcome:** Zero data exfiltration; endpoints isolated and remediated within SLA.

---

## Slide 8: Standardizing Incident Response Playbooks
* **Three Written Operational Playbooks:**
  1. **Playbook 001:** Credential Harvesting & Memory Scraping (Triage, host quarantine, Kerberos/password invalidation, LAPS rotation).
  2. **Playbook 002:** Lateral Movement via SMB & Remote Services (Dual-host isolation, service removal, lateral subnet blocking).
  3. **Playbook 003:** Command & Control (C2) Beaconing & DNS Tunneling (Process termination, perimeter sinkholing, 30-day retro-hunt).
* **Impact:** Drastically reduces MTTR by providing step-by-step checklists for on-shift SOC analysts.

---

## Slide 9: Noise Reduction & Rule Tuning
* **The Reality of False Positives:** Alert fatigue causes real breaches to be missed.
* **Tuning Pass Highlights:**
  * *PowerShell Obfuscation:* Whitelisted approved MECM software distribution paths $\rightarrow$ **98% noise reduction**.
  * *Kerberoasting (RC4):* Filtered machine accounts ending in `$` $\rightarrow$ **Eliminated 1,200 benign events/day**.
  * *LSASS ProcessAccess:* Filtered legitimate OS and Windows Defender handles $\rightarrow$ **Eliminated 8,400 benign events/day**.

---

## Slide 10: Strategic Roadmap & Next Steps
* **Next Quarter Priorities:**
  1. Deploy automated CI/CD pipeline using `sigma-cli` to convert rules to Splunk SPL and Microsoft Sentinel KQL.
  2. Enforce internal firewall network micro-segmentation between user workstations and server subnets.
  3. Ingest Microsoft-Windows-Threat-Intelligence ETW provider to close kernel keylogging and token manipulation gaps.
