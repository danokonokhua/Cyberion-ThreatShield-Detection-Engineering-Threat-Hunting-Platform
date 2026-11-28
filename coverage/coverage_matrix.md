# MITRE ATT&CK Coverage Matrix & Gap Analysis
**Project Code:** CDL-DET-V2 | **Organization:** Cyberion Defense Labs  
**Engagement:** Detection Engineering & Threat Hunting Practice  
**Classification:** Internal Use — Engineering Program | **Version:** 2.0  

---

## 1. Executive Summary & Assessment Methodology

To ensure Cyberion Defense Labs maintains a quantifiable, audit-defensible detection posture, this matrix evaluates our detection content against the **MITRE ATT&CK Enterprise Framework (v14)**. 

### Coverage Scoring Standard
* **Covered (Score 2 / Green):** Validated detection rule deployed in production Sigma format with documented test telemetry and minimal false positive overhead.
* **Partially Covered (Score 1 / Yellow):** Behavior is detected via telemetry and accessible via threat hunt queries, but lacks fully automated alerting or has known blind spots in obfuscated variations.
* **Not Covered (Score 0 / Red):** Critical visibility or telemetry gap identified for the detection engineering backlog.

---

## 2. Technique Coverage Assessment Table (22 Techniques Evaluated)

| Tactic | Technique ID | Technique Name | Coverage Status | Supporting Rule / Hunt ID | Primary Data Source | Detection Rationale & Gap Analysis |
|---|---|---|---|---|---|---|
| **Initial Access** | `T1566.001` | Spearphishing Attachment (Macros) | **Covered** | `c01a2b3c...4015` | Sysmon EID 1 + EID 3 | Correlates Office parent processes spawning script engines followed by network activity. |
| **Execution** | `T1059.001` | PowerShell (Obfuscated & Cradles) | **Covered** | `c8d29b12...e001` | Sysmon EID 1 / WinEvent 4688 | Detects encoded commands (`-enc`), hidden windows, and web client download cradles. |
| **Execution** | `T1047` | Windows Management Instrumentation | **Covered** | `a14c338e...1002` | Sysmon EID 1 | Catches `WmiPrvSE.exe` spawning command shells and script interpreters. |
| **Execution** | `T1218.005` | Mshta Inline Script Execution | **Covered** | `f45091b1...0003` | Sysmon EID 1 | Detects `mshta.exe` executing inline `vbscript:` or remote `.hta` staging. |
| **Persistence** | `T1053.005` | Scheduled Task Creation | **Covered** | `5b6c8a22...1004` | Sysmon EID 1 / WinEvent 4698 | Flags tasks scheduled to execute out of user-writable or temporary directories. |
| **Persistence** | `T1547.001` | Registry Run Keys / Startup Folder | **Covered** | `8192a71e...0005` | Sysmon EID 1 / Sysmon EID 13 | Detects command-line additions to `CurrentVersion\Run` and RunOnce keys. |
| **Privilege Escalation**| `T1055.001` | Dynamic-link Library Injection | **Covered** | `28374619...0010` | Sysmon EID 8 | Monitors `CreateRemoteThread` injected into critical system targets (`svchost`, `explorer`). |
| **Defense Evasion** | `T1070.001` | Clear Windows Event Logs | **Covered** | `9a812734...0009` | Sysmon EID 1 / WinEvent 1102 | Detects `wevtutil.exe` invocations clearing security or application event logs. |
| **Defense Evasion** | `T1036.005` | Masquerading: Match Legitimate Name | **Partially Covered** | Rule `c8d29b12` + Sysmon | Sysmon EID 1 | Catches obvious path anomalies; advanced Unicode spoofing requires ETW file-signature inspection. |
| **Credential Access** | `T1003.001` | OS Credential Dumping: LSASS Memory | **Covered** | `e4b25691...0006`, `3c918a72...0008`| Sysmon EID 10 / ProcessAccess | Detects `PROCESS_VM_READ` access mask (`0x1010`) and tools like ProcDump / Comsvcs. |
| **Credential Access** | `T1558.003` | Steal or Forge Kerberos Tickets (Kerberoasting) | **Covered** | `f1a92845...0007` | WinEvent EID 4769 | Flags TGS requests utilizing legacy weak RC4 encryption (`0x17`) against user SPNs. |
| **Discovery** | `T1082` | System Information Discovery | **Partially Covered** | Threat Hunt 001 | Sysmon EID 1 | Analyzed via LotL hunting queries; threshold rule planned to avoid alert fatigue from IT admin tools. |
| **Discovery** | `T1087.001` | Account Discovery: Local Account | **Partially Covered** | Threat Hunt 001 | Sysmon EID 1 | `net user`, `whoami` tracked; currently hunted manually due to legitimate developer scripts. |
| **Lateral Movement** | `T1543.003` | Windows Service (PsExec / Remote Svc) | **Covered** | `71829304...0011`, `d12e3f4a...5016`| WinEvent EID 7045 + EID 4624 | Multi-stage correlation catching remote network logon followed by immediate service install. |
| **Lateral Movement** | `T1021.002` | SMB / Windows Admin Shares | **Covered** | `84910293...0012` | Sysmon EID 1 / WinEvent 5140 | Detects unauthorized mapping and writing to `C$`, `ADMIN$`, and `IPC$` shares. |
| **Lateral Movement** | `T1021.001` | Remote Desktop Protocol | **Partially Covered** | WinEvent EID 4624 Type 10 | Security Log | Tracks incoming RDP logons; lacks heuristic profiling of abnormal session times or jump-box hops. |
| **Lateral Movement** | `T1078.002` | Valid Accounts: Domain Accounts | **Covered** | `d12e3f4a...5016` | WinEvent EID 4624 | Monitored in correlation with abnormal network logons and rapid privilege escalation. |
| **Command and Control**| `T1105` | Ingress Tool Transfer (LOLBins) | **Covered** | `19283746...0014`, `e23f4a5b...6017`| Sysmon EID 3 + EID 1 | Detects `certutil.exe` establishing external outbound network connections. |
| **Command and Control**| `T1071.004` | DNS C2 & Tunneling | **Covered** | `93847291...0013` | Zeek `dns.log` | Catches high volume of TXT queries and abnormal payload lengths. |
| **Credential Access** | `T1056.001` | Keylogging via API Hooking | **Not Covered** | Detection Backlog (Q1) | Host Telemetry | Requires specialized kernel-level API monitoring or EDR agent driver. |
| **Exfiltration** | `T1048` | Exfiltration Over Alternative Protocol | **Not Covered** | Detection Backlog (Q1) | Network Telemetry | ICMP and raw socket tunneling require dedicated Zeek protocol parsers and flow baselining. |
| **Privilege Escalation**| `T1134` | Access Token Manipulation | **Not Covered** | Detection Backlog (Q2) | ETW Microsoft-TI | Token duplication/impersonation requires ETW Microsoft-Windows-Threat-Intelligence feed. |

---

## 3. Tactic-Level Coverage Summary

```mermaid
pie title MITRE ATT&CK Tactic Distribution of Tested Detections
    "Execution" : 3
    "Persistence" : 2
    "Credential Access" : 3
    "Defense Evasion" : 2
    "Lateral Movement" : 3
    "Command and Control" : 2
    "Correlation (Multi-Tactic)" : 3
```

* **Total Assessed Techniques:** 22
* **Covered (Score 2):** 15 (68.2%)
* **Partially Covered (Score 1):** 4 (18.2%)
* **Not Covered (Score 0):** 3 (13.6%)
* **Tactics Addressed:** 7 distinct tactics (Initial Access, Execution, Persistence, Privilege Escalation, Defense Evasion, Credential Access, Lateral Movement, C2).

---

## 4. ATT&CK Navigator Import Instructions

The companion file [`coverage/attack_navigator_layer.json`](file:///c:/Users/okdan/Desktop/Cyber%20Security%20Road%20Map/Internmo_files/Project%20files/Cyberion%20ThreatShield%20Detection%20Engineering%20&%20Threat%20Hunting%20Platform/coverage/attack_navigator_layer.json) is fully compliant with the MITRE ATT&CK Navigator schema:

1. Navigate to the official online [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/).
2. Select **Open Existing Layer** $\rightarrow$ **Upload from local file**.
3. Select `attack_navigator_layer.json`.
4. The matrix will render with interactive color coding (Green for production rules, Yellow for hunts/partial, Red for engineering backlog), complete with rule UUID comments.
