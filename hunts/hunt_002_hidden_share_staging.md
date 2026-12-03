# Threat Hunt Report 002: Anomalous Lateral Staging via Hidden Admin Shares & Named Pipes
**Hunt Identifier:** TH-2026-002 | **Project Code:** CDL-DET-V2  
**Author:** Lead Threat Hunter, Cyberion Defense Labs  
**Target MITRE ATT&CK Techniques:** T1021.002 (SMB/Windows Admin Shares), T1570 (Lateral Tool Transfer)  
**Technique Coverage Status Prior to Hunt:** **Unruled / Not Covered** (No active production rule)  
**Execution Date:** 2026-11-28 | **Hunt Status:** Completed — Confirmed (True Positive)  

---

## 1. Executive Summary

This threat hunt was designed specifically to target an attack vector **not covered by existing automated detection rules**: lateral movement staging across internal workstations using Server Message Block (SMB) hidden administrative shares (`C$`, `ADMIN$`) and remote Named Pipes without deploying standard, well-known tool names (such as `PSEXESVC.exe`).

Adversaries increasingly evade file-name-based service detections by staging payloads with randomized filenames into remote temporary directories or leveraging RPC Named Pipes (such as `\pipe\svcctl` and `\pipe\atsvc`). The hunt successfully identified unauthorized lateral file transfers and RPC pipe binding from an internal jump host (`10.0.4.15`) to a critical database management server (`10.0.4.88`).

---

## 2. Hunt Hypothesis

> **Hypothesis:**  
> An adversary with valid compromised domain credentials is transferring payloads and establishing lateral execution channels directly to remote workstations or servers by mounting hidden administrative shares (`\\Target\ADMIN$\` or `\\Target\C$\`) and binding to remote Service Control Manager RPC pipes (`\pipe\svcctl`), without creating services matching traditional Sysinternals PsExec naming patterns.

---

## 3. Data Sources & Hunting Methodology

### 3.1 Telemetry Sources
* **Network & File Share Audit:** Windows Security Event Log:
  * Event ID 5140: *A network share object was accessed*.
  * Event ID 5145: *A network share object was checked to see whether client can be granted desired access*.
* **Host Inter-Process Telemetry:** Microsoft Sysmon:
  * Event ID 17: *Pipe Created*.
  * Event ID 18: *Pipe Connected*.
* **Reference Dataset:** Splunk BOTS v3 & EVTX-ATTACK-SAMPLES (SMB Lateral Movement samples).

### 3.2 Hunting Query Logic (SPL / KQL)

#### KQL Analytic Query
```kql
// Identify anomalous workstation-to-workstation administrative share writes
SecurityEvents
| where EventID == 5145
| extend ShareName = tostring(EventData.ShareName)
| extend RelativeTargetName = tostring(EventData.RelativeTargetName)
| extend AccessMask = tostring(EventData.AccessMask)
| where ShareName has_any (@"\ADMIN$", @"\C$")
| where RelativeTargetName has_any (@"\Temp\", @"\PerfLogs\", @".exe", @".dll", @".bat", @".ps1")
| where AccessMask has_any ("0x2", "0x120116", "0x1301bf") // WriteData / AppendData
| summarize 
    WriteCount = count(),
    TargetFiles = make_set(RelativeTargetName),
    SourceHosts = make_set(IpAddress),
    Users = make_set(SubjectUserName)
  by Computer, ShareName
| order by WriteCount desc
```

### 3.3 Analytic Approach
1. Filter Windows Security Event 5145 logs for `ADMIN$` or `C$` shares.
2. Filter for write and append access requests (`0x2`, `0x120116`) against executable extensions (`.exe`, `.dll`) or temporary directories.
3. Exclude domain controller replication and enterprise backup server IPs.
4. Cross-reference destination systems with Sysmon Event 18 (*Pipe Connected*) targeting `\pipe\svcctl` around the same timestamp.

---

## 4. Evidence & Detailed Findings

The query returned unauthorized remote file write events targeting server `DB-SRV-01` (`10.0.4.88`) originating from host `WKSTN-FIN-042` (`10.0.4.15`).

### 4.1 Chronological Forensic Evidence

| Timestamp (UTC) | Source IP | Dest Host | Event ID | Share / Pipe Target | Access / Details |
|---|---|---|---|---|---|
| `2026-11-28 10:28:14` | `10.0.4.15` | `DB-SRV-01` | WinEvent 5140 | `\\*\ADMIN$` | Network share accessed by `CORP\m_turner` |
| `2026-11-28 10:28:16` | `10.0.4.15` | `DB-SRV-01` | WinEvent 5145 | `ADMIN$\Temp\73fba8.exe` | Access Request: `0x2` (WriteData) — Dropped staging binary |
| `2026-11-28 10:28:20` | `10.0.4.15` | `DB-SRV-01` | Sysmon 18 | `\pipe\svcctl` | Connected to Service Control Manager RPC interface |
| `2026-11-28 10:28:22` | Local | `DB-SRV-01` | WinEvent 7045 | `ServiceName: svc_winupd` | ImagePath: `C:\Windows\Temp\73fba8.exe` |

### 4.2 Analysis & Evasion Attribution
* **Evasion Tactic:** The adversary avoided using standard Sysinternals binary names (`PSEXESVC.exe`). Instead, they generated a randomized 6-character hex executable (`73fba8.exe`) and registered a custom service disguised as `svc_winupd`.
* **Tool Profile:** The signature matches an Impacket `psexec.py` or Cobalt Strike remote execution payload executed via SMB and RPC.
* **Corroborating Telemetry:** Confirmed that host `10.0.4.15` was the same workstation flagged in Threat Hunt 001, proving lateral propagation.

### 4.3 Negative & Ruled-Out Findings
* **Mail Gateway DNS TXT Queries (`10.0.1.25`):** Checked Zeek `dns.log` for covert DNS-based lateral coordination or exfiltration; observed `_dmarc.microsoft.com` TXT lookup at `1732785000.000` from `10.0.1.25`. **Ruled out** as standard DMARC mail authentication.
* **Workstation-to-Workstation `IPC$` Enumeration:** Queried Windows Security Event 5140/5145 across HR and Dev subnets (`10.0.4.11`, `10.0.4.12`) for unauthorized `C$` writes; **negative result** (only standard domain controller replication and machine account Kerberos renewals `WKSTN-HR-011$` observed).

---

## 5. Conclusion & Action Items

* **Hunt Conclusion:** **CONFIRMED (True Positive)**.
* **Incident Escalation:** Linked into **Incident Case Report CDL-INC-2026-002**.
* **Content Engineering Impact:**
  * Created new production rule `rules/lateral_movement/win_lateral_movement_smb_admin_share_access.yml` (`UUID: 84910293-1829-4721-a182-948172630012`) to permanently close this visibility gap.
  * Recommended enabling Advanced Audit Policy: `Audit Detailed File Share` (Success/Failure) across all tier-1 database and application servers.
