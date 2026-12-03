# Threat Hunt Report 001: Living-off-the-Land Post-Compromise Discovery
**Hunt Identifier:** TH-2026-001 | **Project Code:** CDL-DET-V2  
**Author:** Lead Threat Hunter, Cyberion Defense Labs  
**Target MITRE ATT&CK Techniques:** T1082 (System Information Discovery), T1087.001 (Local Account Discovery), T1018 (Remote System Discovery)  
**Execution Date:** 2026-11-28 | **Hunt Status:** Completed — Confirmed (True Positive)  

---

## 1. Executive Summary

This structured threat hunt investigated the presence of rapid internal reconnaissance conducted via native Windows binaries (Living-off-the-Land Binaries / LOLBins) on internal corporate endpoints. Adversaries routinely leverage built-in system tools immediately following initial compromise to orient themselves, locate domain controllers, and identify privileged accounts without introducing foreign binaries that might alert traditional antivirus solutions.

The hunt confirmed malicious post-exploitation reconnaissance within the target enterprise telemetry, identifying a compromised workstation (`WKSTN-FIN-042`) where an adversary executed seven distinct discovery commands within a 140-second window following an interactive logon session.

---

## 2. Hunt Hypothesis

> **Hypothesis:**  
> An adversary who has gained access to an internal workstation is actively enumerating local system configurations, network trust relationships, domain controllers, and high-privilege user groups by executing a rapid sequence of native discovery utilities (`whoami.exe`, `net.exe`, `nltest.exe`, `systeminfo.exe`, `ipconfig.exe`, `tasklist.exe`) within a temporal cluster of under 5 minutes from a single parent process context.

---

## 3. Data Sources & Hunting Methodology

### 3.1 Telemetry Sources
* **Endpoint Telemetry:** Microsoft Sysmon (`Microsoft-Windows-Sysmon/Operational`, Event ID 1: Process Creation).
* **Identity Audit:** Windows Security Event Log (Event ID 4624: Successful Logon, Event ID 4688: Process Creation with Command Line Auditing enabled).
* **Reference Dataset:** Mordor Adversary Emulation Dataset (`empire_lateral_movement_wmi.json` / EVTX-ATTACK-SAMPLES).

### 3.2 Hunting Query Logic (SPL / KQL / Pandas Representation)

#### KQL Analytic Query
```kql
let ReconBinaries = dynamic(["whoami.exe", "net.exe", "net1.exe", "nltest.exe", "systeminfo.exe", "ipconfig.exe", "tasklist.exe", "route.exe", "arp.exe"]);
SysmonEvents
| where EventID == 1
| extend ProcessName = tolower(tostring(split(Image, @"\")[ -1]))
| where ProcessName in (ReconBinaries)
| summarize 
    UniqueCommandCount = dcount(ProcessName),
    CommandsExecuted = make_set(CommandLine),
    FirstSeen = min(UtcTime),
    LastSeen = max(UtcTime),
    TimeDeltaSeconds = datetime_diff('second', max(UtcTime), min(UtcTime))
  by Computer, User, ParentProcessGuid, ParentImage
| where UniqueCommandCount >= 4 and TimeDeltaSeconds <= 300
| order by UniqueCommandCount desc
```

### 3.3 Analytic Approach
1. Filter all Sysmon Event 1 logs for command-line execution of native discovery utilities.
2. Group events by `Computer`, `User`, and `ParentProcessGuid`.
3. Apply a time-window threshold ($\Delta t \le 300\text{ seconds}$) and a cardinality filter ($\ge 4$ distinct discovery utilities executed in sequence).
4. Filter out routine IT inventory scripts and software installation orchestrators via baseline whitelisting (e.g. SCCM client inventory scripts running under `NT AUTHORITY\SYSTEM`).

---

## 4. Evidence & Detailed Findings

Analysis of host `WKSTN-FIN-042` (`10.0.4.42`) revealed a burst of discovery activity initiated under the compromised account `CORP\m_turner` originating from an interactive command prompt spawned by a suspicious macro payload.

### 4.1 Chronological Execution Timeline

| Timestamp (UTC) | Event ID | Process Image | Command Line | User | Parent Image |
|---|---|---|---|---|---|
| `2026-11-28 10:14:10` | Sysmon 1 | `C:\Windows\System32\whoami.exe` | `whoami /all` | `CORP\m_turner` | `cmd.exe` (PID 4812) |
| `2026-11-28 10:14:28` | Sysmon 1 | `C:\Windows\System32\ipconfig.exe` | `ipconfig /all` | `CORP\m_turner` | `cmd.exe` (PID 4812) |
| `2026-11-28 10:14:49` | Sysmon 1 | `C:\Windows\System32\net.exe` | `net user /domain` | `CORP\m_turner` | `cmd.exe` (PID 4812) |
| `2026-11-28 10:15:05` | Sysmon 1 | `C:\Windows\System32\net.exe` | `net group "Domain Admins" /domain` | `CORP\m_turner` | `cmd.exe` (PID 4812) |
| `2026-11-28 10:15:32` | Sysmon 1 | `C:\Windows\System32\nltest.exe` | `nltest /dclist:CORP` | `CORP\m_turner` | `cmd.exe` (PID 4812) |
| `2026-11-28 10:16:01` | Sysmon 1 | `C:\Windows\System32\tasklist.exe` | `tasklist /v` | `CORP\m_turner` | `cmd.exe` (PID 4812) |
| `2026-11-28 10:16:30` | Sysmon 1 | `C:\Windows\System32\systeminfo.exe`| `systeminfo` | `CORP\m_turner` | `cmd.exe` (PID 4812) |

### 4.2 Forensic Analysis of Findings
* **Temporal Clustering:** 7 distinct discovery commands executed within **140 seconds**.
* **Attacker Intent:**
  1. `whoami /all`: Enumerating token privileges (checking for `SeDebugPrivilege` or local admin rights).
  2. `net group "Domain Admins" /domain`: Identifying target accounts for credential harvesting.
  3. `nltest /dclist:CORP`: Locating primary Domain Controllers for subsequent Kerberoasting and lateral movement.
  4. `tasklist /v`: Checking for running EDR/AV security software (e.g. `MsMpEng.exe`, `Cortex.exe`).

### 4.3 Negative & Ruled-Out Findings (Honest Scope Reporting)
Per SOC hunting standards, benign hypotheses and parallel leads checked during this hunt were explicitly recorded:
* **Developer Subnet (`WKSTN-DEV-003`, `CORP\j_doe`):** Observed `ipconfig /all` at `09:00:01 UTC` without accompanying privilege/domain enumeration (`net group`, `nltest`). **Ruled out** as routine developer network troubleshooting (cardinality = 1, below threshold $\ge 4$).
* **HR Workstation (`WKSTN-HR-011`, `NT AUTHORITY\SYSTEM`):** Observed automated PowerShell execution at `08:05:12 UTC` under `CcmExec.exe` referencing `C:\Windows\CCM\Cache\pkg04\install.ps1`. **Ruled out** as authorized MECM/SCCM software deployment.
* **Scheduled Task Persistence via `schtasks.exe` on `WKSTN-DEV-*`:** Zero anomalous scheduled task creations observed outside the `WKSTN-FIN-042` compromise window.

---

## 5. Conclusion & Operational Hand-Off

* **Hunt Conclusion:** **CONFIRMED (True Positive)**.
* **Incident Escalation:** Handed off directly to the Incident Response team; escalated into **Incident Case Report CDL-INC-2026-001**.
* **Detection Engineering Recommendations:**
  1. Author a production behavioral threshold rule: *"Alert when $\ge 4$ unique discovery LOLBins execute under the same user session within 300 seconds"*.
  2. Implement alert suppression for approved SCCM hardware/software inventory scheduled jobs.
