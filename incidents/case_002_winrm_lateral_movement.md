# Incident Case Report: CDL-INC-2026-002
**Incident Title:** Stolen Credential Lateral Movement via SMB Hidden Shares and Persistent C2 Beaconing  
**Incident Reference:** CDL-INC-2026-002 | **Project Code:** CDL-DET-V2  
**Lead Investigator:** Lead Incident Response Specialist, Cyberion Defense Labs  
**Affected Assets:** Source: `WKSTN-FIN-042` (`10.0.4.15`) $\rightarrow$ Destination: `DB-SRV-01` (`10.0.4.88`)  
**Severity:** **Critical (P1)** | **Closure Classification:** **True Positive (Confirmed Breach Incident)**  
**Investigation Date:** 2026-11-28  

---

## 1. Executive Summary

Following the initial credential harvesting event documented in Case CDL-INC-2026-001, the adversary utilized the extracted domain credentials (`CORP\m_turner`) to pivot laterally to `DB-SRV-01`, a primary internal database server hosting client financial transaction records.

The adversary mounted the remote administrative share (`\\DB-SRV-01\ADMIN$`), staged a custom executable (`73fba8.exe`), registered a malicious Windows Service (`svc_winupd`), and initiated an encrypted Command-and-Control (C2) beacon to `198.51.100.42` (`c2.cloud-telemetry.net`). The intrusion was intercepted and contained prior to database exfiltration.

---

## 2. Reconstructed Forensic Evidence Timeline

| Timestamp (UTC) | Host / Sensor | Event ID / Source | Entity Involved | Detailed Forensic Evidence |
|---|---|---|---|---|
| `10:24:12` | Domain Controller | WinEvent 4769 | `TargetUserName: MSSQLSvc/...` | Attacker initiates Kerberoasting TGS request using RC4 encryption (`TicketEncryptionType: 0x17`). |
| `10:27:50` | `DB-SRV-01` | WinEvent 4624 | `LogonType: 3` | Network Logon from `10.0.4.15` as `CORP\m_turner` via NTLM auth. |
| `10:27:51` | `DB-SRV-01` | WinEvent 4672 | `SubjectUserName: m_turner` | Special privileges assigned (`SeDebugPrivilege`, `SeImpersonatePrivilege`). |
| `10:28:14` | `DB-SRV-01` | WinEvent 5140 | `ShareName: \\*\ADMIN$` | Network share object accessed from source IP `10.0.4.15` (Threat Hunt 002). |
| `10:28:16` | `DB-SRV-01` | WinEvent 5145 | `RelativeTargetName: Temp\73fba8.exe`| WriteData access granted (`0x2`); staged malicious binary into `C:\Windows\Temp\`. |
| `10:28:20` | `DB-SRV-01` | Sysmon 18 | `\pipe\svcctl` | Connected to Service Control Manager RPC pipe. |
| `10:28:22` | `DB-SRV-01` | WinEvent 7045 | `ServiceName: svc_winupd` | New service created: `ImagePath: C:\Windows\Temp\73fba8.exe`, User: `LocalSystem`. |
| `10:28:25` | `DB-SRV-01` | Sysmon 1 | `73fba8.exe` | Service starts with `NT AUTHORITY\SYSTEM` privileges. |
| `10:28:30` | `DB-SRV-01` | Sysmon 3 | `73fba8.exe` $\rightarrow$ `198.51.100.42:443` | Outbound TLS connection established to malicious C2 server. |
| `10:28:32` | Zeek Sensor | `ssl.log` | `server_name: c2.cloud-telemetry.net`| Client TLS handshake verified; JA3 hash matches Cobalt Strike profile (`6734f374...`). |

---

## 3. MITRE ATT&CK Technique Mapping

```mermaid
flowchart LR
    T1558["T1558.003\nKerberoasting"] --> T1078["T1078.002\nValid Accounts (Logon 3)"]
    T1078 --> T1021["T1021.002\nAdmin Share Staging"]
    T1021 --> T1543["T1543.003\nService Creation"]
    T1543 --> T1071["T1071.001\nEncrypted C2 Beacon"]
```

* **Credential Access:** `T1558.003` (Steal or Forge Kerberos Tickets: Kerberoasting)
* **Lateral Movement:** `T1078.002` (Valid Accounts: Domain Accounts), `T1021.002` (SMB/Windows Admin Shares)
* **Persistence & Privilege Escalation:** `T1543.003` (Create or Modify System Process: Windows Service)
* **Command and Control:** `T1071.001` (Web Protocols: HTTPS / C2 Beaconing)

---

## 4. Root Cause Analysis (RCA)

1. **Network Segmentation Failure:** Workstation VLAN (`10.0.4.0/24`) had direct, unrestricted routing to the Server VLAN (`10.0.4.0/24` / `10.0.8.0/24`) over SMB port 445 and RPC port 135.
2. **Excessive Domain Privileges:** The compromised finance user account had administrative rights over tier-1 database servers due to nested Active Directory group inheritance (`Finance-Admins` nested under `Server-Operators`).
3. **Absence of Network-Level Micro-Segmentation:** Host-based Windows Firewalls were disabled via Group Policy on internal servers, allowing unrestricted inbound SMB connections.

---

## 5. Scope & Business Impact

* **Compromised Tier-1 Server:** `DB-SRV-01` was fully compromised at the `SYSTEM` integrity level.
* **C2 Active Window:** The C2 beacon was active for 11 minutes (10:28:30 to 10:39:45 UTC) before network isolation.
* **Exfiltration Assessment:** Zeek `conn.log` inspection showed 14.8 KB outbound traffic (command metadata/check-ins) and 320 KB inbound traffic. **Zero database dumps or customer PII records were transmitted outside the perimeter.**

---

## 6. Containment, Eradication & Closure

### Actions Taken
1. **Network Severance:** `DB-SRV-01` isolated at the switch port level.
2. **Service Termination:** Malicious service `svc_winupd` stopped and removed via SC utility. File `C:\Windows\Temp\73fba8.exe` collected for malware analysis and deleted.
3. **C2 Blocking:** IP `198.51.100.42` and domain `c2.cloud-telemetry.net` added to perimeter firewall zero-trust drop lists.
4. **Architecture Remediation:** Implemented firewall ACL blocking inbound SMB (port 445) from workstation subnets to server zones.

### Closure Justification
* **Final Classification:** **True Positive — Confirmed Critical Intrusion**.
* **Closure Status:** **Closed — Remediated & Hardened**.
* **Feedback to Detection Engineering:** Promoted `rules/lateral_movement/win_lateral_movement_psexec_service_install.yml` and `rules/correlation/corr_logon_type3_immediate_privilege_escalation.yml` to primary alert tiers.
