# Incident Response Playbook: Remote Lateral Movement
**Playbook Identifier:** CDL-IRP-002 | **Project Code:** CDL-DET-V2  
**Target Scenario:** Lateral Movement via SMB, PsExec, Remote Services, and WMI/WinRM  
**Classification:** Standard Operating Procedure (SOP) | **Version:** 2.0  

---

## 1. Overview & Trigger Conditions

This playbook guides the containment and forensic remediation when an adversary pivots between hosts within the enterprise network using remote administrative services, SMB shares, or remote execution protocols.

### 1.1 Trigger Conditions
* **Alert Rule Match:** `win_lateral_movement_psexec_service_install.yml`, `win_lateral_movement_smb_admin_share_access.yml`, or `corr_logon_type3_immediate_privilege_escalation.yml`.
* **Telemetry Indicators:**
  * Windows System Event ID 7045 registering `PSEXESVC` or executables residing in `C$\`, `ADMIN$\`, or `\Temp\`.
  * Windows Security Event ID 5140/5145 recording write access (`0x2`) to hidden administrative shares.
  * Sysmon Event ID 1 showing `WmiPrvSE.exe` spawning command interpreters or PowerShell.
  * Rapid sequence of Network Logons (Event 4624 Type 3) across multiple non-server workstations.

---

## 2. Phase 1: Rapid Triage & Investigation

```mermaid
flowchart TD
    LateralAlert["Alert: Lateral Movement Detected"] --> SourceHost["Identify Source IP & Account"]
    SourceHost --> TargetHost["Identify Destination Host & Service"]
    TargetHost --> Scoping["Scope Multi-Host Hop Chain"]
    Scoping --> DualIsolate["Isolate Source AND Destination Hosts"]
```

### Action Checklist
1. **Trace Source of Movement:** Correlate the `IpAddress` from Event 4624 on the target system to determine the pivot machine.
2. **Verify Execution Mechanism:**
   * Service creation: Query Event 7045 for `ServiceName` and `ImagePath`.
   * WMI execution: Check Sysmon Event 1 on target for child processes of `WmiPrvSE.exe`.
   * WinRM / PowerShell Remoting: Check Event 4624 with `LogonType: 3` and Process `wsmprovhost.exe`.
3. **Inspect File Staging:** Look for dropped executables in `C:\Windows\Temp\`, `C:\Windows\`, or `C:\ProgramData\`.
4. **Determine Scope of Spread:** Query SIEM for all network logons (Type 3) initiated by the same source IP and account over the preceding 24 hours.

---

## 3. Phase 2: Immediate Containment

1. **Dual Host Quarantine:**
   * Isolate the **originating pivot host** and the **target recipient host** immediately via EDR to halt propagation.
2. **Account Lockout:**
   * Immediately disable the domain user account utilized for lateral authentication.
3. **Network Boundary Restriction:**
   * If widespread propagation is suspected, temporarily block SMB (TCP 445) and RPC (TCP 135) routing between workstation subnets at internal firewalls.

---

## 4. Phase 3: Eradication & System Recovery

1. **Remove Malicious Services:**
   * On destination host, stop and delete rogue services: `sc stop <ServiceName>`, `sc delete <ServiceName>`.
2. **Scrub Staged Payloads:**
   * Collect forensic copies of dropped executables for malware analysis, then delete from `C:\Windows\Temp\` and network shares.
3. **Audit Named Pipes & Registry:**
   * Check for persistent scheduled tasks created remotely via `schtasks /query`.
4. **Restore Network Segmentation:**
   * Ensure host Windows Firewalls are active and blocking incoming workstation-to-workstation SMB.

---

## 5. Phase 4: Communications & Reporting

* **Infrastructure Operations:** Brief the Windows Systems team regarding compromised servers.
* **Threat Intel Team:** Provide hashes of staged lateral executables for internal campaign attribution.
* **Escalation SLA:** Posture report delivered to Director of SecOps within **1 hour** of containment.
