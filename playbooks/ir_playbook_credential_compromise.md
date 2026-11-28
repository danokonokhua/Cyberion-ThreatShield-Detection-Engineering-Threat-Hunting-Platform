# Incident Response Playbook: Credential Compromise & Memory Scraping
**Playbook Identifier:** CDL-IRP-001 | **Project Code:** CDL-DET-V2  
**Target Scenario:** Credential Harvesting (LSASS Memory Dump, Kerberoasting, Token Impersonation)  
**Classification:** Standard Operating Procedure (SOP) | **Version:** 2.0  

---

## 1. Overview & Trigger Conditions

This playbook establishes the standard containment, investigation, and recovery procedures when an adversary attempts to harvest credentials on an endpoint or Active Directory environment.

### 1.1 Trigger Conditions
* **Alert Rule Match:** `win_credential_access_lsass_procdump.yml`, `win_credential_access_sysmon_lsass_access.yml`, or `win_credential_access_kerberoast_rc4.yml`.
* **Telemetry Indicators:**
  * Sysmon Event ID 10 where `TargetImage` is `lsass.exe` and `GrantedAccess` includes `0x1010` (`PROCESS_VM_READ`).
  * Process creation involving `procdump`, `comsvcs.dll MiniDump`, `mimikatz`, `nanodump`, or `dumpert`.
  * Windows Security Event ID 4769 with `TicketEncryptionType == 0x17` (RC4) for user SPNs.

---

## 2. Phase 1: Rapid Triage & Investigation

```mermaid
flowchart TD
    Trigger["Alert: Credential Dumping Detected"] --> Verify{"Verify True Positive"}
    Verify -->|Legitimate Admin/AV| FalsePositive["Close as Benign Positive / Tune"]
    Verify -->|Confirmed Malicious| Step1["Identify Target & Source Process PIDs"]
    Step1 --> Step2["Check if Memory Dump Artifact Created on Disk"]
    Step2 --> Step3["Audit Active Directory for Stolen Account Activity"]
```

### Action Checklist
1. **Identify Source Image & User:** Inspect Sysmon Event 1 / Event 10 to identify the originating executable, parent process, and user context.
2. **Locate Dump Artifacts:** Search endpoint disk for memory dump output (`*.dmp`, `*.dump`, `lsass.dmp`, `C:\Windows\Temp\`, `C:\Users\*\AppData\Local\Temp\`).
3. **Inspect Privileges:** Review Windows Security Event 4672 to verify if `SeDebugPrivilege` or `SeImpersonatePrivilege` was utilized.
4. **Scope Compromised Accounts:** Determine all accounts with active sessions cached in LSASS at the time of dumping (local admins, domain service accounts, interactive logged-in users).

---

## 3. Phase 2: Containment & Isolation

1. **Endpoint Network Quarantine:**
   * Immediately issue an API command via EDR to isolate the affected host from the network (allowing only EDR management traffic).
2. **Account Invalidation:**
   * Disable the compromised user account in Active Directory.
   * Terminate all active Kerberos and RDP sessions for the user (`klist purge`, logoff sessions).
3. **Perimeter Token Revocation:**
   * Revoke Azure AD / Okta refresh tokens to kill active SaaS / VPN sessions.

---

## 4. Phase 3: Eradication & Remediation

1. **Artifact Deletion:**
   * Securely delete all dump files (`*.dmp`) and associated staging batch scripts.
2. **Password & Hash Resets:**
   * Initiate a forced password change for the affected user.
   * If local administrator credentials were exposed, rotate the Local Administrator Password Solution (LAPS) password across all endpoints.
   * If Kerberoasting occurred, enforce AES-256 (`0x12`) on the target Service Principal Name and rotate the service account password to $\ge 25$ complex characters.
3. **Host Remediation:**
   * If unmanaged Mimikatz or kernel drivers were installed, re-image the endpoint from a known-good gold image.

---

## 5. Phase 4: Stakeholder Communications & Reporting

* **SOC Internal:** Escalate incident to Level 3 / Incident Commander within **15 minutes** of confirmation.
* **Identity Team:** Coordinate with Enterprise Directory Services for domain-level password and Kerberos rotation.
* **Executive Notification:** Notify Director of Security Operations if domain administrative accounts were exposed.
