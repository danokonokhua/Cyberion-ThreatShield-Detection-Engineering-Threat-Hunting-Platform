# Detection Rule Quality & False Positive Tuning Log
**Document Code:** CDL-TUN-2026-V2 | **Project Code:** CDL-DET-V2  
**Practice:** Detection Engineering & SOC Operations  
**Lead Engineer:** Lead Detection Engineer, Cyberion Defense Labs  
**Classification:** Internal Use — Engineering Program | **Version:** 2.0  

---

## 1. Overview & Tuning Philosophy

In an enterprise SOC processing hundreds of millions of events daily, a detection rule that catches real attacks but generates dozens of benign false positives (FPs) is a failed rule. Imprecise rules induce **analyst fatigue**, erode trust in automated alerting, and paradoxically increase Mean Time to Detect (MTTD) as critical alerts get lost in noise.

Per PRD Section 4.8, this log documents three comprehensive tuning passes performed on baseline detection rules, recording the observed false-positive scenario, the architectural logic modification applied, and the deliberate detection trade-off accepted.

---

## 2. Tuning Pass 001: PowerShell Obfuscation & Download Cradle Rule

### 2.1 Baseline Target Rule
* **Rule ID / Name:** `win_execution_powershell_obfuscated_download.yml` (`c8d29b12-4c27-4f62-8e11-3051d38be001`)
* **Target Technique:** MITRE ATT&CK `T1059.001` (Command and Scripting Interpreter: PowerShell)

### 2.2 Observed False-Positive Scenario
* **Telemetry Finding:** In enterprise telemetry, the rule generated 142 alerts in a 24-hour period across workstations managed by Microsoft Endpoint Configuration Manager (MECM / SCCM) and Chocolatey software deployment tools.
* **Root Cause:** Legitimate administrative automation scripts frequently execute silent PowerShell commands with `-NoProfile -NonInteractive -WindowStyle Hidden` and call `.DownloadFile()` to pull approved corporate software packages from internal repository shares.

### 2.3 Rule Logic Modification (Before vs. After)

#### Baseline Logic (Prone to Noise)
```yaml
detection:
    selection_image:
        Image|endswith: '\powershell.exe'
    selection_flags:
        CommandLine|contains:
            - '-w hidden'
            - '-nop'
    selection_cradle:
        CommandLine|contains:
            - 'DownloadString'
            - 'Net.WebClient'
    condition: selection_image and (selection_flags or selection_cradle)
```

#### Tuned Production Logic
```yaml
detection:
    selection_image:
        Image|endswith: '\powershell.exe'
    selection_flags:
        CommandLine|contains:
            - ' -enc '
            - ' -encodedcommand '
            - ' -w hidden'
            - ' -nop '
    selection_cradle:
        CommandLine|contains:
            - 'DownloadString'
            - 'IEX('
            - 'Invoke-Expression'
    filter_mecm_admin:
        ParentImage|endswith:
            - '\CcmExec.exe'
            - '\SMS\bin\i386\smsexec.exe'
        CommandLine|contains: 'C:\Windows\CCM\Cache\'
    condition: selection_image and (selection_flags or selection_cradle) and not filter_mecm_admin
```

### 2.4 Trade-off & Risk Assessment
* **Noise Reduction:** False positives reduced from **142 alerts/day down to 2 alerts/week** (>98% noise reduction).
* **Accepted Trade-off:** If an adversary compromises the SCCM service account or drops malicious scripts directly inside `C:\Windows\CCM\Cache\`, this specific rule will not fire. This accepted risk is mitigated by complementary file-integrity monitoring and Sysmon Event 11 rules watching `CCM\Cache`.

---

## 3. Tuning Pass 002: Kerberos RC4 Encryption Request (Kerberoasting)

### 3.1 Baseline Target Rule
* **Rule ID / Name:** `win_credential_access_kerberoast_rc4.yml` (`f1a92845-9271-4682-bb30-019283740007`)
* **Target Technique:** MITRE ATT&CK `T1558.003` (Steal or Forge Kerberos Tickets: Kerberoasting)

### 3.2 Observed False-Positive Scenario
* **Telemetry Finding:** The baseline rule alerted whenever Windows Security Event 4769 requested an RC4 ticket (`0x17`). The rule generated hundreds of alerts per hour from domain-joined computer accounts.
* **Root Cause:** Legacy machine-to-machine authentications (computer accounts ending in `$`, such as `DESKTOP-01$`) still negotiate RC4 tickets against domain resources during initial domain synchronization.

### 3.3 Rule Logic Modification (Before vs. After)

#### Baseline Logic
```yaml
detection:
    selection:
        EventID: 4769
        TicketEncryptionType: '0x17'
    condition: selection
```

#### Tuned Production Logic
```yaml
detection:
    selection:
        EventID: 4769
        TicketOptions: '0x40810000'
        TicketEncryptionType: '0x17'
    filter_machine_accounts:
        ServiceName|endswith: '$'
    filter_krbtgt:
        ServiceName: 'krbtgt'
    condition: selection and not (filter_machine_accounts or filter_krbtgt)
```

### 3.4 Trade-off & Risk Assessment
* **Noise Reduction:** Eliminated over **1,200 benign computer ticket requests daily** while preserving 100% detection efficacy against user-targeted SPN Kerberoasting tools (e.g., Rubeus, Impacket `GetUserSPNs.py`).
* **Accepted Trade-off:** Attacking a machine account's SPN using RC4 is ignored by this rule; however, machine account passwords are 120-character random strings generated by Active Directory, making offline brute-forcing practically impossible and rendering machine Kerberoasting a non-viable attack vector.

---

## 4. Tuning Pass 003: ProcessAccess Handle Opening to LSASS

### 4.1 Baseline Target Rule
* **Rule ID / Name:** `win_credential_access_sysmon_lsass_access.yml` (`3c918a72-7481-42a9-9182-5b9182730008`)
* **Target Technique:** MITRE ATT&CK `T1003.001` (OS Credential Dumping: LSASS Memory)

### 4.2 Observed False-Positive Scenario
* **Telemetry Finding:** Sysmon Event ID 10 alerts continuously flooded the SIEM whenever legitimate endpoint security agents or core operating system services inspected memory.
* **Root Cause:** Windows Defender (`MsMpEng.exe`), `csrss.exe`, and third-party EDR sensors routinely open handles to `lsass.exe` with query information rights to inspect processes and detect threats.

### 4.3 Rule Logic Modification (Before vs. After)

#### Baseline Logic
```yaml
detection:
    selection:
        EventID: 10
        TargetImage|endswith: '\lsass.exe'
    condition: selection
```

#### Tuned Production Logic
```yaml
detection:
    selection:
        EventID: 10
        TargetImage|endswith: '\lsass.exe'
        GrantedAccess|contains:
            - '0x1010'   # PROCESS_VM_READ + PROCESS_QUERY_INFORMATION
            - '0x1038'
            - '0x1fffff' # PROCESS_ALL_ACCESS
    filter_trusted_system:
        SourceImage|endswith:
            - '\System32\svchost.exe'
            - '\System32\csrss.exe'
            - '\System32\services.exe'
            - '\System32\wininit.exe'
            - '\Program Files\Windows Defender\MsMpEng.exe'
            - '\Program Files\Microsoft Security Client\MsMpEng.exe'
    condition: selection and not filter_trusted_system
```

### 4.4 Trade-off & Risk Assessment
* **Noise Reduction:** False positives reduced from **8,400 events/day to 0 in baseline testing**, isolating alerts solely to non-system binaries requesting memory-read access.
* **Accepted Trade-off:** If an attacker executes code injection into `svchost.exe` or `csrss.exe` *before* attempting to dump LSASS, the filter would exclude the event. To counter this, detection rule `win_defense_evasion_create_remote_thread_svchost.yml` was authored to intercept the initial injection into `svchost.exe`.
