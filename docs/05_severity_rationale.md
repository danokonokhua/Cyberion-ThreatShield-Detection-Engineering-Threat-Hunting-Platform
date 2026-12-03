# Detection Rule Severity Rationale & Prioritization Matrix
**Document Code:** CDL-SEV-2026-V2 | **Project Code:** CDL-DET-V2  
**Author:** Daniel Okonohua (Intern ID: Inter3752)  
**Compliance:** PRD Section 4.2 & Section 8 (*Severity Rating with Rationale Documented Separately*)  

---

## 1. Severity Classification Standard

Every Sigma rule in the Cyberion ThreatShield library is assigned a severity level (`critical`, `high`, `medium`, `low`, or `informational`) based on three operational criteria:
1. **Direct Business Impact:** Potential for immediate credential theft, domain compromise, or lateral spread.
2. **Fidelity / Signal-to-Noise Ratio:** Probability that an alert represents true malicious intent rather than benign administrative activity.
3. **Required SOC SLA:** Expected triage response window (Critical: $\le 15\text{ min}$, High: $\le 30\text{ min}$, Medium: $\le 2\text{ hours}$).

---

## 2. Rule-by-Rule Severity Rationale (17 Production Rules)

| Rule File | MITRE ID | Assigned Level | Documented Severity Rationale |
|---|---|---|---|
| `corr_macro_word_spawning_powershell_network.yml` | `T1566.001`, `T1059.001`, `T1105` | **Critical** | Multi-stage kill-chain correlation (Office $\rightarrow$ script interpreter $\rightarrow$ outbound socket within 60s) has near-zero benign false positives and indicates active initial-access payload delivery requiring immediate host isolation. |
| `win_credential_access_lsass_procdump.yml` | `T1003.001` | **Critical** | Command-line invocation of `MiniDump` or `procdump -ma` against `lsass.exe` directly exposes plaintext credentials, NTLM hashes, and Kerberos TGTs, enabling immediate domain-wide escalation. |
| `corr_logon_type3_immediate_privilege_escalation.yml` | `T1021.002`, `T1543.003` | **High** | Network logon followed by special privilege assignment and service installation within 30s strongly indicates automated lateral movement (PsExec/Impacket); rated High rather than Critical because authorized MECM/SCCM push deployments can occasionally mimic this sequence. |
| `corr_unusual_parent_certutil_to_schtasks.yml` | `T1105`, `T1053.005` | **High** | Chaining LOLBin ingress tool download (`certutil -urlcache`) with scheduled task creation within 120s represents high-confidence persistence staging. |
| `win_execution_powershell_obfuscated_download.yml` | `T1059.001` | **High** | Encoded PowerShell combined with download cradles is the primary execution vector for fileless malware; rated High after SCCM tuning eliminates administrative noise. |
| `win_execution_wmi_process_creation.yml` | `T1047` | **High** | `WmiPrvSE.exe` spawning interactive shells or script engines is a classic lateral execution indicator with high impact, though occasional IT inventory scripts require triage verification. |
| `win_execution_mshta_spawn_child.yml` | `T1218.005` | **High** | `mshta.exe` executing inline VBScript/JavaScript or remote `.hta` files is rarely used in modern enterprise software and strongly correlates with initial access loaders. |
| `win_credential_access_kerberoast_rc4.yml` | `T1558.003` | **High** | After filtering machine accounts (`$`) and `krbtgt`, RC4 (`0x17`) TGS requests against user SPNs indicate active offline credential-cracking attempts against service accounts. |
| `win_credential_access_sysmon_lsass_access.yml` | `T1003.001` | **High** | Non-system binaries opening `PROCESS_VM_READ` (`0x1010`) handles to `lsass.exe` indicate in-memory credential scraping (Mimikatz/Nanodump); rated High to account for rare third-party AV/EDR scanners. |
| `win_defense_evasion_wevtutil_log_clearing.yml` | `T1070.001` | **High** | Clearing Security/System logs via `wevtutil cl` is an explicit anti-forensic action that blinds SOC visibility and almost exclusively occurs during active intrusions or unauthorized tampering. |
| `win_defense_evasion_create_remote_thread_svchost.yml` | `T1055.001` | **High** | Unmanaged cross-process thread injection into `svchost.exe` or `explorer.exe` indicates defense evasion / C2 implant migration with high confidence once core OS binaries are excluded. |
| `win_lateral_movement_psexec_service_install.yml` | `T1543.003` | **High** | New service creation running as `LocalSystem` from `ADMIN$` or `\Temp\` grants immediate SYSTEM-level remote execution across hosts. |
| `win_c2_lolbin_certutil_network_connection.yml` | `T1105` | **High** | `certutil.exe` initiating external outbound TCP connections bypasses application allowlisting for payload staging; rated High because legitimate CRL checks can occasionally trigger on unproxied hosts. |
| `win_persistence_schtasks_suspicious_folder.yml` | `T1053.005` | **Medium** | User-mode updaters occasionally register tasks in `AppData`; rated Medium so analysts triage context (signer, parent process) before isolating the endpoint. |
| `win_persistence_registry_run_keys.yml` | `T1547.001` | **Medium** | `reg.exe add` targeting `CurrentVersion\Run` is a common persistence mechanism, but legitimate installers also modify Run keys, requiring moderate-priority investigation. |
| `win_lateral_movement_smb_admin_share_access.yml` | `T1021.002` | **Medium** | `net use` to `C$`/`ADMIN$` can occur during authorized helpdesk troubleshooting or backup jobs; rated Medium to balance coverage against operational noise. |
| `zeek_c2_dns_excessive_txt_queries.yml` | `T1071.004` | **Medium** | Single DNS TXT records are common for SPF/DKIM/DMARC mail checks; rated Medium as a base indicator intended for frequency/entropy thresholding in the SIEM. |
