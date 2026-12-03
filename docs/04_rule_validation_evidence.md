# Rule Validation & Empirical Test Evidence Report
**Document Code:** CDL-VAL-2026-V2 | **Project Code:** CDL-DET-V2  
**Author:** Daniel Okonohua (Intern ID: Inter3752)  
**Validation Harness:** `scripts/validate_rules.py` & `notebooks/log_analysis_and_rule_validation.ipynb`  

---

## 1. Validation Summary

- **Total Telemetry Events Analyzed:** 39 events across 3 sources (`data/sysmon_telemetry.jsonl`, `data/windows_security_system.jsonl`, `data/zeek_network.jsonl`).
- **Total Production Sigma Rules Tested:** 17 rules (14 Single-Event + 3 Multi-Stage Temporal Correlation).
- **Schema Compliance:** 17 / 17 PASS (100%).
- **True-Positive Telemetry Match Rate:** 17 / 17 rules matched real attack telemetry (100%).
- **False-Positive Leakage on Tuned Benign Noise:** 0 benign noise events triggered alerts (0%).

---

## 2. Rule-by-Rule Empirical Test Matrix

| Rule Filename | Type | Severity | Schema | TP Matches | Benign FP | Sample Matched Host / IP | Sample Matched Timestamp |
|---|---|---|---|---|---|---|---|
| `win_c2_lolbin_certutil_network_connection.yml` | Single-Event | high | PASS | **1** | 0 | `WKSTN-FIN-042.corp.local` | `2026-11-28 10:17:41.005` |
| `zeek_c2_dns_excessive_txt_queries.yml` | Single-Event | medium | PASS | **2** | 0 | `10.0.4.42` | `1732791262.102` |
| `corr_logon_type3_immediate_privilege_escalation.yml` | Correlation | high | PASS | **1** | 0 | `DB-SRV-01.corp.local` | `2026-11-28 10:27:50 (dt=28.0s)` |
| `corr_macro_word_spawning_powershell_network.yml` | Correlation | critical | PASS | **1** | 0 | `WKSTN-FIN-042.corp.local` | `2026-11-28 10:13:50 (dt=12.0s)` |
| `corr_unusual_parent_certutil_to_schtasks.yml` | Correlation | high | PASS | **1** | 0 | `WKSTN-FIN-042.corp.local` | `2026-11-28 10:17:40 (dt=55.0s)` |
| `win_credential_access_kerberoast_rc4.yml` | Single-Event | high | PASS | **1** | 0 | `DC01.corp.local` | `2026-11-28 10:24:12.110` |
| `win_credential_access_lsass_procdump.yml` | Single-Event | critical | PASS | **1** | 0 | `WKSTN-FIN-042.corp.local` | `2026-11-28 10:18:05.330` |
| `win_credential_access_sysmon_lsass_access.yml` | Single-Event | high | PASS | **1** | 0 | `WKSTN-FIN-042.corp.local` | `2026-11-28 10:18:06.120` |
| `win_defense_evasion_create_remote_thread_svchost.yml` | Single-Event | high | PASS | **1** | 0 | `DB-SRV-01.corp.local` | `2026-11-28 10:28:45.100` |
| `win_defense_evasion_wevtutil_log_clearing.yml` | Single-Event | high | PASS | **1** | 0 | `WKSTN-FIN-042.corp.local` | `2026-11-28 10:19:45.105` |
| `win_execution_mshta_spawn_child.yml` | Single-Event | high | PASS | **1** | 0 | `WKSTN-FIN-042.corp.local` | `2026-11-28 10:19:20.220` |
| `win_execution_powershell_obfuscated_download.yml` | Single-Event | high | PASS | **2** | 0 | `WKSTN-FIN-042.corp.local` | `2026-11-28 10:13:50.221` |
| `win_execution_wmi_process_creation.yml` | Single-Event | high | PASS | **1** | 0 | `DB-SRV-01.corp.local` | `2026-11-28 10:22:05.812` |
| `win_lateral_movement_psexec_service_install.yml` | Single-Event | high | PASS | **1** | 0 | `DB-SRV-01.corp.local` | `2026-11-28 10:28:18.900` |
| `win_lateral_movement_smb_admin_share_access.yml` | Single-Event | medium | PASS | **1** | 0 | `WKSTN-FIN-042.corp.local` | `2026-11-28 10:21:10.450` |
| `win_persistence_registry_run_keys.yml` | Single-Event | medium | PASS | **1** | 0 | `WKSTN-FIN-042.corp.local` | `2026-11-28 10:19:02.410` |
| `win_persistence_schtasks_suspicious_folder.yml` | Single-Event | medium | PASS | **1** | 0 | `WKSTN-FIN-042.corp.local` | `2026-11-28 10:18:35.100` |

---

## 3. Reproducibility Instructions

Any SOC analyst can reproduce these exact results locally by running:

```powershell
python scripts/validate_rules.py
```

Or by opening and executing `notebooks/log_analysis_and_rule_validation.ipynb`.
