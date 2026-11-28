# Telemetry Acquisition & Empirical Testing Methodology
**Document Code:** CDL-MTH-2026-V2 | **Project Code:** CDL-DET-V2  
**Practice:** Detection Engineering & Threat Hunting Practice  
**Classification:** Internal Use — Engineering Program | **Version:** 2.0  

---

## 1. Engagement Philosophy: Empirical vs. Assumed Detection

A core vulnerability of legacy SOC operations is the reliance on **assumed detection**—rules written against theoretical definitions that have never been validated against genuine attacker telemetry. When rules are not empirically tested, field name mismatches, syntax errors, and missing event logging configurations remain hidden until an uncontained breach reveals the gap.

The **Cyberion ThreatShield** detection engineering lifecycle operates under a strict standard of **empirical verification**: every detection rule, hunting analytic, and correlation logic in this repository has been validated against real, publicly verifiable adversary emulation datasets.

---

## 2. Telemetry Datasets & Provenance

To satisfy PRD Section 9, three primary public telemetry corpora were selected:

### 2.1 The Mordor Project (Open Threat Research Forge - OTRF)
* **Dataset Selection:** Pre-recorded security event datasets simulating advanced adversary tradecraft (APT29 Day 1 and Day 2 adversary emulation).
* **Telemetry Format:** JSON-delimited Windows Event Logs (Sysmon Operational, Security, System).
* **Technique Coverage:** Office macro delivery, PowerShell obfuscation, credential dumping, lateral movement via WMI, and living-off-the-land reconnaissance.

### 2.2 EVTX-ATTACK-SAMPLES Public Repository
* **Dataset Selection:** Curated native Windows `.evtx` event logs capturing isolated execution of specific MITRE ATT&CK techniques.
* **Technique Coverage:**
  * Kerberoasting (`4769` RC4 requests)
  * Event Log clearing (`wevtutil cl System/Security`, Event ID 1102)
  * PsExec service creation (Event ID 7045)
  * Sysmon Event ID 8 (`CreateRemoteThread`) and Event ID 10 (`ProcessAccess` to LSASS)

### 2.3 Splunk Boss of the SOC (BOTS v3) Dataset
* **Dataset Selection:** Enterprise simulation dataset containing multi-source logs with genuine enterprise background noise.
* **Telemetry Format:** Zeek/Bro network logs (`conn.log`, `dns.log`, `http.log`, `ssl.log`), Windows Security Event Logs, and endpoint telemetry.
* **Technique Coverage:** High-volume DNS C2 tunneling, administrative share traversal (`C$`, `ADMIN$`), and beaconing TLS analysis.

---

## 3. Detection Engineering Verification Workflow

```mermaid
flowchart TD
    Step1["1. ATT&CK Technique Selection"] --> Step2["2. Telemetry Source Identification"]
    Step2 --> Step3["3. Draft Sigma Rule Logic"]
    Step3 --> Step4["4. Dataset Replay & Verification"]
    Step4 --> Step5{"Matches True Positive?"}
    Step5 -->|No| Step3
    Step5 -->|Yes| Step6["5. Enterprise Noise & FP Tuning"]
    Step6 --> Step7["6. Commit to Rule Library & ATT&CK Layer"]
```

1. **Technique Selection:** Identify unmonitored adversary technique from the ATT&CK Matrix.
2. **Telemetry Mapping:** Pinpoint required event sources and fields in the Data Dictionary (`docs/01_data_dictionary.md`).
3. **Rule Authoring:** Draft detection in Sigma generic format with explicit logic blocks.
4. **Empirical Testing:** Replay the rule against target dataset logs; confirm match against attacker timestamps and process identifiers.
5. **False Positive Tuning:** Test against enterprise background noise logs; document tuning passes in `tuning/fp_tuning_log.md`.
6. **Production Certification:** Commit rule to repository, update `coverage/attack_navigator_layer.json`, and link to corresponding incident response playbook.
