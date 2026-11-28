# Incident Response Playbook: Command & Control (C2) Beaconing
**Playbook Identifier:** CDL-IRP-003 | **Project Code:** CDL-DET-V2  
**Target Scenario:** C2 Communication, Interactive Shells, and DNS Tunneling  
**Classification:** Standard Operating Procedure (SOP) | **Version:** 2.0  

---

## 1. Overview & Trigger Conditions

This playbook establishes procedures for detecting, analyzing, and dismantling adversary Command and Control (C2) communication channels, including periodic HTTP/S beaconing, fast-flux DNS tunneling, and living-off-the-land ingress downloads.

### 1.1 Trigger Conditions
* **Alert Rule Match:** `zeek_c2_dns_excessive_txt_queries.yml`, `win_c2_lolbin_certutil_network_connection.yml`, or `corr_macro_word_spawning_powershell_network.yml`.
* **Telemetry Indicators:**
  * Zeek `conn.log` showing persistent, periodic socket connections with low jitter (<10%) to external IP addresses.
  * Zeek `dns.log` showing excessive volume of `TXT` queries to a specific parent apex domain.
  * Sysmon Event ID 3 recording outbound external connections originating from LOLBins (`certutil.exe`, `bitsadmin.exe`, `regsvr32.exe`, `rundll32.exe`).
  * TLS handshakes matching known adversary JA3 fingerprints (e.g. Cobalt Strike default client SSL configuration).

---

## 2. Phase 1: Rapid Triage & Technical Analysis

```mermaid
flowchart TD
    C2Alert["Alert: Outbound C2 Channel Detected"] --> IdentifyProcess["Identify Originating Process (Sysmon 1/3)"]
    IdentifyProcess --> AnalyzeNetwork["Analyze Zeek Logs (conn.log, dns.log, ssl.log)"]
    AnalyzeNetwork --> MeasureJitter["Calculate Interval Timing & Beacon Jitter"]
    MeasureJitter --> ThreatIntelPivot["Pivot on External IP/Domain & JA3"]
```

### Action Checklist
1. **Map Network Socket to Host Process:** Use Sysmon Event 3 `ProcessGuid` to pinpoint the exact binary, PID, command line, and user establishing the outbound connection.
2. **Analyze Beaconing Metrics:** In Zeek `conn.log`, analyze the inter-arrival time ($\Delta t$) of connections to the destination IP. Calculate variance/jitter (standard deviation of connection intervals).
3. **Inspect DNS Activity:** For DNS tunneling, inspect `query` fields in `dns.log` for high Shannon entropy, long subdomain labels (>50 characters), and high NXDOMAIN ratios.
4. **Verify Payload Encryption:** Check Zeek `ssl.log` for self-signed certificates, missing SNI, or mismatched certificate subjects.

---

## 3. Phase 2: Containment & Severance

1. **Host Isolation:** Sever host network connectivity via EDR network containment to sever the adversary's interactive shell.
2. **Perimeter Network Blocking:**
   * Add destination IP address(es) to edge firewall egress drop rules.
   * Add destination domain(s) and apex domains to internal DNS sinkhole servers (`0.0.0.0` resolution).
3. **Process Termination:** Kill the active parent beacon process on the endpoint via EDR console (`taskkill /F /PID <pid>`).

---

## 4. Phase 3: Eradication & Post-Intrusion Sweeping

1. **Inspect Persistence Channels:**
   * Adversaries with active C2 always establish secondary persistence. Audit:
     * Registry Run keys (`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`)
     * Scheduled Tasks (`schtasks /query /fo LIST /v`)
     * WMI Event Subscriptions (`Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer`)
2. **Identify Ingress Tool Staging:** Check filesystem for staging directories (`C:\ProgramData\`, `C:\Users\Public\`, `C:\Windows\Temp\`) for dumped tools, second-stage implants, or exfiltration archives (`.zip`, `.rar`, `.7z`).
3. **Enterprise-Wide Retro Hunt:** Execute a 30-day retro-hunt across all proxy and DNS logs for the C2 IP/domain to confirm no other internal hosts are beaconing to the same infrastructure.

---

## 5. Phase 4: Stakeholder Communications & Reporting

* **Threat Intelligence Team:** Submit confirmed C2 domains, IPs, and JA3 hashes to internal MISP/OpenCTI threat database.
* **Firewall / Network Operations:** Confirm sinkhole and egress blocking rules are synchronized across all regional egress points.
* **Executive Escalation:** Issue flash notification to CISO if data exfiltration channels or ransomware staging commands were observed across the C2 link.
