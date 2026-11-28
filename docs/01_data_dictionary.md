# Data Dictionary & Telemetry Specification
**Project Code:** CDL-DET-V2 | **Organization:** Cyberion Defense Labs  
**Engagement:** Detection Engineering & Threat Hunting Practice  
**Classification:** Internal Use — Engineering Program | **Version:** 2.0  

---

## 1. Overview & Telemetry Architecture

Effective detection engineering requires an exact, unambiguous understanding of the underlying telemetry. In modern Security Operations Centers (SOCs), detections frequently fail not due to faulty logic, but because of incorrect assumptions about field names, case sensitivity, timestamp resolution, and logging coverage.

This data dictionary establishes the baseline schemas, field definitions, data types, and detection significance for the three primary telemetry sources utilized across the Cyberion ThreatShield Detection Engineering engagement:

1. **Host Telemetry (Endpoint Execution & Internals):** Microsoft Sysmon (System Monitor)
2. **Identity & Authentication Telemetry:** Windows Security Event Log (Audit Policies)
3. **Network Telemetry:** Zeek (Bro) Network Security Monitoring Protocol Logs

---

## 2. Source Type A: Endpoint Telemetry — Microsoft Sysmon

Microsoft Sysmon provides deep endpoint visibility by monitoring host system activity, logging process creation, network activity, memory injection, and file system modifications directly into `Microsoft-Windows-Sysmon/Operational`.

### 2.1 Sysmon Event ID 1: Process Creation
* **Description:** Generated whenever a new process is spawned. Essential for detecting adversary command-and-control payloads, script interpreters, and living-off-the-land binaries (LOLBins).
* **Channel:** `Microsoft-Windows-Sysmon/Operational` | **Task:** Process Create

| Field Name | Data Type | Sample Value | Detection Engineering Significance |
|---|---|---|---|
| `UtcTime` | Timestamp (UTC) | `2026-11-28 10:14:22.108` | Sequence ordering for process trees and execution timelines. |
| `ProcessGuid` | GUID / String | `{A2A16B63-3F62-6362-0000-0010E8B50000}` | Unique identifier across reboots, preventing PID reuse collision. |
| `ProcessId` | Integer (Hex/Dec)| `4812` | OS Process ID assigned by Windows kernel. |
| `Image` | String (Path) | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` | Binary path being executed. Checked for masquerading and abnormal paths. |
| `CommandLine` | String (Full) | `powershell.exe -NoP -NonI -W Hidden -Enc SQBFAFgA...` | Full command line with arguments. Crucial for detecting obfuscation, base64 flags, and malicious scripts. |
| `CurrentDirectory` | String (Path) | `C:\Users\victim\AppData\Local\Temp\` | Working directory; suspicious when binaries execute from `\Temp\` or `\PerfLogs\`. |
| `User` | String (Domain\User) | `CORP\victim_user` | Security context under which the process was launched. |
| `LogonGuid` | GUID | `{A2A16B63-3F50-6362-0000-002015B40000}` | Correlates execution back to the specific interactive or network logon session. |
| `LogonId` | Hex / Integer | `0x1B415` | Target logon session ID. Correlates with WinEvent 4624. |
| `ParentProcessGuid`| GUID / String | `{A2A16B63-3F5A-6362-0000-0010D2A40000}` | Unique identifier of the spawning parent process. |
| `ParentProcessId` | Integer | `3980` | OS PID of the parent process. |
| `ParentImage` | String (Path) | `C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE`| Key heuristic for detecting phishing macros (e.g. Word/Excel spawning CMD/PowerShell). |
| `ParentCommandLine`| String | `"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE" /n` | Context on the parent execution that initiated the child binary. |
| `Hashes` | Key-Value Pairs | `MD5=...,SHA256=A41B...,IMPHASH=...` | File cryptographic hashes. Used for IOC matching, threat intel correlation, and IMPHASH anomaly detection. |
| `IntegrityLevel` | String | `High` / `Medium` / `System` | Privilege level of token. Alerts on privilege escalation (e.g., Medium spawning High unexpectedly). |

---

### 2.2 Sysmon Event ID 3: Network Connection Detected
* **Description:** Logs TCP/UDP connections established from the host endpoint, linking socket data to the originating process.
* **Channel:** `Microsoft-Windows-Sysmon/Operational` | **Task:** Network Connect

| Field Name | Data Type | Sample Value | Detection Engineering Significance |
|---|---|---|---|
| `ProcessGuid` | GUID | `{A2A16B63-3F62-6362-0000-0010E8B50000}` | Links network activity directly to the exact process creation (Event ID 1). |
| `Image` | String (Path) | `C:\Windows\System32\certutil.exe` | Enables detection of LOLBins establishing external network connections (e.g. `certutil` downloading payloads). |
| `Protocol` | String | `tcp` | Transport layer protocol. |
| `Initiated` | Boolean | `true` | Indicates whether connection was outbound (`true`) or inbound listening (`false`). |
| `SourceIp` | IP Address | `10.0.4.15` | Host internal IP. |
| `SourcePort` | Integer | `49821` | High ephemeral port used by endpoint. |
| `DestinationIp` | IP Address | `198.51.100.42` | Remote peer IP address. Cross-referenced against CTI watchlists and Geo-IP. |
| `DestinationPort` | Integer | `443` / `8080` / `4444` | Target port. Non-standard ports (e.g., 4444, 8088) or unencrypted protocols trigger C2 alerts. |
| `DestinationHostname`| String | `c2.malicious-domain.com` | Hostname resolved; critical for tracking fast-flux C2 and SNI inspection. |

---

### 2.3 Sysmon Event ID 8: CreateRemoteThread (Process Injection)
* **Description:** Monitors when a process creates a thread inside another process address space. Key indicator for DLL injection and shellcode execution.
* **Channel:** `Microsoft-Windows-Sysmon/Operational` | **Task:** CreateRemoteThread

| Field Name | Data Type | Sample Value | Detection Engineering Significance |
|---|---|---|---|
| `SourceProcessGuid` | GUID | `{A2A16B63-4011-6362-0000-001021440000}` | Identifies the injector process (e.g., malicious dropper). |
| `SourceImage` | String (Path) | `C:\Users\victim\AppData\Local\Temp\loader.exe` | Path of injecting executable. |
| `TargetProcessGuid` | GUID | `{A2A16B63-3F50-6362-0000-001088120000}` | Target process being injected into (e.g., `explorer.exe`, `svchost.exe`). |
| `TargetImage` | String (Path) | `C:\Windows\System32\svchost.exe` | System process target for defense evasion / hollowing. |
| `NewThreadId` | Integer | `7104` | ID of the newly injected thread. |
| `StartAddress` | Hex / Pointer | `0x00007FF631241000` | Memory address where execution begins; unbacked memory indicates injected shellcode. |
| `StartFunction` | String | `LoadLibraryW` / `NULL` | Entry point function. `LoadLibrary` indicates classic DLL injection. |

---

### 2.4 Sysmon Event ID 10: ProcessAccess (Credential Theft / Memory Scraping)
* **Description:** Logs when a process opens a handle to another process with specific access rights. Core detector for LSASS dumping.
* **Channel:** `Microsoft-Windows-Sysmon/Operational` | **Task:** Process Access

| Field Name | Data Type | Sample Value | Detection Engineering Significance |
|---|---|---|---|
| `SourceImage` | String (Path) | `C:\Windows\Temp\procdump64.exe` | Tool attempting memory access. |
| `TargetImage` | String (Path) | `C:\Windows\System32\lsass.exe` | High-value target containing plaintext credentials, hashes, and Kerberos tickets. |
| `GrantedAccess` | Hex (Bitmask) | `0x1010` / `0x1FFFFF` | Access mask requested. `0x1010` (`PROCESS_VM_READ` + `PROCESS_QUERY_INFORMATION`) indicates memory dumping. |
| `CallTrace` | String (Stack) | `C:\Windows\SYSTEM32\ntdll.dll+9d4c4|...` | Call stack leading to open handle. Detects unmanaged API calls or reflective loaders. |

---

## 3. Source Type B: Identity & Authentication — Windows Security Event Log

The Windows Security Event Log tracks authentication, privilege assignment, account lifecycle, and domain directory service operations.

### 3.1 Event ID 4624: Successful Logon
* **Description:** Emitted when a logon session is established. Contains the logon type, authentication protocol, and caller identity.
* **Channel:** `Security` | **Sub-category:** Logon

| Field Name | Data Type | Sample Value | Detection Engineering Significance |
|---|---|---|---|
| `TargetUserName` | String | `admin_sec` | Account that successfully authenticated. |
| `TargetDomainName` | String | `CORP` | Domain context for the account. |
| `TargetLogonId` | Hex (UID) | `0x3E7` / `0x14F2A9` | Identifies the resulting logon session; correlates with subsequent process execution. |
| `LogonType` | Integer | `3` (Network), `10` (RemoteInteractive/RDP)| **Vital differentiator:** `2`=Interactive, `3`=Network (SMB/PsExec), `10`=RDP, `9`=NewCredentials (Pass-the-Hash/Runas /netonly). |
| `LogonProcessName` | String | `User32` / `Kerberos` / `NtLmSsp` | Subsystem processing the logon. NTLM usage in modern Kerberos environments highlights legacy or pass-the-hash attacks. |
| `AuthenticationPackageName` | String | `NTLM` / `Kerberos` | Authentication protocol utilized. |
| `WorkstationName` | String | `DESKTOP-OFFICE1` | Client workstation identifier. |
| `IpAddress` | String (IPv4/v6)| `10.0.4.99` | Source host initiating authentication. High importance for lateral movement tracing. |
| `IpPort` | Integer | `51024` | Source network port. |
| `ElevatedToken` | String / Boolean| `%%1842` (Yes) | Indicates whether administrative privileges were granted at logon. |

---

### 3.2 Event ID 4672: Special Privileges Assigned to New Logon
* **Description:** Generated immediately after Event 4624 when an administrator or service account logs on with powerful Windows rights.
* **Channel:** `Security` | **Sub-category:** Special Logon

| Field Name | Data Type | Sample Value | Detection Engineering Significance |
|---|---|---|---|
| `SubjectUserName` | String | `backup_admin` | Account receiving high privileges. |
| `SubjectLogonId` | Hex | `0x14F2A9` | Correlates to Event 4624 `TargetLogonId`. |
| `PrivilegeList` | Multi-line String| `SeDebugPrivilege` `SeTcbPrivilege` `SeImpersonatePrivilege` | **High-risk privileges:** `SeDebugPrivilege` allows memory access to LSASS; `SeImpersonatePrivilege` enables potato-style local priv-esc. |

---

### 3.3 Event ID 4769: Kerberos Service Ticket (TGS) Request
* **Description:** Emitted by Domain Controllers when a user requests a Ticket Granting Service (TGS) ticket for a Service Principal Name (SPN).
* **Channel:** `Security` | **Sub-category:** Kerberos Service Ticket Operations

| Field Name | Data Type | Sample Value | Detection Engineering Significance |
|---|---|---|---|
| `TargetUserName` | String | `MSSQLSvc/db01.corp.local:1433` | Service requested. Target for Kerberoasting attacks (extracting crackable ticket hashes). |
| `ServiceName` | String | `sql_service` | Account associated with SPN. |
| `TicketOptions` | Hex | `0x40810000` | Flags requested by client. |
| `TicketEncryptionType`| Hex | `0x17` (RC4-HMAC-MD5) | **Critical Detection Pivot:** Modern environments use `0x12` (AES-256). An RC4 request (`0x17`) strongly indicates Kerberoasting exploitation tools (Rubeus, Impacket). |
| `Status` | Hex | `0x0` (Success) | Request outcome. |
| `IpAddress` | IP Address | `::ffff:10.0.4.15` | Requesting client IP. Pinpoints internal attacker machine. |

---

### 3.4 Event ID 7045 (System Log): A New Service Was Installed
* **Description:** Emitted by the Windows System event log whenever a service is created. Primary detection mechanism for PsExec, Impacket `psexec.py`, and lateral persistence.
* **Channel:** `System` | **Source:** `Service Control Manager`

| Field Name | Data Type | Sample Value | Detection Engineering Significance |
|---|---|---|---|
| `ServiceName` | String | `PSEXESVC` / `73fba8` | Name of installed service. Randomized or tool-default names alert on remote execution. |
| `ImagePath` | String | `%SystemRoot%\PSEXESVC.exe` | Binary path executed when service starts. Often points to `C:\Windows\Temp\` or admin shares. |
| `ServiceType` | String | `user mode service` | Service execution model. |
| `StartType` | String | `demand start` | Auto-start vs manual invocation. |
| `AccountName` | String | `LocalSystem` | Context service will run in (instant privilege escalation to SYSTEM). |

---

## 4. Source Type C: Network Telemetry — Zeek (Bro) Protocol Logs

Zeek parses wire traffic at line rate, producing structured, tab/JSON-delimited protocol logs that correlate network connections with application layer semantics.

### 4.1 Zeek `conn.log` (TCP/UDP IP Connection Record)
* **Description:** Summarizes every network connection passing across monitored tap or span ports.

| Field Name | Data Type | Sample Value | Detection Engineering Significance |
|---|---|---|---|
| `ts` | Epoch Time | `1732791262.102` | Precise packet timestamp. Critical for inter-arrival beaconing jitter calculations. |
| `uid` | String (UID) | `CHhAvV32JBEJCH9Xb` | Unique connection identifier. Primary foreign key linking `conn.log` to `dns.log`, `http.log`, and `ssl.log`. |
| `id.orig_h` | IP Address | `10.0.4.15` | Originating host (client) IP. |
| `id.orig_p` | Port | `52044` | Originating client port. |
| `id.resp_h` | IP Address | `198.51.100.42` | Responding host (server) IP. |
| `id.resp_p` | Port | `443` | Destination service port. |
| `proto` | String | `tcp` | Transport protocol. |
| `service` | String | `ssl` / `http` / `dns` | Application-level protocol dynamically identified via deep packet inspection (DPI), regardless of port. |
| `duration` | Interval | `3600.42` | Connection duration in seconds. Long-lived persistent connections identify interactive C2 shells or tunnels. |
| `orig_bytes` | Integer | `12480` | Bytes transmitted by client. |
| `resp_bytes` | Integer | `894200` | Bytes returned by server. Asymmetry ratios (`resp_bytes >> orig_bytes`) indicate exfiltration or large payload ingress. |
| `conn_state` | String | `SF` / `S0` / `REJ` | State of connection (`SF`=Normal syn/fin, `S0`=Attempted but unacknowledged port scan, `REJ`=Rejected). |

---

### 4.2 Zeek `dns.log` (Domain Name System Queries)
* **Description:** Records every DNS query and answer parsed on the network. Essential for identifying C2 rendezvous, domain generation algorithms (DGA), and DNS tunneling.

| Field Name | Data Type | Sample Value | Detection Engineering Significance |
|---|---|---|---|
| `uid` | String | `CHhAvV32JBEJCH9Xb` | Correlates back to `conn.log`. |
| `query` | String | `v1-a9f81a7b.tunnel.attacker-domain.com`| FQDN queried. High entropy, excessive length (>50 chars), or unusual subdomains indicate DNS data tunneling or C2. |
| `qtype_name` | String | `TXT` / `A` / `AAAA` | Record type requested. High volume of `TXT` queries strongly correlates with payload delivery or C2 framing. |
| `answers` | List of Strings | `["198.51.100.42"]` | IP or string answers returned. Fast-flux rotation or sinkhole IPs identified here. |
| `rcode_name` | String | `NXDOMAIN` / `NOERROR` | Response code. Bursts of `NXDOMAIN` indicate active DGA malware hunting for live C2 domains. |

---

### 4.3 Zeek `http.log` & `ssl.log` (Web & Encrypted Traffic)
* **Description:** Application layer metadata for HTTP transactions and TLS handshakes.

| Field Name | Source | Data Type | Sample Value | Detection Engineering Significance |
|---|---|---|---|---|
| `method` | `http.log` | String | `POST` | HTTP method. Periodic `POST` with small payload indicates beacon check-in. |
| `uri` | `http.log` | String | `/api/v1/gate.php?id=8` | URI path. Match on known C2 frameworks (e.g. Cobalt Strike Malleable C2 profiles). |
| `user_agent` | `http.log` | String | `Mozilla/5.0 (Windows; ...)` | User-agent string. Blank, outdated, or custom agents (e.g. `curl/7.88.1`, `python-requests`) trigger anomaly alerts. |
| `server_name` | `ssl.log` | String | `cloud-telemetry.azure-update.net` | SNI (Server Name Indication) in TLS handshake. Alerts on domain spoofing and typosquatting. |
| `ja3` / `ja3s` | `ssl.log` | String (Hash) | `6734f37431670b3ab4292b8f60f29984` | TLS client/server fingerprint. Identifies malware tools and botnets regardless of encryption payload. |
| `validation_status`| `ssl.log` | String | `self signed certificate` | Certificate verification state. Self-signed or expired certs frequently appear on adversary staging infrastructure. |

---

## 5. Schema Normalization & Cross-Source Correlation Matrix

Modern detection logic relies on linking distinct telemetry sources to confirm attacker progression through the kill chain. The matrix below defines how field schemas map across our three core datasets:

| Analytic Concept | Sysmon (Host) | Windows Security (Identity) | Zeek (Network) |
|---|---|---|---|
| **Timestamp** | `UtcTime` | `TimeCreated` | `ts` (Epoch) |
| **Originating Host IP** | `SourceIp` (Event ID 3) | `IpAddress` (Event ID 4624) | `id.orig_h` (conn.log) |
| **Target / Server IP** | `DestinationIp` (Event ID 3)| `IpAddress` | `id.resp_h` (conn.log) |
| **User Identity** | `User` (Event ID 1) | `TargetUserName` (Event ID 4624) | N/A (or Kerberos ticket identity) |
| **Session Tracking** | `LogonGuid` / `LogonId` | `TargetLogonId` | `uid` (Connection UID) |
| **Process / Program** | `Image` / `CommandLine` | `ProcessName` (Event ID 4688) | N/A |
| **Target Service / Port** | `DestinationPort` (Event ID 3)| `IpPort` | `id.resp_p` / `service` |

---

## 6. Verification & Change Control
* **Author:** Lead Detection Engineer, Cyberion Defense Labs
* **Review Cycle:** Bi-weekly during CDL-DET-V2 sprint
* **Validation Status:** Validated against Mordor and EVTX-ATTACK-SAMPLES field schemas
