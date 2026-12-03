# Project 05 — Windows Event Log and Sysmon Analysis

**SOC Analyst Home Lab | Windows Endpoint Monitoring | SIEM Alert Triage | Incident Investigation**

![Status](https://img.shields.io/badge/Status-Completed-brightgreen)
![Platform](https://img.shields.io/badge/Platform-Windows%2011-blue)
![SIEM](https://img.shields.io/badge/SIEM-Wazuh-blue)
![Telemetry](https://img.shields.io/badge/Telemetry-Sysmon-orange)

## 1. Executive Summary

This project demonstrates a hands-on SOC investigation of Windows endpoint activity using Microsoft Sysmon, Windows Event Viewer, PowerShell, and Wazuh SIEM. In an authorized home lab, I collected native Windows Security events, investigated a simulated PowerShell discovery sequence, and reviewed a separate authentication failure alert in Wazuh.

The investigation focused on process creation telemetry, parent-child process relationships, command-line arguments, authentication event triage, and MITRE ATT&CK mapping. I documented the PowerShell activity as a **Benign Positive — Authorized Laboratory Simulation** after identifying the simulation marker and expected discovery commands.

**Key outcome:** Local Sysmon process telemetry and centralized Windows authentication alerting were both demonstrated. The supplied evidence does not establish that the PowerShell activity itself generated a Wazuh alert or that the authentication failure was related to that activity.

## 2. Project Objectives

- Install and verify Microsoft Sysmon on a Windows endpoint.
- Investigate Windows Security Event IDs 4688 and 4625.
- Analyze Sysmon Event ID 1 and process metadata using PowerShell.
- Identify parent-child process relationships and simulated discovery behavior.
- Verify Windows endpoint enrollment and security alert visibility in Wazuh.
- Map observed and intended discovery behavior to MITRE ATT&CK.
- Produce a SOC investigation report with an evidence-based disposition.

## 3. Lab Environment and Tools

| Component | Purpose / configuration |
| --- | --- |
| Windows 11 Pro | Monitored endpoint; Wazuh agent name `SOC-Windows-01` |
| Microsoft Sysmon v15.22 | Enhanced local process creation telemetry |
| Windows Event Viewer | Native Security event investigation |
| Windows PowerShell | Controlled simulation and event queries |
| Wazuh agent v4.14.10 | Endpoint enrollment; agent ID `002` |
| Wazuh SIEM | Centralized Windows authentication alert triage |
| MITRE ATT&CK Navigator | Technique mapping and visualization |
| Visual Studio Code | Investigation report documentation |

### Lab Architecture

```mermaid
flowchart TD
    A[Windows 11 Endpoint - SOC-Windows-01] --> B[Windows Security Event Log]
    A --> C[Sysmon Operational Log]
    B --> D[Windows Event Viewer]
    C --> E[PowerShell Event Queries]
    B --> F[Wazuh Agent 002]
    F --> G[Wazuh SIEM - Threat Hunting]
    D --> H[SOC Investigation and Documentation]
    E --> H
    G --> H
    H --> I[MITRE ATT&CK Mapping and Case Disposition]
```

The architecture shows the evidence paths demonstrated in this project. Sysmon-to-Wazuh forwarding was not independently verified by the supplied screenshots.

## 4. Investigation Scenario

An analyst observes PowerShell executing commands that can be used for host and user discovery. The investigation determines whether the behavior is expected administrative activity or requires escalation. A separate Windows logon failure is reviewed to demonstrate authentication alert triage.

| Case field | Details |
| --- | --- |
| Incident ID | INC-WIN-001 |
| Incident title | Suspicious PowerShell Activity |
| Investigation date | December 3, 2026 |
| Endpoint | SOC-Windows-01 |
| Initial severity | Medium (proposed analyst triage) |
| Final severity | Informational (PowerShell simulation) |
| Disposition | Benign Positive — Authorized Simulation |
| Case status | Closed — PowerShell simulation only |

## 5. Investigation Walkthrough and Evidence

### 5.1 Sysmon Installation and Verification

Sysmon was installed and its service status and Operational event channel were verified.

```powershell
.\Sysmon64.exe -accepteula -i
Get-Service *Sysmon*
Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational'
```

The installation screenshot shows `Sysmon64` running and 56 records in the Operational channel at the time of verification.

![01 - Sysmon installation and service verification](screenshots/01-sysmon-installation.png)

### 5.2 Windows Security Event Logs

Windows Event Viewer was used to inspect the Security log. Event ID 4688 (Process Creation) was selected, and the event list also displayed Event ID 4624 (successful logon) and Event ID 4672 (special privileges assigned to a new logon).

| Event ID | Meaning | Investigation value |
| --- | --- | --- |
| 4688 | Process creation | Establishes that a process was created |
| 4624 | Successful logon | Provides successful authentication context |
| 4672 | Special privileges assigned to new logon | Provides privileged session context; not proof of privilege escalation |
| 4625 | Failed logon | Supports authentication failure triage |

![02 - Windows Security event logs](screenshots/02-windows-security-logs.png)

### 5.3 Failed Logon Investigation — Event ID 4625

A local Windows authentication failure was examined in Event Viewer. The following fields were visible in the event details:

| Field | Observed value |
| --- | --- |
| Event ID | 4625 |
| Local timestamp | 20:48:21 |
| Logon type | 2 — Interactive |
| Source network address | `127.0.0.1` (loopback) |
| Caller process | `C:\Windows\System32\svchost.exe` |
| Logon process | `User32` |
| Authentication package | `Negotiate` |
| Status | `0xC000006D` |
| Substatus | `0xC0000380` |
| Account name | Not populated in the displayed event |

**Analyst assessment:** This record shows a failed interactive authentication event with a loopback source address. It does not by itself establish external access, an attacker's identity, or brute-force activity.

![03 - Failed logon event analysis](screenshots/03-failed-logon-event.png)

### 5.4 Sysmon Process Creation Analysis — Event ID 1

I queried recent process creation events and reviewed their executable paths, command lines, process IDs, process GUIDs, user context, integrity levels, hashes, and parent process metadata.

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-Sysmon/Operational'
    Id = 1
} -MaxEvents 10 | Format-List TimeCreated, Message
```

The sample output includes `backgroundTaskHost.exe` with `svchost.exe` as its parent. This establishes that the log contains detailed process context; it is baseline telemetry, not evidence that either executable is malicious.

![04 - Sysmon process creation analysis](screenshots/04-sysmon-process-creation.png)

### 5.5 Simulated PowerShell Discovery Investigation

The controlled simulation used a unique marker (`SOC-LAB-P05`) and built-in Windows discovery commands. No malware or external targets were required.

```powershell
powershell.exe -NoProfile -Command "Write-Output 'SOC-LAB-P05'; whoami.exe; hostname.exe; Get-Process | Select-Object -First 5"
```

I then filtered Sysmon process creation records by the simulation marker:

```powershell
Get-WinEvent -FilterHashtable @{
    StartTime = (Get-Date).AddMinutes(-30)
    Id = 1
    LogName = 'Microsoft-Windows-Sysmon/Operational'
} | Where-Object {
    $_.Message -like '*SOC-LAB-P05*'
} | Format-List TimeCreated, Message
```

The resulting records show two child processes with the same PowerShell parent PID and the simulation marker in their parent command line.

| Process | PID | Role / observation |
| --- | --- | --- |
| `powershell.exe` | 23060 | Parent process; command-line simulation marker |
| `whoami.exe` | 17172 | Child process; user discovery |
| `hostname.exe` | 1772 | Child process; host identification |
| `Get-Process` | Not applicable | PowerShell cmdlet present in the parent command line; separate execution output not captured in this evidence |

```mermaid
flowchart TD
    P[PowerShell - PID 23060] --> W[whoami.exe - PID 17172]
    P --> H[hostname.exe - PID 1772]
    P -. Cmdlet in command line .-> G[Get-Process]
```

**Analyst assessment:** The marker and matching parent process context support attribution to the authorized simulation. The executable SHA-256 hashes are available in the records, but hash reputation or digital signature verification was not performed in the supplied evidence. The discovery commands can be legitimate or malicious depending on context.

![05 - PowerShell discovery investigation](screenshots/05-powershell-investigation.png)

### 5.6 Wazuh Windows Agent Verification

The Wazuh Endpoints page lists `SOC-Windows-01`, agent ID `002`, Windows 11 Pro, and agent version `v4.14.10`. The individual agent row reports `active`.

The same screenshot displays an inconsistent aggregate status summary (zero active and two disconnected agents). This discrepancy should be refreshed or independently verified before claiming continuous connectivity. The subsequent alert evidence confirms that Windows authentication telemetry was received at least once.

![06 - Wazuh Windows agent enrollment](screenshots/06-wazuh-windows-agent.png)

### 5.7 Wazuh Authentication Alert Triage

In Wazuh Threat Hunting, I reviewed an authentication failure alert associated with the Windows endpoint.

| Alert field | Observed value |
| --- | --- |
| Agent | `SOC-Windows-01` |
| Agent ID | `002` |
| Manager | `wazuh-server-01` |
| Rule ID | `60122` |
| Rule level | `5` |
| Description | Logon Failure - Unknown user or bad password |
| Dashboard timestamp | December 3, 2026, 21:33:27.647 |
| Matching results | 1 hit in the displayed 24-hour view |

**Analyst assessment:** Wazuh successfully generated a Windows authentication failure alert. One displayed hit is insufficient to establish brute force. The Wazuh alert timestamp differs from the local Event ID 4625 screenshot, and the underlying alert record was not expanded to confirm an exact event match. These are therefore treated as separate observations, not a confirmed correlated incident.

![07 - Wazuh authentication failure alert](screenshots/07-wazuh-security-alert.png)

### 5.8 MITRE ATT&CK Mapping

The ATT&CK Navigator export highlights the parent technique T1059 and three Discovery techniques. The investigation report further specifies the PowerShell sub-technique T1059.001.

| Tactic | Technique | ID | Evidence / confidence |
| --- | --- | --- | --- |
| Execution | Command and Scripting Interpreter: PowerShell | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | PowerShell parent image and command line observed; Navigator highlights parent T1059 |
| Discovery | System Owner/User Discovery | [T1033](https://attack.mitre.org/techniques/T1033/) | `whoami.exe` process observed |
| Discovery | System Information Discovery | [T1082](https://attack.mitre.org/techniques/T1082/) | `hostname.exe` process observed |
| Discovery | Process Discovery | [T1057](https://attack.mitre.org/techniques/T1057/) | `Get-Process` included in the recorded parent command line; output not independently captured |

These mappings describe simulated behaviors, not confirmed malicious intent or attribution. The single failed logon is not mapped to brute force without supporting evidence.

![08 - MITRE ATT&CK Navigator technique mapping](screenshots/08-mitre-attack-mapping.svg)

### 5.9 Investigation Findings and Case Closure

The final SOC investigation report documents the case overview, findings, ATT&CK mapping, response actions, and final disposition. It distinguishes the authorized PowerShell activity from the separate Wazuh authentication failure observation.

![09 - Final SOC investigation findings](screenshots/09-investigation-findings.png)

## 6. Event Timeline

All events below occurred on December 3, 2026. Windows timestamps are local as displayed; the Wazuh timestamp is shown as displayed in its dashboard (timezone not independently verified).

| Displayed time | Data source | Observation |
| --- | --- | --- |
| 20:44:30 | Windows Security | Event ID 4688 — process creation |
| 20:48:21 | Windows Security | Event ID 4625 — failed interactive logon |
| 20:57:58 | Sysmon | Example Event ID 1 — background task process creation |
| 21:05:57 | Sysmon | Simulation-related `whoami.exe` and `hostname.exe` child processes |
| 21:33:27.647 | Wazuh | Rule 60122 — authentication failure alert |

The Sysmon simulation records also contain UTC timestamps around 13:05:57, consistent with the Windows local time shown. The sequence is an evidence timeline, not a proven causal chain.

## 7. Final Assessment and Response

| Item | Conclusion |
| --- | --- |
| PowerShell activity | Benign Positive — authorized lab simulation |
| Authentication failure | Observed; cause and relationship to other events not established |
| Confirmed malicious activity | None established within the reviewed evidence |
| Initial to final case severity | Medium (proposed) to Informational for the simulation |
| Containment | Endpoint isolation not required for the confirmed authorized simulation |
| Resolution | PowerShell simulation case closed; authentication alert remains a separate triage observation |

### Response Actions

- Reviewed Windows Security and Sysmon event records.
- Correlated simulation-related child processes using parent PID, parent image, and command-line context.
- Reviewed Wazuh agent enrollment and the authentication failure alert.
- Documented evidence limitations and mapped the discovery behavior to ATT&CK.
- Recorded the case disposition in the SOC investigation report.

### Recommended Next Steps

- Expand the Wazuh alert and compare event record ID, hostname, event time, logon type, and source address against native Windows logs.
- Refresh Wazuh agent status and verify current connectivity independently.
- Configure and validate centralized ingestion of the Sysmon Operational channel, then test a detection rule for the simulation marker or process behavior.
- Review surrounding authentication events before concluding whether escalation is needed.
- Capture the `Get-Process` output or additional telemetry to strengthen process discovery evidence.

## 8. Skills Demonstrated

| Technical skills | SOC analyst competencies |
| --- | --- |
| Windows Security event analysis | Alert triage and severity assessment |
| Sysmon Event ID 1 investigation | Evidence collection and interpretation |
| PowerShell event querying | Process relationship analysis |
| Wazuh SIEM threat hunting interface | Centralized alert validation |
| MITRE ATT&CK Navigator | Behavior-to-technique mapping |
| Markdown and GitHub documentation | Incident reporting and defensible case closure |

## 9. Repository Structure

```text
Project-05-Windows-Event-Log-and-Sysmon-Analysis/
├── README.md
└── screenshots/
    ├── 01-sysmon-installation.png
    ├── 02-windows-security-logs.png
    ├── 03-failed-logon-event.png
    ├── 04-sysmon-process-creation.png
    ├── 05-powershell-investigation.png
    ├── 06-wazuh-windows-agent.png
    ├── 07-wazuh-security-alert.png
    ├── 08-mitre-attack-mapping.svg
    └── 09-investigation-findings.png
```

The investigation report can also be retained as a separate `investigation-report.md` file for easier review.

## 10. Lessons Learned

- Native Windows Security events and Sysmon provide complementary endpoint visibility.
- Parent-child process relationships and command-line context are more useful than executable names alone when investigating suspicious behavior.
- A successful SIEM alert demonstrates detection of a specific event, not proof of compromise or coverage of every telemetry source.
- ATT&CK mapping should distinguish directly observed activity from inferred or intended behavior.
- Effective SOC documentation explains not just the findings, but also uncertainty, response decisions, and the evidence required for further escalation.

## 11. Reference Resources

- [Microsoft Sysinternals — Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Wazuh Documentation](https://documentation.wazuh.com/)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)

## Disclaimer

This project was conducted for defensive cybersecurity education within an authorized personal home lab. It demonstrates simulated discovery activity and security monitoring. No production systems or unauthorized third-party targets were used in the documented simulation. The findings are limited to the collected evidence and do not constitute a comprehensive endpoint compromise assessment.
