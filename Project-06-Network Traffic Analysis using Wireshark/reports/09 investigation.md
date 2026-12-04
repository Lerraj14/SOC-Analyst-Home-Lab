# SOC Network Incident Investigation Report

## Incident Overview

| Field | Details |
|---|---|
| Incident ID | INC-NET-001 |
| Incident Title | Suspicious HTTP Beaconing Activity |
| Investigation Date | December 4, 2026 |
| Source IP | 192.168.189.1 |
| Destination IP | 192.168.189.134 |
| Destination Port | 8080 |
| Protocol | HTTP over TCP |
| Initial Severity | Medium (Proposed) |
| Final Severity | Informational |
| Classification | Benign Positive – Authorized Simulation |
| Status | Closed |

## Investigation Findings

- Successfully captured network traffic using Wireshark through VMware VMnet8.
- Verified network connectivity through ICMP echo requests and replies with 0% packet loss in the connectivity test.
- Identified a complete TCP three-way handshake (SYN, SYN-ACK, ACK).
- Detected HTTP GET requests targeting `/beacon.txt`.
- Identified the HTTP client user-agent as `curl/8.22.0`.
- Confirmed successful HTTP 200 OK responses.
- Reconstructed HTTP communication using Follow TCP Stream.
- Identified repetitive HTTP traffic at approximately five-second intervals using Wireshark I/O Graphs.
- Verified the simulation marker: SOC-LAB-P06 – Authorized network simulation.

## MITRE ATT&CK Mapping

| Field | Details |
|---|---|
| Tactic | Command and Control |
| Tactic ID | TA0011 |
| Technique | Application Layer Protocol |
| Sub-technique | Web Protocols |
| Technique ID | T1071.001 |

The observed communication simulates HTTP-based beaconing behavior for defensive analysis. This mapping does not establish actual malicious command-and-control activity.

## Response Actions

- Inspected network packet headers.
- Analyzed TCP connection establishment.
- Reconstructed HTTP request and response payloads.
- Investigated periodic communication patterns.
- Documented network indicators and incident timeline.
- Classified the activity based on the available evidence.

## Final Assessment

The observed HTTP beaconing pattern was attributed to an authorized laboratory simulation between the Windows client and Ubuntu lab server.

No malicious command execution or data exfiltration was established within the reviewed evidence. Containment was not required for the authorized simulation.

**Incident Disposition:** Benign Positive

**Resolution:** Closed – Authorized Laboratory Activity
