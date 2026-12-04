# Project 06 — Network Traffic Analysis and HTTP Beaconing Investigation

**SOC Analyst Home Lab | Wireshark | Network Threat Hunting | Packet Analysis | Incident Investigation**

![Status](https://img.shields.io/badge/Status-Completed-brightgreen)
![Tool](https://img.shields.io/badge/Tool-Wireshark-blue)
![Protocols](https://img.shields.io/badge/Protocols-ICMP%20%7C%20TCP%20%7C%20HTTP-blue)
![MITRE ATT%26CK](https://img.shields.io/badge/MITRE%20ATT%26CK-T1071.001-orange)

## 1. Executive Summary

This project demonstrates a hands-on SOC investigation of network traffic using Wireshark in an authorized Windows and Ubuntu home lab. I verified network connectivity, inspected TCP connection establishment, analyzed plaintext HTTP requests and responses, reconstructed a TCP stream, and investigated a repetitive HTTP communication pattern resembling beaconing.

The investigation identified a Windows client communicating with a lab web server on TCP port 8080 and requesting `/beacon.txt`. The reconstructed HTTP stream contained the explicit marker `SOC-LAB-P06 - Authorized network simulation`. Wireshark I/O Graphs showed two clusters of regularly spaced traffic spikes at approximately five-second intervals.

**Key outcome:** I classified the reviewed activity as **Benign Positive — Authorized Laboratory Simulation** and documented the findings, network indicators, investigation timeline, and MITRE ATT&CK mapping. The exercise demonstrates how network evidence can support triage of potential command-and-control (C2) behavior without treating a periodic HTTP pattern as proof of compromise.

| Investigation highlight | Result |
| --- | --- |
| Connectivity test | 4 replies, 0% packet loss |
| TCP connection | Complete SYN, SYN-ACK, ACK sequence |
| Application-layer traffic | HTTP GET `/beacon.txt`; HTTP 200 OK |
| Behavioral pattern | Approximately 5-second intervals within two visible clusters |
| ATT&CK mapping | T1071.001 — Web Protocols (simulated behavior) |
| Final disposition | Benign Positive — Closed (lab exercise) |

## 2. Project Objectives

- Install Wireshark and identify the correct virtual network capture interface.
- Verify host-to-VM network connectivity and inspect ICMP traffic.
- Analyze TCP flags, sequence numbers, acknowledgment numbers, and session establishment.
- Inspect HTTP request metadata and reconstruct application-layer communication.
- Identify periodic network activity using Wireshark I/O Graphs.
- Map simulated HTTP beaconing to MITRE ATT&CK.
- Document network observables, a timeline, analyst findings, and a defensible case disposition.

## 3. Lab Environment and Tools

| Component | Purpose / configuration |
| --- | --- |
| Windows client | `192.168.189.1`; generates and captures lab traffic |
| Ubuntu lab server | `192.168.189.134`; serves the test resource on TCP `8080` |
| VMware VMnet8 | Virtual network interface used for capture |
| Wireshark 5.0.0 | Packet capture, display filtering, stream reconstruction and traffic visualization |
| Windows PowerShell 5.1 | Connectivity validation |
| curl | HTTP client; observed user-agent `curl/8.22.0` |
| Python HTTP server | Observed response header `SimpleHTTP/0.6 Python/3.14.4` (self-reported) |
| MITRE ATT&CK Navigator | Behavioral mapping and visualization |
| Markdown / CSV | Incident reporting, indicator register and timeline |

### Lab Architecture

```mermaid
flowchart LR
    A["Windows client<br/>192.168.189.1"] <-->|"ICMP echo request / reply"| B["Ubuntu lab server<br/>192.168.189.134"]
    A -->|"TCP 8080 / HTTP GET"| B
    B -->|"HTTP 200 OK / lab marker"| A
    C["Wireshark capture<br/>VMware VMnet8"] -.->|"Observes lab traffic"| A
    C --> D["Packet and TCP stream analysis"]
    C --> E["I/O graph analysis"]
    D --> F["SOC investigation report"]
    E --> F
    F --> G["MITRE ATT&CK mapping and disposition"]
```

The diagram represents the documented lab traffic and analysis workflow, not a deployed production IDS or SIEM pipeline.

## 4. Investigation Scenario

The scenario simulates periodic HTTP communication that could resemble a beacon used by an adversary. The analyst examines the source, destination, protocol, request path, payload, and timing pattern to determine whether the observed behavior warrants escalation.

| Case field | Details |
| --- | --- |
| Incident ID | INC-NET-001 |
| Incident title | Suspicious HTTP Beaconing Activity |
| Investigation date | December 4, 2026 |
| Source IP | `192.168.189.1` |
| Destination IP | `192.168.189.134` |
| Destination port | `8080/TCP` |
| Detection method | Manual packet inspection and I/O graph analysis |
| Initial severity | Medium (proposed analyst triage) |
| Final severity | Informational |
| Classification | Benign Positive — Authorized Simulation |
| Status | Closed — laboratory exercise |

No automated security alert was established in this exercise. Severity and disposition are analyst-assigned for the simulated case.

## 5. Investigation Walkthrough and Evidence

### 5.1 Wireshark Installation and Verification

Wireshark launched successfully and displayed available interfaces, including VMware Network Adapter VMnet8, VMnet1, Ethernet and Wi-Fi. VMnet8 was selected to capture the Windows-to-VM communication shown in subsequent evidence.

![01 - Wireshark installation and available interfaces](screenshots/01-wireshark-installation.png)

### 5.2 Network Connectivity Validation

A PowerShell ping test was performed against the Ubuntu lab server.

```powershell
$UbuntuIP = "192.168.189.134"
ping $UbuntuIP
```

| Metric | Result |
| --- | --- |
| Packets sent | 4 |
| Packets received | 4 |
| Packets lost | 0 (0%) |
| Reply time | Less than 1 ms |
| Reply TTL | 64 |

**Finding:** Basic IP connectivity was verified before analyzing application-layer communication.

![02 - Network connectivity test](screenshots/02-network-connectivity.png)

### 5.3 ICMP Traffic Analysis

Wireshark display filter:

```text
icmp
```

The capture showed four ICMP echo request/reply pairs across frames 33–40. Requests traveled from `192.168.189.1` to `192.168.189.134`, while replies traveled in the opposite direction. The visible request TTL was 128 and the reply TTL was 64.

| Frames | Traffic | Result |
| --- | --- | --- |
| 33–34 | Echo request and reply | Successful |
| 35–36 | Echo request and reply | Successful |
| 37–38 | Echo request and reply | Successful |
| 39–40 | Echo request and reply | Successful |

**Finding:** Packet-level evidence confirmed bidirectional ICMP communication. Ping traffic alone does not establish malicious reconnaissance. The screenshots do not independently prove that this capture is the exact same ping execution shown in Section 5.2.

![03 - ICMP request and reply analysis](screenshots/03-icmp-traffic-analysis.png)

### 5.4 TCP Three-Way Handshake Analysis

Wireshark display filter:

```text
tcp.port == 8080
```

The selected connection used Windows client port `58917` and lab server port `8080`. Frames 173–175 show the complete TCP handshake.

| Frame | Direction | Flags | Relative sequence / acknowledgment |
| --- | --- | --- | --- |
| 173 | Client → Server | SYN | Seq=0 |
| 174 | Server → Client | SYN, ACK | Seq=0, Ack=1 |
| 175 | Client → Server | ACK | Seq=1, Ack=1 |

```mermaid
sequenceDiagram
    participant C as Windows client (58917)
    participant S as Ubuntu server (8080)
    C->>S: Frame 173 - SYN
    S->>C: Frame 174 - SYN, ACK
    C->>S: Frame 175 - ACK
    Note over C,S: TCP connection established
    C->>S: Frame 176 - HTTP GET /beacon.txt
    S->>C: Frame 179 - HTTP 200 OK (reassembled)
    Note over C,S: Connection teardown follows
```

**Finding:** The handshake confirmed successful session establishment, followed by HTTP communication and FIN/ACK teardown. The handshake itself is normal TCP behavior.

![04 - TCP three-way handshake](screenshots/04-tcp-handshake-analysis.png)

### 5.5 HTTP Traffic Analysis

Wireshark display filter used in the screenshot:

```text
http.request
```

The broad filter also displayed SSDP discovery traffic. I focused on frame 176, the HTTP GET request associated with the lab resource. A narrower filter for this exercise is:

```text
http.request.uri == "/beacon.txt"
```

| HTTP field | Observed value |
| --- | --- |
| Request frame | 176 |
| Request line | `GET /beacon.txt HTTP/1.1` |
| Host | `192.168.189.134:8080` |
| User-Agent | `curl/8.22.0` |
| Full URL | `http://192.168.189.134:8080/beacon.txt` |
| Linked response | Frame 179 |

**Finding:** The client requested a specific lab resource over plaintext HTTP. The URI, host, and user-agent are useful investigation pivots, but are not inherently malicious.

![05 - HTTP request and header analysis](screenshots/05-http-traffic-analysis.png)

### 5.6 TCP Stream Reconstruction

Using **Follow → TCP Stream**, I reconstructed stream 0 (`tcp.stream eq 0`) and inspected the HTTP request and response in readable ASCII.

The request and selected response headers were:

```http
GET /beacon.txt HTTP/1.1
Host: 192.168.189.134:8080
User-Agent: curl/8.22.0
Accept: */*
```

```http
HTTP/1.0 200 OK
Server: SimpleHTTP/0.6 Python/3.14.4
Date: Fri, 04 Dec 2026 13:21:30 GMT
Content-type: text/plain
Content-Length: 44

SOC-LAB-P06 - Authorized network simulation
```

**Finding:** The successful response and explicit lab marker support classification as an authorized test. The response's Content-Length is the advertised HTTP body length, not the total conversation or packet length. Plaintext HTTP permits inspection without TLS decryption.

![06 - Reconstructed TCP stream](screenshots/06-tcp-stream-analysis.png)

### 5.7 HTTP Beaconing Pattern Analysis

I used **Statistics → I/O Graphs** to visualize repeated traffic targeting the test resource.

| Graph setting | Value |
| --- | --- |
| Display filter | `http.request.uri == "/beacon.txt"` |
| Interval | 1 second |
| Y-axis | Bytes |
| Observed pattern | Two groups of regularly spaced spikes |
| Estimated spacing within groups | Approximately 5 seconds |
| Estimated peak | Approximately 246 bytes per 1-second bin |
| Approximate capture offsets | 1589–1634 s and 1657–1703 s |

**Finding:** Similar-sized traffic spikes at regular intervals illustrate beacon-like behavior that may warrant further investigation in a production SOC. Legitimate applications also poll periodically. The graph shows filtered packet bytes rather than application payload size, and the displayed interval and volume estimates require raw PCAP validation. Exact request counts, jitter, and the endpoints of every repeated request cannot be established from the graph alone.

![07 - Periodic HTTP traffic in Wireshark I/O Graphs](screenshots/07-beaconing-pattern-analysis.png)

### 5.8 MITRE ATT&CK Mapping

The simulated HTTP behavior was mapped in ATT&CK Navigator.

| Tactic | Technique | Sub-technique | Rationale |
| --- | --- | --- | --- |
| Command and Control (TA0011) | Application Layer Protocol (T1071) | [T1071.001 — Web Protocols](https://attack.mitre.org/techniques/T1071/001/) | Repeated HTTP requests emulate a communication pattern that may be used for C2 over web protocols. |

This is an educational behavioral mapping, not confirmation of a functioning malicious C2 channel, malware infection, or adversary attribution.

![08 - MITRE ATT&CK Navigator mapping](screenshots/08-mitre-attack-mapping.png)

### 5.9 Investigation Findings and Case Closure

I documented the incident overview, reviewed packet evidence, classified the activity, recorded response actions, and closed the authorized laboratory case. The final report identifies the simulation marker, the HTTP communication pattern, and the limits of the available evidence.

**Disposition:** Benign Positive — Authorized Laboratory Simulation.  
**Final severity:** Informational.  
**Containment:** Not required for the authorized exercise.  
**Status:** Closed.

![09 - Final SOC incident investigation findings](screenshots/09-investigation-findings.png)

## 6. Event Timeline and Network Indicators

### Event Timeline

| Time basis / offset | Frame or reference | Event |
| --- | --- | --- |
| Not shown | Setup | Wireshark and VMnet8 interface verified |
| Not shown | Connectivity test | Four successful ping replies |
| 39.056908 s | 33 | ICMP echo request |
| 39.057200 s (rounded) | 34 | ICMP echo reply |
| 40.065646–42.081515 s (rounded) | 35–40 | Additional ICMP exchanges |
| 194.526146 s (rounded) | 173 | TCP SYN |
| 194.526378 s | 174 | TCP SYN-ACK |
| 194.526440 s (rounded) | 175 | TCP ACK |
| 194.526577 s (rounded) | 176 | HTTP GET `/beacon.txt` |
| 194.533003 s (rounded) | 179 | HTTP 200 OK response |
| 2026-12-04 13:21:30 UTC | Stream 0 | Server-reported HTTP Date header for the same response |
| 194.533099–194.533599 s (rounded) | 180–182 | TCP connection teardown |
| ~1589–1634 s | I/O graph | First visible periodic traffic cluster |
| ~1657–1703 s | I/O graph | Second visible periodic traffic cluster |
| Not shown | ATT&CK / final report | Behavioral mapping and case closure documented |

Packet times are capture-relative seconds, not wall-clock timestamps. The HTTP Date header is server-reported and is not an independently verified packet capture time. Graph offsets are visual estimates. Cross-source chronology is not independently established; undated analyst actions are listed in investigation order.

### Key Network Observables

| Observable | Value | Assessment |
| --- | --- | --- |
| Client IPv4 | `192.168.189.1` | Private lab endpoint |
| Server IPv4 | `192.168.189.134` | Private lab endpoint |
| Destination port | `8080/TCP` | Lab web service |
| Client port | `58917/TCP` | Ephemeral port in stream 0 |
| URI | `/beacon.txt` | Simulation-specific resource |
| HTTP method | `GET` | Common legitimate operation |
| User-agent | `curl/8.22.0` | Contextual client metadata |
| Response status | `200 OK` | Successful HTTP request |
| Response marker | `SOC-LAB-P06 - Authorized network simulation` | Supports authorized lab context |
| Periodicity | Approximately 5 seconds within clusters | Estimated beacon-like pattern |

These observables are not confirmed malicious indicators of compromise (IOCs). See the supporting CSV for the full indicator register.

### Supporting Investigation Files

| File | Description |
| --- | --- |
| [network-indicators.csv](evidence/network-indicators.csv) | Structured register of 14 network observables, evidence references and confidence assessments |
| [incident-timeline.csv](evidence/incident-timeline.csv) | 16 entries covering setup, packet activity, graph observations and analyst disposition |
| [incident-investigation.md](reports/incident-investigation.md) | Detailed SOC incident investigation report |

## 7. Final Assessment and Response

The reviewed evidence establishes successful client-to-server connectivity, TCP session establishment, plaintext HTTP resource retrieval and a recurring HTTP request pattern in a controlled lab. The explicit simulation marker and exercise context support a benign-positive disposition.

No confirmed malicious C2 activity, command execution, data exfiltration, or endpoint compromise was established within the reviewed screenshots. This is not a comprehensive assurance that the hosts or network are free of compromise.

### Response Actions

- Verified the capture environment and network reachability.
- Filtered and inspected ICMP, TCP and HTTP packets.
- Examined TCP flags, packet direction, ports and request metadata.
- Reconstructed the HTTP conversation and identified the authorized simulation marker.
- Analyzed the periodic traffic pattern and mapped simulated behavior to ATT&CK.
- Documented network observables, the incident timeline and the final assessment.
- Closed the laboratory case without containment.

### Recommended Next Steps in a Real SOC

- Correlate suspicious connections with endpoint process telemetry, asset inventory, proxy and firewall logs to identify the initiating application.
- Measure inter-arrival intervals, jitter, packet counts, and destination consistency from the raw capture.
- Compare traffic against normal polling behavior and approved application activity before escalation.
- Build contextual detection logic using multiple signals rather than a fixed interval or URI alone.
- Follow organizational incident response procedures when corroborating evidence warrants escalation or containment.

These are proposed production investigation steps, not actions completed in this project.

## 8. Skills Demonstrated

| Technical skill | SOC Analyst competency |
| --- | --- |
| Wireshark capture interface selection | Network monitoring and evidence collection |
| ICMP packet analysis | Connectivity validation and protocol interpretation |
| TCP flags and session analysis | Connection reconstruction and traffic triage |
| HTTP request/response inspection | Application-layer investigation |
| Follow TCP Stream | Payload and conversation reconstruction |
| I/O Graph analysis | Behavioral pattern recognition and beaconing analysis |
| Network indicator extraction | Evidence-based threat investigation |
| MITRE ATT&CK mapping | Adversary behavior classification |
| Incident timeline development | Event reconstruction and documentation |
| Incident disposition | Analytical judgment and case closure |

## 9. Repository Structure

```text
Project-06-Network-Traffic-Analysis/
├── README.md
├── network-indicators.csv
├── incident-timeline.csv
├── incident-investigation.md
└── screenshots/
    ├── 01-wireshark-installation.png
    ├── 02-network-connectivity.png
    ├── 03-icmp-traffic-analysis.png
    ├── 04-tcp-handshake-analysis.png
    ├── 05-http-traffic-analysis.png
    ├── 06-tcp-stream-analysis.png
    ├── 07-beaconing-pattern-analysis.png
    ├── 08-mitre-attack-mapping.png
    └── 09-investigation-findings.png
```

All nine images are embedded above with relative paths using the intended PNG names. If the repository uses WebP instead, update the extensions or convert the files to PNG. Keep the supporting CSV and Markdown files in the project root. Ensure the image paths in the supporting incident report also match the repository filenames.

A raw PCAP/PCAPNG is not included in the reviewed materials. If a capture is published later, export only the authorized lab traffic and review it for sensitive or unrelated communications first.

## 10. Lessons Learned

- Selecting the correct virtual network interface is essential to capturing relevant traffic.
- A SYN-only filter does not establish that a TCP session completed; all three handshake packets are needed.
- Broad protocol filters may include unrelated traffic, making targeted URI, endpoint and stream filters valuable.
- Stream reconstruction can reveal request context and plaintext payloads that packet summaries do not show.
- Regular network traffic is an investigation lead, not proof of malicious beaconing.
- Capture-relative timestamps, server-reported dates and estimated graph intervals must be distinguished.
- A strong SOC investigation separates observed facts, analytical inference, recommendations and final disposition.

## 11. Reference Resources

- [Wireshark](https://www.wireshark.org/) — Network protocol analyzer.
- [Wireshark User's Guide](https://www.wireshark.org/docs/wsug_html_chunked/) — Packet analysis, display filters, stream reconstruction and I/O graphs.
- [MITRE ATT&CK T1071.001 — Web Protocols](https://attack.mitre.org/techniques/T1071/001/) — Behavioral mapping reference.
- [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) — ATT&CK visualization.

## Disclaimer

This project is for defensive cybersecurity education and was conducted in an authorized home lab. The investigation is based on nine screenshots and accompanying analyst documentation; raw packet capture data was not independently reviewed. No real-world compromise, malware deployment, unauthorized access, or automated detection is claimed. Private lab IP addresses and test resource names are included as contextual evidence only.
