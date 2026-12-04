# SOC Incident Investigation Report — Project 06

## 1. Incident overview

| Field | Details |
| --- | --- |
| Case ID | INC-NET-001 (portfolio case identifier) |
| Title | Suspicious HTTP Beaconing Pattern — Authorized Simulation |
| Investigation date | December 4, 2026 (date visible in HTTP response) |
| Environment | Windows client and Ubuntu lab server on VMware VMnet8 |
| Primary tool | Wireshark 5.0.0 |
| Detection method | Manual packet inspection and I/O graph analysis |
| Initial triage severity | Medium (proposed analyst rating, not an automated alert) |
| Final severity | Informational (lab assessment) |
| Disposition | Benign Positive — Authorized Laboratory Simulation |
| Status | Closed for the reviewed laboratory exercise |

## 2. Executive summary

A controlled network traffic investigation was conducted using Wireshark to examine ICMP connectivity, TCP session establishment, plaintext HTTP requests, and recurring beacon-like traffic. A Windows client communicated with an Ubuntu lab server on TCP port 8080 and retrieved `/beacon.txt`. Following TCP stream 0 revealed a successful HTTP response containing the explicit marker `SOC-LAB-P06 - Authorized network simulation`.

The Wireshark I/O graph showed two groups of regular, approximately five-second traffic spikes associated with requests for `/beacon.txt`. This pattern illustrates a behavior that could warrant command-and-control (C2) investigation in a production environment. The observed activity was classified as authorized laboratory traffic rather than a confirmed compromise.

## 3. Lab environment and scope

| Component | Observed detail |
| --- | --- |
| Windows client | `192.168.189.1` |
| Ubuntu lab server | `192.168.189.134` |
| Capture interface | VMware Network Adapter VMnet8 |
| Web service | TCP port `8080` |
| Observed client port | `58917` (stream 0 only) |
| Protocols investigated | ICMP, TCP, HTTP |
| HTTP client header | `curl/8.22.0` |
| HTTP server header | `SimpleHTTP/0.6 Python/3.14.4` (self-reported) |

```mermaid
flowchart LR
    A[Windows client<br/>192.168.189.1] <-->|ICMP echo request / reply| B[Ubuntu lab server<br/>192.168.189.134]
    A -->|TCP 8080 / HTTP GET| B
    B -->|HTTP 200 OK / lab marker| A
    C[Wireshark on VMnet8] -.->|Packet observation| A
```

Scope: eight supplied screenshots from the authorized laboratory exercise. The raw PCAP/PCAPNG was not supplied for this report; findings are restricted to visible evidence.

## 4. Investigation methodology and findings

### 4.1 Capture setup and connectivity

- Wireshark was launched successfully and displayed VMware VMnet8 among available capture interfaces.
- The PowerShell ping test returned four replies from `192.168.189.134` with zero packet loss and TTL 64.
- Applying the `icmp` display filter showed four echo request/reply pairs (frames 33–40), with requests from the Windows client and replies from the lab server.

**Assessment:** Basic client-to-server connectivity was established. ICMP traffic alone does not establish malicious reconnaissance.

### 4.2 TCP three-way handshake

Display filter: `tcp.port == 8080`.

| Frame | Direction | TCP flags | Relative Seq / Ack |
| --- | --- | --- | --- |
| 173 | Client → Server | SYN | Seq=0 |
| 174 | Server → Client | SYN, ACK | Seq=0, Ack=1 |
| 175 | Client → Server | ACK | Seq=1, Ack=1 |

The three packets establish a successful TCP session from client port 58917 to server port 8080. Subsequent traffic includes an HTTP GET request, an HTTP 200 response and connection teardown. The handshake does not itself establish malicious activity.

### 4.3 HTTP request and TCP stream analysis

Display filter: `http.request`. The screenshot includes SSDP background traffic, so frame 176 was selected specifically for the lab HTTP request. The narrower URI filter `http.request.uri == "/beacon.txt"` can isolate matching requests.

| Field | Observed value |
| --- | --- |
| Request frame | 176 |
| Request line | `GET /beacon.txt HTTP/1.1` |
| Host | `192.168.189.134:8080` |
| User-Agent | `curl/8.22.0` |
| Accept | `*/*` |
| Response frame | 179 |
| Response status | `HTTP/1.0 200 OK` |
| Content-Type | `text/plain` |
| Content-Length | 44 bytes (advertised in header) |
| Server Date header | `Fri, 04 Dec 2026 13:21:30 GMT` |
| TCP stream | `tcp.stream eq 0` |

The reconstructed stream displayed the response body:

```text
SOC-LAB-P06 - Authorized network simulation
```

**Assessment:** The captured HTTP exchange was readable in plaintext and contained the expected laboratory marker. A resource named `beacon.txt` and use of curl are not independently evidence of C2.

### 4.4 Beacon-like traffic pattern

Wireshark I/O Graph configuration shown in the evidence:

| Setting | Value |
| --- | --- |
| Display filter | `http.request.uri == "/beacon.txt"` |
| Interval | 1 second |
| Y-axis | Bytes |
| Pattern | Two visible clusters of regularly spaced spikes |
| Estimated spacing | Approximately 5 seconds |
| Estimated peak | Approximately 246 bytes per 1-second bin |
| Approximate capture offsets | 1589–1634 s and 1657–1703 s |

The repetition and similar traffic volumes are consistent with a controlled beaconing simulation. Graph values are visually estimated; the graph measures filtered packet bytes, not HTTP payload length. Exact request counts, inter-arrival times, per-request endpoint attribution and jitter require the raw capture.

### 4.5 MITRE ATT&CK mapping

| Tactic | Technique | Rationale |
| --- | --- | --- |
| Command and Control | [T1071.001 — Application Layer Protocol: Web Protocols](https://attack.mitre.org/techniques/T1071/001/) | Recurring HTTP requests emulate a pattern that adversaries may use for C2 over web protocols. |

The ATT&CK Navigator screenshot documents the selected technique. The mapping describes simulated behavior and is not evidence of an operational C2 channel, malware execution or adversary attribution.

## 5. Network indicators and timeline

- [network-indicators.csv](network-indicators.csv): observed endpoints, ports, HTTP metadata, payload marker and approximate traffic pattern. These are contextual lab observables, not confirmed malicious indicators of compromise.
- [incident-timeline.csv](incident-timeline.csv): setup, ICMP, TCP, HTTP, periodic traffic and analyst disposition, with the time basis explicitly identified.

Wireshark packet times and graph offsets are relative to capture start. The HTTP Date header supplies a server-reported UTC timestamp for the response, not an independently verified wall-clock packet time. Setup and analysis steps without visible timestamps are left undated. Timeline order is the investigation sequence; exact cross-source chronology is not established.

## 6. Analyst response and recommendations

### Actions documented

1. Verified capture interface and lab connectivity.
2. Filtered ICMP and TCP traffic and inspected the connection handshake.
3. Examined the HTTP request headers and reconstructed the TCP stream.
4. Reviewed recurring traffic using the I/O graph and mapped the simulated behavior to MITRE ATT&CK.
5. Recorded indicators, timeline and final case disposition.

### Recommended follow-up in a real SOC environment

- Correlate repeated requests with endpoint process telemetry, proxy/firewall logs and asset ownership before classifying the activity.
- Measure the intervals and jitter from the raw capture; compare against known application polling and scheduled jobs.
- Use contextual detection logic combining destination, URI, frequency and endpoint process rather than treating periodic HTTP traffic alone as malicious.
- Escalate or contain only when corroborating evidence and organizational procedures justify it.

These are recommended production investigation steps, not actions performed in this lab.

## 7. Final assessment and closure

**Classification:** Benign Positive — Authorized Laboratory Simulation.  
**Final severity:** Informational.  
**Containment:** Not required for the reviewed authorized lab activity.  
**Resolution:** Closed for the documented exercise.

The supplied evidence demonstrates successful packet capture, TCP and HTTP analysis, and recognition of a beacon-like traffic pattern. No confirmed malicious C2, credential theft, exfiltration or endpoint compromise was established within the reviewed screenshots. This is not a comprehensive determination of the security of the host or network.

## 8. Evidence index

The filenames below match the uploaded WebP evidence. If your GitHub copies use PNG, preserve the matching base names and adjust extensions as needed. Keep the report and CSVs together in the project root, with evidence in `screenshots/`.

| ID | Screenshot | Evidence purpose |
| --- | --- | --- |
| 01 | [01-wireshark-installation.webp](screenshots/01-wireshark-installation.webp) | Tool launch and available interfaces |
| 02 | [02-network-connectivity.webp](screenshots/02-network-connectivity.webp) | Successful ping test |
| 03 | [03-icmp-traffic-analysis.webp](screenshots/03-icmp-traffic-analysis.webp) | ICMP request and reply pairs |
| 04 | [04-tcp-handshake-analysis.webp](screenshots/04-tcp-handshake-analysis.webp) | TCP connection establishment and HTTP exchange |
| 05 | [05-http-traffic-analysis.webp](screenshots/05-http-traffic-analysis.webp) | HTTP request URI, host and headers |
| 06 | [06-tcp-stream-analysis.webp](screenshots/06-tcp-stream-analysis.webp) | Reconstructed plaintext request and response |
| 07 | [07-beaconing-pattern-analysis.webp](screenshots/07-beaconing-pattern-analysis.webp) | Periodic traffic graph |
| 08 | [08-mitre-attack-mapping.webp](screenshots/08-mitre-attack-mapping.webp) | MITRE ATT&CK technique selection |

## 9. Skills demonstrated

Network packet capture, Wireshark display filters, ICMP analysis, TCP flag and session analysis, HTTP header inspection, TCP stream reconstruction, behavioral pattern analysis, MITRE ATT&CK mapping, evidence documentation and SOC incident classification.

> This project is for authorized cybersecurity training. No production incident, automated SIEM alert or real malware infection is claimed.
