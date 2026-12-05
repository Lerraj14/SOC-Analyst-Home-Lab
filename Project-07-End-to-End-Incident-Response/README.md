# Project 07 – SOC Incident Response: Suspected SSH Account Compromise

![Status](https://img.shields.io/badge/Status-Lab%20Exercise%20Completed-brightgreen) ![Wazuh](https://img.shields.io/badge/SIEM-Wazuh-blue) ![Linux](https://img.shields.io/badge/Endpoint-Ubuntu-orange) ![Incident Response](https://img.shields.io/badge/Focus-Incident%20Response-red)

## 1. Project Overview

This project demonstrates an end-to-end SOC incident response workflow in an authorized home lab. I simulated multiple failed SSH authentication attempts followed by a successful login to a dedicated Linux test account, investigated Wazuh alerts, correlated them with endpoint authentication logs, documented and escalated the incident, contained the account, and validated essential endpoint services.

Unlike a detection-only exercise, this project connects security monitoring with operational incident handling and evidence-based decision-making.

> **Scope:** All activity was intentionally generated in my own home lab. The successful login represents simulated account compromise, not a real unauthorized intrusion.

| Incident detail | Value |
| --- | --- |
| Incident ID | SOC-IR-007 |
| Incident title | Suspected SSH Account Compromise |
| Date | December 5, 2026 |
| Category | Suspicious Authentication Activity |
| Initial severity | High (P2 – simulated) |
| Affected endpoint | SOC-Ubuntu-01 |
| Affected account | `soc-ir-test` |
| Source IP | `192.168.189.1` (authorized Windows lab host) |
| Destination IP | `192.168.189.129` |
| Detection source | Wazuh SIEM |
| Outcome | Account contained; essential endpoint services active |
| Evidence artifacts | 8 screenshots and 1 MITRE ATT&CK Navigator SVG |

### Objectives

- Detect and triage suspicious SSH authentication activity using Wazuh.
- Correlate SIEM alerts with Linux authentication logs and successful login events.
- Identify the affected account, source IP, destination endpoint, and relevant timestamps.
- Preserve authentication evidence and generate a SHA-256 hash.
- Document an incident ticket and simulate escalation to SOC L2 / Incident Response.
- Restrict the affected account, check for remaining processes, and validate endpoint health.
- Map observed and simulated behavior to MITRE ATT&CK techniques.

## 2. Home Lab Environment

| Component | Configuration / purpose |
| --- | --- |
| SOC-Windows-01 | Windows 11 Pro; SSH client and monitored Windows endpoint; `192.168.189.1` |
| SOC-Ubuntu-01 | Ubuntu Linux SSH target and Wazuh agent; `192.168.189.129` |
| Wazuh Server-01 | Centralized SIEM and dashboard; `192.168.189.133` |
| VMware Workstation | Virtualization platform |
| Wazuh agent | Version 4.14.10 displayed for both endpoints |
| Linux logging | `journalctl`, `/var/log/auth.log`, OpenSSH, PAM |
| Investigation tools | Wazuh Threat Hunting, PowerShell, Linux CLI, MITRE ATT&CK Navigator |

```mermaid
flowchart LR
    W[Windows lab host<br/>192.168.189.1] -->|SSH authentication| U[Ubuntu endpoint<br/>192.168.189.129]
    U -->|Wazuh agent telemetry| S[Wazuh SIEM<br/>192.168.189.133]
    W -->|Wazuh agent telemetry| S
    S --> A[SOC analyst investigation]
    A -->|Account containment and health checks| U
```

### Phase 1 – Lab Readiness

The Wazuh Endpoints dashboard displayed two active agents: `SOC-Ubuntu-01` and `SOC-Windows-01`. No agents were shown as disconnected, pending, or never connected in the captured view.

![01 – Lab environment and active agents](screenshots/01-lab-environment.webp)

## 3. Incident Simulation and Detection

### Phase 2 – Simulated SSH Account Compromise

From Windows PowerShell, I connected to the Ubuntu endpoint using the dedicated `soc-ir-test` account. I intentionally entered incorrect passwords, received permission-denied responses, then authenticated with the correct test password. The `whoami`, `hostname`, and `date -Is` commands documented the account, target system, and session time before logout.

```text
Source:      192.168.189.1
Destination: 192.168.189.129
Protocol:    SSH
Account:     soc-ir-test
Behavior:    Failed password attempts followed by successful authentication
```

![02 – Controlled incident simulation](screenshots/02-incident-simulation.webp)

### Phase 3 – Wazuh Alert Detection

Wazuh generated authentication-related alerts for the Ubuntu endpoint, including a higher-level alert for repeated password failures.

| Rule ID | Wazuh level | Alert description |
| --- | ---: | --- |
| 2502 | 10 | syslog: User missed the password more than one time |
| 5760 | 5 | sshd: authentication failed. |
| 5557 | 5 | unix_chkpwd: Password check failed. |
| 5503 | 5 | PAM: User login failed. |
| 5710 | 5 | sshd: Attempt to login using a non-existent user |

The repeated authentication failures justified investigation. A SIEM rule level is not the same as an organization's incident priority; P2 was assigned separately for this simulated scenario. Some earlier alerts concerned a different attempted username and were not treated as failures against `soc-ir-test`.

![03 – Wazuh authentication alerts](screenshots/03-wazuh-alert-detection.webp)

## 4. Technical Investigation and Evidence Correlation

### Phase 4 – Alert Triage and Field Analysis

I expanded an SSH authentication failure alert to examine the associated user, source IP, endpoint, raw log, and rule metadata.

| Alert field | Observed value |
| --- | --- |
| `agent.name` | SOC-Ubuntu-01 |
| `agent.ip` | 192.168.189.129 |
| `data.dstuser` | soc-ir-test |
| `data.srcip` | 192.168.189.1 |
| `data.srcport` | 49674 |
| `rule.id` | 5760 |
| `rule.level` | 5 |
| `rule.description` | sshd: authentication failed. |
| `rule.groups` | syslog, sshd, authentication_failed |
| Raw event time | Dec 5, 11:55:57 UTC (corroborated by endpoint logs) |
| Wazuh display time | Dec 5, 19:55:58.490 (consistent with UTC+08:00 display) |

The expanded alert showed a failed password for the test account from the Windows lab source. The raw log and dashboard display timestamps differ slightly; the timeline below uses the endpoint event times rather than treating SIEM display time as an identical timestamp.

![04 – Detailed Wazuh alert investigation](screenshots/04-alert-investigation.webp)

### Phase 5 – Successful Login Correlation

I cross-checked Wazuh alerts against Linux authentication events using the following commands:

```bash
sudo journalctl -u ssh --since "1 hour ago" --no-pager | grep -E 'Failed password|Accepted password'
sudo grep -E 'Failed password|Accepted password' /var/log/auth.log | tail -n 30
```

The endpoint logs recorded three failed passwords for `soc-ir-test` at 11:55:45, 11:55:51, and 11:55:57 UTC, followed by an accepted password at 11:56:06 UTC from the same source IP. The successful login used a new source port (49678), consistent with a subsequent SSH connection.

An earlier successful login at 11:54:58 UTC was also recorded for the same account and source. This is important context: the sequence resembles password guessing followed by successful access, but does not by itself prove unauthorized access or stolen credentials. In this lab the successful login was intentional.

![05 – Successful login correlation using Linux logs](screenshots/05-successful-login-correlation.png)

### Evidence Preservation

Before account containment, I exported SSH journal entries and generated a SHA-256 hash for the exported file:

```bash
sudo journalctl -u ssh --since "1 hour ago" --no-pager > incident-007-authentication.txt
sha256sum incident-007-authentication.txt
```

The initial containment screenshot shows the export and hash generation. The replacement containment screenshot focuses on account state and process verification. The actual exported log and hash output are not included in the nine supplied artifacts, so independent integrity verification is outside the scope of this repository's screenshot evidence.

## 5. Incident Timeline

All times below are normalized to UTC and Philippine Standard Time (PHT, UTC+08:00). Times come from endpoint logs and terminal evidence, rather than estimated incident handling durations.

| UTC | PHT | Observed event |
| --- | --- | --- |
| 11:18:22–11:19:08 | 19:18:22–19:19:08 | Failed login attempts for the separate invalid username `wazuhadmin` |
| 11:54:58 | 19:54:58 | Earlier successful login for `soc-ir-test` |
| 11:55:45 | 19:55:45 | First failed password in the selected incident sequence |
| 11:55:51 | 19:55:51 | Second failed password |
| 11:55:57 | 19:55:57 | Third failed password |
| 11:55:58 | 19:55:58 | SSH connection reset and PAM authentication failure summary |
| 11:56:06 | 19:56:06 | Successful authentication from the same source IP |
| 12:31:42 | 20:31:42 | Containment verification terminal timestamp; account lock, expiry and process checks follow |
| Approx. 12:41 | Approx. 20:41 | Recovery check shows host uptime and active SSH/Wazuh agent services |

**Correlation finding:** The accepted password event occurred nine seconds after the final recorded failed password. This interval describes the event sequence, not SOC detection or response time.

## 6. Incident Response and Escalation

### Phase 6 – Incident Ticket and Simulated Escalation

I documented `SOC-IR-007` as a suspected SSH account compromise and assigned a simulated High (P2) initial severity. The ticket records the affected asset and account, detection source, initial assessment, recommended actions, and simulated escalation to SOC L2 / Incident Response.

The screenshot shows the initial ticket while it was under investigation, with the source IP still a placeholder. The correlated value is `192.168.189.1`, as established by the alert and endpoint logs. No real escalation or external notification was performed.

![06 – Incident ticket and escalation](screenshots/06-incident-escalation.webp)

### Phase 7 – Containment and Verification

I restricted the dedicated test account by locking its password and setting its expiration date in the past. I also attempted to terminate processes belonging to the account and verified its final state.

```bash
sudo usermod --lock --expiredate 1970-01-02 soc-ir-test
sudo pkill -TERM -u soc-ir-test
sudo passwd -S soc-ir-test
sudo chage -l soc-ir-test
ps -u soc-ir-test
```

| Verification | Observed result |
| --- | --- |
| Password state | `L` (locked) |
| Account expiration | Jan 02, 1970 (expired) |
| Remaining processes | `ps` displayed headers only; no processes listed at check time |
| Containment scope | Dedicated lab test account only |

No processes were listed at verification time; this does not prove an active session was forcibly terminated. A separate post-containment SSH attempt is not included in the evidence.

![07 – Account containment and verification](screenshots/07-containment-action.webp)

### Phase 8 – Recovery Validation

I verified that the Ubuntu endpoint remained operational and that its SSH and Wazuh agent services were active after containment.

```bash
hostname
uptime
sudo systemctl is-active ssh
sudo systemctl is-active wazuh-agent
```

| Recovery check | Observed result |
| --- | --- |
| Endpoint | `soc-ubuntu-01` |
| Host uptime | Approximately 2 hours and 22 minutes |
| SSH service | `active` |
| Wazuh agent service | `active` |
| Test account cleanup | `userdel` reported the account did not exist at the time of the check |

The cleanup output establishes that the named account was already absent at that point; it does not show a successful deletion command or prove when it was removed. Active service status is evidence of local service health, not a complete end-to-end recovery or telemetry-delivery test.

![08 – Post-containment service health validation](screenshots/08-recovery-validation.webp)

## 7. MITRE ATT&CK Mapping and Final Assessment

### Phase 9 – Investigation Findings

The ATT&CK Navigator export highlights three techniques relevant to this controlled scenario.

| Technique ID | Technique | Tactic / interpretation | Evidence |
| --- | --- | --- | --- |
| [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Password Guessing | Credential Access | Repeated failed SSH passwords; controlled simulation |
| [T1078.003](https://attack.mitre.org/techniques/T1078/003/) | Local Accounts | Valid-account abuse simulated | Successful authentication using the local test account |
| [T1021.004](https://attack.mitre.org/techniques/T1021/004/) | SSH | Lateral Movement technique mapping | SSH remote access observed; malicious lateral movement not demonstrated |

Technique mapping describes relevant behavior, not proof that an adversary performed every associated tactic.

![09 – MITRE ATT&CK Navigator investigation findings](screenshots/09-investigation-findings.svg)

### Final Assessment and Response

- **Disposition:** True positive for intentionally generated suspicious authentication activity in an authorized lab.
- **Observed impact:** Successful SSH access to the designated test account was demonstrated; no evidence of malicious persistence, privilege escalation, data exfiltration, or additional host compromise is presented.
- **Containment:** Test account password locked, account expired, and no processes listed during verification.
- **Recovery:** SSH and Wazuh agent services reported active after containment.
- **Exercise status:** Completed for the documented lab scope, with further validation recommended below. The initial ticket screenshot remains under investigation and is not evidence of a formal ticket closure.

## 8. SOC Analyst Skills Demonstrated

| Competency | Practical application |
| --- | --- |
| SIEM monitoring | Wazuh endpoint health, alert detection and event review |
| Alert triage | Rule levels, affected assets, source IPs and accounts |
| Log analysis | Linux SSH, PAM, `journalctl` and `auth.log` |
| Event correlation | Linking failed and successful authentication events |
| Incident classification | Evidence-based assessment and simulated P2 priority |
| Evidence handling | Log export and SHA-256 hash generation |
| Incident escalation | Structured incident ticket and simulated SOC L2 handoff |
| Incident containment | Linux password lock, account expiry and process verification |
| Recovery validation | Endpoint uptime and critical service checks |
| Threat mapping | MITRE ATT&CK Navigator and technique interpretation |
| Documentation | Evidence screenshots, timeline and investigation findings |

## 9. Repository Structure

```text
Project-07-Incident-Response/
├── README.md
└── screenshots/
    ├── 01-lab-environment.webp
    ├── 02-incident-simulation.webp
    ├── 03-wazuh-alert-detection.webp
    ├── 04-alert-investigation.webp
    ├── 05-successful-login-correlation.png
    ├── 06-incident-escalation.webp
    ├── 07-containment-action.webp
    ├── 08-recovery-validation.webp
    └── 09-investigation-findings.svg
```

The filenames above match the supplied artifacts, including their original extensions. If exported logs or a final incident report are added later, store them separately after reviewing and redacting sensitive content.

## 10. Lessons Learned and Recommendations

- A successful login after multiple failures deserves investigation, but context determines whether the activity is malicious.
- SIEM alerts and raw endpoint logs complement each other; multiple alerts may describe the same authentication attempt.
- Normalize timestamps and distinguish event time from dashboard display or ingestion time before building a timeline.
- Preserve evidence before destructive cleanup, record hashes, and verify integrity against the recorded hash when transferring evidence.
- Containment should restrict the affected account without unnecessarily interrupting essential services.
- In a production incident, validate the account owner and source, preserve relevant session and host evidence, and obtain authorization before account changes or deletion.
- As follow-up lab enhancements, test denied SSH access after containment, confirm fresh Wazuh telemetry, record an explicit closure decision, and retain a redacted evidence export and hash manifest.
- For longer-term SSH hardening, evaluate key-based authentication, appropriate access restrictions, patching and alert correlation according to operational requirements.

## References

- [Wazuh Documentation](https://documentation.wazuh.com/)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)
- [Ubuntu Server Documentation](https://documentation.ubuntu.com/server/)

---

**Portfolio:** SOC Analyst Home Lab | **Project:** 07 | **Focus:** Security Operations and Incident Response

*Built for hands-on cybersecurity learning in an authorized, isolated lab environment.*
