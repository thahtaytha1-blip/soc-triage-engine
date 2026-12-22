# Incident Response Report

## 1. Executive Summary
Host `prod-web-01` (`192.168.1.10`) was compromised by `10.10.14.23` via an SSH brute-force attack against the `svc_backup` account. Following initial access, the attacker downloaded and executed an enumeration script, escalated privileges to `root` via `sudo`, and established an outbound reverse shell.

## 2. Cross-Log Attack Timeline
| Timestamp (UTC) | Log Source | Event Summary | MITRE ATT&CK Tactic |
| :--- | :--- | :--- | :--- |
| 14:12:04 - 14:12:12 | `linux_auth_log` / `network_pcap_flows` | Multiple failed SSH attempts followed by successful login to `svc_backup` from `10.10.14.23`. | Initial Access / Credential Access |
| 14:12:50 | `sysmon_telemetry` / `network_pcap_flows` | `svc_backup` executed `curl` to fetch and run `linpeas.sh` from `10.10.14.23:8000`. | Discovery / Execution |
| 14:13:45 | `linux_auth_log` / `sysmon_telemetry` | `svc_backup` leveraged `sudo` with `/usr/bin/find` to spawn a root shell. | Privilege Escalation |
| 14:14:20 | `sysmon_telemetry` / `network_pcap_flows` | Root shell initiated an outbound TCP reverse shell to `10.10.14.23:4444`. | Command and Control |

## 3. Indicators of Compromise (IOCs)
* **Attacker IP:** `10.10.14.23`
* **Compromised Account:** `svc_backup`
* **Malicious URL/Payload:** `http://10.10.14.23:8000/linpeas.sh`
* **Network Ports:** `8000/TCP` (staging), `4444/TCP` (C2)

## 4. Detection Engineering (Sigma Rule)
```yaml
title: Linux Reverse Shell or Remote Script Execution
id: 9b3e4f2a-1c8d-4e5a-9b2c-7d8e9f0a1b2c
status: experimental
description: Detects suspicious curl pipe-to-shell execution or bash reverse shell patterns.
logsource:
    product: linux
    category: process_creation
detection:
    selection_curl:
        Image|endswith: '/curl'
        CommandLine|contains: '| bash'
    selection_revshell:
        Image|endswith: '/bash'
        CommandLine|contains: '/dev/tcp/'
    condition: selection_curl or selection_revshell
level: high
```

## 5. Immediate Containment Commands
```bash
# Block attacker IP inbound and outbound
sudo iptables -A INPUT -s 10.10.14.23 -j DROP
sudo iptables -A OUTPUT -d 10.10.14.23 -j DROP

# Lock compromised account and terminate active sessions
sudo usermod -L svc_backup
sudo pkill -u svc_backup
```