# Incident Response Report

## 1. Executive Summary
On October 17, 2026, host `prod-web-01` (`192.168.1.10`) was compromised by an external actor originating from `10.10.14.23`. The intrusion progressed from an SSH brute-force attack against the `svc_backup` account to local privilege escalation to `root` via an insecure `sudo` configuration, culminating in an outbound reverse shell to the attacker's infrastructure.

## 2. Cross-Log Attack Timeline

| Timestamp (UTC) | Log Source | Event Summary | MITRE ATT&CK Tactic |
| :--- | :--- | :--- | :--- |
| 14:12:04 – 14:12:12 | `auth.log`, `network_pcap_flows` | Multiple failed SSH login attempts from `10.10.14.23` followed by successful authentication as `svc_backup`. | Credential Access |
| 14:12:50 | `sysmon_telemetry`, `network_pcap_flows` | `svc_backup` executed a remote script (`linpeas.sh`) fetched over HTTP from `10.10.14.23:8000`. | Execution |
| 14:13:45 | `auth.log`, `sysmon_telemetry` | `svc_backup` abused `sudo` permissions on `/usr/bin/find` to spawn a privileged `root` shell. | Privilege Escalation |
| 14:14:20 | `sysmon_telemetry`, `network_pcap_flows` | Root session initiated an outbound reverse shell over TCP port `4444` to `10.10.14.23`. | Execution |

## 3. Indicators of Compromise (IOCs)
* **Attacker IP Address:** `10.10.14.23`
* **Network Ports:** TCP `8000` (payload staging), TCP `4444` (outbound shell)
* **Compromised Account:** `svc_backup`
* **Malicious URL:** `http://10.10.14.23:8000/linpeas.sh`

## 4. Detection Engineering (Sigma Rule)

```yaml
title: Suspicious Linux Privilege Escalation and Remote Script Execution
id: 9b2c4e1a-7d3f-4a8b-9c0e-1f2a3b4c5d6e
status: experimental
description: Detects remote script execution via curl or abusive sudo find invocations on Linux hosts.
logsource:
    product: linux
    category: process_creation
detection:
    selection_curl:
        Image|endswith: '/curl'
        CommandLine|contains: '| bash'
    selection_find_privesc:
        ParentImage|endswith: '/sudo'
        Image|endswith: '/find'
        CommandLine|contains: '-exec'
    condition: 1 of selection_*
level: high
tags:
    - attack.execution
    - attack.privilege_escalation
```

## 5. Immediate Containment Commands

```bash
# 1. Block all inbound and outbound traffic to the attacker IP
sudo iptables -A INPUT -s 10.10.14.23 -j DROP
sudo iptables -A OUTPUT -d 10.10.14.23 -j DROP

# 2. Terminate active sessions for the compromised account and lock it
sudo pkill -u svc_backup
sudo usermod -L svc_backup
sudo chage -E 0 svc_backup

# 3. Review and remove unauthorized sudoers entries for svc_backup
sudo visudo
```