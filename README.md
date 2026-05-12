# Custom Canary Token Honeypot Network

> **Design and Efficacy Analysis of a Canary Token Honeypot Network for Internal Threat Detection**  
> Academic research project — Faculty of Informatics, Masaryk University, December 2025

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform: Windows 10](https://img.shields.io/badge/Platform-Windows%2010-0078D6?logo=windows)](https://www.microsoft.com/windows)
[![PowerShell](https://img.shields.io/badge/PowerShell-5.1%2B-5391FE?logo=powershell)](https://github.com/PowerShell/PowerShell)
[![Attacker: Kali Linux](https://img.shields.io/badge/Attacker-Kali%20Linux-557C94?logo=kalilinux)](https://www.kali.org/)

---

## Overview

Traditional perimeter defenses fail when an adversary already operates from **inside** the network with valid credentials. This project implements and evaluates a **custom canary token honeypot framework** designed to detect exactly that: post-breach lateral movement and credential hunting by attackers who work exclusively through the command line.

The framework bridges a critical gap in off-the-shelf deception tools. Standard canary tokens (e.g., Thinkst Canarytokens) are tuned for GUI interactions — opening a document in Explorer, clicking a folder. A skilled attacker using `smbclient`, `cat`, or SSH never triggers them. This project solves that by **decoupling the canary token alert mechanism from its native trigger**, using Windows Audit Policies, SACLs, and PowerShell automation to detect CLI-based activity and fire token alerts programmatically.

**Key results:**

| Token Type | Trigger | Detection Time | Reliability |
|---|---|---|---|
| Directory Token | SMB share listing (`smbclient -L`) | ~5 minutes | 100% |
| File Token | File read/download (`get`, `cat`, `cp`) | ~5 minutes | 100% |
| Process Token | `mimikatz.exe` execution via SSH | < 8 seconds | 100% |

---

## Network Architecture

The lab environment runs two isolated VirtualBox VMs connected over a Host-Only network:

```
┌─────────────────────────────────┐       ┌──────────────────────────────────────┐
│   Attacker Machine              │       │   Victim Machine                     │
│   Kali Linux                    │       │   Windows 10 Pro                     │
│   192.168.170.2 (Host-Only)     │◄─────►│   192.168.170.3 (Host-Only)          │
│   No internet access            │       │   + NAT adapter (canary alerts only) │
└─────────────────────────────────┘       └──────────────────────────────────────┘
                                                          │
                                                          ▼ (NAT — outbound only)
                                                   canarytokens.org
```

![Network Diagram](docs/network-diagram.png)

- **Attacker** has no internet — mirrors a realistic compromised internal host.
- **Victim** uses NAT exclusively for outbound canary token alerts, not as an attack surface.

---

## Repository Structure

```
custom-canary-tokens/
├── tokens/
│   ├── directory-token/
│   │   ├── setup-sacl.ps1       # Enable File Share auditing + apply SACL to honeypot folder
│   │   └── monitor.ps1          # Scheduled task: detect Event 5140, fire canary URL
│   ├── file-token/
│   │   ├── setup-sacl.ps1       # Enable File System auditing + apply SACL to honeypot file
│   │   └── monitor.ps1          # Scheduled task: detect Event 4663, fire canary URL
│   └── process-token/
│       ├── monitor.ps1          # WMI event subscription: detect mimikatz.exe (SSH-safe)
│       └── silentprocessexit.reg # Alternative: registry-based SilentProcessExit method
├── payloads/
│   ├── fetch-credentials.c      # Fake credential-fetching C program (honeypot lure)
│   └── fetch-credentials.exe    # Pre-compiled honeypot binary
├── docs/
│   ├── network-diagram.drawio   # Editable network diagram source
│   ├── network-diagram.png      # Network architecture diagram
│   └── final/
│       ├── paper.pdf            # Full research paper
│       └── presentation.pptx   # Presentation slides
├── screenshots/
│   ├── smb-attack.png           # SMB share enumeration and file access demo
│   └── ssh-attack.png           # SSH session and mimikatz execution demo
├── LICENSE
└── README.md
```

---

## How It Works

### Directory-Based Token

Detects **SMB share enumeration** (`smbclient -L`, directory listing).

**Setup:**
```powershell
# 1. Enable auditing and apply SACL to the honeypot share folder
.\tokens\directory-token\setup-sacl.ps1 -HoneypotFolder "C:\Shares\api-keys"
```

**Deploy as a scheduled task (runs every 5 minutes):**
```powershell
$action  = New-ScheduledTaskAction -Execute "powershell.exe" `
    -Argument '-NonInteractive -File "C:\Scripts\directory-token\monitor.ps1" -CanaryUrl "YOUR_URL" -HoneypotFolder "\??\C:\Shares\api-keys" -MarkerFile "C:\Scripts\dir-last-run.txt"'
$trigger = New-ScheduledTaskTrigger -RepetitionInterval (New-TimeSpan -Minutes 5) -Once -At (Get-Date)
Register-ScheduledTask -TaskName "CanaryDirMonitor" -Action $action -Trigger $trigger -RunLevel Highest
```

**Detection mechanism:** Queries Windows Security **Event ID 5140** (network share object accessed) and filters on the specific honeypot share path. On match, fires the Canarytokens URL.

---

### File-Based Token

Detects **file read operations** (`get`, `more`, `cat`, `cp`) on a specific honeypot file (e.g., a fake `credentials.txt`).

**Setup:**
```powershell
# 1. Place the honeypot lure (compile the C payload or drop any sensitive-looking file)
gcc payloads/fetch-credentials.c -o payloads/fetch-credentials.exe

# 2. Enable auditing and apply SACL to the honeypot file
.\tokens\file-token\setup-sacl.ps1 -HoneypotFile "C:\Shares\api-keys\credentials.txt"
```

**Detection mechanism:** Queries **Event ID 4663** (object access attempt) and filters on the specific file path. Same scheduled-task pattern as the directory token.

---

### Process-Based Token

Detects **execution of `mimikatz.exe`** (or any renamed target process) via SSH or interactive sessions.

**Recommended — WMI-based (SSH-compatible):**
```powershell
# Run at system startup as a scheduled task
.\tokens\process-token\monitor.ps1
```

The script uses `Register-CimIndicationEvent` (WMI) to subscribe to `Win32_Process` creation events in real time. When `mimikatz.exe` starts, it captures PID, PPID, session ID, owner, and command line — then fires a DNS-based Canarytokens alert within seconds.

**Alternative — Registry/SilentProcessExit:**
```
tokens/process-token/silentprocessexit.reg
```
Apply with `regedit /s silentprocessexit.reg` (Administrator). Note: unreliable in SSH sessions — use the WMI approach for command-line environments.

---

## Attack Simulations

### Scenario 1 — SMB Share Reconnaissance

```bash
# On Kali Linux (192.168.170.2)
smbclient -L //192.168.170.3 -U attacker         # triggers Directory Token
smbclient //192.168.170.3/api-keys -U attacker    # browse share
smb: \> get credentials.txt                       # triggers File Token
```

![SMB Attack](screenshots/smb-attack.png)

### Scenario 2 — SSH + Credential Dumping Tool

```bash
# On Kali Linux
ssh attacker@192.168.170.3
# On victim machine via SSH:
.\mimikatz.exe                                     # triggers Process Token (< 8 seconds)
```

![SSH Attack](screenshots/ssh-attack.png)

---

## Prerequisites

| Component | Requirement |
|---|---|
| Victim OS | Windows 10 Pro (audit policies require Pro/Enterprise) |
| PowerShell | 5.1 or later |
| Privileges | Administrator (for `auditpol` and SACL setup) |
| Token URLs | Free account at [canarytokens.org](https://canarytokens.org) |
| Canary type | **Web bug / URL** token for directory and file tokens |
| Canary type | **DNS** token for the process token |

---

## Deploying: Quick Start

```powershell
# === DIRECTORY TOKEN ===
.\tokens\directory-token\setup-sacl.ps1 -HoneypotFolder "C:\Shares\api-keys"
# → Schedule monitor.ps1 every 5 minutes with your Canarytokens URL

# === FILE TOKEN ===
.\tokens\file-token\setup-sacl.ps1 -HoneypotFile "C:\Shares\api-keys\credentials.txt"
# → Schedule monitor.ps1 every 5 minutes with your Canarytokens URL

# === PROCESS TOKEN ===
# → Register monitor.ps1 as a startup scheduled task (runs continuously)
$action  = New-ScheduledTaskAction -Execute "powershell.exe" `
    -Argument '-NonInteractive -File "C:\Scripts\process-token\monitor.ps1"'
$trigger = New-ScheduledTaskTrigger -AtStartup
Register-ScheduledTask -TaskName "CanaryProcessMonitor" -Action $action -Trigger $trigger -RunLevel Highest
```

---

## Limitations and Future Work

- **5-minute latency**: Directory and file tokens are limited by the scheduled task interval. Real-time event subscriptions (similar to the WMI approach used for the process token) could reduce this to seconds.
- **Forensic depth**: Thinkst's alert schema captures source IP, user-agent, and geo info but not full command-line context. Custom webhook integrations or a self-hosted alerting backend would provide richer forensic data.
- **Attacker evasion**: A sophisticated attacker could rename `mimikatz.exe` to bypass the process token. Extending WMI monitoring to cover hashes or behavioral signatures would address this.

---

## Research Paper

The full methodology, results, and comparative analysis are documented in the research paper:

📄 [`docs/final/paper.pdf`](docs/final/Design_and_Efficacy_Analysis_of_a_Canary_Token_Honeypot_Network_for_Internal_Threat_Detection.pdf)

---

## References

- [Thinkst Canarytokens Documentation](https://docs.canarytokens.org/guide/)
- [Windows SMB Protocol Overview](https://learn.microsoft.com/en-us/windows/win32/fileio/microsoft-smb-protocol-and-cifs-protocol-overview)
- [Windows Access Control Lists (SACLs)](https://learn.microsoft.com/en-us/windows/win32/secauthz/access-control-lists)
- [Receiving a WMI Event](https://learn.microsoft.com/en-us/windows/win32/wmisdk/receiving-a-wmi-event)

---

## License

This project is licensed under the [MIT License](LICENSE).
