# Detection Engineering Lab (`invaderAs`)

Hands-on blue team and detection engineering lab focused on running simulated attacks, investigating real Windows/Sysmon telemetry in Splunk, and writing generic detection rules in **SPL** and **KQL** from scratch.

## Lab Setup

Built on VMware Workstation Pro (`10.10.10.0/24` NAT network):

| Host | OS / Role | IP | Telemetry |
| :--- | :--- | :--- | :--- |
| `DC01` | Windows Server 2022 (AD DS / DNS) | `10.10.10.10` | Windows Security + Sysmon |
| `WS01` | Windows Domain Workstation | `10.10.10.20` | Windows Security + Sysmon |
| `SIEM01` | Ubuntu Server 24.04 (Splunk Enterprise) | `10.10.10.30` | Port `9997` (`windows`, `sysmon` indexes) |
| `VC01` | Standalone Windows 10 Victim VM | NAT | Sysmon + Audit Policies + Universal Forwarder (`VC01_Clean_Base` snapshot) |

## Skills & Stack
- **SIEM / Query Languages:** Splunk SPL, Microsoft Defender XDR KQL
- **Telemetry:** Sysmon, Windows Event Logs, Active Directory
- **Frameworks:** MITRE ATT&CK
- **Goal:** Convert verified SPL/KQL hunts into Sigma YAML rules after building stronger query fluency

## Daily Hunts Log

| Day | Scenario | MITRE ATT&CK | Stack | Report |
| :--- | :--- | :--- | :--- | :--- |
| 01 | Fake System File in Temp & Registry Run Key Persistence | `T1036.005`, `T1547.001` | Sysmon, SPL, KQL | [View Writeup](daily-hunts/day-01-temp-dropper-run-key/) |
| 02 | LOLBin Download (`certutil.exe`) & Scheduled Task Persistence | `T1105`, `T1053.005` | Sysmon, SPL, KQL | [View Writeup](daily-hunts/day-02-certutil-schtasks/) |
| 03 | Encoded & Obfuscated PowerShell (`EventCode=1` & `4104`) | `T1059.001`, `T1027` | Sysmon, PowerShell 4104, SPL, KQL | [View Writeup](daily-hunts/day-03-encoded-powershell/) |
