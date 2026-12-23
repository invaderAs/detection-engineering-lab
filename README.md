<div align="center">

# 🛡️ Detection Engineering Lab

**Building Windows & Active Directory detections from raw telemetry — not copy-pasted rules.**

[![SIEM](https://img.shields.io/badge/SIEM-Splunk%20SPL-65A637?style=for-the-badge)](https://www.splunk.com/)
[![EDR](https://img.shields.io/badge/EDR-Defender%20KQL-0078D4?style=for-the-badge)](https://learn.microsoft.com/en-us/kusto/)
[![Telemetry](https://img.shields.io/badge/Telemetry-Sysmon%20%26%20WinEventLog-E34F26?style=for-the-badge)](#lab-architecture--telemetry-flow)
[![Framework](https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-B91C1C?style=for-the-badge)](daily-hunts/)
[![Status](https://img.shields.io/badge/Status-Active%20Lab-7C3AED?style=for-the-badge)](#learning-roadmap)

**[📂 Browse All Daily Hunts & Writeups →](daily-hunts/)**

</div>

---

> [!NOTE]
> **Philosophy:** Go slow, stay consistent, and master fundamentals before scaling up. Every rule here is written from scratch after detonating a controlled attack on a clean VM, reading raw Splunk logs, and documenting every syntax bug, telemetry quirk, and false-positive trade-off.

---

## 🗺️ Learning Roadmap

| Phase | Focus Area | Key Skills & Tools | Status |
| :---: | :--- | :--- | :---: |
| **01** | **Daily Hunts & Query Fluency** | Controlled endpoint attacks on `VC01`, Sysmon + PowerShell `4104`, writing clean **SPL** & **KQL** from scratch | ![In Progress](https://img.shields.io/badge/In%20Progress-238636?style=flat-square) |
| **02** | **Regex for Detection & Tuning** | Regular expressions for command-line obfuscation, flag-spacing evasion, and noise reduction | ![Up Next](https://img.shields.io/badge/Up%20Next-D97706?style=flat-square) |
| **03** | **Atomic Red Team & Active Directory** | Repeatable ATT&CK emulations alongside domain-level hunting on `DC01` / `WS01` (`4624`, `4625`, `4768`, `4769`, `4662`) | ![Planned](https://img.shields.io/badge/Planned-4B5563?style=flat-square) |
| **04** | **Detection-as-Code** | Converting verified SPL & KQL logic into reusable **Sigma** YAML rules | ![Planned](https://img.shields.io/badge/Planned-4B5563?style=flat-square) |

---

## 🏗️ Lab Architecture & Telemetry Flow

Isolated multi-VM home lab running on **VMware Workstation Pro (`10.10.10.0/24`)**:

```text
┌───────────────────────────────────────────┐
│       Phase 1 — Active Endpoint Lab       │
│   [ VC01 ] Windows 10 (VC01_Clean_Base)   │
└─────────────────────┬─────────────────────┘
                      │ Sysmon + PowerShell 4104 (Splunk UF)
                      ▼
┌───────────────────────────────────────────┐       ┌─────────────────────────────────┐
│       Central SIEM (10.10.10.0/24)        │       │  Detection Engineering Outputs  │
│       [ SIEM01 ] Splunk Enterprise        │──────▶│  • Verified Splunk SPL Rules    │
│       (index=sysmon, index=windows)       │       │  • Microsoft Defender XDR KQL   │
└─────────────────────▲─────────────────────┘       │  • Writeups & Tuning Notes      │
                      │ (Phase 3: AD Logs)          └─────────────────────────────────┘
┌─────────────────────┴─────────────────────┐
│     Phase 3 — Staged AD (corp.local)      │
│  [ DC01 ] Server 2022  |  [ WS01 ] Win10  │
└───────────────────────────────────────────┘
```

<details>
<summary><b>📋 Click to expand Host & Telemetry Inventory</b></summary>

| Host | OS / Role | Telemetry & Indexes | Lab Status |
| :--- | :--- | :--- | :--- |
| **`SIEM01`** | Splunk Enterprise | `index=sysmon`, `index=windows` | 🟢 Active |
| **`VC01`** | Windows 10 (Standalone Victim) | Sysmon (`1`, `11`, `13`), PowerShell Operational (`4104`), reverted to `VC01_Clean_Base` per hunt | 🟢 Active |
| **
