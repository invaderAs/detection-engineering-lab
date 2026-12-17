# Day 01: Fake System File in Temp & Registry Run Key Persistence

- **Date:** December 17, 2026
- **MITRE ATT&CK:** `T1036.005` (Match Legitimate Name), `T1547.001` (Registry Run Keys / Startup Folder)
- **Lab Setup:** `VC01` (Windows 10 + Sysmon) sending logs to `SIEM01` (Splunk Enterprise, `index=sysmon`)
- **Goal:** Investigate a simulated attack in Splunk without reading the script first, rebuild what happened, and write reusable detection rules in **SPL** and **KQL**.

---

## 1. What Happened (Short Summary)

I ran a PowerShell attack simulation on my `VC01` test VM that did three things:

1. Copied `cmd.exe` into `AppData\Local\Temp` and renamed it to `svchost_update.exe` to look like a Windows file.
2. Added a startup entry in the Windows Registry (`CurrentVersion\Run`) so it runs again at logon.
3. Used that renamed file to run `whoami /all` and saved the output into `recon.txt`.

---

## 2. What I Found in Splunk

### File Created (`EventCode=11`)
- **Program that wrote the file (`Image`):** `powershell.exe`
- **File created (`TargetFilename`):** `C:\Users\VC01\AppData\Local\Temp\svchost_update.exe`

### Registry Changed (`EventCode=13`)
- **Registry path (`TargetObject`):** `HKU\S-1-5-21-4045377540-3006018127-569376399-1001\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\WindowsUpdateHelper`
- **Value written (`Details`):**
  ```text
  "C:\Users\VC01\AppData\Local\Temp\svchost_update.exe" /c whoami /all > "C:\Users\VC01\AppData\Local\Temp\recon.txt"
  ```
- **Search used to find it:**
  ```spl
  index=sysmon host="VC01*" TargetObject="*"
  ```

![Registry Run Key in Splunk](Images/1.png)

### Process Chain (`EventCode=1`)
- **User:** `VC01\VC01`
- **Chain:**
  1. `powershell.exe` (PID `6840`)
  2. `C:\Users\VC01\AppData\Local\Temp\svchost_update.exe` (PID `6480`, `ParentProcessGuid`: `{b62709b7-e180-6b22-b103-000000000500}`)
  3. `whoami.exe` (PID `212`)
- **Command run by `svchost_update.exe`:**
  ```text
  "C:\Users\VC01\AppData\Local\Temp\svchost_update.exe" /c whoami /all > "C:\Users\VC01\AppData\Local\Temp\recon.txt"
  ```

![Process Lineage in Splunk](Images/2.png)

##### NOTE : Process chain screenshot is from the Dec 16 run; Registry and rule validation screenshots are from the Dec 17 re-run (powershell.exe PID 7620).
---

## 3. Detection Queries

I avoided hardcoding `svchost_update.exe` or `WindowsUpdateHelper`, so these rules catch other attacks using the same behavior.

### Splunk SPL (Tested on `VC01`)

**Rule 1: Any file created in or run from `AppData\Local\Temp`**
```spl
index=sysmon ((EventCode=11 TargetFilename="*\\AppData\\Local\\Temp\\*") OR (EventCode=1 Image="*\\AppData\\Local\\Temp\\*"))
| table _time, host, User, EventCode, Image, TargetFilename, CommandLine
```

![Temp Staging Rule Results](Images/3.png)

**Rule 2: Any change to a `CurrentVersion\Run` or `RunOnce` key**
```spl
index=sysmon EventCode=13 TargetObject="*\\CurrentVersion\\Run*"
| table _time, host, User, Image, TargetObject, Details
```

![Registry Run Key Rule Results](Images/4.png)

### Microsoft Defender XDR KQL

*(Defender splits Windows events into separate tables rather than storing them inside one `index=sysmon`.)*

```kql
// 1. File created in Temp (Sysmon Event 11 equivalent)
DeviceFileEvents
| where ActionType == "FileCreated"
| where FolderPath contains @"\AppData\Local\Temp\"
| project Timestamp, DeviceName, InitiatingProcessAccountName, InitiatingProcessFileName, FileName, FolderPath

// 2. Program launched from Temp (Sysmon Event 1 equivalent)
DeviceProcessEvents
| where FolderPath contains @"\AppData\Local\Temp\"
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, FileName, FolderPath, ProcessCommandLine

// 3. Registry Run or RunOnce key changed (Sysmon Event 13 equivalent)
DeviceRegistryEvents
| where ActionType == "RegistryValueSet"
| where RegistryKey contains @"CurrentVersion\Run"
| project Timestamp, DeviceName, InitiatingProcessAccountName, InitiatingProcessFileName, RegistryKey, RegistryValueName, RegistryValueData
```

---

## 4. Problems I Faced & What I Learned

- **`HKCU` shows up as `HKU\<SID>` in Sysmon:** The script wrote to `HKCU:\...\Run`, but Sysmon logged `HKU\S-1-5-21-...`. A rule checking `HKCU\` would miss it, so matching `*\\CurrentVersion\\Run*` is more reliable.
- **`Image` vs. `TargetFilename` in Event ID `11`:** I first filtered `EventCode=11` using `Image`. In file creation events, `Image` is the program *creating* the file (`powershell.exe`), and `TargetFilename` is the file *being created*.
- **How `Hashes` works in Splunk:** Sysmon puts MD5, SHA256, and IMPHASH inside one string, so searching a raw SHA256 without `*` wildcards returns no hits. Event ID `11` also omits hashes, so you pull them from Event ID `1`.
- **Why `EventCode=13` needs a separate rule:** At first I thought catching `Temp` was enough. An attacker can drop payloads into `C:\Users\Public\` or run fileless PowerShell inside a `Run` key instead, so keeping the Registry rule separate closes that gap.
- **Checking PIDs carefully:** I initially noted PID `5628` for `svchost_update.exe`, but `ParentProcessId` in the `whoami.exe` event showed `6480`. Matching `ParentProcessId` and `ParentProcessGuid` avoids mixing up events.
- **SPL vs. KQL syntax traps:**
  - In **SPL**, use double backslashes (`\\`) inside quotes, no space after `=` in `index=sysmon`, and close every `(`.
  - In **KQL**, use `ActionType` instead of `EventCode`, match exact column capitalization (`FolderPath`, `RegistryKey`, `ProcessCommandLine`), put `@` before Windows paths, and drop `*` inside `contains`.
- **`whoami /all` note:** It prints the current user's SID, groups, and privileges rather than listing all accounts on the system (commands like `net user` list all accounts).

---

## 5. Limits & Next Steps

- **Noise in `Temp`:** On regular work laptops, browsers and installers write/run files in `AppData\Local\Temp` constantly. Next step is tuning out noisy signed installers or matching `Image` against `OriginalFileName` to catch renamed binaries.
- **Sigma YAML:** Once SPL and KQL feel natural, I plan to convert these detections into Sigma YAML rules.
