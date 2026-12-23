# Day 03: Encoded & Obfuscated PowerShell (`EventCode=1` & `4104`)

- **Date:** December 23, 2026
- **MITRE ATT&CK:** `T1059.001` (Command and Scripting Interpreter: PowerShell), `T1027` (Obfuscated Files or Information)
- **Lab Setup:** `VC01` (Windows 10 + Sysmon + PowerShell Operational logs) sending logs to `SIEM01` (Splunk Enterprise, `index=sysmon` and `index=windows`)
- **Goal:** Run a 100% fileless attack designed to bypass all four Day 1 & Day 2 rules (no dropped files, no registry edits, no `certutil`, no `schtasks`), hunt both the **outside view** (`EventCode=1`) and **inside view** (`EventCode=4104`), and write reusable **SPL** and **KQL** rules.

---

## 1. What Happened (Short Summary)

I reverted `VC01` to `VC01_Clean_Base` and ran a fileless PowerShell simulation that layered three common hiding tricks:

1. Built a harmless recon script using **string splitting** (`"who"+"ami"`, `"host"+"name"`) plus a **second Base64 layer** (`FromBase64String("aXBjb25maWcgL2FsbA==")` executed with `iex`).
2. Encoded the entire stage-2 script into **UTF-16LE Base64**.
3. Launched a hidden PowerShell window via `cmd.exe` using shortened stealth switches (`-nop -w hidden -ep bypass -ec <base64>`).

**Day 1 & Day 2 rule check:** Zero files were written to disk and zero registry keys or scheduled tasks were created, so all previous rules stayed quiet.

---

## 2. What I Found in Splunk

### Outside View: Sysmon Process Creation (`index=sysmon`, `EventCode=1`)
- **Encoded PowerShell launch (`ProcessId=2144`, `IntegrityLevel=High`):**
  - **Image:** `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
  - **OriginalFileName:** `PowerShell.EXE`
  - **CommandLine:**
    ```text
    powershell.exe -nop -w hidden -ep bypass -ec JABJADEAIAA9ACAAIgB3AGgAbwAiACsAIgBhAG0AaQAi...
    ```
- **What Base64 couldn't hide (Child Processes):** Even with two layers of Base64 and string concatenation, Windows still had to spawn the real binaries in plain text under `powershell.exe` (`ParentProcessId=2144`, `User: VC01\VC01`):
  1. `whoami.exe` (`/priv`)
  2. `hostname.exe`
  3. `ipconfig.exe` (`/all`, `ProcessId=3320`)

![ipconfig.exe spawned by encoded PowerShell](Images/13.png)

### Inside View: PowerShell Script Block Logging (`index=windows`, `EventCode=4104`)
- **Source:** `WinEventLog:Microsoft-Windows-PowerShell/Operational`
- **ScriptBlock_ID:** `f196fa63-63b9-4030-90de-46b96146553b` (`Type=Warning`)
- **Field quirk in Splunk:** The script block text lives inside **`Message`** (not a separate `ScriptBlockText` field).
- **Why `4104` matters beyond `EventCode=1`:** `EventCode=1` caught `whoami.exe`, `hostname.exe`, and `ipconfig.exe` only because the script called external `.exe` tools. If an attacker stays inside pure PowerShell/.NET (or runs a script without ugly `-ec` / `-w hidden` flags), zero child processes spawn—only `4104` sees `FromBase64String`, `DownloadString`, or `iex` running inside the engine.

---

## 3. Detection Queries

I avoided hardcoding the Base64 blob or `VC01`, added `OriginalFileName` to catch renamed copies of `powershell.exe`, and bounded short flags with spaces (`-ec`, `-en`) to cut down false positives.

### Splunk SPL (Tested on `VC01`)

**Rule 1: Encoded / Stealth PowerShell Execution (`T1059.001`, `T1027`)**
```spl
index=sysmon EventCode=1 (Image="*\\powershell.exe" OR OriginalFileName="PowerShell.EXE") (CommandLine="* -ec *" OR CommandLine="* -en *" OR CommandLine="* -enc*" OR CommandLine="* -w hidden*" OR CommandLine="* -nop*" OR CommandLine="* -ep bypass*")
| table _time, host, User, ParentImage, Image, OriginalFileName, CommandLine
```

![Encoded PowerShell Splunk Rule Results](Images/1.png)

**Rule 2: Suspicious PowerShell Script Block Execution (`T1059.001`, `T1027`)**
```spl
index=windows source="WinEventLog:Microsoft-Windows-PowerShell/Operational" EventCode=4104 (Message="*FromBase64String*" OR Message="*DownloadString*" OR Message="*Invoke-Expression*" OR Message="* iex *" OR Message="*;iex *")
| table _time, host, ScriptBlock_ID, Message
```

![PowerShell 4104 Splunk Rule Results](Images/2.png)

### Microsoft Defender XDR KQL

*(Rule 1 uses `DeviceProcessEvents`; Rule 2 uses `DeviceEvents` with `ActionType == "PowerShellCommand"`.)*

```kql
// Rule 1: Encoded / Stealth PowerShell Execution (T1059.001, T1027)
DeviceProcessEvents
| where (FileName =~ "powershell.exe" or ProcessVersionInfoOriginalFileName =~ "PowerShell.EXE")
    and ProcessCommandLine has_any (" -ec ", " -en ", " -enc ", " -encodedcommand ", " -w hidden", " -windowstyle hidden", " -nop", " -noprofile", " -ep bypass")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, FileName, ProcessVersionInfoOriginalFileName, ProcessCommandLine

// Rule 2: Suspicious PowerShell Script Block Execution (T1059.001, T1027)
DeviceEvents
| where ActionType == "PowerShellCommand"
    and AdditionalFields has_any ("iex", "FromBase64String", "Invoke-Expression", "DownloadString")
| project Timestamp, DeviceName, InitiatingProcessAccountName, InitiatingProcessFileName, ActionType, AdditionalFields
```

---

## 4. Problems I Faced & What I Learned

### Telemetry & Splunk Lessons
- **Obfuscation dies when an `.exe` runs:** Even with two layers of Base64 and `"who"+"ami"` string splitting, `whoami.exe`, `hostname.exe`, and `ipconfig.exe` all appeared in plain text inside Sysmon `EventCode=1`, tied directly back to `powershell.exe` via `ParentProcessId` and `ParentCommandLine`.
- **Event ID `4104` collisions (`index=*`):** Searching `index=* EventCode=4104` pulled an unrelated Windows event (`FormatMessage error` with a blank `ScriptBlock_ID`) from another log channel. Locking the rule to `index=windows` and `source="WinEventLog:Microsoft-Windows-PowerShell/Operational"` removed the noise immediately.
- **Automatic PowerShell 5.1 warning logging:** Even without full `EnableScriptBlockLogging = 1` configured, Windows automatically logs script blocks containing suspicious keywords at `Warning` level—which caught both the attack payload (`FromBase64String`/`iex`) and my earlier `Get-ItemProperty ... ScriptBlockLogging` check.
- **Splunk time-picker trap:** Drilling into a timestamp locked the Splunk time range to a 1-millisecond window (`4:08:03.000 PM` to `4:08:03.001 PM`), hiding everything that ran one second later at `16:08:04` until I widened the window.

### SPL Mistakes I Caught

| What I Wrote | Why It Broke / Gap | Fix |
| :--- | :--- | :--- |
| `OriginalFileName="*\\powershell.exe*"` | `OriginalFileName` only stores the filename (`PowerShell.EXE`), never a folder path—so adding `\\` causes the renamed-binary check to never match. | Use `OriginalFileName="PowerShell.EXE"`. |
| `Message="*-ec*"` / `Message="*-en*"` on Sysmon `EventCode=1` | In Sysmon `EventCode=1`, `Message` dumps the whole event (GUIDs, hashes, descriptions), causing accidental matches on random substrings. | Filter `CommandLine` instead of `Message`. |
| No spaces around short flags (`*-ec*`, `*-en*`, `*iex*`) | Matches harmless strings like `-Encoding UTF8`, `my-ec2-script.ps1`, or `iexplore.exe`. | Pad short tokens with spaces (`* -ec *`, `* -en *`, `* iex *`, `*;iex *`). |
| `index=* host="VC01*"` | `index=*` is slower and allows Event ID collisions across log channels; hardcoding `host="VC01*"` limits the rule to one endpoint. | Scope to `index=sysmon` / `index=windows` + `source=...`, and drop `host="VC01*"`. |

### KQL Mistakes I Caught

| What I Wrote | Why It Broke / Gap | Fix |
| :--- | :--- | :--- |
| `project ...` without a leading pipe (both rules) | Every operator line in KQL must start with `\|`, otherwise the query throws a syntax error. | Write `\| project ...`. |
| `ProcessCommandline` (lowercase `l`) in Rule 1 `\| where` | KQL column names are case-sensitive (I used capital `L` in `project` and lowercase `l` in `\| where`). | Always use `ProcessCommandLine`. |
| Only checked `FileName =~ "powershell.exe"` in Rule 1 `\| where` (and omitted `FileName` in `\| project`) | Misses attackers who copy and rename `powershell.exe`. | Add `or ProcessVersionInfoOriginalFileName =~ "PowerShell.EXE"` and include `FileName` in `\| project`. |
| `" -enc "` / `"-nop"` in Rule 1 and `" iex "` in Rule 2 with `has_any` | `has_any` is whole-word aware: `" -enc "` misses `-EncodedCommand`, `"-nop"` misses `-NoProfile`, and `" iex "` in Rule 2 can miss `;iex $cmd` or JSON-wrapped `"iex` inside `AdditionalFields`. | Add `" -encodedcommand "`, `" -noprofile"`, `" -windowstyle hidden"` to Rule 1, and use `"iex"` without spaces in Rule 2 (since `has_any` already ignores `iexplore.exe`). |

### Good Instinct Worth Keeping
- **Spacing short flags (`" -en "`, `" -ec "`):** Requiring spaces around short switches prevents false positives like `lang=-en` or random strings inside hashes/paths. Use leading + trailing spaces for switches that take a value (`" -ec "`), and leading space only for standalone switches that may appear at the end of a command (`" -nop"`).

---

## 5. Limits & Next Steps

- **Legitimate IT noise:** Management tools (Intune, SCCM, software updaters) frequently run `powershell.exe -nop -ep bypass` or encoded commands. In production, Rule 1 is usually tuned by stacking signals (for example, encoded flags + suspicious parent processes like `winword.exe`, `excel.exe`, or `cmd.exe`) and allowlisting known admin paths.
- **Extra spaces / backtick evasion:** An attacker can bypass exact `" -ec "` matching using double spaces or tabs (`powershell.exe  -ec`), or break up script keywords with backticks (`I`E`X`)—regex tuning and full `EnableScriptBlockLogging = 1` help close those gaps.
- **Sigma YAML:** I will translate these verified SPL/KQL rules into Sigma YAML once I finish building muscle memory across core attack techniques.
