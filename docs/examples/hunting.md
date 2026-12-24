---
id: example-hunting
vendor: Microsoft
author: Example SOC team
dialect: kql
version: 2026-12-24
license: MIT
verified: false
hostnames: security.microsoft.com
path-hint: /v2/advanced-hunting
console-note: The Splunk query belongs in the Splunk search page.
---

# Example — endpoint hunting

An example that uses every field of a hunting document. Copy it to
`queries/hunting/`, change the pack id and replace the queries with your own.

## Parameters

| Parameter | Meaning | Default | Choices | Notes |
|---|---|---|---|---|
| `range` | Time range | `24h` | `1h`, `24h`, `7d`, `30d` |  |
| `device` | Device name filter |  |  | Leave empty for all devices, or type the beginning of a name. |
| `threshold` | Minimum failures | `20` |  | Raise it when a scanner or a misconfigured service fills the results. |
| `include-private` | Include private addresses | off | on / off | Turn it on to look for lateral movement. |
| `index` | Splunk index | `wineventlog` |  | Index that holds the Windows Security log. |

## Execution › Scripting
<!-- group: execution/scripting -->

### PowerShell started with an encoded command
<!-- id: powershell-encoded-command -->

Lists the PowerShell processes that received a Base64 command, with the process
that started them. Software deployment tools do this too: look first at unusual
parents, such as Office applications and browsers.

- ATT&CK: T1059.001, T1027.010
- Tags: powershell, base64, obfuscation, endpoint
- Reference: https://attack.mitre.org/techniques/T1027/010/

```kql
DeviceProcessEvents
| where Timestamp > ago(<range|raw>)
| where DeviceName startswith <device>
| where FileName in~ ("powershell.exe", "pwsh.exe")
// PowerShell accepts every abbreviation of -EncodedCommand, and -ec.
| where ProcessCommandLine matches regex @"(?i)\s[-/](e|ec|en|enc|enco|encod|encode|encoded[a-z]*)\s+[A-Za-z0-9+/=]{20,}"
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine
| sort by Timestamp desc
```

## Credential access
<!-- group: credential-access -->

### Addresses with many failed logons
<!-- id: failed-logons-by-address -->

Counts the failed logons of each remote address and the accounts it tried. Many
accounts with few attempts each suggest password spraying; one account with many
attempts suggests brute force or an expired saved password.

- ATT&CK: T1110.001, T1110.003
- Tags: brute force, password spraying, logon, rdp
- Reference: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicelogonevents-table

```kql
DeviceLogonEvents
| where Timestamp > ago(<range|raw>)
| where DeviceName startswith <device>
| where ActionType == "LogonFailed" and isnotempty(RemoteIP)
| where <include-private|raw> or RemoteIPType == "Public"
| summarize
    Failures = count(),
    Accounts = dcount(AccountName),
    AccountSample = make_set(AccountName, 20),
    Devices = dcount(DeviceName),
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp)
    by RemoteIP
| where Failures >= <threshold|raw>
| sort by Failures desc
```

## Persistence
<!-- group: persistence -->

### Scheduled tasks created on Windows hosts (Splunk)
<!-- id: scheduled-task-created-splunk -->

Lists event 4698 with the account that created the task and its definition. It
needs the audit policy "Other Object Access Events". Installers and updaters are
the usual noise: compare the task name across hosts, because a task that exists
on one host only deserves a look.

- ATT&CK: T1053.005
- Tags: scheduled task, windows, event 4698
- Reference: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4698

```spl
index=<index|raw> source="*WinEventLog:Security" EventCode=4698 earliest=-<range|raw>
| eventstats dc(host) AS hosts_with_task BY TaskName
| table _time, host, SubjectUserName, TaskName, hosts_with_task, TaskContent
| sort hosts_with_task, - _time
```
