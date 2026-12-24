---
id: multi-platform-standard
vendor: Community
dialect: udm
version: 2026-12-24
license: MIT
verified: false
---

# Chronicle, CrowdStrike, Cortex, Elastic — hunting playbook

The high value hunts expressed on the remaining platforms, QRadar and
SentinelOne included. Each query declares its own language, so one pack serves
several consoles. Except for Elastic, set the time window in the console.

## Parameters

| Parameter | Meaning | Default | Choices | Notes |
|---|---|---|---|---|
| `range` | Time range (Elastic only) | `24 hours` | `1 hour`, `24 hours`, `7 days`, `30 days` | The other consoles take the time window from their own picker. |

## Google SecOps
<!-- group: chronicle -->

### Chronicle — Failed logins
<!-- id: chronicle-failed-logins -->

Every blocked or failed authentication from any parsed source. Group the
results by principal IP to separate a spray from a forgotten password.

- ATT&CK: T1110

```udm
metadata.event_type = "USER_LOGIN" AND (security_result.action = "BLOCK" OR security_result.action = "FAIL")
```

### Chronicle — PowerShell with an encoded command
<!-- id: chronicle-encoded-powershell -->

Process launches of PowerShell with an encoded or Base64 decoded payload.
Management agents use it too, so check the parent process first.

- ATT&CK: T1059.001, T1027.010
- Tags: powershell

```udm
metadata.event_type = "PROCESS_LAUNCH" AND
target.process.file.full_path = /(powershell|pwsh)(\.exe)?$/ nocase AND
target.process.command_line = /\s[-\/]e(c|n[codeman]*)?\s+[a-z0-9+\/=]{20,}|FromBase64String/ nocase
```

### Chronicle — Living off the land download
<!-- id: chronicle-lolbin-download -->

Signed Windows binaries given a remote address, the quietest way to fetch the
next stage.

- ATT&CK: T1105, T1218
- Tags: lolbin

```udm
metadata.event_type = "PROCESS_LAUNCH" AND
target.process.file.full_path = /(certutil|bitsadmin|mshta|regsvr32|rundll32|curl)\.exe$/ nocase AND
target.process.command_line = /(https?|ftp):\/\// nocase
```

### Chronicle — Office applications spawning a shell
<!-- id: chronicle-office-child -->

The classic malicious document chain, from any endpoint source mapped to UDM.

- ATT&CK: T1204.002, T1566.001
- Tags: phishing, office

```udm
metadata.event_type = "PROCESS_LAUNCH" AND
principal.process.file.full_path = /(winword|excel|powerpnt|outlook|onenote)\.exe$/ nocase AND
target.process.file.full_path = /(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32)\.exe$/ nocase
```

### Chronicle — Shadow copies deleted or recovery disabled
<!-- id: chronicle-shadow-copies -->

Late stage ransomware behaviour. Treat every hit as an incident until proven
otherwise.

- ATT&CK: T1490
- Tags: ransomware

```udm
metadata.event_type = "PROCESS_LAUNCH" AND
target.process.command_line = /vssadmin.*delete|wmic.*shadowcopy|bcdedit.*(recoveryenabled|bootstatuspolicy)|wbadmin.*delete/ nocase
```

## CrowdStrike
<!-- group: crowdstrike -->

### CrowdStrike — PowerShell with an encoded command
<!-- id: crowdstrike-encoded-powershell -->

Grouped by parent process and command so that a scheduled script shows up as one
line and the interactive one stands out.

- ATT&CK: T1059.001, T1027.010
- Tags: powershell

```logscale
#event_simpleName = ProcessRollup2
| FileName = /^(powershell|pwsh)(\.exe)?$/i
| CommandLine = /\s[-\/]e(c|n[codeman]*)?\s+"?[a-z0-9+\/=]{20,}|FromBase64String/i
| groupBy([ParentBaseFileName, CommandLine], function=[count(as=Executions), count(aid, distinct=true, as=Hosts), collect([ComputerName, UserName], limit=10)])
| sort(Hosts, order=asc)
```

### CrowdStrike — Office applications spawning a shell
<!-- id: crowdstrike-office-child -->

The classic malicious document chain. Very few legitimate reasons exist for
Word or Excel to start a command interpreter.

- ATT&CK: T1204.002, T1566.001
- Tags: phishing, office

```logscale
#event_simpleName = ProcessRollup2
| ParentBaseFileName = /^(winword|excel|powerpnt|outlook|onenote|mspub)\.exe$/i
| FileName = /^(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32)\.exe$/i
| table([@timestamp, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine])
| sort(@timestamp, order=desc)
```

### CrowdStrike — Autorun registry keys modified
<!-- id: crowdstrike-run-keys -->

Autostart locations changed on the endpoint. Software updates write here too, so
look for paths in user folders.

- ATT&CK: T1547.001

```logscale
#event_simpleName = /^AsepValueUpdate$/
| RegObjectName = /CurrentVersion\\Run/i
| table([@timestamp, ComputerName, RegObjectName, RegValueName, RegStringValue])
| sort(@timestamp, order=desc)
```

### CrowdStrike — Living off the land download
<!-- id: crowdstrike-lolbin-download -->

Signed Windows binaries given a remote address.

- ATT&CK: T1105, T1218
- Tags: lolbin

```logscale
#event_simpleName = ProcessRollup2
| FileName = /^(certutil|bitsadmin|mshta|regsvr32|rundll32|msiexec|curl)\.exe$/i
| CommandLine = /(https?|ftp):\/\//i
| table([@timestamp, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine])
| sort(@timestamp, order=desc)
```

### CrowdStrike — Remote management tools in use
<!-- id: crowdstrike-rmm-tools -->

Remote access software is a favourite foothold of ransomware affiliates.
Anything your IT department does not own deserves a call.

- ATT&CK: T1219.002
- Tags: rmm, ransomware

```logscale
#event_simpleName = ProcessRollup2
| FileName = /^(anydesk|teamviewer|screenconnect.*|atera_?agent|splashtop.*|rustdesk|meshagent|netsupport|client32|supremo|quickassist)\.exe$/i
| groupBy([FileName, FilePath], function=[count(as=Executions), count(aid, distinct=true, as=Hosts), collect([ComputerName, UserName], limit=20)])
| sort(Hosts, order=asc)
```

### CrowdStrike — Shadow copies deleted or recovery disabled
<!-- id: crowdstrike-shadow-copies -->

Late stage ransomware behaviour. Treat every hit as an incident until proven
otherwise.

- ATT&CK: T1490
- Tags: ransomware

```logscale
#event_simpleName = ProcessRollup2
| CommandLine = /vssadmin.*delete|wmic.*shadowcopy|bcdedit.*(recoveryenabled|bootstatuspolicy)|wbadmin.*delete/i
| table([@timestamp, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine])
| sort(@timestamp, order=desc)
```

## Cortex XDR
<!-- group: cortex -->

### Cortex — PowerShell with an encoded command
<!-- id: cortex-encoded-powershell -->

Process starts of PowerShell with an encoded or Base64 decoded payload.

- ATT&CK: T1059.001, T1027.010
- Tags: powershell

```xql
dataset = xdr_data
| filter event_type = ENUM.PROCESS
  and action_process_image_name ~= "(?i)^(powershell|pwsh)(\.exe)?$"
  and action_process_image_command_line ~= "(?i)\s[-/]e(c|n[codeman]*)?\s+[a-z0-9+/=]{20,}|FromBase64String"
| fields _time, agent_hostname, actor_effective_username, actor_process_image_name, action_process_image_command_line
| sort desc _time
```

### Cortex — Office applications spawning a shell
<!-- id: cortex-office-child -->

The classic malicious document chain. The comparison is lower-cased because
image names keep the case found on disk.

- ATT&CK: T1204.002, T1566.001
- Tags: phishing, office

```xql
dataset = xdr_data
| filter event_type = ENUM.PROCESS
  and lowercase(actor_process_image_name) in ("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe")
  and lowercase(action_process_image_name) in ("powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe")
| fields _time, agent_hostname, actor_effective_username, actor_process_image_name, action_process_image_name, action_process_image_command_line
| sort desc _time
```

### Cortex — Living off the land download
<!-- id: cortex-lolbin-download -->

Signed Windows binaries given a remote address.

- ATT&CK: T1105, T1218
- Tags: lolbin

```xql
dataset = xdr_data
| filter event_type = ENUM.PROCESS
  and lowercase(action_process_image_name) in ("certutil.exe", "bitsadmin.exe", "mshta.exe", "regsvr32.exe", "rundll32.exe", "msiexec.exe", "curl.exe")
  and action_process_image_command_line ~= "(?i)(https?|ftp)://"
| fields _time, agent_hostname, actor_effective_username, actor_process_image_name, action_process_image_name, action_process_image_command_line
| sort desc _time
```

### Cortex — Shadow copies deleted or recovery disabled
<!-- id: cortex-shadow-copies -->

Late stage ransomware behaviour. Treat every hit as an incident until proven
otherwise.

- ATT&CK: T1490
- Tags: ransomware

```xql
dataset = xdr_data
| filter event_type = ENUM.PROCESS
  and action_process_image_command_line ~= "(?i)vssadmin.*delete|wmic.*shadowcopy|bcdedit.*(recoveryenabled|bootstatuspolicy)|wbadmin.*delete"
| fields _time, agent_hostname, actor_effective_username, actor_process_image_name, action_process_image_command_line
| sort desc _time
```

## Elastic
<!-- group: elastic -->

### Elastic — Failed authentications grouped by source
<!-- id: elastic-failed-auth -->

Many accounts from one address is a spray. The match operator is used because
event.category can hold several values, which an equality check would skip.

- ATT&CK: T1110

```esql
FROM logs-*
| WHERE @timestamp > NOW() - <range|raw>
| WHERE event.category : "authentication" AND event.outcome == "failure"
| STATS failures = COUNT(*), accounts = COUNT_DISTINCT(user.name), last_seen = MAX(@timestamp) BY source.ip
| WHERE failures > 10
| SORT accounts DESC, failures DESC
```

### Elastic — PowerShell with an encoded command
<!-- id: elastic-encoded-powershell -->

Regular expressions in ES|QL are case sensitive, so both fields are lower-cased
first.

- ATT&CK: T1059.001, T1027.010
- Tags: powershell

```esql
FROM logs-*
| WHERE @timestamp > NOW() - <range|raw>
| WHERE TO_LOWER(process.name) IN ("powershell.exe", "pwsh.exe")
| WHERE TO_LOWER(process.command_line) RLIKE ".* [-/]e(c|n[codeman]*)? .*" OR TO_LOWER(process.command_line) LIKE "*frombase64string*"
| KEEP @timestamp, host.name, user.name, process.parent.name, process.command_line
| SORT @timestamp DESC
```

### Elastic — Office applications spawning a shell
<!-- id: elastic-office-child -->

The classic malicious document chain. Very few legitimate reasons exist for
Word or Excel to start a command interpreter.

- ATT&CK: T1204.002, T1566.001
- Tags: phishing, office

```esql
FROM logs-*
| WHERE @timestamp > NOW() - <range|raw>
| WHERE TO_LOWER(process.parent.name) IN ("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe")
| WHERE TO_LOWER(process.name) IN ("powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe")
| KEEP @timestamp, host.name, user.name, process.parent.name, process.name, process.command_line
| SORT @timestamp DESC
```

### Elastic — Rare parent and child process pairs
<!-- id: elastic-rare-parent-child -->

Frequency analysis over process ancestry: the rare pairs are where the
interesting things hide. Use a window of at least 7 days.

- ATT&CK: T1204.002
- Tags: prevalence

```esql
FROM logs-*
| WHERE @timestamp > NOW() - <range|raw>
| WHERE event.category : "process" AND event.type : "start"
| STATS executions = COUNT(*), hosts = COUNT_DISTINCT(host.name), last_seen = MAX(@timestamp)
        BY process.parent.name, process.name
| WHERE executions < 10
| SORT executions ASC
```

### Elastic — Shadow copies deleted or recovery disabled
<!-- id: elastic-shadow-copies -->

Late stage ransomware behaviour. Treat every hit as an incident until proven
otherwise.

- ATT&CK: T1490
- Tags: ransomware

```esql
FROM logs-*
| WHERE @timestamp > NOW() - <range|raw>
| WHERE TO_LOWER(process.command_line) RLIKE ".*(vssadmin.*delete|wmic.*shadowcopy|bcdedit.*recoveryenabled|bcdedit.*bootstatuspolicy|wbadmin.*delete).*"
| KEEP @timestamp, host.name, user.name, process.parent.name, process.name, process.command_line
| SORT @timestamp DESC
```

## IBM QRadar
<!-- group: qradar -->

### QRadar — Failed logins grouped by source
<!-- id: qradar-failed-logins -->

Uses the QRadar categories, so it covers every log source type at once. Change
the LAST clause to widen the window.

- ATT&CK: T1110

```aql
SELECT sourceip, COUNT(*) AS failures, UNIQUECOUNT(username) AS accounts,
       DATEFORMAT(MIN(starttime), 'yyyy-MM-dd HH:mm') AS first_seen, DATEFORMAT(MAX(starttime), 'yyyy-MM-dd HH:mm') AS last_seen
FROM events
WHERE CATEGORYNAME(category) ILIKE '%login%fail%'
GROUP BY sourceip
HAVING failures > 10
ORDER BY accounts DESC
LAST 24 HOURS
```

### QRadar — Largest outbound transfers
<!-- id: qradar-outbound-transfers -->

Flow data ranked by bytes sent from the inside to the internet. Backups to the
cloud are the expected top of the list.

- ATT&CK: T1048, T1567

```aql
SELECT sourceip, destinationip, destinationport, SUM(sourcebytes) AS bytes_out, COUNT(*) AS flows
FROM flows
WHERE flowdirection = 'L2R'
GROUP BY sourceip, destinationip, destinationport
ORDER BY bytes_out DESC
LIMIT 100
LAST 24 HOURS
```

## SentinelOne
<!-- group: sentinelone -->

### SentinelOne — PowerShell with an encoded command
<!-- id: sentinelone-encoded-powershell -->

Deep Visibility query for PowerShell started with an encoded payload.

- ATT&CK: T1059.001, T1027.010
- Tags: powershell

```s1ql
EventType = "Process Creation" AND TgtProcName In Contains Anycase ("powershell", "pwsh") AND TgtProcCmdLine In Contains Anycase (" -enc", " -ec ", " -encodedcommand", "frombase64string")
```

### SentinelOne — Office applications spawning a shell
<!-- id: sentinelone-office-child -->

The classic malicious document chain, on process creation events.

- ATT&CK: T1204.002, T1566.001
- Tags: phishing, office

```s1ql
EventType = "Process Creation" AND SrcProcName In Contains Anycase ("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe") AND TgtProcName In Contains Anycase ("powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe")
```
