---
id: defender-xdr-standard
vendor: Microsoft
dialect: kql
version: 2026-12-24
license: MIT
hostnames: security.microsoft.com, securitycenter.windows.com
---

# Microsoft Defender XDR — hunting playbook

Recurring hunting queries that need no indicator. Every query takes a time
range, and the endpoint ones can be scoped to a single device.

## Parameters

| Parameter | Meaning | Default | Choices | Notes |
|---|---|---|---|---|
| `range` | Time range | `24h` | `1h`, `24h`, `7d`, `30d` |  |
| `device` | Device name filter |  |  | Leave empty for the whole estate, or type the beginning of a device name to scope the endpoint hunts. |

## Initial access
<!-- group: initial-access -->

### Commands pasted into the Run dialog (ClickFix)
<!-- id: clickfix-run-dialog -->

Fake CAPTCHA and "fix this error" pages persuade the user to paste a command
into Win+R. Windows records it in the RunMRU key. Administrators do use the Run
dialog, so read the command before escalating.

- ATT&CK: T1204.004
- Tags: clickfix, phishing

```kql
DeviceRegistryEvents
| where Timestamp > ago(<range|raw>)
| where DeviceName startswith <device>
| where ActionType == "RegistryValueSet"
| where RegistryKey has "RunMRU"
| where RegistryValueData has_any ("powershell", "pwsh", "mshta", "cmd", "curl", "msiexec", "wscript", "rundll32", "http")
| project Timestamp, DeviceName, InitiatingProcessAccountName, Command = RegistryValueData
| sort by Timestamp desc
```

### Users who clicked through a Safe Links warning
<!-- id: clicked-through-warning -->

The user saw the block page and continued anyway. Check the sign-ins of the
account in the minutes after the click.

- ATT&CK: T1566.002
- Tags: phishing

```kql
UrlClickEvents
| where Timestamp > ago(<range|raw>)
| where IsClickedThrough == true
| project Timestamp, AccountUpn, Workload, Url, ThreatTypes, DetectionMethods, IPAddress, NetworkMessageId
| sort by Timestamp desc
```

### Web server processes spawning a shell
<!-- id: webshell-child-process -->

A web server or an application pool that starts a command interpreter is the
classic trace of a web shell or of an exploited application. Some management
panels do it legitimately: baseline them by command line.

- ATT&CK: T1505.003, T1190
- Tags: webshell

```kql
DeviceProcessEvents
| where Timestamp > ago(<range|raw>)
| where DeviceName startswith <device>
| where InitiatingProcessFileName in~ ("w3wp.exe", "httpd.exe", "nginx.exe", "php-cgi.exe", "tomcat9.exe", "tomcat10.exe", "java.exe", "UMWorkerProcess.exe")
| where FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe", "net.exe", "net1.exe", "nltest.exe", "certutil.exe", "bitsadmin.exe", "cscript.exe", "wscript.exe")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, FileName, ProcessCommandLine, InitiatingProcessCommandLine
| sort by Timestamp desc
```

## Execution › Office and documents
<!-- group: execution/office -->

### Office applications spawning a shell or script host
<!-- id: office-spawns-shell -->

The classic malicious document chain. Very few legitimate reasons exist for
Word or Excel to launch PowerShell.

- ATT&CK: T1204.002, T1566.001
- Tags: phishing, office

```kql
DeviceProcessEvents
| where Timestamp > ago(<range|raw>)
| where DeviceName startswith <device>
| where InitiatingProcessFileName in~ ("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe", "mspub.exe", "onenote.exe")
| where FileName in~ ("powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "curl.exe", "bitsadmin.exe")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, FileName, ProcessCommandLine, InitiatingProcessCommandLine
| sort by Timestamp desc
```

## Execution › Scripting
<!-- group: execution/scripting -->

### PowerShell with an encoded command
<!-- id: powershell-encoded -->

Matches every accepted abbreviation of -EncodedCommand and shows the decoded
text. Management agents use it too, so compare the decoded command rather than
the count.

- ATT&CK: T1059.001, T1027.010
- Tags: powershell

```kql
DeviceProcessEvents
| where Timestamp > ago(<range|raw>)
| where DeviceName startswith <device>
| where FileName in~ ("powershell.exe", "pwsh.exe")
| extend Payload = extract(@'(?i)\s[-/]e(?:c|n[codeman]*)?\s+"?([A-Za-z0-9+/=]{20,})', 1, ProcessCommandLine)
| where isnotempty(Payload)
| extend Decoded = replace_regex(base64_decode_tostring(Payload), @"\x00", "")
| project Timestamp, DeviceName, AccountName, Decoded, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine
| sort by Timestamp desc
```

### PowerShell with download or bypass arguments
<!-- id: powershell-suspicious-args -->

Download cradles and policy bypasses that do not bother to encode themselves,
grouped so that a scripted task shows up as one line.

- ATT&CK: T1059.001, T1105
- Tags: powershell

```kql
DeviceProcessEvents
| where Timestamp > ago(<range|raw>)
| where DeviceName startswith <device>
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where ProcessCommandLine has_any ("DownloadString", "DownloadFile", "DownloadData", "Invoke-WebRequest", "Invoke-RestMethod", "iwr", "irm", "WebClient", "FromBase64String", "IEX", "Invoke-Expression")
     or ProcessCommandLine matches regex @"(?i)\s[-/]e(p|x[a-z]*)\s+(bypass|unrestricted)"
| summarize Hits = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp), Commands = make_set(ProcessCommandLine, 5)
          by DeviceName, AccountName, InitiatingProcessFileName
| sort by Hits desc
```

## Execution › Living off the land
<!-- group: execution/lolbin -->

### Living off the land binaries used to download
<!-- id: lolbin-download -->

certutil, bitsadmin, curl and similar signed binaries given a remote address.

- ATT&CK: T1105, T1218
- Tags: lolbin
- Reference: https://lolbas-project.github.io/

```kql
DeviceProcessEvents
| where Timestamp > ago(<range|raw>)
| where DeviceName startswith <device>
| where FileName in~ ("certutil.exe", "bitsadmin.exe", "curl.exe", "wget.exe", "mshta.exe", "regsvr32.exe", "rundll32.exe", "msiexec.exe", "installutil.exe")
| where ProcessCommandLine matches regex @"(?i)(https?|ftp)://"
     or (FileName in~ ("rundll32.exe", "regsvr32.exe", "msiexec.exe") and ProcessCommandLine matches regex @"\s\\\\[^\\\s]+\\")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
| sort by Timestamp desc
```

### Executables launched from temporary or user folders
<!-- id: execution-from-temp -->

Payloads normally run from Temp, Downloads, AppData or the recycle bin rather
than from Program Files. The rarest files come first; installers and updaters
are the expected noise.

- ATT&CK: T1204.002, T1036.005
- Tags: prevalence

```kql
DeviceProcessEvents
| where Timestamp > ago(<range|raw>)
| where DeviceName startswith <device>
| where FolderPath has_any (@"AppData\Local\Temp", @"AppData\Roaming", "Downloads", "$Recycle.Bin", @"Users\Public", @"Windows\Temp", "PerfLogs")
| summarize Executions = count(), Devices = dcount(DeviceId), Hosts = make_set(DeviceName, 10),
            FirstSeen = min(Timestamp), Command = take_any(ProcessCommandLine)
          by FileName, FolderPath, SHA256, Company = ProcessVersionInfoCompanyName
| sort by Devices asc, Executions asc
```

### Remote management tools in use
<!-- id: rmm-tools -->

Remote access software is a favourite foothold of ransomware affiliates because
it is signed and rarely blocked. Anything your IT department does not own
deserves a call.

- ATT&CK: T1219.002
- Tags: rmm, ransomware

```kql
DeviceProcessEvents
| where Timestamp > ago(<range|raw>)
| where DeviceName startswith <device>
| where FileName in~ ("anydesk.exe", "teamviewer.exe", "screenconnect.clientservice.exe", "screenconnect.windowsclient.exe", "atera_agent.exe", "ateraagent.exe", "splashtopstreamer.exe", "srservice.exe", "rustdesk.exe", "meshagent.exe", "netsupport.exe", "client32.exe", "tacticalrmm.exe", "logmein.exe", "supremo.exe", "quickassist.exe")
| summarize Executions = count(), Devices = dcount(DeviceId), Hosts = make_set(DeviceName, 20), Accounts = make_set(AccountName, 20),
            FirstSeen = min(Timestamp), LastSeen = max(Timestamp)
          by FileName, FolderPath
| sort by Devices asc
```

## Persistence
<!-- group: persistence -->

### Services installed
<!-- id: new-service -->

A new service is both a persistence and a lateral movement signal. Service
creation needs the "Audit Security System Extension" policy on the device.

- ATT&CK: T1543.003, T1569.002

```kql
DeviceEvents
| where Timestamp > ago(<range|raw>)
| where DeviceName startswith <device>
| where ActionType == "ServiceInstalled"
| extend Details = parse_json(AdditionalFields)
| project Timestamp, DeviceName, InitiatingProcessAccountName, ServiceName = tostring(Details.ServiceName),
          ServiceAccount = tostring(Details.ServiceAccount), FileName, FolderPath, InitiatingProcessCommandLine
| sort by Timestamp desc
```

### Scheduled tasks created
<!-- id: scheduled-task -->

Includes both the schtasks command line and the native task registration event,
which also covers tasks created through the API.

- ATT&CK: T1053.005

```kql
union
  (DeviceProcessEvents
   | where Timestamp > ago(<range|raw>)
   | where FileName =~ "schtasks.exe" and ProcessCommandLine has "create"
   | project Timestamp, DeviceName, AccountName, Source = "schtasks", Detail = ProcessCommandLine),
  (DeviceEvents
   | where Timestamp > ago(<range|raw>)
   | where ActionType == "ScheduledTaskCreated"
   | project Timestamp, DeviceName, AccountName = InitiatingProcessAccountName, Source = "event", Detail = tostring(AdditionalFields))
| where DeviceName startswith <device>
| sort by Timestamp desc
```

### Autorun registry keys modified
<!-- id: run-key-persistence -->

Writes into Run, RunOnce, Winlogon and Image File Execution Options. Software
updates write here too: sort by process and look for the odd one.

- ATT&CK: T1547.001, T1547.004, T1546.012

```kql
DeviceRegistryEvents
| where Timestamp > ago(<range|raw>)
| where DeviceName startswith <device>
| where ActionType in ("RegistryValueSet", "RegistryKeyCreated")
| where RegistryKey has_any (@"CurrentVersion\Run", @"CurrentVersion\RunOnce", @"CurrentVersion\Winlogon", @"Explorer\Shell Folders", "Image File Execution Options")
| where isnotempty(RegistryValueData)
| project Timestamp, DeviceName, InitiatingProcessAccountName, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessFileName, InitiatingProcessCommandLine
| sort by Timestamp desc
```

## Credential access
<!-- group: credentials -->

### Processes opening LSASS
<!-- id: lsass-access -->

A handle on LSASS is the step before dumping credentials. Security tooling does
it all day: baseline it once and keep the exclusions in the query.

- ATT&CK: T1003.001

```kql
DeviceEvents
| where Timestamp > ago(<range|raw>)
| where DeviceName startswith <device>
| where ActionType == "OpenProcessApiCall"
| where FileName =~ "lsass.exe"
| where InitiatingProcessFileName !in~ ("MsMpEng.exe", "MsSense.exe", "SenseIR.exe", "csrss.exe", "wininit.exe", "services.exe")
| summarize Attempts = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp), Commands = make_set(InitiatingProcessCommandLine, 5)
          by DeviceName, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessFolderPath
| sort by Attempts asc
```

### Credential dumping command lines
<!-- id: credential-dumping-tools -->

Copies of LSASS memory, of the SAM and SECURITY hives or of the Active Directory
database made with built-in tools. Hits outside a planned backup are an incident.

- ATT&CK: T1003.001, T1003.002, T1003.003

```kql
DeviceProcessEvents
| where Timestamp > ago(<range|raw>)
| where DeviceName startswith <device>
| where (ProcessCommandLine has "comsvcs" and ProcessCommandLine has_any ("MiniDump", "#24"))
     or (FileName in~ ("procdump.exe", "procdump64.exe") and ProcessCommandLine has "lsass")
     or (FileName =~ "reg.exe" and ProcessCommandLine has_any ("save", "export") and ProcessCommandLine matches regex @"(?i)(hklm|hkey_local_machine)\\(sam|security|system)\b")
     or (FileName =~ "ntdsutil.exe" and ProcessCommandLine has_any ("ifm", "snapshot"))
     or ProcessCommandLine has "ntds.dit"
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine
| sort by Timestamp desc
```

## Defence evasion
<!-- group: evasion -->

### Microsoft Defender weakened or excluded
<!-- id: defender-tampering -->

Exclusions added or protection switched off from a command line, together with
the attempts that tamper protection blocked.

- ATT&CK: T1685
- Tags: ransomware

```kql
union
  (DeviceProcessEvents
   | where Timestamp > ago(<range|raw>)
   | where ProcessCommandLine has_any ("Add-MpPreference", "Set-MpPreference")
   | where ProcessCommandLine has_any ("ExclusionPath", "ExclusionProcess", "ExclusionExtension", "DisableRealtimeMonitoring", "DisableBehaviorMonitoring", "DisableIOAVProtection", "DisableScriptScanning")
   | project Timestamp, DeviceName, AccountName, Source = "command line", Detail = ProcessCommandLine),
  (DeviceEvents
   | where Timestamp > ago(<range|raw>)
   | where ActionType == "TamperingAttempt"
   | project Timestamp, DeviceName, AccountName = InitiatingProcessAccountName, Source = "tampering blocked", Detail = strcat(InitiatingProcessCommandLine, " ", RegistryKey, " ", RegistryValueName))
| where DeviceName startswith <device>
| sort by Timestamp desc
```

### Event logs cleared
<!-- id: event-log-cleared -->

Rare on a healthy estate. Clearing the Security log is almost always worth an
incident.

- ATT&CK: T1685.005

```kql
union
  (DeviceEvents
   | where Timestamp > ago(<range|raw>)
   | where ActionType == "SecurityLogCleared"
   | project Timestamp, DeviceName, AccountName = InitiatingProcessAccountName, Detail = ActionType),
  (DeviceProcessEvents
   | where Timestamp > ago(<range|raw>)
   | where (FileName =~ "wevtutil.exe" and ProcessCommandLine matches regex @"(?i)\s(cl|clear-log)\s")
        or ProcessCommandLine has "Clear-EventLog"
   | project Timestamp, DeviceName, AccountName, Detail = ProcessCommandLine)
| where DeviceName startswith <device>
| sort by Timestamp desc
```

## Identity
<!-- group: identity -->

### Failed logons per account and source
<!-- id: failed-logons -->

Triage table for brute force and spray activity against devices. An empty
source means a local logon.

- ATT&CK: T1110

```kql
DeviceLogonEvents
| where Timestamp > ago(<range|raw>)
| where DeviceName startswith <device>
| where ActionType == "LogonFailed"
| summarize Failures = count(), Devices = dcount(DeviceId), Reasons = make_set(FailureReason, 5),
            FirstSeen = min(Timestamp), LastSeen = max(Timestamp)
          by RemoteIP, AccountDomain, AccountName
| where Failures > 5
| sort by Failures desc
```

### Successful logon after repeated failures
<!-- id: spray-then-success -->

At least ten failures from one address, followed by a success from the same
address. The accounts listed are the ones that got in.

- ATT&CK: T1110.003, T1078

```kql
let Logons = DeviceLogonEvents
    | where Timestamp > ago(<range|raw>)
    | where DeviceName startswith <device>
    | where isnotempty(RemoteIP);
Logons
| where ActionType == "LogonFailed"
| summarize Failures = count(), FailedAccounts = dcount(AccountName), FirstFailure = min(Timestamp) by RemoteIP
| where Failures >= 10
| join kind=inner (
    Logons
    | where ActionType == "LogonSuccess"
    | project SuccessTime = Timestamp, RemoteIP, DeviceName, AccountName, LogonType
) on RemoteIP
| where SuccessTime > FirstFailure
| summarize Successes = count(), FirstSuccess = min(SuccessTime), Accounts = make_set(AccountName, 20), Hosts = make_set(DeviceName, 20)
          by RemoteIP, Failures, FailedAccounts, FirstFailure
| sort by Failures desc
```

### Remote logons from public addresses
<!-- id: public-remote-logon -->

Successful RDP or network logons coming straight from the internet. Every
device in this list is reachable from outside.

- ATT&CK: T1133, T1021.001
- Tags: exposure

```kql
DeviceLogonEvents
| where Timestamp > ago(<range|raw>)
| where DeviceName startswith <device>
| where ActionType == "LogonSuccess" and RemoteIPType == "Public"
| where LogonType in ("RemoteInteractive", "Network")
| summarize Logons = count(), Accounts = make_set(AccountName, 20), FirstSeen = min(Timestamp), LastSeen = max(Timestamp)
          by DeviceName, RemoteIP, LogonType
| sort by Logons desc
```

### Accounts added to the local Administrators group
<!-- id: new-local-admin -->

Privilege escalation and persistence in one event. The group is matched by its
well-known SID, so it works on localised versions of Windows.

- ATT&CK: T1098.007, T1136.001

```kql
DeviceEvents
| where Timestamp > ago(<range|raw>)
| where DeviceName startswith <device>
| where ActionType == "UserAccountAddedToLocalGroup"
| extend Details = parse_json(AdditionalFields)
| where tostring(Details.GroupSid) == "S-1-5-32-544"
| project Timestamp, DeviceName, AddedAccount = AccountName, AddedSid = AccountSid,
          ChangedBy = InitiatingProcessAccountName, InitiatingProcessCommandLine
| sort by Timestamp desc
```

## Email and collaboration
<!-- group: email -->

### Inbox rules that forward, move or delete mail
<!-- id: inbox-rules -->

Attackers hide the replies of a business email compromise with a rule. Look for
short or symbolic names, and for a country the user does not normally work from.

- ATT&CK: T1564.008, T1114.003
- Tags: bec
- Reference: https://learn.microsoft.com/defender-xdr/alert-grading-playbook-inbox-manipulation-rules

```kql
CloudAppEvents
| where Timestamp > ago(<range|raw>)
| where ActionType in ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules", "Set-Mailbox")
| extend Rule = tostring(RawEventData.Parameters)
| where Rule has_any ("ForwardTo", "RedirectTo", "ForwardAsAttachmentTo", "ForwardingSmtpAddress", "DeleteMessage", "MoveToFolder")
| project Timestamp, AccountDisplayName, ActionType, IPAddress, CountryCode, Isp, Rule
| sort by Timestamp desc
```

## Collection and exfiltration
<!-- group: exfiltration -->

### Archives created by command line tools
<!-- id: archive-staging -->

Data staged before exfiltration usually gets compressed first. A password switch
in the command line makes it far more interesting.

- ATT&CK: T1560.001

```kql
DeviceProcessEvents
| where Timestamp > ago(<range|raw>)
| where DeviceName startswith <device>
| where FileName in~ ("7z.exe", "7za.exe", "7zr.exe", "rar.exe", "winrar.exe", "zip.exe", "tar.exe", "makecab.exe")
     or (FileName in~ ("powershell.exe", "pwsh.exe") and ProcessCommandLine has "Compress-Archive")
| extend HasPassword = ProcessCommandLine matches regex @"\s-h?p\S+"
| project Timestamp, DeviceName, AccountName, HasPassword, FileName, ProcessCommandLine, InitiatingProcessFileName
| sort by HasPassword desc, Timestamp desc
```

### High-volume outbound connection destinations
<!-- id: large-uploads -->

Ranks external destinations by number of successful connections.
DeviceNetworkEvents has no byte count, so this is a triage signal rather than a
measure of transferred volume.

- ATT&CK: T1041, T1071

```kql
DeviceNetworkEvents
| where Timestamp > ago(<range|raw>)
| where DeviceName startswith <device>
| where RemoteIPType == "Public" and ActionType == "ConnectionSuccess"
| summarize Connections = count(), Ports = make_set(RemotePort, 10), FirstSeen = min(Timestamp), LastSeen = max(Timestamp)
          by DeviceName, RemoteIP, RemoteUrl, InitiatingProcessFileName
| top 100 by Connections desc
```

### Cloud sync and transfer tools on the command line
<!-- id: cloud-sync-exfiltration -->

rclone, AzCopy, WinSCP, MEGAcmd and command line upload clients, the tools most
often seen before a data leak extortion.

- ATT&CK: T1567.002, T1048
- Tags: ransomware

```kql
DeviceProcessEvents
| where Timestamp > ago(<range|raw>)
| where DeviceName startswith <device>
| where FileName in~ ("rclone.exe", "azcopy.exe", "winscp.exe", "winscp.com", "megacmd.exe", "mega-cmd.exe", "megasync.exe", "curl.exe", "scp.exe", "sftp.exe")
     or ProcessVersionInfoOriginalFileName =~ "rclone.exe"
| where ProcessCommandLine has_any ("copy", "sync", "move", "upload", "put", "--upload-file", "-T", "mega", "s3", "blob.core.windows.net")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine
| sort by Timestamp desc
```

## Impact and recovery inhibition
<!-- group: impact -->

### Shadow copies deleted or recovery disabled
<!-- id: shadow-copy-deletion -->

Late stage ransomware behaviour. Treat every hit as an incident until proven
otherwise.

- ATT&CK: T1490
- Tags: ransomware

```kql
DeviceProcessEvents
| where Timestamp > ago(<range|raw>)
| where DeviceName startswith <device>
| where (FileName =~ "vssadmin.exe" and ProcessCommandLine has_any ("delete", "resize"))
     or (FileName =~ "wmic.exe" and ProcessCommandLine has "shadowcopy")
     or (FileName =~ "bcdedit.exe" and ProcessCommandLine has_any ("recoveryenabled", "bootstatuspolicy"))
     or (FileName =~ "wbadmin.exe" and ProcessCommandLine has "delete")
     or (FileName in~ ("powershell.exe", "pwsh.exe") and ProcessCommandLine has "Win32_ShadowCopy")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
| sort by Timestamp desc
```

## Hygiene
<!-- group: hygiene -->

### Antivirus detections that were not remediated
<!-- id: unremediated-detections -->

Detections where the action failed or was only partially applied. These stay on
the estate silently.

- Tags: hygiene

```kql
DeviceEvents
| where Timestamp > ago(<range|raw>)
| where DeviceName startswith <device>
| where ActionType == "AntivirusDetection"
| extend Details = parse_json(AdditionalFields)
| where tostring(Details.WasRemediated) =~ "false"
| project Timestamp, DeviceName, ThreatName = tostring(Details.ThreatName), FolderPath, FileName, SHA256, SHA1
| sort by Timestamp desc
```
