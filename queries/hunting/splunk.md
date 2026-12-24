---
id: splunk-standard
vendor: Splunk
dialect: spl
version: 2026-12-24
license: MIT
hostnames: splunkcloud.com, splunk.com
---

# Splunk — hunting playbook

Windows, network and Microsoft 365 hunts built on event codes and CIM fields.
Set the index parameter before running anything on a large deployment. Windows
searches filter on the source name, so they match events collected in both the
XML and the classic format.

## Parameters

| Parameter | Meaning | Default | Choices | Notes |
|---|---|---|---|---|
| `index` | Index | `*` |  | Narrow this down: index=* on a large deployment is slow and expensive. |
| `range` | Time range | `24h` | `1h`, `24h`, `7d`, `30d` |  |
| `summariesonly` | tstats: summaries only | on | on / off | Fast, but excludes data outside the accelerated summary range. |
| `allow-old-summaries` | tstats: allow old summaries | off | on / off | Include summaries created before the current data model definition. |

## Identity
<!-- group: identity -->

### Failed logons per source
<!-- id: failed-logons -->

Windows event 4625 grouped by source address. Many accounts from one source is a
spray; SubStatus 0xC0000064 means the user name does not exist.

- ATT&CK: T1110

```spl
index=<index|raw> source="*WinEventLog:Security" EventCode=4625 earliest=-<range|raw>
| stats count AS failures, dc(TargetUserName) AS accounts, values(SubStatus) AS substatuses,
        values(LogonType) AS logon_types, min(_time) AS first_seen, max(_time) AS last_seen
        BY IpAddress
| where failures > 10
| convert ctime(first_seen) ctime(last_seen)
| sort - accounts, - failures
```

### Successful logon from a source that was failing
<!-- id: spray-then-success -->

At least twenty failures (4625) from one address, followed by a success (4624)
from the same address.

- ATT&CK: T1110.003, T1078

```spl
index=<index|raw> source="*WinEventLog:Security" (EventCode=4625 OR EventCode=4624) IpAddress!="-" IpAddress!="127.0.0.1" IpAddress!="::1" earliest=-<range|raw>
| stats count(eval(EventCode=4625)) AS failures, count(eval(EventCode=4624)) AS successes,
        min(eval(if(EventCode=4625, _time, null()))) AS first_failure,
        max(eval(if(EventCode=4624, _time, null()))) AS last_success,
        values(eval(if(EventCode=4624, TargetUserName, null()))) AS accounts_in
        BY IpAddress
| where failures >= 20 AND successes > 0 AND last_success > first_failure
| convert ctime(first_failure) ctime(last_success)
| sort - failures
```

### Accounts created, enabled or added to a group
<!-- id: account-created -->

Events 4720 and 4722 for accounts, 4728, 4732 and 4756 for group membership: the
persistence step after privilege escalation.

- ATT&CK: T1136, T1098.007

```spl
index=<index|raw> source="*WinEventLog:Security" EventCode IN (4720, 4722, 4728, 4732, 4756) earliest=-<range|raw>
| eval action=case(EventCode=4720, "account created", EventCode=4722, "account enabled", true(), "added to group")
| table _time, host, action, SubjectUserName, TargetUserName, MemberName, MemberSid
| sort - _time
```

### Remote desktop logons from public addresses
<!-- id: rdp-from-internet -->

A successful RemoteInteractive logon coming straight from the internet. Every
host in this list is reachable from outside.

- ATT&CK: T1133, T1021.001
- Tags: exposure

```spl
index=<index|raw> source="*WinEventLog:Security" EventCode=4624 LogonType=10 earliest=-<range|raw>
| where NOT (cidrmatch("10.0.0.0/8", IpAddress) OR cidrmatch("172.16.0.0/12", IpAddress) OR cidrmatch("192.168.0.0/16", IpAddress)
         OR cidrmatch("127.0.0.0/8", IpAddress) OR cidrmatch("100.64.0.0/10", IpAddress)) AND match(IpAddress, "^\d+\.")
| stats count AS logons, values(TargetUserName) AS accounts, min(_time) AS first_seen, max(_time) AS last_seen BY host, IpAddress
| convert ctime(first_seen) ctime(last_seen)
| sort - logons
```

## Credential access
<!-- group: credentials -->

### Kerberos service tickets using RC4
<!-- id: kerberoasting -->

Event 4769 for user service accounts with RC4 (0x17). One account requesting
many different services is the strongest Kerberoasting lead; old service
accounts are the expected noise.

- ATT&CK: T1558.003

```spl
index=<index|raw> source="*WinEventLog:Security" EventCode=4769 earliest=-<range|raw>
  ServiceName!="krbtgt" ServiceName!="*$" TicketEncryptionType=0x17
| stats count AS tickets, dc(ServiceName) AS services, values(ServiceName) AS service_names, values(IpAddress) AS source_ips,
        min(_time) AS first_seen, max(_time) AS last_seen
        BY TargetUserName
| convert ctime(first_seen) ctime(last_seen)
| sort - services
```

### Kerberos accounts without pre-authentication
<!-- id: asrep-roasting -->

Event 4768 with pre-authentication type 0. The hash of these accounts can be
requested by anybody and cracked offline; the fix is to clear the account flag.

- ATT&CK: T1558.004

```spl
index=<index|raw> source="*WinEventLog:Security" EventCode=4768 PreAuthType=0 TargetUserName!="*$" earliest=-<range|raw>
| stats count AS requests, values(IpAddress) AS source_ips, values(TicketEncryptionType) AS encryption, max(_time) AS last_seen
        BY TargetUserName
| convert ctime(last_seen)
| sort - requests
```

### Directory replication requested by a user (DCSync)
<!-- id: dcsync -->

Event 4662 with the replication rights GUIDs, from an account that is not a
domain controller. Directory synchronisation accounts such as MSOL_ are the
known exception.

- ATT&CK: T1003.006

```spl
index=<index|raw> source="*WinEventLog:Security" EventCode=4662 SubjectUserName!="*$" earliest=-<range|raw>
  ("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2" OR "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2" OR "89e95b76-444d-4c62-991a-0facbeda640c")
| stats count AS requests, min(_time) AS first_seen, max(_time) AS last_seen BY host, SubjectUserName, SubjectDomainName
| convert ctime(first_seen) ctime(last_seen)
| sort - requests
```

### Processes opening LSASS (Sysmon)
<!-- id: lsass-access -->

Sysmon event 10 on lsass.exe with the access masks used by dumping tools.
Baseline the security products once and exclude them by path.

- ATT&CK: T1003.001

```spl
index=<index|raw> source="*WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=10 TargetImage="*\\lsass.exe" earliest=-<range|raw>
  GrantedAccess IN ("0x1010", "0x1038", "0x1410", "0x1438", "0x143a", "0x1fffff")
| stats count AS attempts, values(GrantedAccess) AS access, values(SourceUser) AS users, max(_time) AS last_seen BY host, SourceImage
| convert ctime(last_seen)
| sort attempts
```

## Execution
<!-- group: execution -->

### PowerShell script blocks that download or decode
<!-- id: powershell-encoded -->

Event 4104 already contains the decoded text, whatever the command line looked
like. Requires script block logging to be enabled.

- ATT&CK: T1059.001, T1027.010
- Tags: powershell

```spl
index=<index|raw> source="*WinEventLog:Microsoft-Windows-PowerShell/Operational" EventCode=4104 earliest=-<range|raw>
| search ScriptBlockText IN ("*FromBase64String*", "*-EncodedCommand*", "*DownloadString*", "*DownloadFile*", "*Invoke-Expression*", "*Net.WebClient*", "*Invoke-WebRequest*")
| stats count AS blocks, min(_time) AS first_seen, values(Path) AS script_path, first(ScriptBlockText) AS script BY host, UserID, ScriptBlockId
| convert ctime(first_seen)
| sort - first_seen
```

### Office applications spawning a shell
<!-- id: office-spawns-shell -->

Event 4688 or Sysmon 1 with an Office parent. Very few legitimate reasons exist
for Word or Excel to start a command interpreter.

- ATT&CK: T1204.002, T1566.001
- Tags: phishing, office

```spl
index=<index|raw> earliest=-<range|raw> ((source="*WinEventLog:Security" EventCode=4688) OR (source="*WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1))
| eval process_path=coalesce(NewProcessName, Image), parent_path=coalesce(ParentProcessName, ParentImage), account=coalesce(SubjectUserName, User)
| search parent_path IN ("*\\winword.exe", "*\\excel.exe", "*\\powerpnt.exe", "*\\outlook.exe", "*\\onenote.exe", "*\\mspub.exe")
         process_path IN ("*\\powershell.exe", "*\\pwsh.exe", "*\\cmd.exe", "*\\wscript.exe", "*\\cscript.exe", "*\\mshta.exe", "*\\rundll32.exe", "*\\regsvr32.exe")
| table _time, host, account, parent_path, process_path, CommandLine
| sort - _time
```

### Living off the land binaries executed
<!-- id: process-creation-lolbin -->

Event 4688 or Sysmon 1, restricted to the usual signed binaries with a remote
address. Event 4688 needs the "include command line" policy.

- ATT&CK: T1105, T1218
- Tags: lolbin
- Reference: https://lolbas-project.github.io/

```spl
index=<index|raw> earliest=-<range|raw> ((source="*WinEventLog:Security" EventCode=4688) OR (source="*WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1))
| eval process_path=coalesce(NewProcessName, Image), parent_path=coalesce(ParentProcessName, ParentImage), account=coalesce(SubjectUserName, User)
| search process_path IN ("*\\certutil.exe", "*\\bitsadmin.exe", "*\\mshta.exe", "*\\regsvr32.exe", "*\\rundll32.exe", "*\\msiexec.exe", "*\\curl.exe")
         CommandLine IN ("*http://*", "*https://*", "*ftp://*")
| table _time, host, account, parent_path, process_path, CommandLine
| sort - _time
```

### Rare process names and hashes (tstats)
<!-- id: rare-processes-tstats -->

A prevalence hunt over the Endpoint.Processes data model. Summary-only mode
keeps it cheap; disable it when completeness matters more than speed.

- ATT&CK: T1204.002
- Tags: prevalence

```spl
| tstats summariesonly=<summariesonly|raw> allow_old_summaries=<allow-old-summaries|raw> count AS executions, dc(Processes.dest) AS hosts, values(Processes.dest) AS host_names, values(Processes.parent_process_name) AS parents
  FROM datamodel=Endpoint.Processes
  WHERE earliest=-<range|raw>
  BY Processes.process_name, Processes.process_hash
| rename Processes.* AS *
| where executions < 10 AND hosts < 3
| sort executions, hosts
```

## Persistence
<!-- group: persistence -->

### Services installed
<!-- id: new-service -->

Event 7045 from the System log. Random names, and paths in Temp or in an
administrative share, are typical of remote execution tools.

- ATT&CK: T1543.003, T1569.002

```spl
index=<index|raw> source="*WinEventLog:System" EventCode=7045 earliest=-<range|raw>
| table _time, host, ServiceName, ImagePath, ServiceType, StartType, AccountName
| sort - _time
```

### Scheduled tasks registered
<!-- id: scheduled-task -->

Event 4698 plus the schtasks command line variant.

- ATT&CK: T1053.005

```spl
index=<index|raw> source="*WinEventLog:Security" earliest=-<range|raw> (EventCode=4698 OR (EventCode=4688 NewProcessName="*\\schtasks.exe" CommandLine="*create*"))
| table _time, host, SubjectUserName, TaskName, TaskContent, CommandLine
| sort - _time
```

## Defence evasion
<!-- group: evasion -->

### Event logs cleared
<!-- id: log-cleared -->

Events 1102 and 104. Rare, loud, and almost always worth an incident.

- ATT&CK: T1685.005

```spl
index=<index|raw> earliest=-<range|raw> ((source="*WinEventLog:Security" EventCode=1102) OR (source="*WinEventLog:System" EventCode=104))
| table _time, host, source, EventCode, SubjectUserName, Channel
| sort - _time
```

### Endpoint protection disabled or tampered with
<!-- id: defender-disabled -->

Defender events 5001, 5010 and 5012 mean that a protection was switched off;
5007 is a configuration change, which includes new exclusions.

- ATT&CK: T1685
- Tags: ransomware

```spl
index=<index|raw> source="*WinEventLog:Microsoft-Windows-Windows Defender/Operational" EventCode IN (5001, 5007, 5010, 5012) earliest=-<range|raw>
| rename "Old Value" AS old_value, "New Value" AS new_value
| table _time, host, EventCode, old_value, new_value, Message
| sort - _time
```

## Network
<!-- group: network -->

### Rarest user agents on the proxy
<!-- id: rare-user-agents -->

Frequency analysis: malware rarely bothers to blend into the top of the list.

- ATT&CK: T1071.001
- Tags: prevalence

```spl
index=<index|raw> earliest=-<range|raw> http_user_agent=*
| stats count AS requests, dc(src) AS clients, values(src) AS sources, values(dest) AS destinations BY http_user_agent
| where requests < 20
| sort requests
```

### Long lived outbound sessions
<!-- id: long-connections -->

Tunnels and interactive command and control show up as unusually long sessions.
The duration field is in seconds in the CIM; some firewalls log milliseconds.

- ATT&CK: T1572, T1071

```spl
index=<index|raw> earliest=-<range|raw> duration=*
| where duration > 3600
| stats count AS sessions, sum(duration) AS total_seconds, sum(bytes_out) AS bytes_out, values(dest_port) AS ports BY src_ip, dest_ip
| sort - total_seconds
| head 100
```

## Email and collaboration
<!-- group: email -->

### Microsoft 365 inbox rules that forward or hide mail
<!-- id: o365-inbox-rules -->

Requires the Splunk Add-on for Microsoft Office 365. Forwarding outside the
company, or deleting messages that contain "invoice", is a business email
compromise until proven otherwise.

- ATT&CK: T1114.003, T1564.008
- Tags: bec

```spl
index=<index|raw> sourcetype="o365:management:activity" Operation IN ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules", "Set-Mailbox") earliest=-<range|raw>
  ("ForwardTo" OR "RedirectTo" OR "ForwardAsAttachmentTo" OR "ForwardingSmtpAddress" OR "DeleteMessage" OR "MoveToFolder")
| table _time, UserId, Operation, ClientIP, ObjectId, "Parameters{}.Name", "Parameters{}.Value"
| sort - _time
```

## Impact and recovery inhibition
<!-- group: impact -->

### Shadow copies deleted or recovery disabled
<!-- id: shadow-copy-deletion -->

Late stage ransomware behaviour, from event 4688 or Sysmon 1. Treat every hit as
an incident until proven otherwise.

- ATT&CK: T1490
- Tags: ransomware

```spl
index=<index|raw> earliest=-<range|raw> ((source="*WinEventLog:Security" EventCode=4688) OR (source="*WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1))
| search CommandLine IN ("*vssadmin*delete*shadows*", "*vssadmin*resize*shadowstorage*", "*wmic*shadowcopy*delete*", "*bcdedit*recoveryenabled*no*", "*bcdedit*bootstatuspolicy*", "*wbadmin*delete*", "*Win32_ShadowCopy*")
| table _time, host, SubjectUserName, User, ParentProcessName, ParentImage, CommandLine
| sort - _time
```
