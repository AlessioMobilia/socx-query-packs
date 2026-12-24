---
id: defender-xdr-ioc
vendor: Microsoft
dialect: kql
version: 2026-12-24
license: MIT
hostnames: security.microsoft.com, securitycenter.windows.com
---

# Microsoft Defender XDR — IOC hunting

Advanced hunting queries that look for a list of indicators across Defender for
Endpoint, Office 365, Identity and Cloud Apps, and in the Entra ID sign-ins.

## Parameters

| Parameter | Meaning | Default | Choices | Notes |
|---|---|---|---|---|
| `range` | Time range | `7d` | `24h`, `7d`, `30d` | Passed to ago(). Advanced hunting keeps 30 days of data. |

## Network › Egress and C2
<!-- group: network/egress -->

### Network connections to the indicators
<!-- id: network-contact -->

Devices that opened a connection towards the indicators, with the process that
initiated it.

| Indicator | Field | Operator |
|---|---|---|
| IP | `RemoteIP` | `in~` |
| Domain | `RemoteUrl` | `has_any` |
| URL | `RemoteUrl` | `has_any` |

```kql
DeviceNetworkEvents
| where Timestamp > ago(<range|raw>)
| where {{field}} {{op}} ({{iocs}})
| project Timestamp, DeviceName, ActionType, RemoteIP, RemotePort, RemoteUrl,
          InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine
| sort by Timestamp desc
```

### Network connections — one line per device
<!-- id: network-contact-summary -->

Same as above collapsed to a triage table: which device, how many times, first
and last seen.

| Indicator | Field | Operator |
|---|---|---|
| IP | `RemoteIP` | `in~` |
| Domain | `RemoteUrl` | `has_any` |
| URL | `RemoteUrl` | `has_any` |

```kql
DeviceNetworkEvents
| where Timestamp > ago(<range|raw>)
| where {{field}} {{op}} ({{iocs}})
| summarize Hits = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp),
            Processes = make_set(InitiatingProcessFileName, 10), Destinations = make_set({{field}}, 20),
            Outcomes = make_set(ActionType, 10)
          by DeviceName
| sort by Hits desc
```

## Network › DNS
<!-- group: network/dns -->

### DNS lookups of the domains
<!-- id: dns-lookup -->

Catches devices that resolved the domain even when the connection was blocked or
went through a proxy. The name is read from the inspected DNS traffic and from
the DNS client events.

| Indicator | Field | Operator |
|---|---|---|
| Domain | `AdditionalFields` | `has_any` |

```kql
union
  (DeviceNetworkEvents
   | where Timestamp > ago(<range|raw>)
   | where ActionType == "DnsConnectionInspected"),
  (DeviceEvents
   | where Timestamp > ago(<range|raw>)
   | where ActionType == "DnsQueryResponse")
| where tostring({{field}}) {{op}} ({{iocs}})
| extend Details = parse_json(tostring(AdditionalFields))
| extend Query = coalesce(tostring(Details.query), tostring(Details.DnsQueryString))
| summarize Lookups = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp), Processes = make_set(InitiatingProcessFileName, 10)
          by DeviceName, Query
| sort by Lookups desc
```

## Files › Presence
<!-- group: files/presence -->

### File hashes seen on endpoints
<!-- id: file-hash -->

File, process and image load events matching the hashes. Covers dropped files as
well as execution.

| Indicator | Field | Operator |
|---|---|---|
| SHA256 | `SHA256` | `in~` |
| SHA1 | `SHA1` | `in~` |
| MD5 | `MD5` | `in~` |

```kql
union DeviceFileEvents, DeviceProcessEvents, DeviceImageLoadEvents
| where Timestamp > ago(<range|raw>)
| where {{field}} {{op}} ({{iocs}})
| project Timestamp, DeviceName, ActionType, FileName, FolderPath, {{field}},
          InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
| sort by Timestamp desc
```

## Files › Execution
<!-- group: files/execution -->

### Executions of the hashes
<!-- id: file-hash-execution -->

Restricted to process creation, to separate an executed sample from one that was
only written to disk.

| Indicator | Field | Operator |
|---|---|---|
| SHA256 | `SHA256` | `in~` |
| SHA1 | `SHA1` | `in~` |
| MD5 | `MD5` | `in~` |

```kql
DeviceProcessEvents
| where Timestamp > ago(<range|raw>)
| where {{field}} {{op}} ({{iocs}})
| project Timestamp, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine,
          InitiatingProcessFileName, InitiatingProcessCommandLine, {{field}}
| sort by Timestamp desc
```

## Email › Delivery
<!-- group: email/delivery -->

### Messages received from the senders
<!-- id: email-sender -->

Defender for Office 365 delivery outcome for messages coming from the
indicators.

| Indicator | Field | Operator |
|---|---|---|
| Email | `SenderFromAddress` | `in~` |
| Domain | `SenderFromDomain` | `in~` |

```kql
EmailEvents
| where Timestamp > ago(<range|raw>)
| where {{field}} {{op}} ({{iocs}})
| project Timestamp, NetworkMessageId, SenderFromAddress, SenderMailFromAddress, SenderIPv4,
          RecipientEmailAddress, Subject, DeliveryAction, LatestDeliveryLocation, ThreatTypes, AuthenticationDetails
| sort by Timestamp desc
```

### Messages relayed by the IP addresses
<!-- id: email-sender-ip -->

Mail that entered through one of the addresses, whatever the visible sender. A
shared provider address brings unrelated mail with it.

| Indicator | Field | Operator |
|---|---|---|
| IP | `SenderIPv4` | `in~` |

```kql
EmailEvents
| where Timestamp > ago(<range|raw>)
| where SenderIPv4 {{op}} ({{iocs}}) or SenderIPv6 {{op}} ({{iocs}})
| project Timestamp, NetworkMessageId, SenderIPv4, SenderIPv6, SenderFromAddress, SenderMailFromAddress,
          RecipientEmailAddress, Subject, DeliveryAction, DeliveryLocation, ThreatTypes
| sort by Timestamp desc
```

### Messages containing the URLs
<!-- id: email-urls -->

Joins EmailUrlInfo with EmailEvents so you get sender, recipient and delivery
action for every message carrying the URL.

| Indicator | Field | Operator |
|---|---|---|
| URL | `Url` | `has_any` |
| Domain | `Url` | `has_any` |

```kql
EmailUrlInfo
| where Timestamp > ago(<range|raw>)
| where {{field}} {{op}} ({{iocs}})
| join kind=inner (
    EmailEvents
    | where Timestamp > ago(<range|raw>)
    | project NetworkMessageId, SenderFromAddress, RecipientEmailAddress, Subject, DeliveryAction, DeliveryLocation
) on NetworkMessageId
| project Timestamp, SenderFromAddress, RecipientEmailAddress, Subject, Url, DeliveryAction, DeliveryLocation
| sort by Timestamp desc
```

### Attachments matching the hashes
<!-- id: email-attachments -->

Which messages delivered a file with one of the hashes, and to whom.

| Indicator | Field | Operator |
|---|---|---|
| SHA256 | `SHA256` | `in~` |

```kql
EmailAttachmentInfo
| where Timestamp > ago(<range|raw>)
| where {{field}} {{op}} ({{iocs}})
| join kind=inner (
    EmailEvents
    | where Timestamp > ago(<range|raw>)
    | project NetworkMessageId, SenderFromAddress, RecipientEmailAddress, Subject, DeliveryAction
) on NetworkMessageId
| project Timestamp, SenderFromAddress, RecipientEmailAddress, Subject, FileName, FileType, SHA256, DeliveryAction
| sort by Timestamp desc
```

## Email › Clicks
<!-- group: email/clicks -->

### Safe Links clicks on the URLs
<!-- id: url-clicks -->

Who actually clicked, and whether the click went through the block page.

| Indicator | Field | Operator |
|---|---|---|
| URL | `Url` | `has_any` |
| Domain | `Url` | `has_any` |

```kql
UrlClickEvents
| where Timestamp > ago(<range|raw>)
| where {{field}} {{op}} ({{iocs}})
| project Timestamp, AccountUpn, Url, ActionType, IsClickedThrough, ThreatTypes, NetworkMessageId
| sort by Timestamp desc
```

## Identity
<!-- group: identity -->

### Authentications from the IP addresses
<!-- id: identity-logon-ip -->

On-premises and hybrid logon activity sourced from the indicators.

| Indicator | Field | Operator |
|---|---|---|
| IP | `IPAddress` | `in~` |

```kql
IdentityLogonEvents
| where Timestamp > ago(<range|raw>)
| where {{field}} {{op}} ({{iocs}})
| project Timestamp, AccountUpn, AccountDisplayName, DeviceName, LogonType, Application, Protocol, IPAddress, ActionType, FailureReason
| sort by Timestamp desc
```

### Device logons from the IP addresses
<!-- id: device-logon-ip -->

Remote logons onto endpoints originating from the indicators — the query to run
for a suspected lateral movement source.

| Indicator | Field | Operator |
|---|---|---|
| IP | `RemoteIP` | `in~` |

```kql
DeviceLogonEvents
| where Timestamp > ago(<range|raw>)
| where {{field}} {{op}} ({{iocs}})
| project Timestamp, DeviceName, AccountDomain, AccountName, LogonType, ActionType, RemoteIP, RemoteDeviceName, IsLocalAdmin
| sort by Timestamp desc
```

### Entra ID sign-ins from the IP addresses
<!-- id: entra-signin-ip -->

Interactive and non-interactive cloud sign-ins, one line per account. Error code
0 is a success. Requires Entra ID P2.

| Indicator | Field | Operator |
|---|---|---|
| IP | `IPAddress` | `in~` |

```kql
EntraIdSignInEvents
| where Timestamp > ago(<range|raw>)
| where {{field}} {{op}} ({{iocs}})
| summarize Successes = countif(ErrorCode == 0), Failures = countif(ErrorCode != 0),
            Apps = make_set(Application, 10), Agents = make_set(UserAgent, 5),
            FirstSeen = min(Timestamp), LastSeen = max(Timestamp)
          by AccountUpn, IPAddress, Country
| sort by Successes desc, Failures desc
```

### Cloud application activity from the IP addresses
<!-- id: cloud-app-ip -->

What was done from the address in Microsoft 365 and in the connected cloud
applications: the follow-up query after a confirmed account compromise.

| Indicator | Field | Operator |
|---|---|---|
| IP | `IPAddress` | `in~` |

```kql
CloudAppEvents
| where Timestamp > ago(<range|raw>)
| where {{field}} {{op}} ({{iocs}})
| project Timestamp, AccountDisplayName, Application, ActionType, ObjectName, ObjectType, IPAddress, CountryCode, Isp, UserAgent, IsAdminOperation
| sort by Timestamp desc
```

## Endpoint › Persistence
<!-- group: endpoint/persistence -->

### Indicators written into the registry
<!-- id: registry-value -->

Catches C2 addresses and payload URLs stored in registry values by a loader.

| Indicator | Field | Operator |
|---|---|---|
| IP | `RegistryValueData` | `has_any` |
| Domain | `RegistryValueData` | `has_any` |
| URL | `RegistryValueData` | `has_any` |

```kql
DeviceRegistryEvents
| where Timestamp > ago(<range|raw>)
| where {{field}} {{op}} ({{iocs}})
| project Timestamp, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData,
          InitiatingProcessFileName, InitiatingProcessCommandLine
| sort by Timestamp desc
```

## Endpoint › Process
<!-- group: endpoint/process -->

### Indicators appearing in a command line
<!-- id: command-line-mention -->

Slower but broad: finds indicators passed as arguments to any process, which is
how downloaders and exfiltration scripts show up.

| Indicator | Field | Operator |
|---|---|---|
| IP | `ProcessCommandLine` | `has_any` |
| Domain | `ProcessCommandLine` | `has_any` |
| URL | `ProcessCommandLine` | `has_any` |

```kql
DeviceProcessEvents
| where Timestamp > ago(<range|raw>)
| where {{field}} {{op}} ({{iocs}})
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine,
          InitiatingProcessFileName, InitiatingProcessCommandLine
| sort by Timestamp desc
```

## Alerts
<!-- group: alerts -->

### Existing alerts that mention the indicators
<!-- id: alert-evidence -->

Run this one first: it tells you whether Defender has already raised an alert on
the same indicator, and on which devices.

| Indicator | Field | Operator |
|---|---|---|
| IP | `RemoteIP` | `in~` |
| Domain | `RemoteUrl` | `has_any` |
| URL | `RemoteUrl` | `has_any` |
| SHA256 | `SHA256` | `in~` |
| SHA1 | `SHA1` | `in~` |
| Email | `AccountUpn` | `in~` |

```kql
AlertEvidence
| where Timestamp > ago(<range|raw>)
| where {{field}} {{op}} ({{iocs}})
| summarize FirstSeen = min(Timestamp), Matches = make_set({{field}}, 20), Devices = make_set(DeviceName, 20), Accounts = make_set(AccountUpn, 20)
          by AlertId, Title, Severity, ServiceSource, DetectionSource
| sort by FirstSeen desc
```
