---
id: sentinel-ioc
vendor: Microsoft
dialect: kql
version: 2026-12-24
license: MIT
hostnames: portal.azure.com, security.microsoft.com
path-hint: (sentinel|SecurityInsights)
---

# Microsoft Sentinel — IOC hunting

KQL hunting queries over the tables a Sentinel workspace normally holds:
firewall and proxy logs in CommonSecurityLog, Windows security events, Entra ID
sign-ins, DNS and Office activity. The queries that start with _Im_ use the ASIM
parsers built into every workspace, so they cover all connected sources at once.

## Parameters

| Parameter | Meaning | Default | Choices | Notes |
|---|---|---|---|---|
| `range` | Time range | `7d` | `24h`, `7d`, `30d`, `90d` |  |

## Network › Perimeter and proxy
<!-- group: network/perimeter -->

### Perimeter traffic towards the indicators
<!-- id: cef-network -->

Firewall, proxy and IDS logs normalised into CommonSecurityLog. IP indicators are
matched as destination: use the next query for both directions.

| Indicator | Field | Operator |
|---|---|---|
| IP | `DestinationIP` | `in~` |
| Domain | `RequestURL` | `has_any` |
| URL | `RequestURL` | `has_any` |

```kql
CommonSecurityLog
| where TimeGenerated > ago(<range|raw>)
| where {{field}} {{op}} ({{iocs}})
| project TimeGenerated, DeviceVendor, DeviceProduct, Activity, SourceIP, SourceUserName,
          DestinationIP, DestinationPort, RequestURL, DeviceAction
| sort by TimeGenerated desc
```

### Perimeter traffic in either direction
<!-- id: cef-network-bidirectional -->

Use this one when the indicator could be the source of an inbound attack rather
than a destination.

| Indicator | Field | Operator |
|---|---|---|
| IP | `SourceIP` | `in~` |

```kql
CommonSecurityLog
| where TimeGenerated > ago(<range|raw>)
| where SourceIP in~ ({{iocs}}) or DestinationIP in~ ({{iocs}})
| summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated),
            Actions = make_set(DeviceAction, 10), Ports = make_set(DestinationPort, 20)
          by SourceIP, DestinationIP, DeviceProduct
| sort by Events desc
```

### Network sessions with the IP addresses, any source (ASIM)
<!-- id: asim-network-session -->

One query for firewalls, Defender for Endpoint, VPC flow logs and every other
source with an ASIM network parser.

| Indicator | Field | Operator |
|---|---|---|
| IP | `DstIpAddr` | `in` |

```kql
_Im_NetworkSession(starttime = ago(<range|raw>), endtime = now(), ipaddr_has_any_prefix = dynamic([{{iocs}}]))
| where SrcIpAddr in ({{iocs}}) or DstIpAddr in ({{iocs}})
| summarize Sessions = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated),
            Actions = make_set(DvcAction, 10), Ports = make_set(DstPortNumber, 20)
          by SrcIpAddr, DstIpAddr, EventVendor, EventProduct
| sort by Sessions desc
```

### Web requests to the domains or URLs, any source (ASIM)
<!-- id: asim-web-session -->

Proxies, web gateways and web servers with an ASIM web session parser.

| Indicator | Field | Operator |
|---|---|---|
| Domain | `Url` | `has_any` |
| URL | `Url` | `has_any` |

```kql
_Im_WebSession(starttime = ago(<range|raw>), endtime = now(), url_has_any = dynamic([{{iocs}}]))
| summarize Requests = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated),
            Results = make_set(EventResultDetails, 10), Agents = make_set(HttpUserAgent, 5)
          by SrcIpAddr, SrcUsername, Url, EventProduct
| sort by Requests desc
```

## Network › DNS
<!-- group: network/dns -->

### DNS resolutions of the domains
<!-- id: dns-queries -->

Which internal clients resolved the indicators, subdomains included. Reads every
DNS source through the ASIM parser, DnsEvents among them.

| Indicator | Field | Operator |
|---|---|---|
| Domain | `DnsQuery` | `has_any` |

```kql
_Im_Dns(starttime = ago(<range|raw>), endtime = now(), domain_has_any = dynamic([{{iocs}}]))
| summarize Lookups = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Answers = make_set(DnsResponseName, 10)
          by SrcIpAddr, DnsQuery, EventProduct
| sort by Lookups desc
```

## Identity
<!-- group: identity -->

### Entra ID sign-ins from the IP addresses
<!-- id: signin-ip -->

Interactive and non-interactive sign-ins sourced from the indicators, with result
code and conditional access outcome.

| Indicator | Field | Operator |
|---|---|---|
| IP | `IPAddress` | `in~` |

```kql
union isfuzzy=true SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(<range|raw>)
| where {{field}} {{op}} ({{iocs}})
| project TimeGenerated, Type, UserPrincipalName, AppDisplayName, IPAddress, Location,
          ResultType, ResultDescription, ConditionalAccessStatus, UserAgent
| sort by TimeGenerated desc
```

### Sign-in outcome per user and IP
<!-- id: signin-ip-summary -->

Collapses the sign-in noise into successes and failures per account. Accounts
that got in come first; the others were only targeted.

| Indicator | Field | Operator |
|---|---|---|
| IP | `IPAddress` | `in~` |

```kql
union isfuzzy=true SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(<range|raw>)
| where {{field}} {{op}} ({{iocs}})
| summarize Attempts = count(),
            Successes = countif(ResultType == "0"),
            Failures = countif(ResultType != "0"),
            Apps = make_set(AppDisplayName, 10),
            FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated)
          by UserPrincipalName, IPAddress
| sort by Successes desc, Failures desc
```

### Office 365 activity from the IP addresses
<!-- id: office-activity-ip -->

Mailbox and SharePoint operations performed from the indicators — the follow-up
query after a confirmed account compromise. The operator tolerates the port that
Office appends to some addresses.

| Indicator | Field | Operator |
|---|---|---|
| IP | `ClientIP` | `has_any` |

```kql
OfficeActivity
| where TimeGenerated > ago(<range|raw>)
| where {{field}} {{op}} ({{iocs}})
| project TimeGenerated, UserId, Operation, OfficeWorkload, ClientIP, ResultStatus, Parameters
| sort by TimeGenerated desc
```

## Endpoint
<!-- group: endpoint -->

### Sysmon events referencing the hashes
<!-- id: security-event-hash -->

Sysmon stores the hashes in the event data; this catches them without an EDR
connector. Reads both the Event and the WindowsEvent table.

| Indicator | Field | Operator |
|---|---|---|
| SHA256 | `EventData` | `has_any` |
| SHA1 | `EventData` | `has_any` |
| MD5 | `EventData` | `has_any` |

```kql
union isfuzzy=true
  (Event
   | where TimeGenerated > ago(<range|raw>)
   | where Source == "Microsoft-Windows-Sysmon"
   | project TimeGenerated, Computer, EventID, Details = tostring(EventData)),
  (WindowsEvent
   | where TimeGenerated > ago(<range|raw>)
   | where Provider == "Microsoft-Windows-Sysmon"
   | project TimeGenerated, Computer, EventID, Details = tostring(EventData))
| where Details {{op}} ({{iocs}})
| sort by TimeGenerated desc
```

## Broad search
<!-- group: broad -->

### Do the indicators already exist in threat intelligence?
<!-- id: threat-intel-match -->

Checks the workspace threat intelligence before hunting, so you know whether an
analytics rule should already have fired. Uses ThreatIntelIndicators, which
replaced the ThreatIntelligenceIndicator table in 2025.

| Indicator | Field | Operator |
|---|---|---|
| IP | `ObservableValue` | `in~` |
| Domain | `ObservableValue` | `in~` |
| URL | `ObservableValue` | `in~` |
| SHA256 | `ObservableValue` | `in~` |
| SHA1 | `ObservableValue` | `in~` |
| MD5 | `ObservableValue` | `in~` |
| Email | `ObservableValue` | `in~` |

```kql
ThreatIntelIndicators
| where TimeGenerated > ago(30d)
| where {{field}} {{op}} ({{iocs}})
| summarize arg_max(TimeGenerated, *) by Id
| where IsActive and not(IsDeleted) and not(Revoked)
| project TimeGenerated, ObservableKey, ObservableValue, Confidence, SourceSystem, Tags, ValidFrom, ValidUntil,
          Name = tostring(Data.name), Description = tostring(Data.description)
| sort by Confidence desc
```

### Search every table (slow)
<!-- id: search-everywhere -->

Last resort sweep across the whole workspace. Expensive: narrow the time range
before running it.

| Indicator | Field | Operator |
|---|---|---|
| IP | `*` | `has_any` |
| Domain | `*` | `has_any` |
| URL | `*` | `has_any` |
| SHA256 | `*` | `has_any` |
| SHA1 | `*` | `has_any` |
| MD5 | `*` | `has_any` |
| Email | `*` | `has_any` |

```kql
search {{iocs|or-terms}}
| where TimeGenerated > ago(<range|raw>)
| summarize Hits = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated) by $table
| sort by Hits desc
```
