---
id: crowdstrike-logscale-ioc
vendor: CrowdStrike
dialect: logscale
version: 2026-12-24
license: MIT
hostnames: falcon.crowdstrike.com, falcon.us-2.crowdstrike.com, falcon.eu-1.crowdstrike.com, falcon.laggar.gcw.crowdstrike.com, cloud.humio.com
---

# CrowdStrike Falcon LogScale / NG-SIEM — IOC hunting

LogScale queries over Falcon telemetry events. Event names follow the #event_simpleName
convention used by the Falcon Data Replicator and NG-SIEM.

## Network › Connections
<!-- group: network/connections -->

### Outbound connections to the IP addresses
<!-- id: network-connect -->

IPv4 and IPv6 connect events, with the process that opened the connection.

| Indicator | Field | Operator |
|---|---|---|
| IP | `RemoteIP` | `in` |

```logscale
#event_simpleName = /^NetworkConnectIP[46]$/
| case { RemoteAddressIP4=* | RemoteIP := RemoteAddressIP4; RemoteAddressIP6=* | RemoteIP := RemoteAddressIP6 }
| in(field="{{field}}", values=[{{iocs}}])
| table([@timestamp, ComputerName, UserName, ContextBaseFileName, RemoteIP, RemotePort, ContextProcessId])
| sort(@timestamp, order=desc)
```

## Network › DNS
<!-- group: network/dns -->

### DNS requests for the domains
<!-- id: dns-request -->

Falcon DnsRequest events with the resolved addresses. Subdomains of the
indicators match too.

| Indicator | Field | Operator |
|---|---|---|
| Domain | `DomainName` | `=~` |

```logscale
#event_simpleName = DnsRequest
| {{field}} = /(^|\.){{iocs|regex}}$/i
| table([@timestamp, ComputerName, UserName, DomainName, IP4Records, ContextBaseFileName])
| sort(@timestamp, order=desc)
```

## Files and processes
<!-- group: files -->

### Processes matching the hashes
<!-- id: process-hash -->

Execution telemetry. Falcon records SHA256 and MD5 on ProcessRollup2.

| Indicator | Field | Operator |
|---|---|---|
| SHA256 | `SHA256HashData` | `in` |
| MD5 | `MD5HashData` | `in` |

```logscale
#event_simpleName = ProcessRollup2
| in(field="{{field}}", values=[{{iocs}}], ignoreCase=true)
| table([@timestamp, ComputerName, UserName, FileName, FilePath, CommandLine, {{field}}])
| sort(@timestamp, order=desc)
```

### Files written matching the hashes
<!-- id: file-written -->

Catches a payload dropped on disk even if it never executed.

| Indicator | Field | Operator |
|---|---|---|
| SHA256 | `SHA256HashData` | `in` |
| MD5 | `MD5HashData` | `in` |

```logscale
#event_simpleName = /^(NewExecutableWritten|PeFileWritten|NewScriptWritten)$/
| in(field="{{field}}", values=[{{iocs}}], ignoreCase=true)
| table([@timestamp, ComputerName, TargetFileName, {{field}}, ContextBaseFileName])
| sort(@timestamp, order=desc)
```

### Indicators in a command line
<!-- id: command-line -->

Finds the indicator passed as an argument, which is how living-off-the-land
downloads appear.

| Indicator | Field | Operator |
|---|---|---|
| IP | `CommandLine` | `=~` |
| Domain | `CommandLine` | `=~` |
| URL | `CommandLine` | `=~` |

```logscale
#event_simpleName = ProcessRollup2
| CommandLine = /{{iocs|regex}}/i
| table([@timestamp, ComputerName, UserName, FileName, CommandLine, ParentBaseFileName])
| sort(@timestamp, order=desc)
```

## Triage summaries
<!-- group: triage -->

### Connections summarised per host
<!-- id: network-connect-summary -->

One row per host and destination, with first and last sighting — the shape you
want when scoping.

| Indicator | Field | Operator |
|---|---|---|
| IP | `RemoteIP` | `in` |

```logscale
#event_simpleName = /^NetworkConnectIP[46]$/
| case { RemoteAddressIP4=* | RemoteIP := RemoteAddressIP4; RemoteAddressIP6=* | RemoteIP := RemoteAddressIP6 }
| in(field="{{field}}", values=[{{iocs}}])
| groupBy([ComputerName, RemoteIP],
          function=[count(as=Hits), min(@timestamp, as=FirstSeen), max(@timestamp, as=LastSeen),
                    collect([ContextBaseFileName, RemotePort], limit=10)])
| FirstSeen := formatTime("%F %T", field=FirstSeen) | LastSeen := formatTime("%F %T", field=LastSeen)
| sort(Hits, order=desc)
```
