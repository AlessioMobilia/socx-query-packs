---
id: log-source-health-standard
vendor: Community
author: SOCx Community
dialect: spl
version: 2026-08-22
license: MIT
verified: false
---

# Log source health — Splunk and Microsoft Sentinel

Generic operational queries for reviewing log volume and the most recent event
seen from indexes, hosts, sources and common Microsoft Sentinel log sources. No
fixed silence threshold is applied.

## Parameters

| Parameter | Meaning | Default | Choices | Notes |
|---|---|---|---|---|
| `range` | Lookback window | `7d` | `24h`, `7d`, `30d`, `90d` | Search far enough back to include sources that may have stopped reporting. |
| `span` | Chart bucket | `1h` | `10m`, `30m`, `1h`, `6h`, `1d` | Time bucket used by volume charts. |
| `index` | Splunk index pattern | `*` |  | Index name or wildcard, for example main, security_* or *. |
| `host` | Splunk host pattern | `*` |  | Host value or wildcard. |
| `source` | Splunk source pattern | `*` |  | Source value or wildcard. |
| `sourcetype` | Splunk sourcetype pattern | `*` |  | Sourcetype value or wildcard. |
| `computer-regex` | Sentinel computer regex | `.*` |  | Regular expression applied to the Computer field, for example ^srv- or .*. |
| `device-regex` | Sentinel CEF device regex | `.*` |  | Regular expression applied to CommonSecurityLog DeviceName. |

## Splunk — log source health
<!-- group: splunk-health -->

### Splunk — event volume over time by index
<!-- id: splunk-index-volume-over-time -->

Charts event counts per index using indexed metadata. Useful for spotting
ingestion drops without imposing a fixed threshold.

- Tags: logging, health, ingestion, index, timechart
- Reference: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.2/search-commands/tstats

```spl
| tstats count AS events WHERE index=<index|raw> earliest=-<range|raw> BY _time span=<span|raw> index
| timechart span=<span|raw> sum(events) AS events BY index limit=0 useother=f
```

### Splunk — last event received by index
<!-- id: splunk-index-last-event -->

Shows the newest indexed event for every matching index, plus the event count in
the selected lookback window.

- Tags: logging, health, ingestion, index
- Reference: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.2/search-commands/tstats

```spl
| tstats count AS events max(_time) AS last_event WHERE index=<index|raw> earliest=-<range|raw> BY index
| eval hours_since_last=round((now()-last_event)/3600,2)
| eval last_event=strftime(last_event,"%Y-%m-%d %H:%M:%S %z")
| table index, last_event, hours_since_last, events
| sort 0 - hours_since_last
```

### Splunk — event volume over time by host
<!-- id: splunk-host-volume-over-time -->

Charts event counts for matching hosts inside the selected index pattern.

- Tags: logging, health, host, timechart
- Reference: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.2/search-commands/tstats

```spl
| tstats count AS events WHERE index=<index|raw> host=<host> earliest=-<range|raw> BY _time span=<span|raw> host
| timechart span=<span|raw> sum(events) AS events BY host limit=0 useother=f
```

### Splunk — last event received by host
<!-- id: splunk-host-last-event -->

Lists matching hosts and the timestamp of their newest event in the selected
lookback window.

- Tags: logging, health, host
- Reference: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.2/search-commands/tstats

```spl
| tstats count AS events max(_time) AS last_event WHERE index=<index|raw> host=<host> earliest=-<range|raw> BY index host
| eval hours_since_last=round((now()-last_event)/3600,2)
| eval last_event=strftime(last_event,"%Y-%m-%d %H:%M:%S %z")
| table index, host, last_event, hours_since_last, events
| sort 0 - hours_since_last
```

### Splunk — last event by host, source and sourcetype
<!-- id: splunk-source-last-event -->

Breaks log freshness down to indexed source metadata so a stale input can be
isolated beneath a healthy index or host.

- Tags: logging, health, host, source, sourcetype
- Reference: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.2/search-commands/tstats

```spl
| tstats count AS events max(_time) AS last_event WHERE index=<index|raw> host=<host> source=<source> sourcetype=<sourcetype> earliest=-<range|raw> BY index host sourcetype source
| eval hours_since_last=round((now()-last_event)/3600,2)
| eval last_event=strftime(last_event,"%Y-%m-%d %H:%M:%S %z")
| table index, host, sourcetype, source, last_event, hours_since_last, events
| sort 0 - hours_since_last
```

## Microsoft Sentinel — log source health
<!-- group: sentinel-health -->

### Sentinel — ingestion volume over time by table
<!-- id: sentinel-ingestion-volume-by-table -->

Charts ingested megabytes per table from the Usage table. This is efficient and
avoids scanning every event table.

- Tags: logging, health, ingestion, sentinel, table, timechart
- Reference: https://learn.microsoft.com/azure/azure-monitor/reference/tables/usage

```kql
Usage
| where TimeGenerated > ago(<range|raw>)
| summarize IngestedMB = sum(Quantity) by bin(TimeGenerated, <span|raw>), Type
| extend IngestedMB = round(IngestedMB, 2)
| sort by TimeGenerated asc
| render timechart
```

### Sentinel — last heartbeat received by computer
<!-- id: sentinel-heartbeat-last-by-computer -->

Shows the latest Heartbeat record for each matching computer. Useful for
agent-backed Windows and Linux systems.

- Tags: logging, health, heartbeat, computer, sentinel
- Reference: https://learn.microsoft.com/azure/azure-monitor/reference/tables/heartbeat

```kql
Heartbeat
| where TimeGenerated > ago(<range|raw>)
| where Computer matches regex <computer-regex>
| summarize LastHeartbeat = max(TimeGenerated), Heartbeats = count(), ComputerIP = take_any(ComputerIP), OSType = take_any(OSType), Version = take_any(Version) by Computer
| extend HoursSinceLast = round(datetime_diff("minute", now(), LastHeartbeat) / 60.0, 2)
| project Computer, OSType, Version, ComputerIP, LastHeartbeat, HoursSinceLast, Heartbeats
| sort by HoursSinceLast desc
```

### Sentinel — heartbeat volume over time by computer
<!-- id: sentinel-heartbeat-volume-by-computer -->

Charts Heartbeat counts by computer to make collection interruptions visually
obvious.

- Tags: logging, health, heartbeat, computer, timechart, sentinel
- Reference: https://learn.microsoft.com/azure/azure-monitor/reference/tables/heartbeat

```kql
Heartbeat
| where TimeGenerated > ago(<range|raw>)
| where Computer matches regex <computer-regex>
| summarize Heartbeats = count() by bin(TimeGenerated, <span|raw>), Computer
| sort by TimeGenerated asc
| render timechart
```

### Sentinel — last Syslog event by computer
<!-- id: sentinel-syslog-last-by-computer -->

Shows the newest Syslog record for each matching computer and host identity.

- Tags: logging, health, syslog, computer, sentinel
- Reference: https://learn.microsoft.com/azure/azure-monitor/reference/tables/syslog

```kql
Syslog
| where TimeGenerated > ago(<range|raw>)
| where Computer matches regex <computer-regex>
| summarize LastEvent = max(TimeGenerated), Events = count(), Facilities = make_set(Facility, 10), Severities = make_set(SeverityLevel, 10) by Computer, HostName, HostIP
| extend HoursSinceLast = round(datetime_diff("minute", now(), LastEvent) / 60.0, 2)
| project Computer, HostName, HostIP, LastEvent, HoursSinceLast, Events, Facilities, Severities
| sort by HoursSinceLast desc
```

### Sentinel — last CEF event by device
<!-- id: sentinel-cef-last-by-device -->

Shows the newest CommonSecurityLog event per CEF device, vendor and product.

- Tags: logging, health, cef, commonsecuritylog, device, sentinel
- Reference: https://learn.microsoft.com/azure/azure-monitor/reference/tables/commonsecuritylog

```kql
CommonSecurityLog
| where TimeGenerated > ago(<range|raw>)
| where DeviceName matches regex <device-regex>
| summarize LastEvent = max(TimeGenerated), Events = count(), Collectors = make_set(Computer, 10) by DeviceVendor, DeviceProduct, DeviceName
| extend HoursSinceLast = round(datetime_diff("minute", now(), LastEvent) / 60.0, 2)
| project DeviceVendor, DeviceProduct, DeviceName, LastEvent, HoursSinceLast, Events, Collectors
| sort by HoursSinceLast desc
```
