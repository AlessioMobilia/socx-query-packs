---
id: misc-platforms-ioc
vendor: Community
dialect: regex
version: 2026-12-24
license: MIT
verified: false
---

# Other platforms — IOC starters

One working starter query per remaining dialect: SentinelOne, QRadar, Rapid7
InsightIDR, Sumo Logic, Devo, Securonix, ArcSight, NetWitness, Graylog,
osquery-style SQL, grep and PowerShell. Each template declares its own dialect,
so a single pack covers them all.

## EDR
<!-- group: edr -->

### SentinelOne — connections to the IP addresses
<!-- id: sentinelone-network -->

Deep Visibility query. Operators are case sensitive.

| Indicator | Field | Operator |
|---|---|---|
| IP | `DstIP` | `In` |

```s1ql
{{field}} {{op}} ({{iocs}})
```

### SentinelOne — files matching the hashes
<!-- id: sentinelone-hash -->

Target file hash across all Deep Visibility event types.

| Indicator | Field | Operator |
|---|---|---|
| SHA256 | `TgtFileSha256` | `In` |
| SHA1 | `TgtFileSha1` | `In` |
| MD5 | `TgtFileMd5` | `In` |

```s1ql
{{field}} {{op}} ({{iocs}})
```

### SentinelOne — requests to the domains
<!-- id: sentinelone-url -->

Case insensitive substring match, so subdomains and full addresses are caught
too.

| Indicator | Field | Operator |
|---|---|---|
| Domain | `Url` | `In Contains Anycase` |
| URL | `Url` | `In Contains Anycase` |

```s1ql
{{field}} {{op}} ({{iocs}})
```

### SentinelOne — DNS lookups of the domains
<!-- id: sentinelone-dns -->

Catches endpoints that resolved the domain even when the connection failed.

| Indicator | Field | Operator |
|---|---|---|
| Domain | `DnsRequest` | `In Contains Anycase` |

```s1ql
{{field}} {{op}} ({{iocs}})
```

## SIEM
<!-- group: siem -->

### QRadar — events involving the IP addresses
<!-- id: qradar-ip -->

Ariel query. The trailing LAST clause is the time filter.

| Indicator | Field | Operator |
|---|---|---|
| IP | `sourceip` | `IN` |

```aql
SELECT QIDNAME(qid) AS event, LOGSOURCENAME(logsourceid) AS source, sourceip, destinationip, username, starttime
FROM events
WHERE sourceip {{op}} ({{iocs}}) OR destinationip {{op}} ({{iocs}})
ORDER BY starttime DESC
LAST 7 DAYS
```

### QRadar — payload containing the domains
<!-- id: qradar-url -->

Falls back to a payload search when no normalised URL property exists.

| Indicator | Field | Operator |
|---|---|---|
| Domain | `UTF8(payload)` | `IMATCHES` |
| URL | `UTF8(payload)` | `IMATCHES` |

```aql
SELECT QIDNAME(qid) AS event, LOGSOURCENAME(logsourceid) AS source, sourceip, destinationip, username, UTF8(payload) AS raw, starttime
FROM events
WHERE UTF8(payload) IMATCHES '.*{{iocs|regex}}.*'
ORDER BY starttime DESC
LAST 24 HOURS
```

### Rapid7 InsightIDR — events involving the IP addresses
<!-- id: insightidr-ip -->

Covers authentication events (source_ip) and firewall events (source and
destination address). Select the log sets before running.

| Indicator | Field | Operator |
|---|---|---|
| IP | `source_ip` | `IN` |

```leql
where({{field}} {{op}} [{{iocs}}] OR source_address {{op}} [{{iocs}}] OR destination_address {{op}} [{{iocs}}])
```

### Sumo Logic — messages mentioning the indicators
<!-- id: sumo-ip -->

Keyword search, which Sumo Logic indexes: much faster than a regular expression.
Narrow _sourceCategory before widening the time range.

| Indicator | Field | Operator |
|---|---|---|
| IP | `_raw` | `matches` |
| Domain | `_raw` | `matches` |

```sumo
_sourceCategory=* ({{iocs|or-terms}})
| count by _sourceCategory, _sourceHost
| sort by _count
```

### Devo — web activity towards the IP addresses
<!-- id: devo-ip -->

Web activity table. Change the table name to search firewall or proxy unions.

| Indicator | Field | Operator |
|---|---|---|
| IP | `destinationIp` | `in` |

```devo
from siem.logtrust.web.activity
where {{field}} {{op}} ({{iocs}})
select eventdate, srcIp, destinationIp, url, statusCode
```

### Securonix Spotter — activity involving the IP addresses
<!-- id: securonix-ip -->

Activity index, matched on the destination address.

| Indicator | Field | Operator |
|---|---|---|
| IP | `destinationaddress` | `IN` |

```spotter
index=activity AND {{field}} {{op}} ({{iocs}})
```

### ArcSight — events involving the IP addresses
<!-- id: arcsight-ip -->

Matches the address as source or destination in ESM filters and Logger searches.

| Indicator | Field | Operator |
|---|---|---|
| IP | `destinationAddress` | `=` |

```ccl
({{iocs|or-values}}) OR ({{iocs|or-values:sourceAddress}})
```

### NetWitness — sessions involving the IP addresses
<!-- id: netwitness-ip -->

NetWitness takes a bare comma separated meta list, with no brackets.

| Indicator | Field | Operator |
|---|---|---|
| IP | `ip.dst` | `=` |

```nwql
ip.dst = {{iocs}} || ip.src = {{iocs}}
```

### Graylog — messages involving the IP addresses
<!-- id: graylog-ip -->

The field names depend on your pipelines: destination_ip and http_host are the
common ones.

| Indicator | Field | Operator |
|---|---|---|
| IP | `destination_ip` | `:` |
| Domain | `http_host` | `:` |

```lucene
{{field}}:({{iocs}})
```

## Local and offline
<!-- group: local -->

### osquery / Live Discover — processes matching the hashes
<!-- id: osquery-hash -->

Works on Sophos Live Discover, Fleet and plain osquery with the hash table
joined.

| Indicator | Field | Operator |
|---|---|---|
| SHA256 | `h.sha256` | `IN` |
| SHA1 | `h.sha1` | `IN` |
| MD5 | `h.md5` | `IN` |

```sql
SELECT p.pid, p.name, p.path, p.cmdline, h.sha256, h.sha1, h.md5
FROM processes p
JOIN hash h ON h.path = p.path
WHERE {{field}} {{op}} ({{iocs}})
```

### grep — sweep a log directory
<!-- id: grep-logs -->

The universal fallback: every indicator is escaped and joined into one
alternation. For a URL, search its domain.

| Indicator | Field | Operator |
|---|---|---|
| IP | — | — |
| Domain | — | — |
| SHA256 | — | — |
| SHA1 | — | — |
| MD5 | — | — |
| Email | — | — |

```regex
grep -rEin '{{iocs|regex}}' /var/log/
```

### ripgrep — sweep a directory fast
<!-- id: ripgrep-logs -->

Same search with ripgrep, compressed logs included. For a URL, search its
domain.

| Indicator | Field | Operator |
|---|---|---|
| IP | — | — |
| Domain | — | — |
| SHA256 | — | — |
| SHA1 | — | — |
| MD5 | — | — |
| Email | — | — |

```regex
rg -zi --no-heading --line-number '{{iocs|regex}}' .
```

### PowerShell — search the Windows event log
<!-- id: powershell-eventlog -->

Runs on a single host when no EDR telemetry is available. Reading the Security
log needs an elevated prompt.

| Indicator | Field | Operator |
|---|---|---|
| IP | `Message` | `-match` |
| Domain | `Message` | `-match` |
| SHA256 | `Message` | `-match` |
| SHA1 | `Message` | `-match` |
| MD5 | `Message` | `-match` |

```powershell
$logs = 'Security', 'System', 'Application', 'Microsoft-Windows-Sysmon/Operational', 'Microsoft-Windows-PowerShell/Operational'
$logs | ForEach-Object { Get-WinEvent -FilterHashtable @{ LogName = $_; StartTime = (Get-Date).AddDays(-7) } -ErrorAction SilentlyContinue } |
  Where-Object { $_.Message -match '{{iocs|regex}}' } |
  Select-Object TimeCreated, Id, LogName, Message |
  Format-List
```

### PowerShell — search files on disk
<!-- id: powershell-files -->

Searches the IIS logs. Change the path for other log folders; for a URL, search
its domain.

| Indicator | Field | Operator |
|---|---|---|
| IP | — | — |
| Domain | — | — |

```powershell
Get-ChildItem -Path 'C:\inetpub\logs' -Filter *.log -Recurse |
  Select-String -Pattern '{{iocs|regex}}' |
  Select-Object Path, LineNumber, Line
```

### PowerShell — find files on disk by hash
<!-- id: powershell-file-hash -->

Hashes every executable or script in the user profiles and compares it with the
list. Slow on large disks: narrow the path when you can.

| Indicator | Field | Operator |
|---|---|---|
| SHA256 | `SHA256` | `-match` |
| SHA1 | `SHA1` | `-match` |
| MD5 | `MD5` | `-match` |

```powershell
Get-ChildItem -Path 'C:\Users' -Recurse -File -Include *.exe, *.dll, *.ps1, *.js, *.vbs, *.hta, *.lnk -ErrorAction SilentlyContinue |
  Get-FileHash -Algorithm {{field}} -ErrorAction SilentlyContinue |
  Where-Object { $_.Hash {{op}} '^{{iocs|regex}}$' } |
  Select-Object Hash, Path
```
