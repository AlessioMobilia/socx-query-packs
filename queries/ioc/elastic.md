---
id: elastic-ioc
vendor: Elastic
dialect: esql
version: 2026-12-24
license: MIT
hostnames: kb.elastic-cloud.com, found.io, elastic-cloud.com
console-note: Self managed Kibana runs on internal hostnames; add yours as a custom target.
---

# Elastic Security — IOC hunting

ES|QL queries over ECS normalised indices. Field names follow the Elastic Common
Schema, so they hold for Elastic Agent, Beats and most community integrations.

## Parameters

| Parameter | Meaning | Default | Choices | Notes |
|---|---|---|---|---|
| `index` | Index pattern | `logs-*` | `logs-*`, `filebeat-*`, `winlogbeat-*`, `*` |  |
| `range` | Time range | `7 days` | `24 hours`, `7 days`, `30 days` |  |

## Network › Flows
<!-- group: network/flows -->

### Flows involving the IP addresses
<!-- id: network-flows -->

Matches the indicator as source or destination, then collapses to one row per
pair.

| Indicator | Field | Operator |
|---|---|---|
| IP | `destination.ip` | `IN` |

```esql
FROM <index|raw>
| WHERE @timestamp > NOW() - <range|raw>
| WHERE destination.ip {{op}} ({{iocs}}) OR source.ip {{op}} ({{iocs}})
| STATS events = COUNT(*), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp)
        BY source.ip, destination.ip, destination.port, event.dataset
| SORT events DESC
```

### Quick Lucene filter (Discover bar)
<!-- id: lucene-quick -->

Paste straight into the Discover query bar when you just want to eyeball the raw
documents.

| Indicator | Field | Operator |
|---|---|---|
| IP | `destination.ip` | `:` |
| Domain | `url.domain` | `:` |
| URL | `url.full` | `:` |
| SHA256 | `file.hash.sha256` | `:` |
| SHA1 | `file.hash.sha1` | `:` |
| MD5 | `file.hash.md5` | `:` |

```lucene
{{field}}:({{iocs}})
```

## Network › DNS
<!-- group: network/dns -->

### DNS questions for the domains
<!-- id: dns-question -->

Which host resolved the indicators or their subdomains, with the answer returned.

| Indicator | Field | Operator |
|---|---|---|
| Domain | `dns.question.name` | `RLIKE` |

```esql
FROM <index|raw>
| WHERE @timestamp > NOW() - <range|raw>
| WHERE TO_LOWER({{field}}) {{op}} """(.*\.)?{{iocs|regex|lower}}"""
| STATS lookups = COUNT(*), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp), answers = VALUES(dns.answers.data)
        BY host.name, source.ip, dns.question.name
| SORT lookups DESC
```

## Network › HTTP
<!-- group: network/http -->

### HTTP requests to the URLs or domains
<!-- id: http-url -->

Proxy and web logs, matching either the full URL or the domain part.

| Indicator | Field | Operator |
|---|---|---|
| URL | `url.full` | `IN` |
| Domain | `url.domain` | `IN` |

```esql
FROM <index|raw>
| WHERE @timestamp > NOW() - <range|raw>
| WHERE {{field}} {{op}} ({{iocs}})
| KEEP @timestamp, source.ip, user.name, url.full, http.request.method, http.response.status_code, user_agent.original
| SORT @timestamp DESC
```

## Endpoint
<!-- group: endpoint -->

### Files matching the hashes
<!-- id: file-hash -->

File events from Elastic Defend, Auditbeat file integrity and antivirus
integrations.

| Indicator | Field | Operator |
|---|---|---|
| SHA256 | `file.hash.sha256` | `IN` |
| SHA1 | `file.hash.sha1` | `IN` |
| MD5 | `file.hash.md5` | `IN` |

```esql
FROM <index|raw>
| WHERE @timestamp > NOW() - <range|raw>
| WHERE {{field}} {{op}} ({{iocs|lower}})
| KEEP @timestamp, host.name, user.name, event.action, file.path, {{field}}, process.name
| SORT @timestamp DESC
```

### Processes matching the hashes
<!-- id: process-hash -->

Execution events, to separate a sample that ran from one that was only written
to disk.

| Indicator | Field | Operator |
|---|---|---|
| SHA256 | `process.hash.sha256` | `IN` |
| SHA1 | `process.hash.sha1` | `IN` |
| MD5 | `process.hash.md5` | `IN` |

```esql
FROM <index|raw>
| WHERE @timestamp > NOW() - <range|raw>
| WHERE {{field}} {{op}} ({{iocs|lower}})
| KEEP @timestamp, host.name, user.name, event.action, process.executable, process.command_line, process.parent.name, {{field}}
| SORT @timestamp DESC
```

## Identity
<!-- group: identity -->

### Authentications from the IP addresses
<!-- id: authentication -->

Successes and failures per account: the accounts that got in come first, the
others were only targeted.

| Indicator | Field | Operator |
|---|---|---|
| IP | `source.ip` | `IN` |

```esql
FROM <index|raw>
| WHERE @timestamp > NOW() - <range|raw>
| WHERE {{field}} {{op}} ({{iocs}}) AND event.category : "authentication"
| STATS successes = COUNT(CASE(event.outcome == "success", 1, NULL)),
        failures = COUNT(CASE(event.outcome == "failure", 1, NULL)),
        first_seen = MIN(@timestamp), last_seen = MAX(@timestamp)
        BY user.name, source.ip
| SORT successes DESC, failures DESC
```
