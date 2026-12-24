---
id: cortex-xdr-ioc
vendor: Palo Alto Networks
dialect: xql
version: 2026-12-24
license: MIT
hostnames: xdr.paloaltonetworks.com, paloaltonetworks.com
path-hint: (xql|query-builder|xdr)
---

# Palo Alto Cortex XDR / XSIAM — IOC hunting

XQL queries over the xdr_data dataset. The time range is selected in the query
editor, so it never appears in the query text.

## Network › Flows
<!-- group: network/flows -->

### Connections to the IP addresses
<!-- id: network-remote-ip -->

Story and endpoint network events pointing at the indicators.

| Indicator | Field | Operator |
|---|---|---|
| IP | `action_remote_ip` | `in` |

```xql
dataset = xdr_data
| filter event_type = ENUM.NETWORK and {{field}} {{op}} ({{iocs}})
| fields _time, agent_hostname, actor_effective_username, actor_process_image_name,
         action_local_ip, action_remote_ip, action_remote_port
| sort desc _time
```

## Network › DNS
<!-- group: network/dns -->

### DNS queries for the domains
<!-- id: dns-query -->

Endpoint DNS telemetry, which resolves before the proxy sees the request.
Subdomains of the indicators match too.

| Indicator | Field | Operator |
|---|---|---|
| Domain | `dns_query_name` | `~=` |

```xql
dataset = xdr_data
| filter {{field}} {{op}} "(?i)(^|\.){{iocs|regex}}\.?$"
| fields _time, agent_hostname, actor_process_image_name, dns_query_name, action_remote_ip
| sort desc _time
```

## Files and processes
<!-- group: files -->

### Processes matching the hashes
<!-- id: file-hash -->

Process execution keyed on the image hash.

| Indicator | Field | Operator |
|---|---|---|
| SHA256 | `action_process_image_sha256` | `in` |
| MD5 | `action_process_image_md5` | `in` |

```xql
dataset = xdr_data
| filter event_type = ENUM.PROCESS and {{field}} {{op}} ({{iocs}})
| fields _time, agent_hostname, actor_effective_username, action_process_image_name,
         action_process_image_command_line, {{field}}
| sort desc _time
```

### Files written matching the hashes
<!-- id: file-write-hash -->

Dropped payloads that may never have executed.

| Indicator | Field | Operator |
|---|---|---|
| SHA256 | `action_file_sha256` | `in` |
| MD5 | `action_file_md5` | `in` |

```xql
dataset = xdr_data
| filter event_type = ENUM.FILE and {{field}} {{op}} ({{iocs}})
| fields _time, agent_hostname, action_file_path, action_file_name, {{field}}, actor_process_image_name
| sort desc _time
```

### Indicators in a command line
<!-- id: command-line -->

Case insensitive match against the full command line of every process.

| Indicator | Field | Operator |
|---|---|---|
| IP | `action_process_image_command_line` | `~=` |
| Domain | `action_process_image_command_line` | `~=` |
| URL | `action_process_image_command_line` | `~=` |

```xql
dataset = xdr_data
| filter event_type = ENUM.PROCESS and action_process_image_command_line ~= "(?i){{iocs|regex}}"
| fields _time, agent_hostname, actor_effective_username, actor_process_image_name, action_process_image_command_line
| sort desc _time
```

## Triage summaries
<!-- group: triage -->

### Connections summarised per host
<!-- id: network-summary -->

Scoping view: which endpoints talked to the indicators and how often.

| Indicator | Field | Operator |
|---|---|---|
| IP | `action_remote_ip` | `in` |

```xql
dataset = xdr_data
| filter event_type = ENUM.NETWORK and {{field}} {{op}} ({{iocs}})
| comp count() as hits, min(_time) as first_seen, max(_time) as last_seen
       by agent_hostname, action_remote_ip
| sort desc hits
```
