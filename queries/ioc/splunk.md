---
id: splunk-ioc
vendor: Splunk
dialect: spl
version: 2026-12-24
license: MIT
hostnames: splunkcloud.com, splunk.com
console-note: Add your on-premise search head as a custom target in SOCx settings.
---

# Splunk — IOC hunting

SPL searches built on Common Information Model field names, so they work on any
sourcetype that is CIM compliant. Adjust the index variable to your environment
before running.

## Parameters

| Parameter | Meaning | Default | Choices | Notes |
|---|---|---|---|---|
| `index` | Index | `*` |  | Narrow this down: index=* on a large deployment is slow and expensive. |
| `range` | Time range | `24h` | `1h`, `24h`, `7d`, `30d` |  |
| `summariesonly` | tstats: summaries only | on | on / off | Fast and safe, but excludes data outside the accelerated summary range. |
| `allow-old-summaries` | tstats: allow old summaries | off | on / off | Include summaries created before the current data model definition. |

## Network › Traffic
<!-- group: network/traffic -->

### Network traffic towards the indicators
<!-- id: network-traffic -->

CIM Network Traffic fields. Matches the indicator as destination or source.

| Indicator | Field | Operator |
|---|---|---|
| IP | `dest_ip` | `IN` |

```spl
index=<index|raw> earliest=-<range|raw>
  (dest_ip {{op}} ({{iocs}}) OR src_ip {{op}} ({{iocs}}))
| stats count AS events, min(_time) AS first_seen, max(_time) AS last_seen,
        values(dest_port) AS ports, values(action) AS actions
        BY src_ip, dest_ip, sourcetype
| convert ctime(first_seen) ctime(last_seen)
| sort - events
```

### Accelerated traffic lookup (tstats)
<!-- id: tstats-traffic -->

Runs across the indexes represented by the Network Traffic data model. Use the
checkboxes to choose summary-only speed versus unsummarized coverage.

| Indicator | Field | Operator |
|---|---|---|
| IP | `All_Traffic.dest_ip` | `IN` |

```spl
| tstats summariesonly=<summariesonly|raw> allow_old_summaries=<allow-old-summaries|raw> count, min(_time) AS first_seen, max(_time) AS last_seen
  FROM datamodel=Network_Traffic.All_Traffic
  WHERE earliest=-<range|raw> (All_Traffic.dest_ip {{op}} ({{iocs}}) OR All_Traffic.src_ip {{op}} ({{iocs}}))
  BY All_Traffic.src_ip, All_Traffic.dest_ip, All_Traffic.dest_port
| rename All_Traffic.* AS *
| convert ctime(first_seen) ctime(last_seen)
| sort - count
```

## Network › Web and proxy
<!-- group: network/web -->

### Proxy requests to the indicators
<!-- id: web-proxy -->

Every event with a url or a dest_ip field that contains one of the indicators, so
a domain also matches inside a full address and in its subdomains.

| Indicator | Field | Operator |
|---|---|---|
| Domain, URL, IP | — | — |

```spl
index=<index|raw> earliest=-<range|raw> (url=* OR dest_ip=*) ({{iocs|or-terms}})
| table _time, src, user, dest, dest_ip, url, http_method, status, action, bytes_out, http_user_agent
| sort - _time
```

### Proxy requests to the domains, one line per client
<!-- id: web-proxy-substring -->

Keeps only the events where the domain is in the url field, not elsewhere in the
log line, and groups them by client.

| Indicator | Field | Operator |
|---|---|---|
| Domain | `url` | `=` |

```spl
index=<index|raw> earliest=-<range|raw> url=* ({{iocs|or-terms}})
| regex url="(?i)(^|[/.@]){{iocs|regex}}"
| stats count AS requests, sum(bytes_out) AS bytes_out, values(url) AS urls, values(action) AS actions,
        min(_time) AS first_seen, max(_time) AS last_seen
        BY src, user
| convert ctime(first_seen) ctime(last_seen)
| sort - requests
```

## Network › DNS
<!-- group: network/dns -->

### DNS resolutions of the domains
<!-- id: dns-queries -->

CIM Network Resolution. Shows which client asked for the domain, or for one of
its subdomains, and what it got back.

| Indicator | Field | Operator |
|---|---|---|
| Domain | `query` | `=` |

```spl
index=<index|raw> earliest=-<range|raw> query=* ({{iocs|or-terms}})
| stats count AS lookups, values(answer) AS answers, min(_time) AS first_seen, max(_time) AS last_seen
        BY src, query
| convert ctime(first_seen) ctime(last_seen)
| sort - lookups
```

### Accelerated DNS lookup (tstats)
<!-- id: tstats-dns -->

Exact names only, but fast enough for a long time range. Requires the Network
Resolution data model to be accelerated.

| Indicator | Field | Operator |
|---|---|---|
| Domain | `DNS.query` | `IN` |

```spl
| tstats summariesonly=<summariesonly|raw> allow_old_summaries=<allow-old-summaries|raw> count, min(_time) AS first_seen, max(_time) AS last_seen
  FROM datamodel=Network_Resolution.DNS
  WHERE earliest=-<range|raw> {{field}} {{op}} ({{iocs}})
  BY DNS.src, DNS.query, DNS.answer
| rename DNS.* AS *
| convert ctime(first_seen) ctime(last_seen)
| sort - count
```

## Endpoint
<!-- group: endpoint -->

### Endpoint events matching the hashes
<!-- id: file-hash -->

Searches each hash inline as an indexed term, then coalesces common hash fields
for display. This is the reliable generic fallback when no single CIM field is
populated consistently.

| Indicator |
|---|
| SHA256 |
| SHA1 |
| MD5 |

```spl
index=<index|raw> earliest=-<range|raw> ({{iocs|or-terms}})
| eval matched_hash=coalesce(process_hash, file_hash, SHA256, SHA1, MD5, hash)
| table _time, host, user, process_name, process, parent_process_name, file_path, matched_hash, sourcetype
| sort - _time
```

### Indicators appearing in a command line
<!-- id: command-line -->

Keyword search restricted to events that expose the CIM process field. This
avoids a regex scan while still catching downloaders and exfiltration
one-liners.

| Indicator | Field | Operator |
|---|---|---|
| IP | `process` | `IN` |
| Domain | `process` | `IN` |
| URL | `process` | `IN` |

```spl
index=<index|raw> earliest=-<range|raw> process=* ({{iocs|or-terms}})
| table _time, host, user, parent_process_name, process_name, process, sourcetype
| sort - _time
```

### Accelerated process hash lookup (tstats)
<!-- id: tstats-process-hash -->

Fast, CIM-normalised lookup in Endpoint.Processes. Use the generic endpoint hash
query when the data is not mapped or the hash field is not populated.

| Indicator | Field | Operator |
|---|---|---|
| SHA256 | `Processes.process_hash` | `IN` |
| SHA1 | `Processes.process_hash` | `IN` |
| MD5 | `Processes.process_hash` | `IN` |

```spl
| tstats summariesonly=<summariesonly|raw> allow_old_summaries=<allow-old-summaries|raw> count, min(_time) AS first_seen, max(_time) AS last_seen
  FROM datamodel=Endpoint.Processes
  WHERE earliest=-<range|raw> {{field}} {{op}} ({{iocs}})
  BY Processes.dest, Processes.user, Processes.process_name, Processes.process, Processes.process_hash
| rename Processes.* AS *
| convert ctime(first_seen) ctime(last_seen)
| sort - count
```

## Identity
<!-- group: identity -->

### Authentications from the IP addresses
<!-- id: authentication-src -->

CIM Authentication. Successes and failures per account: the accounts that got in
come first, the others were only targeted.

| Indicator | Field | Operator |
|---|---|---|
| IP | `src` | `IN` |

```spl
index=<index|raw> earliest=-<range|raw> {{field}} {{op}} ({{iocs}}) action IN ("success", "failure")
| stats count(eval(action="success")) AS successes,
        count(eval(action="failure")) AS failures,
        values(app) AS apps, min(_time) AS first_seen, max(_time) AS last_seen
        BY user, src
| convert ctime(first_seen) ctime(last_seen)
| sort - successes, - failures
```

## Email
<!-- group: email -->

### Messages from the senders
<!-- id: email-sender -->

CIM Email fields, for any mail gateway mapped to the Email data model.

| Indicator | Field | Operator |
|---|---|---|
| Email | `src_user` | `IN` |

```spl
index=<index|raw> earliest=-<range|raw> {{field}} {{op}} ({{iocs}})
| stats count AS messages, dc(recipient) AS recipients, values(recipient) AS recipient_list, values(subject) AS subjects,
        values(action) AS actions, min(_time) AS first_seen, max(_time) AS last_seen
        BY src_user
| convert ctime(first_seen) ctime(last_seen)
| sort - messages
```

## Broad fallbacks
<!-- group: broad -->

### Broad IOC term sweep in the selected index
<!-- id: broad-ioc-term-sweep -->

Last-resort indexed term search when the source field is unknown. It avoids
regex over _raw, but can still be expensive: keep the index and time range
narrow.

| Indicator |
|---|
| IP |
| Domain |
| URL |
| SHA256 |
| SHA1 |
| MD5 |
| Email |

```spl
index=<index|raw> earliest=-<range|raw> ({{iocs|or-terms}})
| stats count, min(_time) AS first_seen, max(_time) AS last_seen BY index, sourcetype, host
| convert ctime(first_seen) ctime(last_seen)
| sort - count
```
