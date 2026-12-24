---
id: trend-vision-one-ioc
vendor: Trend Micro
dialect: trend-v1
version: 2026-08-19
license: MIT
verified: false
hostnames: portal.xdr.trendmicro.com, xdr.trendmicro.com
---

# Trend Vision One — IOC hunting

Search App queries for Trend Vision One. Field names depend on the selected data
source: pick Endpoint Activity Data before running the endpoint templates and
Network Activity Data for the network ones.

## Network
<!-- group: network -->

### Connections to the IP addresses
<!-- id: dest-ip -->

Endpoint Activity Data. Matches the remote address of the connection.

| Indicator | Field | Operator |
|---|---|---|
| IP | `dst` | `:` |

```trend-v1
{{field}}{{op}}({{iocs}})
```

### Connections in either direction
<!-- id: any-ip -->

Adds the source side, for inbound activity.

| Indicator | Field | Operator |
|---|---|---|
| IP | `dst` | `:` |

```trend-v1
dst:({{iocs}}) OR src:({{iocs}})
```

### Requests to the URLs or domains
<!-- id: request-url -->

The request field carries the full URL observed by the agent.

| Indicator | Field | Operator |
|---|---|---|
| URL | `request` | `:` |
| Domain | `request` | `:` |

```trend-v1
{{field}}{{op}}({{iocs}})
```

## Endpoint › Files
<!-- group: endpoint/files -->

### Files matching the hashes
<!-- id: file-hash -->

Object file hash on Endpoint Activity Data.

| Indicator | Field | Operator |
|---|---|---|
| SHA256 | `objectFileHashSha256` | `:` |
| SHA1 | `objectFileHashSha1` | `:` |
| MD5 | `objectFileHashMd5` | `:` |

```trend-v1
{{field}}{{op}}({{iocs}})
```

## Endpoint › Process
<!-- group: endpoint/process -->

### Processes matching the hashes
<!-- id: process-hash -->

Hash of the process image rather than of a written file.

| Indicator | Field | Operator |
|---|---|---|
| SHA256 | `processFileHashSha256` | `:` |
| SHA1 | `processFileHashSha1` | `:` |
| MD5 | `processFileHashMd5` | `:` |

```trend-v1
{{field}}{{op}}({{iocs}})
```

### Indicators inside a command line
<!-- id: command-line -->

Catches downloaders that pass the address as an argument.

| Indicator | Field | Operator |
|---|---|---|
| IP | `processCmd` | `:` |
| Domain | `processCmd` | `:` |
| URL | `processCmd` | `:` |

```trend-v1
{{field}}{{op}}({{iocs}})
```

## Email
<!-- group: email -->

### Messages from the senders
<!-- id: mail-sender -->

Requires the Email Activity Data source.

| Indicator | Field | Operator |
|---|---|---|
| Email | `mailFromAddresses` | `:` |
| Domain | `mailFromAddresses` | `:` |

```trend-v1
{{field}}{{op}}({{iocs}})
```
