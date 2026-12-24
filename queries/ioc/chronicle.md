---
id: chronicle-ioc
vendor: Google
dialect: udm
version: 2026-12-24
license: MIT
hostnames: backstory.chronicle.security, chronicle.security
console-note: Google SecOps tenants are served on customer specific subdomains; add yours as a custom target.
---

# Google SecOps (Chronicle) — IOC hunting

UDM Search statements over the normalised Unified Data Model. Because UDM has no
IN operator, every list is expanded into an OR chain — keep batches small.

## Network › Flows
<!-- group: network/flows -->

### Connections involving the IP addresses
<!-- id: network-ip -->

Matches the indicator as either endpoint of the flow. The time window comes from
the console picker.

| Indicator | Field | Operator |
|---|---|---|
| IP | `target.ip` | `=` |

```udm
({{iocs|or-values}}) OR ({{iocs|or-values:principal.ip}})
```

### Any event that mentions the indicators
<!-- id: any-field -->

Uses the grouped fields of UDM Search, which look at every field of that kind at
once. The one to run when you do not know which log source carries the indicator.

| Indicator | Field | Operator | Suffix |
|---|---|---|---|
| IP | `ip` | `=` |  |
| Domain | `domain` | `=` | `nocase` |
| SHA256 | `hash` | `=` | `nocase` |
| SHA1 | `hash` | `=` | `nocase` |
| MD5 | `hash` | `=` | `nocase` |
| Email | `email` | `=` | `nocase` |

```udm
{{iocs|or-values}}
```

## Network › DNS
<!-- group: network/dns -->

### DNS questions for the domains
<!-- id: dns-question -->

Which asset resolved the domain or one of its subdomains, from any DNS log source
Chronicle parses.

| Indicator | Field | Operator |
|---|---|---|
| Domain | `network.dns.questions.name` | `=` |

```udm
metadata.event_type = "NETWORK_DNS" AND {{field}} = /(^|\.){{iocs|regex}}$/ nocase
```

## Network › HTTP
<!-- group: network/http -->

### HTTP requests to the domains or URLs
<!-- id: http-host -->

Proxy and web gateway events. Domains match the target hostname, subdomains
included; URLs match the beginning of the requested address.

| Indicator | Field | Operator |
|---|---|---|
| Domain | `target.hostname` | `=` |
| URL | `target.url` | `=` |

```udm
metadata.event_type = "NETWORK_HTTP" AND {{field}} != "" AND {{field}} = /(^|\.){{iocs|regex}}([:\/?#]|$)/ nocase
```

## Files
<!-- group: files -->

### Files matching the hashes
<!-- id: file-hash -->

Looks at the target file of any event type, which covers both creation and
execution.

| Indicator | Field | Operator | Suffix |
|---|---|---|---|
| SHA256 | `target.file.sha256` | `=` | `nocase` |
| SHA1 | `target.file.sha1` | `=` | `nocase` |
| MD5 | `target.file.md5` | `=` | `nocase` |

```udm
({{iocs|or-values}})
```

### Process launches matching the hashes
<!-- id: process-hash -->

Restricted to execution, so you can tell a dropped file from a run one.

| Indicator | Field | Operator | Suffix |
|---|---|---|---|
| SHA256 | `target.process.file.sha256` | `=` | `nocase` |
| SHA1 | `target.process.file.sha1` | `=` | `nocase` |
| MD5 | `target.process.file.md5` | `=` | `nocase` |

```udm
metadata.event_type = "PROCESS_LAUNCH" AND ({{iocs|or-values}})
```

## Identity
<!-- group: identity -->

### Logins sourced from the IP addresses
<!-- id: login-from-ip -->

Every authentication event, successful or not, coming from the indicators.

| Indicator | Field | Operator |
|---|---|---|
| IP | `principal.ip` | `=` |

```udm
metadata.event_type = "USER_LOGIN" AND ({{iocs|or-values}})
```

## Email
<!-- group: email -->

### Messages from the senders
<!-- id: email-sender -->

Requires an email security log source mapped to the UDM email fields. A domain
matches every sender address that ends with it.

| Indicator | Field | Operator |
|---|---|---|
| Email | `network.email.from` | `=` |
| Domain | `network.email.from` | `=` |

```udm
metadata.event_type = "EMAIL_TRANSACTION" AND network.email.from = /(^|[@.]){{iocs|regex}}$/ nocase
```
