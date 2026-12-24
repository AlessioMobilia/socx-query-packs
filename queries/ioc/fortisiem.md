---
id: fortisiem-ioc
vendor: Fortinet
dialect: fortisiem
version: 2026-08-19
license: MIT
verified: false
console-note: FortiSIEM supervisors run on internal hostnames; add yours as a custom target in SOCx settings.
---

# FortiSIEM — IOC hunting

Analytics filter conditions for FortiSIEM. Attribute names vary between releases
and between parsers: validate each template against your own event attribute
list before you rely on it.

## Network
<!-- group: network -->

### Traffic towards the IP addresses
<!-- id: dest-ip -->

Destination side of the flow, as reported by firewalls and network sensors.

| Indicator | Field | Operator |
|---|---|---|
| IP | `destIpAddr` | `IN` |

```fortisiem
{{field}} {{op}} ({{iocs}})
```

### Traffic in either direction
<!-- id: any-ip -->

Use when the indicator may be the source of an inbound attack.

| Indicator | Field | Operator |
|---|---|---|
| IP | `destIpAddr` | `IN` |

```fortisiem
destIpAddr {{op}} ({{iocs}}) OR srcIpAddr {{op}} ({{iocs}})
```

### Web requests containing the domains
<!-- id: http-url -->

Proxy and web filter events. CONTAIN is used so that a domain also matches
inside a full URL.

| Indicator | Field | Operator |
|---|---|---|
| Domain | `httpUrl` | `CONTAIN` |
| URL | `httpUrl` | `CONTAIN` |

```fortisiem
{{field}} {{op}} ({{iocs}})
```

## Endpoint
<!-- group: endpoint -->

### Events referencing the hashes
<!-- id: file-hash -->

Endpoint and antivirus events that carry a file hash attribute.

| Indicator | Field | Operator |
|---|---|---|
| SHA256 | `hashCode` | `IN` |
| SHA1 | `hashCode` | `IN` |
| MD5 | `hashCode` | `IN` |

```fortisiem
{{field}} {{op}} ({{iocs}})
```

## Identity
<!-- group: identity -->

### Authentications from the IP addresses
<!-- id: source-ip-auth -->

Combine with an event type filter for logon success or failure in the Analytics
editor.

| Indicator | Field | Operator |
|---|---|---|
| IP | `srcIpAddr` | `IN` |

```fortisiem
{{field}} {{op}} ({{iocs}})
```
