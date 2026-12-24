# SOCx query packs

Ready to run hunting queries for the platforms a SOC actually uses, packaged in
a small declarative format that the
[SOCx browser extension](https://github.com/AlessioMobilia/SOCx) loads by
default.

Two things live here:

- **IOC packs** — take a list of indicators and produce the query that looks for
  them, in the right field, for the right platform.
- **Standard packs** — hunting queries that need no indicator at all: encoded
  PowerShell, Office spawning a shell, password spraying, inbox forwarding
  rules, cleared event logs.

The queries are written in Markdown, under [queries/](queries), so you can read
them here without any tool. The JSON packs that the extension downloads are
generated from those files. There is no executable content in a pack, by design.

---

## What is in the box

The table opens the readable version of every pack: each query with its
description, its ATT&CK techniques and the full text.

<!-- catalogue:start -->
| Platform | Hunting queries | Indicator queries |
|---|---|---|
| Google SecOps (Chronicle) | — | [8 queries](https://github.com/AlessioMobilia/socx-query-packs/blob/main/queries/ioc/chronicle.md) |
| Palo Alto Cortex XDR / XSIAM | — | [6 queries](https://github.com/AlessioMobilia/socx-query-packs/blob/main/queries/ioc/cortex-xdr.md) |
| CrowdStrike Falcon LogScale / NG-SIEM | — | [6 queries](https://github.com/AlessioMobilia/socx-query-packs/blob/main/queries/ioc/crowdstrike-logscale.md) |
| Microsoft Defender XDR | [26 queries](queries/hunting/defender-xdr.md) | [17 queries](https://github.com/AlessioMobilia/socx-query-packs/blob/main/queries/ioc/defender-xdr.md) |
| Elastic Security | — | [7 queries](https://github.com/AlessioMobilia/socx-query-packs/blob/main/queries/ioc/elastic.md) |
| FortiSIEM | — | [5 queries](https://github.com/AlessioMobilia/socx-query-packs/blob/main/queries/ioc/fortisiem.md) ⚠️ |
| Other platforms | — | [19 queries](https://github.com/AlessioMobilia/socx-query-packs/blob/main/queries/ioc/misc-platforms.md) ⚠️ |
| Microsoft Sentinel | [18 queries](queries/hunting/sentinel.md) | [11 queries](https://github.com/AlessioMobilia/socx-query-packs/blob/main/queries/ioc/sentinel.md) |
| Splunk | [20 queries](queries/hunting/splunk.md) | [12 queries](https://github.com/AlessioMobilia/socx-query-packs/blob/main/queries/ioc/splunk.md) |
| Trend Vision One | — | [7 queries](https://github.com/AlessioMobilia/socx-query-packs/blob/main/queries/ioc/trend-vision-one.md) ⚠️ |
| Log source health | [10 queries](queries/hunting/log-source-health.md) ⚠️ | — |
| Chronicle, CrowdStrike, Cortex, Elastic | [24 queries](queries/hunting/multi-platform.md) ⚠️ | — |
<!-- catalogue:end -->

The "Chronicle, CrowdStrike, Cortex, Elastic" hunts also cover IBM QRadar and SentinelOne. "Other
platforms" covers SentinelOne, QRadar, Rapid7 InsightIDR, Sumo Logic, Devo,
Securonix, ArcSight, NetWitness, Graylog, osquery, grep, ripgrep and PowerShell.

⚠️ = shipped as `verified: false`. Attribute names vary by release and by
parser, or could not be checked on public documentation, so those queries are a
starting point to validate against your own tenant. The others use field names
documented by the vendor. That is not the same as tested on your data: check
what a query returns before you rely on an empty result.

---

## Using it

### From the extension

The catalogue is preconfigured in SOCx. Nothing to do: open the query palette
and start typing.

To pin a specific version instead of tracking `main`, use a commit hash in the
source URL in **Options → Query packs**:

```
https://raw.githubusercontent.com/AlessioMobilia/socx-query-packs/<commit>/index.json
```

### Your own packs

Add any URL that serves a valid `index.json` or a single pack file — a GitHub or
GitLab repository (public or private with a token), a gist, or an internal HTTP
server. SOCx rewrites `blob` links to their raw form for you, so pasting the URL
from the browser address bar works.

Internal GitLab is supported: the rewrite is based on the `/-/blob/` path, not
on the hostname.

### Your own queries

You do not need to write JSON. **Options → Query packs** has a form to add a
query, and it imports Markdown files, including the documents of this repository.
Only a code block labelled with its language is required. From SOCx 1.9 the
extension also reads tags, ATT&CK techniques, references, parameters and sections
when they are there. [Writing readable queries](docs/READABLE-QUERIES.md) shows
how, with complete examples.

---

## Contributing

Pull requests welcome, especially for the platforms marked ⚠️ and for languages
that are not covered yet.

```bash
node scripts/build.mjs      # Markdown → JSON packs, index and the table above
node scripts/validate.mjs
```

The validator checks what a JSON Schema cannot: that referenced dialects exist,
that group paths resolve, that placeholders and filters are known, that every
indicator template actually binds its types, and that `index.json` matches the
files on disk. CI runs both on every pull request.

Read [CONTRIBUTING.md](CONTRIBUTING.md) first — in particular the rule about
never committing customer data or internal hostnames.

---

## Documentation

| Document | What it covers |
|---|---|
| [docs/READABLE-QUERIES.md](docs/READABLE-QUERIES.md) | **start here**: writing a query that a person and SOCx can both read |
| [docs/SCHEMA.md](docs/SCHEMA.md) | every field of the index, pack and template, plus the trust model |
| [docs/TEMPLATE-SYNTAX.md](docs/TEMPLATE-SYNTAX.md) | placeholders, filters, escaping, chunking, per type bindings |
| [docs/DIALECTS.md](docs/DIALECTS.md) | what a dialect is, the six escape strategies, the 22 shipped languages |
| [docs/AUTHORING.md](docs/AUTHORING.md) | the Markdown format, groups, writing good queries, the checklist |

---

## Safety notes

A query pack is fetched over the network and produces text that an analyst
pastes into a production SIEM. That is a real trust boundary, and the format is
built around it:

- packs contain **no code** — escaping strategies are identifiers resolved
  inside the extension, so a pack cannot ship or weaken its own escaping
- `open` URLs **never fire automatically**; the analyst clicks and the
  destination host is approved once per pack
- sources are **pinned by content hash**, and a change is shown as a diff before
  it is adopted
- ids are **namespaced per source**, so a remote pack cannot silently shadow a
  built-in or a personal template

Read the queries before you run them. They are short on purpose.

---

## Licence

MIT — see [LICENSE](LICENSE). Queries derived from published research carry a
`reference` field pointing at the original source.
