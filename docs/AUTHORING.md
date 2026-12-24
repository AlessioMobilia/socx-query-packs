# Authoring a pack

New to the format? Start with [writing readable queries](READABLE-QUERIES.md).
This page is the reference for the documents of this catalogue, and the
[example hunting document](https://github.com/AlessioMobilia/socx-query-packs/blob/main/docs/examples/hunting.md)
shows every field in use.

Queries are written in Markdown, under `queries/`. That is the file you read on
GitHub and the file you edit. The JSON packs, `index.json` and the table in the
README are generated from it:

```bash
node scripts/build.mjs           # write the generated files
node scripts/build.mjs --check   # fail when one of them is out of date (CI)
```

Never edit `packs/` or the `packs` list of `index.json` by hand: the next build
overwrites them.

## Two kinds, two folders

| Kind | Source | Generated pack | What it is |
|---|---|---|---|
| `ioc` | `queries/ioc/` | `packs/ioc/` | queries parameterised on a list of indicators |
| `standard` | `queries/hunting/` | `packs/standard/` | hunting queries that take no indicator |

They live apart because SOCx configures them separately: the extension keeps one
list of source URLs for indicator packs and another for standard packs. They
still land in the same palette, tagged by kind, so the analyst searches once.

## The Markdown format

`````markdown
---
id: example-standard
vendor: Example
dialect: kql
version: 2026-12-24
license: MIT
hostnames: console.example.com
---

# Example — hunting playbook

One paragraph that describes the pack.

## Parameters

| Parameter | Meaning | Default | Choices | Notes |
|---|---|---|---|---|
| `range` | Time range | `24h` | `1h`, `24h`, `7d` |  |
| `device` | Device name filter |  |  | Leave empty for all devices. |

## Execution › Scripting
<!-- group: execution/scripting -->

### PowerShell with an encoded command
<!-- id: powershell-encoded -->

What the query answers, and what noise to expect. One paragraph.

- ATT&CK: T1059.001, T1027.010
- Tags: powershell
- Reference: https://example.com/research

```kql
DeviceProcessEvents
| where Timestamp > ago(<range|raw>)
| where DeviceName startswith <device>
```
`````

**Front matter.** `id`, `vendor`, `dialect`, `version` and `license`; optionally
`author`, `verified: false`, `hostnames`, `path-hint` and `console-note`. An unknown line
is an error, so a typo cannot go unnoticed.

**Parameters.** `<range|raw>` inserts the value as it is, `<device>` inserts it
between double quotes. A parameter whose choices are `on / off` becomes a
checkbox that yields `true` or `false`.

**Groups.** Every `##` heading is a group, `Parent › Child` a subgroup. The
comment below it holds the stable path. The order is the order of the page.

**Queries.** Every `###` heading is a query. The `id` comment is what the
extension stores in favourites and personal copies: **never change the id of a
published query**, even when you rename it. The description is required.

**Details.** `ATT&CK`, `Tags`, `Reference`, and for indicator queries
`Private addresses: ignored`, `Indicators per query: 50` and `Open in console`.

**Language.** The label of the code block is the dialect id. It may differ from
the one of the pack.

### Indicator queries

They add a table that says where each indicator type lives, and use the
[placeholders](TEMPLATE-SYNTAX.md) `{{field}}`, `{{op}}` and `{{iocs}}`:

`````markdown
| Indicator | Field | Operator |
|---|---|---|
| IP | `RemoteIP` | `in~` |
| Domain, URL | `RemoteUrl` | `has_any` |

```kql
DeviceNetworkEvents
| where {{field}} {{op}} ({{iocs}})
```
`````

`Table`, `Suffix` and `Note` are optional columns. A dash (`—`) means
deliberately empty, for a free text search.

### Reading the documents without the catalogue

SOCx 1.9 and later reads these documents directly, with their parameters, tags,
techniques, groups and indicator tables: paste the GitHub link of a document in
**Options → Query packs**. SOCx 1.8 reads only the headings, the descriptions and
the hunting queries.

The catalogue itself still ships JSON, which every version can load.

## Groups and subgroups

A pack declares its own menu hierarchy. Two levels are supported: a group and
its children.

Rules:

- Groups are shown in the order of the document.
- A query may sit directly in a top level group (`<!-- group: identity -->`).
- The same path can appear only under the same heading.
- Groups drive both the palette sections and the context menu submenus, so keep
  labels short — they have to fit in a menu.

## Writing good queries

- **Project the columns an analyst needs to triage**, not `*`. Timestamp, host,
  user, process, and the matched value.
- **Summarise where it helps.** For scoping, one row per host beats a thousand
  raw events. Ship both variants when both are useful.
- **Put the noisy exclusions in the query**, with a comment saying why. A hunt
  nobody can run without editing is a hunt nobody runs.
- **Name the template after the question it answers**, not after the table it
  reads.
- **Fill in `description`.** It is shown in the palette under the name and is
  often the only thing the analyst reads before running.
- Add the ATT&CK techniques when they apply, checking that they are not revoked,
  and a `Reference` when the query is derived from published research.
- **Compare events in order.** "Success after failures" has to check that the
  success comes later, or it lists every user of a shared address.
- **Summaries must not hide failures or successes.** Count both, so the analyst
  can tell a targeted account from a compromised one.
- **Mind the case.** ES|QL, XQL and Sumo Logic compare strings case sensitively.

## Marking a pack unverified

Set `verified: false` in the front matter when the field names have not been checked
against a live tenant. FortiSIEM and Trend Vision One ship this way on purpose:
their attribute names vary by release and by parser. The extension shows those
templates with a warning badge instead of pretending they are ready.

Be honest here. A wrong field name that fails loudly costs a minute; one that
silently returns zero rows costs an investigation.

## Writing queries from the extension

You do not need this repository to keep your own queries. In SOCx, **Options →
Query packs** has a form to add a single query, and it imports Markdown, JSON
and plain query files. The personal library can be exported as a
`socx.querypack/v1` file, to host yourself and share as a source URL.

To propose one of those queries here, copy it into the Markdown document of its
platform.

## Checklist before opening a pull request

```bash
node scripts/build.mjs
node scripts/validate.mjs
```

- [ ] both commands pass, and the generated files are part of the commit
- [ ] pack `id` is unique and stable
- [ ] no published query id was removed or renamed
- [ ] queries were run against a real tenant, or the pack is marked `verified: false`
- [ ] no customer data, hostnames or internal addresses left in the examples
