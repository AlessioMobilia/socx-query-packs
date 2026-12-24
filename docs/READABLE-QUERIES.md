# Writing queries that people and SOCx can both read

One Markdown file is enough. A colleague reads it on GitHub like any other page,
and SOCx turns every query in it into a form with a name, a description and
parameters. This guide applies to your own files and to this catalogue.

**Only one thing is required: a code block with its language.** Everything else
is optional. Add what helps the reader, and SOCx uses what it finds.

> SOCx 1.9 or later reads everything described here. SOCx 1.8 reads the heading,
> the first paragraph, the query and its `<parameters>`, and ignores the rest.

## A minimal example

`````markdown
# Sign-in investigation

## Recent sign-ins of an account

Lists the sign-ins of one account, newest first, including the failed ones.
Expect several countries for users behind a VPN.

```kql
SigninLogs
| where TimeGenerated > ago(<range|raw>)
| where UserPrincipalName =~ <account>
| project TimeGenerated, UserPrincipalName, IPAddress, Location, AppDisplayName, ResultType
| order by TimeGenerated desc
```
`````

SOCx shows one query with two fields, `range` and `account`. With `24h` and
`alice@example.com` it writes `ago(24h)` and `=~ "alice@example.com"`.

## What you can add

| Part | For the reader | For SOCx | Required |
|---|---|---|---|
| Code block with a language | The query, with its syntax highlighted | The query, and the rules for quotes | **Yes** |
| Heading | Which question the query answers | The name | No, but without it the name is "Query at line 12" |
| First paragraph | What it returns and which noise to expect | The description, also searchable | No |
| `<parameters>` in the query | What to change before running | Fields to fill in | No |
| Table of parameters | What each value means | Labels, defaults, lists and checkboxes | No |
| Tags, ATT&CK, reference | Context | Search, badges and a link | No |
| Sections and subsections | An index of the page | Groups in the menu | No |

Lists, images, other tables and further paragraphs are welcome too: they stay on
the page.

**Heading.** Name the question, not the table: "Recent sign-ins of an account"
rather than "SigninLogs query 2".

**Description.** SOCx reads only the first paragraph, so put the essential there
in two or three sentences.

**Language.** Use a dialect id: `kql`, `spl`, `esql`, `xql`, `logscale` and the
others in [DIALECTS](DIALECTS.md#shipped-dialects). Kibana is `es-kql`; `kql` is
the Microsoft language. SOCx leaves blocks with another label, such as `text` or
`bash`, on the page. Use them for sample output and commands.

## Tags, ATT&CK and references

Write them as a list next to the query, before or after the code block:

```markdown
- ATT&CK: T1059.001, T1027.010
- Tags: powershell, base64, obfuscation
- Reference: https://attack.mitre.org/techniques/T1027/010/
```

- Every line is optional and the order does not matter. `**Tags:** a, b` works
  too.
- **Tags** are separated by commas. Choose words that an analyst would search for
  and that are not already in the name.
- **ATT&CK** takes technique ids. Names and links around them are fine:
  `[T1059.001](https://attack.mitre.org/techniques/T1059/001/) PowerShell`.
- **Reference** takes one web link.

## Parameters

A marker in the query is enough to get a field:

| You write | The analyst types | The query contains |
|---|---|---|
| `== <account>` | `alice` | `== "alice"` |
| `ago(<range\|raw>)` | `24h` | `ago(24h)` |
| `== \<account>` | nothing, it is not a parameter | `== <account>` |

- **Use `<name>` for text.** SOCx adds the quotes and escapes the value, so a
  quote in it cannot change the query. Do not add quotes yourself.
- **Use `<name|raw>` only for syntax**, such as a duration, a number or an index
  name. The value is inserted as typed, without any escaping. Do not use it for
  text copied from an alert.
- **Write names in `lowercase-with-dashes`** and make them say what to type:
  `<source-ip>`, not `<x>`.
- **Keep a space or a symbol before the marker.** In `a<limit>b` it is read as a
  comparison and stays as it is.
- **Do not place `<name>` in the middle of a string.** `"srv-<name>-prod"` would
  get a second pair of quotes. Build the string with the language instead:
  `strcat("srv-", <name>, "-prod")`.

A query without markers is fine: write the values directly in it when nobody
needs to change them.

### Describing the parameters

A table is optional. It is worth adding when a field needs a default, because an
empty `<range|raw>` produces `ago()`, which does not run.

```markdown
## Parameters

| Parameter | Meaning | Default | Choices | Notes |
|---|---|---|---|---|
| `range` | Time range | `24h` | `1h`, `24h`, `7d` | |
| `device` | Device name | | | Leave empty for all devices. |
| `include-private` | Include private addresses | off | on / off | |
```

- Only the `Parameter` column is needed, and it must be the first one. Leave out
  the columns and the rows you do not need.
- `Choices` creates a list, `on / off` a checkbox that inserts `true` or `false`.
- Under a `Parameters` heading the table applies to every query in that part of
  the document. Next to a single query it applies to that query only, so two
  queries can have different defaults for the same name.

## Sections and subsections

**Are they necessary? No.** A short file can have one heading for each query, or
none at all. Do not add levels only for SOCx.

**Are they possible? Yes**, and they help when a file has more than about ten
queries. SOCx uses the headings above a query as its group in the menu:

`````markdown
# Endpoint hunts                 ← title of the file, not a group

## Failed logons                 ← a query without a group

```kql
...
```

## Execution                     ← group

### Office starts a shell        ← a query in Execution

```kql
...
```

### Scripting                    ← subgroup

#### Encoded PowerShell          ← a query in Execution › Scripting

```kql
...
```
`````

- A heading with a query below it is a query. A heading that only contains other
  headings is a group.
- The menu has **two levels**. Deeper headings are fine for the reader, and their
  queries appear in the second level.
- `## Execution › Scripting` is a short way to write a group and its subgroup in
  one heading.
- The first-level heading (`#`) is the title of the file, never a group.

A long query can also be divided into parts. These subheadings belong to the
query above them:

`````markdown
### New services

#### Description

Services created on servers in the last day.

#### Query

```kql
...
```

#### Details

- Tags: service, persistence
`````

To give the same query in two languages, use the language as the subheading:
`#### KQL` and `#### Splunk`. Both versions take the name, the description and the
tags of the heading above them.

## A query body that can be read

- **One step per line**, with the filters in the order in which you would explain
  them. Compare:

  ```text
  SigninLogs|where TimeGenerated>ago(1d)|where ResultType!="0"|summarize c=count() by IPAddress|where c>20
  ```

  ```text
  SigninLogs
  | where TimeGenerated > ago(1d)
  | where ResultType != "0"
  | summarize Failures = count() by IPAddress
  | where Failures > 20
  ```

- **Name the calculated columns** after what they contain: `Failures`, not `c`.
- **Comment the reason, not the syntax.** Explain an exclusion or a threshold
  with a comment in the query language. The comment stays with the query when it
  is copied into the console.
- **Return the columns needed for triage** rather than all of them.

[AUTHORING](AUTHORING.md#writing-good-queries) has more advice on the content of
a hunt.

## A complete hunting query

The [example hunting document](https://github.com/AlessioMobilia/socx-query-packs/blob/main/docs/examples/hunting.md)
is a whole file to read or copy: three queries for two languages, with every
field in use. This is one query from it:

`````markdown
## Execution › Scripting
<!-- group: execution/scripting -->

### PowerShell started with an encoded command
<!-- id: powershell-encoded-command -->

Lists the PowerShell processes that received a Base64 command, with the process
that started them. Software deployment tools do this too: look first at unusual
parents, such as Office applications and browsers.

- ATT&CK: T1059.001, T1027.010
- Tags: powershell, base64, obfuscation, endpoint
- Reference: https://attack.mitre.org/techniques/T1027/010/

```kql
DeviceProcessEvents
| where Timestamp > ago(<range|raw>)
| where DeviceName startswith <device>
...
```
`````

The two comments are invisible on GitHub and optional in your own files. They
keep names stable: without an `id`, SOCx derives one from the heading, so a
renamed query counts as a new one and leaves the favourites.

The example starts with a front matter block between two `---` lines. In your own
file it is optional as well. SOCx reads `vendor`, `author`, `version`, `license`
and `hostnames`, the addresses of the console where the queries belong, and
ignores the other lines.

## Queries on a list of indicators

A query can also take the indicators selected in SOCx. Add a table that says
which field holds each type, and use `{{field}}`, `{{op}}` and `{{iocs}}`:

`````markdown
### Connections to the indicators

| Indicator | Field | Operator |
|---|---|---|
| IP | `RemoteIP` | `in~` |
| Domain, URL | `RemoteUrl` | `has_any` |

```kql
DeviceNetworkEvents
| where {{field}} {{op}} ({{iocs}})
```
`````

[TEMPLATE-SYNTAX](TEMPLATE-SYNTAX.md) lists the placeholders.

## Publishing in this catalogue

Your own files can be as simple as you like. A document in `queries/` has to be
complete, because `node scripts/build.mjs` turns it into the JSON packs that
every version of SOCx downloads. There, each query needs a group, an `id` and a
description, the front matter is mandatory, and every marker must be listed in
the `Parameters` table. [AUTHORING](AUTHORING.md) describes the full format.

## Bringing a file into SOCx

Open **Options → Query packs**, then either:

- choose **Import from file** to copy the queries into **My queries**; or
- paste the GitHub link of the file, or of a repository, under **Add query packs
  from a link**. The queries then follow the changes made to the file.

A repository link opens its README, and SOCx follows the relative links from
there. Link every query file from the README or it will not be found.

### Collecting files from several folders

A README with links is enough for most collections. An `index.json` is an
alternative that can also mix Markdown and JSON files. Write only the paths: each
file says what it contains.

```json
{
  "schema": "socx.packindex/v1",
  "name": "Our queries",
  "includes": [
    "hunting/windows/logon.md",
    "hunting/cloud/azure.md",
    "packs/defender.json",
    "red-team/index.json"
  ]
}
```

Paths start from the folder of the index and cannot contain `..`. `includes`
works from SOCx 1.8. From SOCx 1.9.1 the same paths can also be listed in
`packs`, next to the descriptions of the JSON packs.

Files added before SOCx 1.9 show their tags and defaults after a refresh of the
source. Import the file again for the queries copied to **My queries**.

## Check before sharing

- [ ] A colleague can say what the query finds from the heading and the first
      paragraph alone.
- [ ] SOCx imports the file without warnings, and the number of queries is right.
- [ ] The preview is correct with a realistic value in each field.
- [ ] The query ran in the console, or the text says that it was not tested.
- [ ] There are no customer names, internal hosts, tenant ids or keys. Use
      `example.com` and `203.0.113.0/24` in the examples.

If something is missing after the import:

| What you see | Cause |
|---|---|
| The query is not there | The code block has no language label, or one that is not in the list |
| It is called "Query at line 12" | There is no heading above the code block |
| Two queries have the same name | There are two code blocks under one heading |
| The description is missing or cut short | The text comes after the code block, or in a second paragraph |
| A field has no default | The name in the table differs from the marker, or the table belongs to another section |
| "unclosed query block" | The closing fence is missing |
| "add an Indicator table" | The query uses `{{iocs}}` or `{{field}}` without the table of indicators |
| "is not an ATT&CK technique" | The id is incomplete. The format is `T1059` or `T1059.001` |
| "is already used" | Two queries have the same `id` comment |
