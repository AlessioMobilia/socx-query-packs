# Writing queries that people and SOCx can both read

One Markdown file is enough. A colleague reads it on GitHub like any other page,
and SOCx turns every query in it into a form with a name, a description and
parameters. This guide applies to your own collections and to this catalogue.

## A complete example

`````markdown
# Sign-in investigation

Queries for reviewing one account in Microsoft Sentinel.

## Recent sign-ins of an account

Lists the sign-ins of one account, newest first, including the failed ones. Set
range to a KQL timespan such as 24h or 7d. Expect several countries for users
behind a VPN.

```kql
SigninLogs
| where TimeGenerated > ago(<range|raw>)
| where UserPrincipalName =~ <account>
// Service sign-ins from the backup connector run every few minutes.
| where AppDisplayName != "Backup connector"
| project TimeGenerated, UserPrincipalName, IPAddress, Location, AppDisplayName, ResultType
| order by TimeGenerated desc
```
`````

With `24h` and `alice@example.com` in the two fields, SOCx writes
`ago(24h)` and `=~ "alice@example.com"`.

## The four parts of a query

| Part | For the reader | For SOCx |
|---|---|---|
| Heading | Says which question the query answers | The name in the palette and in **My queries** |
| First paragraph | Says what it returns, what to fill in and which noise to expect | The description, shown in the preview and searchable |
| Code block with a language | Highlights the syntax | The label selects the quoting and escaping rules |
| `<parameters>` | Show what has to be changed before running | Become fields to fill in |

Keep them in that order, with one code block under each heading. Everything else
on the page, such as lists, tables, links and further paragraphs, is for the
reader: SOCx does not show it.

### Heading

Name the question, not the table: "Recent sign-ins of an account" rather than
"SigninLogs query 2".

### Description

Put everything the analyst must know in the **first** paragraph: SOCx reads only
that one. Two or three sentences are enough. If a parameter needs a particular
format, say so here with an example.

### Language

Label the block with a dialect id: `kql`, `spl`, `esql`, `xql`, `logscale` and
the others listed in [DIALECTS](DIALECTS.md#shipped-dialects). Use `es-kql` for
Kibana; `kql` is the Microsoft language. A block with a label SOCx does not know,
such as `bash`, is left on the page and not imported. This is useful for sample
output and commands.

## Parameters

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
- **The same name is the same field** wherever it appears in the file, for
  queries in the same language.
- **Keep a space or a symbol before the marker.** In `a<limit>b` it is read as a
  comparison and stays as it is.
- **Do not place `<name>` in the middle of a string.** `"srv-<name>-prod"` would
  get a second pair of quotes. Compare the whole value, or build the string with
  the language: `strcat("srv-", <name>, "-prod")`.

Write a fixed value directly in the query when nobody needs to change it. Two or
three parameters are easier to use than ten.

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

## Your own file or this catalogue

The page looks the same, but the two routes do not carry the same information.

| | Your own Markdown, imported by SOCx | A document in `queries/` |
|---|---|---|
| Needed for each query | A labelled code block; heading and description recommended | Heading, `id` comment, description, code block |
| Extra lines | None | Front matter, and a `group` comment for each section |
| Table of parameters | Stays on the page: fields start empty, without choices | Sets the labels, defaults and choices |
| ATT&CK, tags, reference | Stay on the page | Become part of the query |
| Queries on a list of indicators | Skipped with a warning | Supported in `queries/ioc/` |
| After an edit | Refresh the source, or import the file again | Run `node scripts/build.mjs` |

Two consequences for your own files:

- a `<range|raw>` left empty produces `ago()`, which does not run. Give the usual
  value in the description, or write it directly in the query;
- SOCx identifies a query by its heading. Renaming the heading makes it a new
  query, so choose the name before you share the file.

In this catalogue, every parameter must also be listed in the `Parameters` table;
otherwise the marker stays in the query as plain text.
[AUTHORING](AUTHORING.md) describes the full format.

## Bringing a file into SOCx

These steps need SOCx 1.8 or later. Open **Options → Query packs**, then either:

- choose **Import from file** to copy the queries into **My queries**; or
- paste the GitHub link of the file, or of a repository, under **Add query packs
  from a link**. The queries then follow the changes made to the file.

A repository link opens its README, and SOCx follows the relative links from
there. Link every query file from the README or it will not be found.

## Check before sharing

- [ ] A colleague can say what the query finds from the heading and the first
      paragraph alone.
- [ ] SOCx imports the file without warnings, and the number of queries is right.
- [ ] Every parameter appears as a field, and the preview is correct with a
      realistic value in each one.
- [ ] The query ran in the console, or the text says that it was not tested.
- [ ] There are no customer names, internal hosts, tenant ids or keys. Use
      `example.com` and `203.0.113.0/24` in the examples.

If something is missing after the import:

| What you see | Cause |
|---|---|
| The query is not there | The code block has no language label, or one that is not in the list |
| It is called "Query at line 12" | There is no heading above the code block |
| Two queries have the same name | There are two code blocks under one heading |
| The description is empty or cut short | The text comes after the code block, or in a second paragraph |
| "unclosed query block" | The closing fence is missing |
| "indicator queries need a JSON query pack" | The query uses `{{iocs}}` or `{{field}}` |
