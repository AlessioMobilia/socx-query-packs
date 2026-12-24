#!/usr/bin/env node
// Builds the JSON packs, the index and the README table from the Markdown
// sources in queries/. The Markdown is what people read and edit; the JSON is
// what the extension downloads. Format: docs/AUTHORING.md
//
//   node scripts/build.mjs           write the generated files
//   node scripts/build.mjs --check   fail when a generated file is out of date

import { existsSync, readFileSync, readdirSync, writeFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { fileURLToPath, pathToFileURL } from "node:url"

const root = join(dirname(fileURLToPath(import.meta.url)), "..")
const KINDS = { ioc: "ioc", hunting: "standard" }
const PACK_KEYS = [
  "id", "vendor", "author", "dialect", "version", "license", "verified",
  "hostnames", "path-hint", "console-note"
]

// ------------------------------------------------------------------ helpers

// Splits a table row on its unescaped pipes and drops code formatting.
const cells = (line) =>
  line
    .trim()
    .replace(/^\||\|$/g, "")
    .split(/(?<!\\)\|/)
    .map((cell) => cell.trim().replaceAll("\\|", "|").replace(/^`([^`]*)`$/, "$1"))

const commaList = (value) =>
  value.split(",").map((item) => item.trim().replace(/^`([^`]*)`$/, "$1")).filter(Boolean)

const compact = (value) =>
  Object.fromEntries(Object.entries(value).filter(([, item]) => item !== undefined))

const nonEmpty = (list) => (list.length > 0 ? list : undefined)

// <range|raw> is the readable form of {{var:range}}, and <device> the quoted
// one. SOCx 1.8 and later understands both, so a hunting document can also be
// imported as it is. Older releases do not know the "quote" filter and would
// refuse the whole pack, hence the explicit quotes.
const toTemplateSyntax = (body, variables) =>
  body.replace(/<([a-z][a-z0-9-]*)(\|raw)?>/g, (text, id, raw) => {
    if (raw) return `{{var:${id}}}`
    return variables.some((variable) => variable.id === id) ? `"{{var:${id}}}"` : text
  })

// ------------------------------------------------------------------- parser

const readFrontMatter = (lines, fail) => {
  if (lines[0] !== "---") fail(1, "the file must start with a front matter block")
  const end = lines.indexOf("---", 1)
  if (end < 0) fail(1, "the front matter block is not closed")
  const meta = {}
  for (let index = 1; index < end; index += 1) {
    const [, key, value] = /^([a-z-]+):\s*(.*)$/.exec(lines[index]) ?? []
    if (!PACK_KEYS.includes(key)) fail(index + 1, `unknown front matter line "${lines[index]}"`)
    meta[key] = value.trim()
  }
  return { meta, next: end + 1 }
}

const VARIABLE_COLUMNS = ["Parameter", "Meaning", "Default", "Choices", "Notes"]
const BINDING_COLUMNS = {
  Table: "table", Field: "field", Operator: "op", Suffix: "suffix", Note: "note"
}

const toVariable = (row) => {
  const checkbox = row.Choices === "on / off"
  const fallback = checkbox
    ? { on: "true", off: "false" }[row.Default]
    : row.Default || undefined
  return compact({
    id: row.Parameter,
    label: row.Meaning,
    type: checkbox ? "checkbox" : undefined,
    default: fallback,
    options: checkbox || !row.Choices ? undefined : commaList(row.Choices),
    description: row.Notes || undefined
  })
}

const toBinding = (row, line, fail) => {
  const binding = {}
  for (const [column, value] of Object.entries(row)) {
    if (column === "Indicator") continue
    const key = BINDING_COLUMNS[column]
    if (!key) fail(line, `unknown column "${column}" in the indicator table`)
    // A dash means "deliberately empty": the query is a free text search.
    if (value === "—") binding[key] = ""
    else if (value) binding[key] = value
  }
  return binding
}

export const parseDocument = (text, { file, kind }) => {
  const fail = (line, message) => {
    throw new Error(`${file}:${line}: ${message}`)
  }
  const lines = text.replace(/\r\n/g, "\n").split("\n")
  const { meta, next } = readFrontMatter(lines, fail)

  let name = ""
  let packDescription
  const variables = []
  const groups = []
  const templates = []
  let section = "intro"
  let groupLabel = ""
  let groupPath
  let query
  let paragraph = []

  const flushParagraph = () => {
    if (paragraph.length === 0) return
    const prose = paragraph.join(" ")
    paragraph = []
    if (query) {
      if (query.description) fail(query.line, `query "${query.name}" has more than one paragraph`)
      query.description = prose
    } else if (section === "intro" && name && !packDescription) packDescription = prose
  }

  const finishQuery = () => {
    if (!query) return
    if (!query.id) fail(query.line, `query "${query.name}" has no <!-- id: … --> line`)
    if (!query.body) fail(query.line, `query "${query.name}" has no code block`)
    if (!query.description) fail(query.line, `query "${query.name}" has no description`)
    if ((kind === "ioc") !== Boolean(query.byType)) {
      fail(query.line, kind === "ioc"
        ? `query "${query.name}" has no indicator table`
        : `hunting query "${query.name}" must not have an indicator table`)
    }
    templates.push(compact({
      id: query.id,
      name: query.name,
      group: groupPath,
      dialect: query.dialect === meta.dialect ? undefined : query.dialect,
      description: query.description,
      tags: query.tags,
      mitre: query.mitre,
      reference: query.reference,
      requiresIocs: kind === "ioc" ? undefined : false,
      byType: query.byType,
      excludePrivate: query.excludePrivate,
      maxItems: query.maxItems,
      open: query.open,
      body: query.body
    }))
    query = undefined
  }

  const addGroup = (path, line) => {
    const [parentId, childId, extra] = path.split("/")
    const [label, childLabel] = groupLabel.split(" › ")
    if (extra !== undefined || Boolean(childId) !== Boolean(childLabel)) {
      fail(line, `group path "${path}" does not match the heading "${groupLabel}"`)
    }
    let parent = groups.find((group) => group.id === parentId)
    if (!parent) {
      parent = { id: parentId, label, order: (groups.length + 1) * 10 }
      groups.push(parent)
    }
    if (parent.label !== label) fail(line, `group "${parentId}" already has the label "${parent.label}"`)
    if (childId) (parent.children ??= []).push({ id: childId, label: childLabel })
    groupPath = path
  }

  const readTable = (start) => {
    const header = cells(lines[start])
    const rows = []
    let index = start + 2
    for (; lines[index]?.startsWith("|"); index += 1) {
      const values = cells(lines[index])
      if (values.length !== header.length) {
        fail(index + 1, `expected ${header.length} cells, found ${values.length}`)
      }
      rows.push({
        line: index + 1,
        row: Object.fromEntries(header.map((column, position) => [column, values[position]]))
      })
    }
    return { header, rows, next: index }
  }

  const readDetail = (line, number) => {
    const [, key, value] = /^- ([^:]+): (.+)$/.exec(line) ?? []
    if (key === "ATT&CK") {
      query.mitre = commaList(value)
      const wrong = query.mitre.find((id) => !/^T\d{4}(\.\d{3})?$/.test(id))
      if (wrong) fail(number, `"${wrong}" is not an ATT&CK technique id`)
    }
    else if (key === "Tags") query.tags = nonEmpty(commaList(value))
    else if (key === "Reference") query.reference = value.replace(/^<|>$/g, "")
    else if (key === "Private addresses" && value === "ignored") query.excludePrivate = true
    else if (key === "Indicators per query") query.maxItems = Number(value)
    else if (key === "Open in console") query.open = value.replace(/^`|`$/g, "")
    else fail(number, `unknown detail "${line}"`)
  }

  for (let index = next; index < lines.length; index += 1) {
    const line = lines[index]
    const number = index + 1

    const fence = /^```(\S+)$/.exec(line)
    if (fence) {
      flushParagraph()
      const end = lines.indexOf("```", index + 1)
      if (end < 0) fail(number, "the code block is not closed")
      if (!query) fail(number, "a code block must belong to a ### query")
      if (query.body) fail(number, `query "${query.name}" has more than one code block`)
      query.dialect = fence[1]
      query.body = toTemplateSyntax(lines.slice(index + 1, end).join("\n"), variables)
      index = end
      continue
    }

    const heading = /^(#{1,3}) (.+)$/.exec(line)
    if (heading) {
      flushParagraph()
      finishQuery()
      const [, level, title] = heading
      if (level === "#") name = title
      else if (level === "##") {
        section = title === "Parameters" ? "parameters" : "group"
        groupLabel = title
        groupPath = undefined
      } else {
        if (section !== "group" || !groupPath) {
          fail(number, `query "${title}" is outside a group with a <!-- group: … --> line`)
        }
        query = { name: title, line: number }
      }
      continue
    }

    const comment = /^<!-- (id|group): (\S+) -->$/.exec(line)
    if (comment) {
      if (comment[1] === "id" && query) query.id = comment[2]
      else if (comment[1] === "group" && section === "group" && !query) addGroup(comment[2], number)
      else fail(number, `misplaced comment "${line}"`)
      continue
    }

    if (line.startsWith("|")) {
      flushParagraph()
      const table = readTable(index)
      if (query) {
        query.byType = {}
        for (const { row, line: rowLine } of table.rows) {
          for (const type of commaList(row.Indicator ?? "")) {
            query.byType[type] = toBinding(row, rowLine, fail)
          }
        }
      } else if (section === "parameters") {
        for (const column of table.header) {
          if (!VARIABLE_COLUMNS.includes(column)) fail(number, `unknown column "${column}"`)
        }
        variables.push(...table.rows.map(({ row }) => toVariable(row)))
      }
      index = table.next - 1
      continue
    }

    if (line.startsWith("- ") && query) {
      flushParagraph()
      readDetail(line, number)
      continue
    }

    if (line.trim() === "") flushParagraph()
    else paragraph.push(line.trim())
  }
  flushParagraph()
  finishQuery()
  if (!name || templates.length === 0) fail(1, "a pack needs a title and at least one query")

  const match = compact({
    hostnames: meta.hostnames ? commaList(meta.hostnames) : undefined,
    pathHint: meta["path-hint"],
    note: meta["console-note"]
  })
  return compact({
    schema: "socx.querypack/v1",
    id: meta.id,
    kind,
    name,
    description: packDescription,
    vendor: meta.vendor,
    author: meta.author,
    dialect: meta.dialect,
    version: meta.version,
    license: meta.license,
    verified: meta.verified === "false" ? false : undefined,
    match: Object.keys(match).length > 0 ? match : undefined,
    variables,
    groups,
    templates
  })
}

// ------------------------------------------------------------------- output

// Not published: it is parsed so that the example cannot fall behind the format.
const EXAMPLE = "docs/examples/hunting.md"

const REPOSITORY = "https://github.com/AlessioMobilia/socx-query-packs/blob/main"

// Relative links are followed when somebody imports the README as a collection,
// so only the hunting documents get one. Indicator queries need the JSON packs.
const catalogueTable = (packs) => {
  const vendors = new Map()
  for (const { pack, source } of packs) {
    const label = pack.name.replace(/ — .*$/, "")
    const row = vendors.get(label) ?? {}
    row[pack.kind] = { count: pack.templates.length, source, verified: pack.verified !== false }
    vendors.set(label, row)
  }
  const cell = (entry, base) =>
    entry ? `[${entry.count} queries](${base}${entry.source})${entry.verified ? "" : " ⚠️"}` : "—"
  return [
    "| Platform | Hunting queries | Indicator queries |",
    "|---|---|---|",
    ...[...vendors].map(([label, row]) =>
      `| ${label} | ${cell(row.standard, "")} | ${cell(row.ioc, `${REPOSITORY}/`)} |`)
  ].join("\n")
}

// The index says "multiple" when half of the queries or more override the pack language.
const indexDialect = (pack) => {
  const overrides = pack.templates.filter((template) => template.dialect).length
  return overrides >= pack.templates.length / 2 ? "multiple" : pack.dialect
}

const readText = (path) => readFileSync(join(root, path), "utf8").replace(/\r\n/g, "\n")

const generate = () => {
  parseDocument(readText(EXAMPLE), { file: EXAMPLE, kind: "standard" })
  const files = new Map()
  const packs = []
  for (const [folder, kind] of Object.entries(KINDS)) {
    for (const entry of readdirSync(join(root, "queries", folder)).sort()) {
      if (!entry.endsWith(".md")) continue
      const source = `queries/${folder}/${entry}`
      const pack = parseDocument(readText(source), { file: source, kind })
      const path = `packs/${kind}/${entry.replace(/\.md$/, ".json")}`
      packs.push({ pack, path, source })
      files.set(path, `${JSON.stringify(pack, null, 2)}\n`)
    }
  }

  const index = JSON.parse(readText("index.json"))
  index.version = packs.map(({ pack }) => pack.version).sort().at(-1)
  index.packs = packs.map(({ pack, path }) => ({
    id: pack.id,
    kind: pack.kind,
    name: pack.name,
    dialect: indexDialect(pack),
    path,
    templates: pack.templates.length,
    verified: pack.verified !== false
  }))
  files.set("index.json", `${JSON.stringify(index, null, 2)}\n`)

  const readme = readText("README.md")
  const markers = /(<!-- catalogue:start -->\n)[\s\S]*?(\n<!-- catalogue:end -->)/
  if (!markers.test(readme)) throw new Error("README.md: catalogue markers not found")
  files.set("README.md", readme.replace(markers, (_, start, end) => start + catalogueTable(packs) + end))
  return files
}

const main = () => {
  const check = process.argv.includes("--check")
  const files = generate()
  const stale = [...files].filter(([path, text]) =>
    !existsSync(join(root, path)) || readText(path) !== text)
  if (check) {
    for (const [path] of stale) console.error(`out of date  ${path}`)
    if (stale.length > 0) {
      console.error("\nRun: node scripts/build.mjs")
      process.exit(1)
    }
    console.log(`OK — ${files.size} generated files are up to date.`)
    return
  }
  for (const [path, text] of stale) writeFileSync(join(root, path), text)
  console.log(`${stale.length} file(s) updated, ${files.size - stale.length} unchanged.`)
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  try {
    main()
  } catch (error) {
    console.error(`error  ${error.message}`)
    process.exit(1)
  }
}
