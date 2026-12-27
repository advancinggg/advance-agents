---
name: agenda
description: Turn notes into to-dos and events by adding agenda fields to their frontmatter; read and write them with the runtime's `data` tool, never by rewriting files.
---

# Agenda

Manage to-dos (`status`) and events (`starts`) in Markdown frontmatter. Single-note to-do: `data__patch` a note or `data__create` with `path: "<folder>/<slug>.md"`, `record: {title, status: "todo", due, priority}`. Multiple to-dos in one note: call `data__create` with `parent: "<note>.md"`, `record: {title, status: "todo", due, priority}` per item (stored under `items:`; each item supports independent `due`, `priority`, `assignee`, `status` via `<note>.md#<id>`).

## Where a to-do goes

Folders, file names and titles are how the user sees the agenda organized, so place every
to-do with care. Never collect to-dos into one catch-all file such as `agenda.md`.

1. **It belongs to a note that exists** (a project, a meeting, a document): put the fields on
   that note.
   `data.patch {target: "Projects/Launch.md", ops: [{set: "status", value: "todo"}, {set: "due", value: "2026-12-22"}]}`
2. **Several small to-dos belong to one note** (the steps of a project): add each as an inline
   item of that note.
   `data.create {parent: "Projects/Launch.md", record: {title: "Book the venue", status: "todo"}}`
3. **Nothing related exists**: create a note named after the to-do in the folder whose meaning
   fits (look with `fs.list`). When no folder fits, create one with a clear name first
   (`fs.mkdir`), next to related folders.
   `data.create {path: "Home/Renew passport.md", record: {title: "Renew passport", status: "todo", due: "2027-01-10"}, body: "Notes…"}`

## Rules

- `status` (todo / doing / done / cancelled) makes a to-do. `due` and `priority` need a status:
  a write that sets them without one gets `status: todo`.
- `starts` (with `ends`, `all_day`, `repeat` as an RRULE, `exdates`, `tz`) makes an event; an
  event needs no status.
- **Time zones & relative dates**: resolve relative expressions ("today", "tomorrow", "next Monday", "3pm") in the active user timezone shown under `# Current Time` (falling back to `# Runtime State` `timezone`, or `data.describe`'s `now`). Use pure `YYYY-MM-DD` for date-only `due` deadlines or `all_day: true` events; for timed events, write RFC 3339 with the local UTC offset (e.g. `2026-12-28T15:00:00-08:00`) and set `tz` to the IANA zone (e.g. `America/Los_Angeles`, `Asia/Shanghai`) so repeating series stay pinned to local wall-clock time across daylight saving changes.
- Transitions: todo → doing / done / cancelled, doing → todo / done / cancelled,
  done → todo, cancelled → todo. `completed_at` is filled when status becomes done; never set it.
- A target is a workspace-relative path with its extension (`notes/plan.md`), or
  `path#e-…` for an inline item. `data.create` takes `parent` (an inline item) or `path`
  (a new note), never both.
- Every inline item under `items:` is a first-class agenda entity with the exact same fields
  and constraints as a standalone `.md` note (`status`, `due`, `priority`, `assignee`,
  `completed_at`, `starts`, `ends`, `repeat`, etc.). When a note holds status-bearing `items:`,
  its file-level `status` automatically rolls up from its items (`todo`, `doing`, `done`,
  `cancelled`) — update the individual inline items (`path.md#e-…`) rather than patching
  `status` on the parent note directly.
- Find to-dos with `data.query {query: "open"}`; also `overdue`, `upcoming` and `day`
  (`args: {day: "2026-12-22"}`). `data.describe` lists every field, query and operation.
- Repeating events: `data.apply {op: "detach_occurrence" | "shift_series", target, args}` when
  `data.describe` reports the operation available.
