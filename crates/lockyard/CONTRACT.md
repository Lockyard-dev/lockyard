<!-- Copyright 2026 The Lockyard Authors. Licensed under the Apache License, Version 2.0. -->

# Task search

```sh
lockyard task search "решение владельца" --status open --prefix FE- --limit 50 --json
```

The compact and full MCP surfaces accept the same search through `tasks`:

```json
{"action":"search","q":"решение владельца","status":"open","prefix":"FE-","limit":50}
```

Both return `{tasks, cursor}`. Each hit contains `id`, `status`, `priority`, `title` and a
plain-text snippet of about 200 characters. Results are ordered by `updated_at DESC, id DESC`.
Pass a non-null cursor back unchanged as MCP `cursor` or CLI `--cursor` with the same query
and filters. A cursor marks a position in update-time order. Concurrent edits can move a
hit across that position when the client refreshes its local copy.

Search defaults to non-final tasks and accepts `open`, `claimed`, `review`, `accepted` and
`cancelled`. The cloud also accepts the underlying registry stages. Add `prefix` to filter by
the beginning of the task ID, `area` for a workspace area, `priority` for `P0` through `P3`,
or `author` for an exact author identity or session. The default page size is 50 and the
maximum is 200. Search ignores case and treats Cyrillic `ё` and `е` alike. Searchable
fields include title, body, stage, acceptance and each individual evidence value. Empty
or whitespace-only `author` values omit that filter.

`registry_task_search_v1` lets a client without encryption configured or a local workspace
key use indexed PostgreSQL search. Before the client sends the phrase, a metadata-only
request must confirm that the workspace has neither required encryption nor encrypted task
fields. The server repeats that check when handling the phrase. If the policy changes
between those requests, the server returns the encryption flag and the first page can
retry locally. The phrase has already been transmitted in that case.

The client keeps the phrase local when encryption is configured, it holds a workspace
key, the metadata probe reports encryption, or the server lacks the search capability.
It pages through the authorized registry view, starting with at most 100 records per fetch. A
multi-record response above 10 MiB causes a retry with a smaller page at the same cursor.
The next fetch size uses the decoded wire size of the last successful page. A large
single-record response keeps the next fetch at one. A small response lets the fetch size
recover up to 100.
For a single record the decoder accepts up to 112 MiB on the wire to account for JSON
escaping of a 16 MiB import. It retains only the searchable fields and the metadata needed
for filtering and continuation, discarding fields such as `legacy_raw` during decoding.
The client uses its in-memory SQLite FTS5 copy for local search. FTS5
matches a literal tokenized phrase and preserves the original spelling and case
in the snippet. Both indices distinguish accented Latin letters from their unaccented
forms. PostgreSQL also finds indexable substrings inside words, for example
`шение влад` inside `решение владельца`. The local index matches whole tokens.
A selected record whose content fails decryption produces an error.
In required cloud mode this includes malformed envelopes that pass the server's shape
check, with key IDs up to 64 characters. Historical plaintext remains searchable. When
the client last saw encryption off and receives a short envelope-shaped string, it reads
the authenticated workspace policy after the registry response. A short literal marker
remains searchable as text in off mode and on older servers without the policy endpoint.

The local agent runs one search at a time and shares that operation among concurrent
callers with identical requests in the same authenticated session. A different request
while the search is running receives a busy error and can be retried. A search has a
35-second budget across protocol negotiation and registry reads. When the budget expires
or the last agent socket caller disconnects, the search stops waiting for protocol discovery
or an HTTP worker and sends no further requests. A blocking HTTP read already in progress
can take until its transport timeout to exit.

A running agent or a reused authenticated client can reuse the indexed copy for up to
60 seconds when the continuation, session and filters match. Before returning cached hits,
the client checks their current visibility and versions with the registry. Stale snapshots
are discarded, including after a failed check. A continuation with more than 16 hits or a
standalone process without a warm copy rebuilds from authorized registry pages using the
position in the cursor. A server cursor issued earlier requires a fresh search when the
client has switched to the local index.

`tasks(action=list)` lists ready tasks. Its `structuredContent` includes `tasks` and
`has_more`. The first text block retains the JSON task array and the second contains
`{"has_more":...}`. The limit defaults to 100 and may be lowered. The cloud ready route
has no continuation metadata, so a full page reports both `has_more: true` and
`has_more_is_estimate: true` in `structuredContent` and in the second text block. The
optional `has_more_is_estimate` field indicates possible further results. Narrow the
ready-task list by area or use `action=search` to page through phrase matches.

CLI `task search` without a phrase returns raw cloud registry records by metadata, including
the cursors used by `lockyard context`. Use `lockyard task search FE-0123 --metadata --json`
to send the registry's existing `q` filter for task IDs and links and receive the raw
`{items, cursor, ...}` response. Use that route's cursor for subsequent metadata pages.
