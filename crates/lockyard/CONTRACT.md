<!-- Copyright 2026 The Lockyard Authors. Licensed under the Apache License, Version 2.0. -->

# Project mode and cloud keys

The project's `.lockyard/config.toml` selects the mode. Local mode is the default.
A cloud project declares a server URL and a workspace identifier. The workspace
identifier is the stable ID used by the server, not a display name. Trailing slashes
in a server URL are ignored. An inherited `LOCKYARD_TOKEN_FILE`, `LOCKYARD_URL` or
`LOCKYARD_WORKSPACE` cannot switch a local project to cloud or change its pair.
`LOCKYARD_URL` still grants explicit trust to a matching server URL. The private
`lockyard cloud trust` list also grants URL trust.

Before CLI, MCP, hooks or an agent use a selected bearer, the client checks that
the key belongs to the configured pair. A mismatched key fails before HTTP or
coordination requests to the agent. The daemon requires its server URL and workspace
on every working IPC request. Unscoped Ping remains available for diagnostics.
A local agent using an Agent key continues to serve processes running as the same
user without separate key confirmation, as decided by the owner, and every
working IPC request must include the server URL and workspace.
Older clients that omit the URL receive an upgrade error. Upgrade the client and
restart the agent together. URL trust and the required workspace encryption policy
still apply. On `drain_instance_mismatch`, ask the server operator to check the
original operation using its idempotency key. Archive it from the original project
and credentials if you decide to stop reconciliation.

`lockyard cloud login` stores a login for the workspace ID returned by the
server. A legacy login with that same ID and URL works without a migration
command. A global file or inline key with no binding requires a one-time command
from the original cloud project:

```sh
lockyard cloud bind-key --file "$LOCKYARD_TOKEN_FILE"
lockyard cloud bind-key --file ~/.config/lockyard/claude.token
lockyard cloud bind-key --environment
```

Use the command for the source you actually use. An existing default agent key
uses the same `--file` command. With XDG configuration use the corresponding
path under `XDG_CONFIG_HOME`. The command records the binding locally and
does not contact a server or print the key. After binding, an explicit file
retains precedence and Claude sessions still select their eligible Claude key.
Replacing a key file with a new key requires binding the new key.

Global Codex installation configures the command and arguments and removes
project-specific settings from that entry. For managed node jobs, the operator
binds repository bearers in the executor's private `cloud-credential-bindings.toml`.
Each job setup checks the current token file against that store before launch.
The relay credential remains separate. Doctor reports the sources of mode,
server, workspace and key selection without including the values, key paths or
fingerprints. The client-specific and smoke variants check these settings
locally. Ordinary doctor can probe a trusted server after validating the key
binding.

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
