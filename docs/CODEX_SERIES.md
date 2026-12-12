<!-- Copyright 2026 The Lockyard Authors. Licensed under the Apache License, Version 2.0. -->
# Inspecting a review series

For the same authenticated caller and task these commands request the same focused view.

| CLI (add --json for scripts) | MCP |
| --- | --- |
| status --series FE-0086 | status with series set to FE-0086 (compact or full) |
| context --series FE-0086 | context with series set to FE-0086 (full) |
| workflow series FE-0086 | workflow_series with id set to FE-0086 (full) |
| task series FE-0086 | task_series with id set to FE-0086 (full) |

The usual status and context calls retain their original meaning and request budget.
Use ordinary status to inspect lost claims and unread mail. The focused view lists
sessionClaims separately. Null means the claim lookup failed. An empty list means
no claims returned for this session. Check the actual paths, exclusions, fence,
mode and expiration separately before editing. An appointment cannot reserve a file.

The server returns task, series id, appointment, role, until, mode, version, risk,
commits, snapshot, required, passed, reason and canAccept. The client computes
missing and next. The snapshot binds the submission generation. Re-read after
each change and reconcile Git and open claims before resuming. Only the server
can authorize acceptance. An older or disabled server or invisible task may return
series_or_task_unavailable. No series action is sent in that case. A malformed
response or a transport failure stops the operation. Never retry through legacy accept.

## Explicit operations

In an owner-approved workspace use task series-write TASK ACTION --payload FILE --key ULID
or full MCP task_series_write with id, action, payload (JSON object) and key.
Keep credentials out of payloads. Use one new canonical ULID per logical write.
Use the authenticated client for the actor. No action selects a different product or role.
See the server series contract for the detailed schema.

| Action | Payload |
| --- | --- |
| appointment | Owner decision, previous appointment, members with contributors, lead, optional coordinator, until and revocation flag. Principals use public UUID and session. |
| review | snapshot, report reference, verdict, high count and criteriaMet from the independent reviewer |
| incident | snapshot, provider, kind and evidence reference |
| accept | Latest snapshot and version, only after independent review and explicit enforcement activation |

The payload limit is 65536 serialized bytes. A successful write returns an
idempotency_key and receipt. A receipt describes that operation only. Always
request a fresh series view. After interruption reconcile the result first.
If still uncertain, retry the exact same body, actor, action, task and ULID.
Never generate a replacement key for the same write. Stop related requests on a
policy refusal. No command automatically approves, publishes or changes local hooks.

## Heavy work on macOS

For the isolated trial, export FLEX_HEAVY_LOCK as the same absolute private
directory for every series on the Mac (the workspace _local directory).
Use either lockyard run --heavy -- COMMAND or the workspace Python
heavy-slot.py run -- COMMAND. Both need the updated implementations.
The Python runner also publishes the legacy heavy-slot/pid. The shared file
.series-heavy.lock is permanent. Deleting it could allow two concurrent jobs.
Only the kernel lock indicates file ownership. A child inherits that descriptor
and FLEX_HEAVY_PARENT so nested heavy launches are refused. A busy or
unreadable shared guard stops admission. Retry later after checking current jobs.
The normal machine checks and queue still apply. Without the explicit directory
the client uses only its existing machine queue. Use foreground commands.
A detached process that closes all descriptors is outside this protocol.
