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

## Pair a direct chat before any writer claims work

An independent direct chat may read its public address in the selected workspace.

```sh
lockyard --agent "${CODEX_THREAD_ID:?}" --json task series-chat
```

The address contains the workspace UUID, the public registry credential UUID and
the exact thread UUID. It contains no credential material. It identifies a
candidate and proves neither owner intent nor the origin of a Desktop message.
The registry checks the authenticated caller. The owner independently checks
the thread and public identity against their own records before appointing it.

From a separate authenticated **owner** terminal in the same workspace, enter
the complete ordered list including reserve. The first item identifies the series.
Use the public address from the direct chat. The JSON result includes a fresh
requestKey ULID for one operation. Keep that value for retries of that operation.

```sh
lockyard --agent "${OWNER_SESSION:?}" --json task series-appoint-chat \
  --chat "${CHAT_ADDRESS:?}" --decision DEC-42 --until 2030-01-01T00:00:00Z \
  --member FE-0086:ordinary --member FE-0087:contract \
  --key "${APPOINTMENT_ULID:?}" --no-extra-writers
```

Use this shortcut only before starting a new series with no additional writers
outside registry history. For contributors, a coordinator, a transfer, a renewal
or a revocation, use the full owner appointment below. Keep the exact arguments.
On a lost reply read every member first. If the appointment matches the operation
key, verify the assignment from the direct chat. If all members remain unassigned,
retry only with identical arguments and key. Reconcile any other state with the
owner. No command here submits work or accepts a task. An appointment receipt
cannot replace a fresh lead check on every open member.

## Confirm the lead before delegating

Once the owner has appointed the lead, run this read from that chat for each
member of the series. The first argument identifies the task. The last argument
identifies the expected series by its first member.

```sh
lockyard --agent "${CODEX_THREAD_ID:?}" --json task series FE-0087 --require-lead FE-0086
```

All focused CLI and MCP reads compute `leadConfirmed` from the authenticated
response, current time and claim lookup. The flag also checks the expected
series and exits unsuccessfully on mismatch or missing confirmation. A session
name alone grants no permissions. The server checks the appointed identity.
Check the returned appointment against the owner's current appointment and
repeat the read after a transfer, interruption or renewal.

For work awaiting submission or correction, follow the confirmed response.
By default the lead delegates claiming, evidence and submission to an independent
executor. Only an enforced appointment with `leadConfirmed=true` and the server's
`leadMayContribute=true` returns `submit_or_delegate`. The appointed lead may
then write the change or delegate it. A series GET advertises `series_writer_hint_v1`
in `X-Lockyard-Capabilities` so clients with older strict schemas receive the original
response. An older server that omits the hint retains the default instructions.
The hint is never approval to accept the work.

With `await_reviews`, obtain the missing reports from independent reviewers.
In both cases the lead can be confirmed while `canAccept` remains false.
Only `ready` with `canAccept=true` permits the separate acceptance operation
after checking the current snapshot and version. A conflict on any open member
blocks an enforced appointment for the whole series. A disabled registry can
report `series_disabled`. An incompatible reply leaves the role unconfirmed.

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

## Required encryption

The five routes share the server's OpenAPI and content classification. The registry
needs the public coordination fields to evaluate the appointment, the review and
the current pair. Use public session identifiers and registry UUIDs. Supply only
short opaque references for report, evidence and decision. Send private prose
through existing encrypted content channels. Use UTC milliseconds with a trailing
Z for the outgoing appointment expiry. The node enforces its local encryption
requirement even if the legacy workspace setting is off.

After an amendment to a rejected submission, match rejectedSnapshot to the
last unsuccessful pair in the local log. A missing reference on a changed
snapshot requires manual reconciliation. A new submission resets this reference.
The four documented POST operations support durable receipts for the same call
and key. Unknown operations stay outside automatic recovery.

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
