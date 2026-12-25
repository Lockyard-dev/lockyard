// Copyright 2026 The Lockyard Authors. Licensed under the Apache License, Version 2.0.

use super::*;

fn ttl_minutes_range(name: &str) -> RangeInclusive<i64> {
    match name {
        "zone_queue" => QUEUE_TTL_MINUTES,
        "board_set" => BOARD_TTL_MINUTES,
        "msg_send" => NOTICE_TTL_MINUTES,
        _ => LEASE_TTL_MINUTES,
    }
}

pub(super) fn tool_def(
    name: &str,
    description: &str,
    mut properties: Value,
    required: &[&str],
) -> Value {
    let mut description = description.to_string();
    if let Some(ttl) = properties.get_mut("ttl") {
        let bounds = ttl_minutes_range(name);
        let (min, max) = (bounds.start(), bounds.end());
        ttl["minimum"] = json!(min);
        ttl["maximum"] = json!(max);
        if ttl.get("description").is_none() {
            ttl["description"] = json!(format!("Integer minutes ({min}-{max})."));
        }
    }
    if let Some(shared) = properties.get_mut("shared") {
        shared["description"] = json!(
            "Omit for the server default (soft_zones_v1: shared file/folder claims, exclusive hosts; older servers: exclusive). true allows overlapping shared claims; dirty files remain exclusive. false reserves paths exclusively for migrations, contracts or hosts. Use shared:false in MCP or --exclusive in CLI."
        );
    }
    if properties.get("paths").is_some() || properties.get("path").is_some() {
        let hint = "Paths are relative to the workspace root; absolute paths are accepted.";
        if compact_visibility(name).is_none() && name != "zone_check" {
            description.push(' ');
            description.push_str(hint);
        }
        for name in ["paths", "path"] {
            if let Some(schema) = properties.get_mut(name) {
                let previous = schema["description"].as_str().unwrap_or("");
                schema["description"] = json!(format!("{previous} {hint}").trim());
            }
        }
    }
    json!({
        "name": name,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": properties,
            "required": required,
            "additionalProperties": false
        }
    })
}

/// One definition supplies dispatch and the base schema for both surfaces.
#[derive(Clone)]
pub(super) enum ToolHandler {
    Primitive(String),
    Composite(String),
}

pub(super) struct ToolDefinition {
    wire: Value,
    handler: ToolHandler,
    compact: Option<usize>,
}

pub(super) struct ToolRegistry {
    definitions: Vec<ToolDefinition>,
}

impl ToolRegistry {
    fn build() -> Self {
        let mut definitions: Vec<_> = primitive_definitions()
            .into_iter()
            .map(|wire| {
                let name = wire["name"].as_str().unwrap().to_string();
                ToolDefinition {
                    compact: compact_visibility(&name),
                    handler: ToolHandler::Primitive(name),
                    wire,
                }
            })
            .collect();
        let int = json!({"type":"integer"});
        let text = json!({"type":"string"});
        let flag = json!({"type":"boolean"});
        let names = json!({"type":"array","items":{"type":"string"}});
        let task_identifier = canonical_task_schema();
        let ttl_minutes = json!({"type":"integer","description":"ttl is an integer number of minutes, from 1 through 240."});
        for wire in [
            tool_def(
                "start_work",
                "Claim workspace-root paths (absolute accepted); optional shared sets mode. ttl: integer minutes. Without hold_reason, idle file claims release after 20 minutes. Accept handover_id or a task.",
                json!({"paths": names, "note": text, "ttl": ttl_minutes, "shared": flag, "zones": names, "task": task_identifier, "handover_id": int, "meta": {"type":"object"},
                    "hold_reason": {"type":"string","description":"Why the claim must be held while idle; without hold_until, hold until the claim expires."},
                    "hold_until": {"type":"string","format":"date-time","description":"RFC 3339 hold deadline; requires hold_reason."}}),
                &[],
            ),
            tool_def(
                "update",
                "Read mail; text is body. to+body sends; reply_to+body replies; urgent wakes; handled closes.",
                json!({"to": {"type":"string","description":"Session, *, all, все, everyone, @claude/@cursor/@codex, @zone:key, or @path:path."}, "body": {"type":"string","description":"Message text; use body, not message."}, "urgent": flag, "reply_to": {"type":"integer","description":"Reply in this thread; exclusive with to. Server 579d557 does not persist the reply sender label."}, "handled": {"type":"array","items":{"type":"integer","minimum":1},"description":"Close messages for this reader; requires server capability mail_handled_v1, checked before sending; independent of read receipts"}, "peek": flag, "all": flag}),
                &[],
            ),
            tool_def(
                "handover",
                "Offer your claim to another agent and tell them why.",
                json!({"to": text, "id": int, "note": text, "paths":{"type":"array","items":{"type":"string"}}}),
                &["to"],
            ),
            tool_def(
                "finish_work",
                "Release your sole claim, id, or all:true (exclusive). Returns released_ids/already_gone/failed; continues after failures. Submit task with evidence.",
                json!({"task": task_identifier, "evidence": text, "id": text, "note": text, "all": flag}),
                &[],
            ),
            tool_def(
                "keepalive",
                "Presence + claim activity (holder_available); does not extend lease — use zone_renew.",
                json!({"id": int, "all": flag}),
                &[],
            ),
            tool_def(
                "tasks",
                "List ready tasks, search by phrase, show, claim, submit, accept, reject, block, unblock, or cancel.",
                json!({
                    "action": text, "id": task_identifier, "area": text, "prefix": text,
                    "evidence": text, "reason": text, "note": text, "status": text,
                    "priority": text, "author": text,
                    "q": {"type":"string","description":"Required phrase for search."},
                    "limit": {"type":"integer","minimum":1,"maximum":200,"description":"Search page size (default 50). List allows up to 100 and returns has_more. A full cloud list sets has_more_is_estimate to indicate possible continuation."},
                    "cursor": {"type":"string","description":"Next search page cursor from the previous response."},
                    "ttl": {"type":"integer","description":"Lease in integer minutes (1-240) for the claim action."}
                }),
                &["action"],
            ),
            tool_def(
                "task_bulk",
                "Close multiple registry tasks with the same owner decision; reports each result.",
                json!({"ids": {"type":"array","items":task_identifier}, "note": text, "evidence": text}),
                &["ids"],
            ),
        ] {
            let name = wire["name"].as_str().unwrap().to_string();
            let handler = if matches!(
                name.as_str(),
                "start_work" | "update" | "handover" | "finish_work" | "keepalive"
            ) {
                if name == "keepalive" {
                    ToolHandler::Primitive(name.clone())
                } else {
                    ToolHandler::Composite(name.clone())
                }
            } else {
                ToolHandler::Primitive(name.clone())
            };
            definitions.push(ToolDefinition {
                compact: compact_visibility(&name),
                handler,
                wire,
            });
        }
        let original = definitions
            .iter()
            .find(|definition| definition.wire["name"] == "zone_check")
            .unwrap();
        let mut alias = original.wire.clone();
        alias["name"] = json!("check");
        let handler = original.handler.clone();
        definitions.push(ToolDefinition {
            wire: alias,
            handler,
            compact: compact_visibility("check"),
        });
        Self { definitions }
    }

    pub(super) fn validate_fields(&self, name: &str, args: &Value) -> Result<()> {
        let Some(definition) = self.definitions.iter().find(|d| d.wire["name"] == name) else {
            return Ok(());
        };
        let properties = &definition.wire["inputSchema"]["properties"];
        let bounds = ttl_minutes_range(name);
        let (min, max) = (bounds.start(), bounds.end());
        if properties.get("ttl").is_some() {
            for alias in ["ttl_minutes", "ttl_seconds", "duration"] {
                if args.get(alias).is_some() {
                    return Err(Error::Invalid(format!(
                        "unknown field {alias}; use ttl, an integer number of minutes ({min}-{max})"
                    )));
                }
            }
            Args(args).optional_ttl(&bounds)?;
        }
        if !matches!(name, "update" | "start_work" | "zone_renew") {
            return Ok(());
        }
        if let Some(args) = args.as_object() {
            for key in args.keys() {
                if properties.get(key).is_none() {
                    let correct = if name == "update" {
                        "body for message text".into()
                    } else {
                        format!("ttl, an integer number of minutes ({min}-{max})")
                    };
                    return Err(Error::Invalid(format!(
                        "unknown field {key}; use {correct}; see the {name} input schema"
                    )));
                }
            }
        }
        Ok(())
    }

    pub(super) fn handler(&self, name: &str) -> Option<ToolHandler> {
        self.definitions
            .iter()
            .find(|definition| definition.wire["name"] == name)
            .map(|definition| definition.handler.clone())
    }

    fn project(&self, surface: Surface) -> Vec<Value> {
        let mut definitions: Vec<_> = self
            .definitions
            .iter()
            .filter(|definition| surface == Surface::Full || definition.compact.is_some())
            .collect();
        if surface == Surface::Compact {
            definitions.sort_by_key(|definition| definition.compact);
        }
        definitions
            .into_iter()
            .map(|definition| {
                let mut wire = definition.wire.clone();
                if surface == Surface::Compact && wire["name"].as_str().unwrap() == "zone_renew" {
                    wire["description"] = json!("Renew own claim; ttl: integer minutes (1-240, default 30); fence is filled from status.");
                    wire["inputSchema"]["properties"]["ttl"]["default"] = json!(DEFAULT_TTL_MINUTES);
                }
                wire
            })
            .collect()
    }
}

fn compact_visibility(name: &str) -> Option<usize> {
    Some(match name {
        "revoke_access" => 0,
        "start_work" => 1,
        "check" => 2,
        "update" => 3,
        "handover" => 4,
        "finish_work" => 5,
        "status" => 6,
        "tasks" => 7,
        "task_bulk" => 8,
        "registry_import" => 9,
        "area_list" => 10,
        "area_create" => 11,
        "area_update" => 12,
        "cloud_protocol" => 13,
        "task_add" => 14,
        "zone_renew" => 15,
        "keepalive" => 16,
        "zone_wait_free" => 17,
        _ => return None,
    })
}

pub(super) fn tool_registry() -> &'static ToolRegistry {
    static REGISTRY: std::sync::OnceLock<ToolRegistry> = std::sync::OnceLock::new();
    REGISTRY.get_or_init(ToolRegistry::build)
}

pub(super) fn tools(surface: Surface) -> Vec<Value> {
    tool_registry().project(surface)
}

fn canonical_task_schema() -> Value {
    json!({"type":"string","maxLength":32,"pattern":"^[A-Z][A-Z0-9]*(?:-[A-Z][A-Z0-9]*)*-[0-9]+$"})
}

fn primitive_definitions() -> Vec<Value> {
    let int = json!({"type": "integer"});
    let text = json!({"type": "string"});
    let flag = json!({"type": "boolean"});
    let object = json!({"type": "object"});
    let paths = json!({"type": "array", "items": {"type": "string"}, "minItems": 1});
    let names = json!({"type": "array", "items": {"type": "string"}});
    let id_only =
        |name: &str, description: &str| tool_def(name, description, json!({"id": int}), &["id"]);
    let task_identifier = canonical_task_schema();
    let bus_identifier = json!({"type":"string","maxLength":32,"pattern":"^BT-[0-9]+$"});
    let bus_id_only = |name: &str, description: &str| {
        tool_def(name, description, json!({"id":bus_identifier}), &["id"])
    };
    let task_id_only = |name: &str, description: &str| {
        tool_def(name, description, json!({"id": task_identifier}), &["id"])
    };
    let registry_key = canonical_task_schema();
    let step = || json!({"id": bus_identifier, "if_version": int, "reason": text});
    vec![
        revoke_tool(),
        tool_def(
            "cloud_protocol",
            "Read negotiated Cloud protocol and supported capabilities.",
            json!({}),
            &[],
        ),
        tool_def(
            "cloud_drain",
            "Drain a permitted scope on one instance with a stable idempotency key.",
            json!({"scope":{"enum":["workspace","instance"]},"instance_id":text,"timeout_seconds":{"type":"integer","minimum":1,"maximum":120},"idempotency_key":text}),
            &["scope", "instance_id", "idempotency_key"],
        ),
        tool_def(
            "cloud_drain_status",
            "Read the state of a permitted Cloud drain.",
            json!({"id":text}),
            &["id"],
        ),
        tool_def(
            "zone_catalog_put",
            "Encrypt and publish a typed zone catalog with a revision check.",
            json!({"catalog":object,"expected_revision":{"type":"integer","minimum":0},"idempotency_key":text}),
            &["catalog", "expected_revision", "idempotency_key"],
        ),
        tool_def(
            "node_status",
            "Inspect the local node service",
            json!({"config":text}),
            &[],
        ),
        tool_def(
            "node_list",
            "List the Cloud node directory when a relay is configured, otherwise configured peers",
            json!({"config":text}),
            &[],
        ),
        tool_def(
            "node_ping",
            "Ping a configured node",
            json!({"config":text,"target":text}),
            &["target"],
        ),
        tool_def(
            "node_describe",
            "Read encrypted node labels, configured resource budget, profiles and load",
            json!({"config":text,"target":text}),
            &["target"],
        ),
        tool_def(
            "workflow_inputs",
            "Read typed predecessor result references for this job; fetch patches explicitly",
            json!({}),
            &[],
        ),
        tool_def(
            "flow_submit",
            "Durably submit a distributed DAG with an explicit stable workflow ULID",
            json!({"config":text,"definition":object}),
            &["definition"],
        ),
        tool_def(
            "flow_status",
            "Inspect one distributed workflow without prompts or arguments",
            json!({"config":text,"id":text}),
            &["id"],
        ),
        tool_def(
            "flow_list",
            "List a bounded page of private local distributed workflow summaries",
            json!({"config":text,"offset":int,"limit":int}),
            &[],
        ),
        tool_def(
            "flow_cancel",
            "Request cancellation of one workflow; unknown execution requires reconciliation",
            json!({"config":text,"id":text}),
            &["id"],
        ),
        tool_def(
            "flow_approval_request",
            "Read an exact frozen external-action request after verified predecessor results",
            json!({"config":text,"id":text,"step":text}),
            &["id", "step"],
        ),
        tool_def(
            "flow_approval_attach",
            "Attach a separately signed owner approval to one frozen step before first dispatch",
            json!({"config":text,"id":text,"step":text,"definition_sha256":text,"approval":object}),
            &["id", "step", "definition_sha256", "approval"],
        ),
        tool_def(
            "job_receipts",
            "List private local submission receipts",
            json!({"config":text}),
            &[],
        ),
        tool_def(
            "job_receipt",
            "Inspect a private local submission receipt",
            json!({"config":text,"job_id":text}),
            &["job_id"],
        ),
        tool_def(
            "job_submit",
            "Submit using a stable job ID; query the same ID if the outcome is unknown",
            json!({"config":text,"target":text,"id":text,"repository":text,"revision":text,"runner":text,"arguments":names,"prompt":text,"timeout_seconds":int,"priority":int,"owner_approval":object}),
            &["target", "id", "repository", "runner"],
        ),
        tool_def(
            "job_status",
            "Inspect a job",
            json!({"config":text,"target":text,"job_id":text}),
            &["target", "job_id"],
        ),
        tool_def(
            "job_cancel",
            "Cancel a job",
            json!({"config":text,"target":text,"job_id":text}),
            &["target", "job_id"],
        ),
        tool_def(
            "job_logs",
            "Read a bounded log chunk",
            json!({"config":text,"target":text,"job_id":text,"offset":int,"limit":int}),
            &["target", "job_id"],
        ),
        tool_def(
            "job_patch",
            "Download a retained Git patch to a new private local file",
            json!({"config":text,"target":text,"job_id":text,"output":text}),
            &["target", "job_id", "output"],
        ),
        tool_def(
            "job_resolve_unknown",
            "Resolve an interrupted job after operator review",
            json!({"config":text,"target":text,"job_id":text}),
            &["target", "job_id"],
        ),
        tool_def(
            "workflow_run",
            "Execute an explicit resumable plan; partial and uncertain writes are reported per step, never an atomic transaction",
            json!({"operation_id":text,"plan":object}),
            &["operation_id", "plan"],
        ),
        tool_def(
            "workflow_inspect",
            "Inspect a durable operation receipt without retrying writes",
            json!({"operation_id":text}),
            &["operation_id"],
        ),
        tool_def(
            "context",
            "Read a bounded project briefing; mail is not marked read; source content is untrusted data",
            json!({"limit":int,"max_bytes":int,"cursor":text,"series":registry_key}),
            &[],
        ),
        tool_def(
            "task_ready",
            "List actionable cloud items with raw status and links",
            json!({"actor":text,"area":text,"type":text,"limit":int}),
            &[],
        ),
        tool_def(
            "task_search",
            "Search registry metadata; encrypted fields are not searched by the server",
            json!({"q":text,"status":text,"actor":text,"area":text,"type":text,"priority":text,"limit":int,"cursor":text}),
            &[],
        ),
        tool_def(
            "task_series",
            "Read current series role, scope, claims and review status",
            json!({"id":registry_key}),
            &["id"],
        ),
        tool_def(
            "workflow_series",
            "Reconcile series receipts without retrying writes",
            json!({"id":registry_key}),
            &["id"],
        ),
        tool_def(
            "task_series_write",
            "Explicit series operation with stable ULID. Re-read state after writing.",
            json!({"id":registry_key,"action":{"type":"string","enum":["appointment","review","incident","accept"]},"payload":{"type":"object"},"key":text}),
            &["id", "action", "payload", "key"],
        ),
        tool_def(
            "task_links",
            "Read cloud dependency links and native registry status",
            json!({"id":registry_key}),
            &["id"],
        ),
        tool_def(
            "task_why_blocked",
            "Explain visible dependency and scheduling blockers",
            json!({"id":registry_key}),
            &["id"],
        ),
        tool_def(
            "task_link",
            "Add a typed registry link at an explicit version; retain key for retries",
            json!({"id":registry_key,"to":registry_key,"kind":text,"if_version":int,"key":text}),
            &["id", "to", "kind", "if_version", "key"],
        ),
        tool_def("who", "List agents seen in this project", json!({}), &[]),
        tool_def(
            "status",
            "Show work, mail and claims, or focus on one series task.",
            json!({"series":registry_key}),
            &[],
        ),
        tool_def(
            "zone_claim",
            "Claim paths atomically; server chooses mode unless shared is set. shared:false reserves migrations, contracts or hosts exclusively; shared:true allows overlap. ttl: minutes.",
            json!({"paths": names, "note": text, "ttl": int, "lazy": flag, "shared": flag, "deploy": flag, "zones": names, "meta": object}),
            &[],
        ),
        tool_def(
            "zone_wait_free",
            "Wait for a free path; no claim. timeout: seconds, default 3600. SSE; old servers poll every 10s.",
            json!({"path":text,"timeout":{"type":"integer","minimum":0}}),
            &["path"],
        ),
        tool_def(
            "zone_wait",
            "Claim paths with server-selected mode unless shared is set. seconds: wait time (up to 120); ttl: lease minutes (1-240).",
            json!({"paths": names, "note": text, "ttl": int, "seconds": int, "shared": flag, "deploy": flag, "zones": names}),
            &[],
        ),
        tool_def(
            "zone_queue",
            "Join the long queue for paths, or list this agent's entries when no paths are given",
            json!({"paths": names, "note": text, "ttl": int, "shared": flag, "deploy": flag, "zones": names}),
            &[],
        ),
        id_only("zone_unwait", "Leave the queue"),
        tool_def(
            "zone_request",
            "Ask the holder of paths for them",
            json!({"paths": paths, "text": text, "urgent": flag, "need_by": text}),
            &["paths", "text"],
        ),
        tool_def(
            "zone_answer",
            "Answer a request",
            json!({"id": int, "reply": text, "eta": text}),
            &["id"],
        ),
        tool_def(
            "zone_handover",
            "Offer a claim to another agent",
            json!({"id": int, "to": text, "fence": int, "paths":paths}),
            &["id", "to"],
        ),
        id_only("zone_accept", "Accept a claim offered to this agent"),
        tool_def(
            "zone_narrow",
            "Shrink a claim to some of its paths",
            json!({"id": int, "paths": paths, "except":paths, "fence": int}),
            &["id"],
        ),
        tool_def(
            "zone_add_path",
            "Add one or more paths to a claim (workspace-root relative).",
            json!({"id": int, "path": text, "paths": names, "fence": int}),
            &["id"],
        ),
        tool_def(
            "zone_takeover",
            "Take over a claim whose holder is unavailable. force is only for lead/owner, or the claude key when the holder is dead; otherwise the server refuses.",
            json!({"id": int, "reason": text, "paths": paths, "force": flag}),
            &["id", "reason"],
        ),
        tool_def(
            "zone_dirty",
            "Report paths with uncommitted changes",
            json!({"paths": paths, "owner": text, "reason": text, "task": task_identifier}),
            &["paths"],
        ),
        tool_def(
            "zone_dirty_list",
            "List reported uncommitted paths",
            json!({"path": text}),
            &[],
        ),
        tool_def(
            "zone_dirty_disown",
            "Say these paths are not this agent's",
            json!({"paths": paths}),
            &["paths"],
        ),
        tool_def(
            "zone_dirty_adopt",
            "Take over paths with no live owner",
            json!({"paths": paths, "reason": text}),
            &["paths", "reason"],
        ),
        tool_def(
            "zone_activity",
            "Report activity on a claim",
            json!({"id": int, "write": flag, "paths": names, "fence": int}),
            &["id"],
        ),
        tool_def("zone_lost", "List claims this agent lost", json!({}), &[]),
        tool_def("zone_catalog", "Show the zone catalog", json!({}), &[]),
        tool_def(
            "zone_renew",
            "Renew own claims; ttl is an integer number of minutes (1-240, default 30); hold_reason without hold_until holds for 240 minutes from now; omitted fence is read from your current claims.",
            json!({"id": int, "ttl": {"type":"integer","description":"Integer minutes (1-240), default 30."}, "hold_reason": {"type":"string","description":"Idle hold reason; without hold_until, extend holding to 240 minutes from now."}, "hold_until": text, "fence": int}),
            &[],
        ),
        tool_def(
            "zone_release",
            "Release one claim of this agent. Without id, release the sole claim; with several, pass id or all: true",
            json!({"id": int, "note": text, "leave_dirty": flag, "fence": int, "all": flag, "path":text, "paths":paths}),
            &[],
        ),
        tool_def(
            "zone_list",
            "List active claims",
            json!({"session": text, "path": text}),
            &[],
        ),
        tool_def(
            "zone_check",
            "Check paths from the workspace root (absolute accepted); reports your or another agent's claim.",
            json!({"path": text}),
            &["path"],
        ),
        tool_def(
            "msg_send",
            "Send mail to a session, broadcast alias or @client/@zone:key/@path:path; urgent wakes.",
            json!({"to": text, "body": text, "urgent": flag, "kind": text, "needs": text, "zone": text, "re": text, "key": text, "ttl": int}),
            &["to", "body"],
        ),
        tool_def(
            "msg_reply",
            "Reply to a message",
            json!({"id": int, "body": text}),
            &["id", "body"],
        ),
        tool_def(
            "msg_inbox",
            "Read mail",
            json!({"all": flag, "peek": flag}),
            &[],
        ),
        tool_def("msg_unread", "Count unread mail", json!({}), &[]),
        id_only("msg_ack", "Confirm a message that needs an ack"),
        id_only("msg_thread", "Show a whole thread"),
        tool_def(
            "msg_overdue",
            "List sent messages still waiting for an ack",
            json!({}),
            &[],
        ),
        tool_def(
            "msg_undelivered",
            "List unseen mail across sessions",
            json!({"older_than": int}),
            &[],
        ),
        tool_def(
            "msg_sent",
            "Show your own messages and whether each was delivered, read or answered",
            json!({"limit": int}),
            &[],
        ),
        tool_def(
            "task_add",
            "Add task by workspace-root paths (absolute accepted); supporting servers derive area, otherwise use area. P0: player_money, security_breach, prod_outage, cert_slip.",
            json!({
                "title": text, "body": text, "acceptance": text, "priority": text,
                "p0_category": {"type":"string","enum":["player_money","security_breach","prod_outage","cert_slip"],
                    "description":"Required with priority P0: player_money, security_breach, prod_outage, or cert_slip."},
                "type": {"type":"string","enum":lockyard_core::tasks::REGISTRY_TASK_TYPES}, "target": text, "verification": text, "area": text, "prefix": text,
                "pad": int, "due": text, "evidence": text, "client_key": text,
                "paths": {"type":"array","items":{"type":"string"},"minItems":1,"maxItems":64,
                    "description":"Files or directories the task concerns, relative to the workspace root. Required with registry_auto_area_v1: the server determines the area from these paths. On other servers paths are not sent; supply area."}
            }),
            &["title"],
        ),
        tool_def(
            "task_plan",
            "Change the urgency of a task",
            json!({"id": task_identifier, "priority": text, "p0_category": text, "due": text}),
            &["id"],
        ),
        tool_def(
            "task_update",
            "Change the urgency of a task",
            json!({"id": task_identifier, "priority": text, "p0_category": text, "due": text}),
            &["id"],
        ),
        tool_def(
            "task_list",
            "List tasks. Use status ready and area or prefix to list ready registry work; without filters, list unfinished tasks",
            json!({"all": flag, "status": text, "area": text, "prefix": text}),
            &[],
        ),
        task_id_only("task_show", "Show a task and its history"),
        tool_def(
            "task_claim",
            "Claim a task",
            json!({"id": task_identifier, "ttl": int}),
            &["id"],
        ),
        tool_def(
            "task_renew",
            "Renew a task lease",
            json!({"id": task_identifier, "ttl": int}),
            &["id"],
        ),
        tool_def(
            "task_release",
            "Give a held task back",
            json!({"id": task_identifier, "note": text}),
            &["id"],
        ),
        tool_def(
            "task_submit",
            "Submit a task for review with evidence",
            json!({"id": task_identifier, "evidence": text}),
            &["id", "evidence"],
        ),
        tool_def(
            "task_review",
            "Record a Codex review. PASS stays in review. REJECT returns the task.",
            json!({"id": task_identifier, "decision": text, "reason": text}),
            &["id", "decision"],
        ),
        tool_def(
            "task_accept",
            "Accept a non-series submission under the registry's review policy. For a series, read status with the task ID and use the appointed lead's series acceptance flow.",
            json!({"id": task_identifier, "note": text}),
            &["id"],
        ),
        tool_def(
            "task_reject",
            "Return submitted work with a reason. Accepted work also needs evidence; it is appended.",
            json!({"id": task_identifier, "reason": text, "evidence": text}),
            &["id", "reason"],
        ),
        tool_def(
            "task_cancel",
            "Cancel a task you authored",
            json!({"id": task_identifier, "note": text}),
            &["id"],
        ),
        tool_def(
            "registry_import",
            "Import registry items with this session's configured cloud role.",
            json!({"dump": object}),
            &["dump"],
        ),
        tool_def("area_list", "List registry areas.", json!({}), &[]),
        tool_def(
            "area_create",
            "Create a registry area.",
            json!({"key": text, "name": text, "prefix": text, "pad": int}),
            &["key", "name", "prefix"],
        ),
        tool_def(
            "area_update",
            "Update a registry area.",
            json!({"key": text, "name": text, "prefix": text, "pad": int}),
            &["key"],
        ),
        tool_def(
            "board_set",
            "Set a board value (requires the lead or owner role in cloud mode)",
            json!({"key": text, "value": text, "zone": text, "ttl": int}),
            &["key", "value"],
        ),
        tool_def(
            "board_get",
            "Show a board value",
            json!({"key": text}),
            &["key"],
        ),
        tool_def(
            "board_remove",
            "Remove a board value (requires the lead or owner role in cloud mode)",
            json!({"key": text}),
            &["key"],
        ),
        tool_def(
            "board_list",
            "List board values",
            json!({"zone": text}),
            &[],
        ),
        tool_def(
            "work_offer",
            "Offer a work task to an agent, or to *",
            json!({"title": text, "to": text, "accept": text, "brief": text, "re": text, "zone": text}),
            &["title", "to", "accept"],
        ),
        tool_def("work_list", "List work tasks", json!({}), &[]),
        bus_id_only("work_show", "Show one work task"),
        tool_def(
            "work_claim",
            "Take an offered work task",
            json!({"id": bus_identifier, "if_version": int}),
            &["id"],
        ),
        tool_def(
            "work_beat",
            "Renew the lease on a held work task",
            json!({"id": bus_identifier, "if_version": int}),
            &["id"],
        ),
        tool_def(
            "work_done",
            "Send a held work task to review",
            json!({"id": bus_identifier, "if_version": int, "report": text, "commits": names}),
            &["id"],
        ),
        tool_def(
            "work_accept",
            "Accept reviewed work",
            json!({"id": bus_identifier, "if_version": int}),
            &["id"],
        ),
        tool_def(
            "work_reject",
            "Return reviewed work to its assignee",
            step(),
            &["id"],
        ),
        tool_def("work_fail", "Give up on a held work task", step(), &["id"]),
        tool_def(
            "work_cancel",
            "Cancel a work task that is not final",
            step(),
            &["id"],
        ),
        tool_def(
            "work_decline",
            "Refuse an offered work task",
            step(),
            &["id"],
        ),
        tool_def(
            "work_handoff",
            "Offer held work with context, checks, risks and next steps to another agent; zone handover remains separate",
            json!({"id": bus_identifier, "if_version": int, "to": text, "report": text, "commits": names}),
            &["id", "to"],
        ),
        tool_def(
            "work_take",
            "Take a work task handed to this agent",
            json!({"id": bus_identifier, "if_version": int}),
            &["id", "if_version"],
        ),
        tool_def(
            "events",
            "Read an event stream",
            json!({"after": int, "wait": int, "stream": text, "types": names}),
            &[],
        ),
        tool_def(
            "presence",
            "List sessions active lately",
            json!({"active_within": int}),
            &[],
        ),
        tool_def(
            "presence_beat",
            "Send one heartbeat",
            json!({"client": text, "role": text, "model": text, "cwd": text, "tool_running": flag, "state": text, "meta": object}),
            &[],
        ),
        tool_def("cloud_export", "Dump coordination state", json!({}), &[]),
        tool_def(
            "cloud_freeze",
            "Freeze or unfreeze coordination writes",
            json!({"on": flag, "reason": text}),
            &["on"],
        ),
    ]
}

/// Shared definition keeps the full and compact authorization surface identical.
fn revoke_tool() -> Value {
    let uuid = json!({"type":"string","pattern":"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"});
    let pin = json!({"type":"string","pattern":"^[0-9a-f]{64}$"});
    let target = json!({"oneOf":[
        {"type":"object","properties":{"kind":{"const":"token"},"token_id":uuid},"required":["kind","token_id"],"additionalProperties":false},
        {"type":"object","properties":{"kind":{"const":"sso_session"},"token_id":uuid},"required":["kind","token_id"],"additionalProperties":false},
        {"type":"object","properties":{"kind":{"const":"cert_pin"},"certificate_sha256":pin},"required":["kind","certificate_sha256"],"additionalProperties":false},
        {"type":"object","properties":{"kind":{"const":"machine"},"node_id":{"type":"string"},"credential_id":uuid,"certificate_sha256":pin},"required":["kind","node_id","credential_id","certificate_sha256"],"additionalProperties":false}
    ]});
    tool_def(
        "revoke_access",
        "Revoke Cloud and direct access; partial or unknown outcomes remain errors.",
        json!({"target":target,"node_config":{"type":"string"}}),
        &["target"],
    )
}
