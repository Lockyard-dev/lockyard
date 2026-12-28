// Copyright 2026 The Lockyard Authors. Licensed under the Apache License, Version 2.0.

//! Lossless registry operations shared by CLI and MCP. Server DTOs are returned unchanged.
use crate::backend::{query as query_string, task_from, task_status};
use crate::{Call, Cancellation, ClientError, CloudBackend, Transport, encode};
use lockyard_core::task_id::TaskId;
use lockyard_core::task_search::{TaskSearch, TaskSearchHit, TaskSearchIndex, TaskSearchPage};
use lockyard_core::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::io::{self, BufReader, Read};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

const TEXT_SEARCH: &str = "/api/v1/registry/items/search";
pub(crate) const TASK_SEARCH_CAPABILITY: &str = "registry_task_search_v1";
const ITEMS: &str = "/api/v1/registry/items";
const LOCAL_CURSOR: &str = "cloud-task-search-v1:";
const FETCH_LIMIT: u64 = 100;
const BATCH_WIRE_LIMIT: u64 = 10 * 1024 * 1024;
const PAGE_WIRE_BYTES: &str = "_lockyard_task_search_wire_bytes";
const MAX_CACHED_RECHECKS: usize = 16;
const SNAPSHOT_TTL: Duration = Duration::from_secs(60);
const SEARCH_TIMEOUT: Duration = Duration::from_secs(35);
pub(crate) const PAGE_TOO_LARGE: &str = "registry_page_too_large";

/// A single continuation snapshot, owned by one authenticated client and retained only in memory.
#[derive(Default)]
pub struct TaskSearchCache(Mutex<Option<TaskSearchSnapshot>>);

struct TaskSearchSnapshot {
    id: String,
    session: String,
    scope: TaskSearch,
    opened: Instant,
    index: TaskSearchIndex,
    versions: HashMap<TaskId, (Option<i64>, i64)>,
}

fn checked_string_id(id: &str) -> Result<String> {
    lockyard_compat::LegacyCompatibilityV1::task_id(
        &json!(id),
        lockyard_compat::TaskDomain::Registry,
        lockyard_compat::Source::Sdk,
        2,
    )
    .map_err(|code| Error::Cloud {
        code: code.clone(),
        status: None,
        details: Value::Null,
        message: code,
    })
}

pub(crate) fn search<T: Transport>(
    backend: &CloudBackend<T>,
    query: &Value,
    ready: bool,
) -> Result<Value> {
    Ok(backend.call_cloud(&registry_call(&backend.session, query, ready)?)?)
}

fn registry_call(session: &str, query: &Value, ready: bool) -> Result<Call> {
    let allowed: &[&str] = if ready {
        &["actor", "area", "type", "limit"]
    } else {
        &[
            "status", "type", "area", "priority", "actor", "q", "limit", "cursor",
        ]
    };
    let object = query
        .as_object()
        .ok_or_else(|| Error::Invalid("registry query must be an object".into()))?;
    let mut pairs = Vec::new();
    for (name, value) in object {
        if !allowed.contains(&name.as_str()) {
            return Err(Error::Invalid(format!(
                "unsupported registry query field {name:?}"
            )));
        }
        if value.is_null() {
            continue;
        }
        let value = if name == "limit" {
            let limit = value
                .as_u64()
                .filter(|limit| (1..=200).contains(limit))
                .ok_or_else(|| Error::Invalid("registry limit must be between 1 and 200".into()))?;
            limit.to_string()
        } else {
            value
                .as_str()
                .ok_or_else(|| Error::Invalid(format!("{name} must be text")))?
                .to_string()
        };
        pairs.push(format!("{name}={}", encode(&value)));
    }
    let route = if ready { "ready" } else { "items" };
    let tail = if pairs.is_empty() {
        String::new()
    } else {
        format!("?{}", pairs.join("&"))
    };
    Ok(Call::get(
        session,
        format!("/api/v1/registry/{route}{tail}"),
    ))
}

#[derive(Deserialize, Serialize)]
struct RegistryPage<T> {
    items: Vec<T>,
    cursor: Option<String>,
}

// Deserialize only fields used by the index and its authorization/version checks.
// In particular, an imported legacy_raw value can be larger than the normal HTTP
// JSON limit and must never be materialized to search or reauthorize a task.
#[derive(Deserialize, Serialize)]
struct SearchItem {
    id: String,
    status: String,
    stage: Option<String>,
    priority: Option<String>,
    title: Option<String>,
    body: Option<String>,
    acceptance: Option<String>,
    evidence: Option<Vec<SearchEvidence>>,
    created_by: Option<String>,
    updated_at: Option<String>,
    version: Option<i64>,
}

#[derive(Deserialize, Serialize)]
struct SearchEvidence {
    kind: Option<String>,
    source: Option<String>,
    value: Option<String>,
}

pub(crate) fn decode_task_search_read(
    response: ureq::Response,
    call: &Call,
) -> std::result::Result<Value, ClientError> {
    const MIB: u64 = 1024 * 1024;
    let (path, query) = call.path.split_once('?').unwrap_or((&call.path, ""));
    let list = path == ITEMS;
    // Only an individual DTO gets the expanded wire budget. An import accepts
    // 16 MiB of legacy_raw, with JSON escaping costing up to six bytes per byte.
    let limit = if !list || query.split('&').any(|pair| pair == "limit=1") {
        112 * MIB
    } else {
        BATCH_WIRE_LIMIT
    };
    let too_large = || {
        crate::protocol::local(
            PAGE_TOO_LARGE,
            &format!("registry response exceeds {} MiB", limit / MIB),
        )
    };
    if response.header("Content-Encoding").is_none()
        && response
            .header("Content-Length")
            .and_then(|length| length.parse::<u64>().ok())
            .is_some_and(|length| length > limit)
    {
        return Err(too_large());
    }
    struct CancelledRead<'a, R>(R, &'a Call);
    impl<R: Read> Read for CancelledRead<'_, R> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.1.check_cancelled().map_err(io::Error::other)?;
            self.0.read(buf)
        }
    }
    let mut reader = CancelledRead(response.into_reader(), call).take(limit + 1);
    let input = BufReader::new(&mut reader);
    let result = if list {
        serde_json::from_reader::<_, RegistryPage<SearchItem>>(input).and_then(serde_json::to_value)
    } else {
        serde_json::from_reader::<_, SearchItem>(input).and_then(serde_json::to_value)
    };
    call.check_cancelled()?;
    if reader.limit() == 0 {
        return Err(too_large());
    }
    let mut value = result.map_err(|error| {
        if error.is_io() {
            ClientError::Transport(error.to_string())
        } else {
            ClientError::Decode(error.to_string())
        }
    })?;
    if list {
        value[PAGE_WIRE_BYTES] = (limit + 1 - reader.limit()).into();
    }
    Ok(value)
}

#[derive(Deserialize)]
struct RegistrySearchHit {
    id: TaskId,
    status: String,
    priority: Option<String>,
    title: String,
    snippet: Option<String>,
}

pub(crate) fn task_text_search<T: Transport>(
    backend: &CloudBackend<T>,
    query: &TaskSearch,
) -> Result<TaskSearchPage> {
    query.validate()?;
    if let Some(result) = backend
        .transport
        .delegated_task_search(&backend.session, query)
    {
        return result;
    }
    task_text_search_with_budget(
        backend,
        query,
        Instant::now() + SEARCH_TIMEOUT,
        Cancellation::new(),
    )
}

pub(crate) fn task_text_search_with_budget<T: Transport>(
    backend: &CloudBackend<T>,
    query: &TaskSearch,
    deadline: Instant,
    cancellation: Cancellation,
) -> Result<TaskSearchPage> {
    query.validate()?;
    let budget = SearchBudget {
        deadline,
        cancellation,
    };
    budget.remaining()?;
    let local_cursor = decode_local_cursor(query.cursor.as_deref())?;
    if local_cursor.is_none()
        && !query.uses_local_cursor()
        && query.actor.is_none()
        && query.kind.is_none()
        && backend.transport.registry_task_search(
            &backend.session,
            budget.deadline,
            &budget.cancellation,
        )?
        && let Some(page) = indexed_task_search(backend, query, &budget)?
    {
        return Ok(page);
    }
    if local_cursor.is_none() && query.cursor.is_some() && !query.uses_local_cursor() {
        return Err(Error::Invalid(
            "server task search is unavailable for this cursor; repeat the search from the first page".into(),
        ));
    }
    local_task_search(backend, query, local_cursor, &budget)
}

struct SearchBudget {
    deadline: Instant,
    cancellation: Cancellation,
}

impl SearchBudget {
    fn remaining(&self) -> std::result::Result<Duration, ClientError> {
        self.cancellation.check()?;
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(ClientError::Transport(
                "task search deadline exceeded".into(),
            ));
        }
        Ok(remaining)
    }

    fn call<T: Transport>(
        &self,
        backend: &CloudBackend<T>,
        mut call: Call,
    ) -> std::result::Result<Value, ClientError> {
        call.deadline_ms = Some(self.remaining()?.as_millis().max(1) as u64);
        call.cancellation = Some(self.cancellation.clone());
        backend.call_cloud(&call)
    }
}

fn decode_local_cursor(cursor: Option<&str>) -> Result<Option<(&str, &str)>> {
    let Some(tail) = cursor.and_then(|cursor| cursor.strip_prefix(LOCAL_CURSOR)) else {
        return Ok(None);
    };
    tail.split_once(':')
        .filter(|(id, _)| id.len() == 26)
        .map(Some)
        .ok_or_else(|| Error::Invalid("invalid cloud task search cursor".into()))
}

fn indexed_task_search<T: Transport>(
    backend: &CloudBackend<T>,
    query: &TaskSearch,
    budget: &SearchBudget,
) -> Result<Option<TaskSearchPage>> {
    let get = |path| budget.call(backend, Call::get(&backend.session, path));
    // A metadata probe also detects encrypted rows left over after encryption was disabled.
    let probe = match get(format!("{TEXT_SEARCH}?limit=1")) {
        Ok(value) => value,
        Err(error) if missing_search_route(&error) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if probe["encrypted_fields_not_searched"].as_bool() != Some(false) {
        return Ok(None);
    }
    let tail = query_string(&[
        ("q", Some(query.q.trim().into())),
        ("status", query.status.clone()),
        ("prefix", query.prefix.clone()),
        ("area", query.area.clone()),
        ("priority", query.priority.clone()),
        ("author", query.author_filter().map(str::to_owned)),
        ("limit", Some(query.limit.to_string())),
        ("cursor", query.cursor.clone()),
    ]);
    let value = match get(format!("{TEXT_SEARCH}{tail}")) {
        Ok(value) => value,
        Err(error) if missing_search_route(&error) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if value["encrypted_fields_not_searched"].as_bool() != Some(false) {
        return Ok(None);
    }
    let page: RegistryPage<RegistrySearchHit> = serde_json::from_value(value)
        .map_err(|error| Error::Protocol(format!("invalid registry task search page: {error}")))?;
    let tasks = page
        .items
        .into_iter()
        .map(|hit| TaskSearchHit {
            id: hit.id,
            status: task_status(&hit.status).as_str().into(),
            priority: hit.priority,
            title: hit.title,
            snippet: hit.snippet.unwrap_or_default(),
        })
        .collect();
    Ok(Some(TaskSearchPage {
        tasks,
        cursor: page.cursor,
    }))
}

fn missing_search_route(error: &ClientError) -> bool {
    matches!(error.status(), Some(404 | 405))
        || (error.status() == Some(400) && error.code() == Some("invalid_task_id"))
}

fn local_task_search<T: Transport>(
    backend: &CloudBackend<T>,
    query: &TaskSearch,
    continuation: Option<(&str, &str)>,
    budget: &SearchBudget,
) -> Result<TaskSearchPage> {
    let cache = backend.transport.task_search_cache();
    let mut query = query.clone();
    if let Some((_, cursor)) = continuation {
        query.cursor = Some(cursor.to_owned());
    }
    query.validate_local_cursor()?;
    let mut scope = query.clone();
    scope.cursor = None;
    scope.limit = 0;
    scope.author = query.author_filter().map(str::to_owned);

    if let Some(cache) = cache {
        let cached = {
            let mut slot = cache.0.lock().unwrap_or_else(PoisonError::into_inner);
            if slot
                .as_ref()
                .is_some_and(|snapshot| snapshot.opened.elapsed() >= SNAPSHOT_TTL)
            {
                *slot = None;
            }
            if let Some(snapshot) = slot.as_ref().filter(|snapshot| {
                continuation.is_some_and(|(id, _)| snapshot.id == id)
                    && snapshot.session == backend.session
                    && snapshot.scope == scope
            }) {
                let page = snapshot.page(&query)?;
                let versions: Vec<_> = page
                    .tasks
                    .iter()
                    .map(|hit| snapshot.versions[&hit.id])
                    .collect();
                Some((page, versions, snapshot.id.clone()))
            } else {
                None
            }
        };
        if let Some((page, versions, id)) = cached {
            // Rebuild from authorized batches instead of making an unbounded
            // sequence of individual reads for a large continuation.
            let visible = if page.tasks.len() <= MAX_CACHED_RECHECKS {
                still_visible(backend, &page, &versions, budget)
            } else {
                Ok(false)
            };
            if !matches!(visible, Ok(true)) || page.cursor.is_none() {
                let mut slot = cache.0.lock().unwrap_or_else(PoisonError::into_inner);
                if slot.as_ref().is_some_and(|snapshot| snapshot.id == id) {
                    *slot = None;
                }
            }
            if visible? {
                budget.remaining()?;
                return Ok(page);
            }
        }
    }

    let opened = Instant::now();
    let index = TaskSearchIndex::new()?;
    let mut versions = HashMap::new();
    let status = match query.status.as_deref() {
        None | Some("open") => None,
        Some("claimed") => Some("active"),
        Some("accepted") => Some("done"),
        other => other,
    };
    let mut cursor = None;
    let mut cursors = HashSet::new();
    let mut fetch_limit = FETCH_LIMIT;
    loop {
        let mut call = registry_call(
            &backend.session,
            &json!({
                "status": status, "area": query.area, "priority": query.priority,
                "type": query.kind, "actor": query.actor, "limit": fetch_limit, "cursor": cursor,
            }),
            false,
        )?;
        call.strict_task_search_read = true;
        let value = match budget.call(backend, call) {
            Ok(value) => value,
            Err(error)
                if fetch_limit > 1
                    && (error.code() == Some(PAGE_TOO_LARGE) || error.status() == Some(413)) =>
            {
                fetch_limit /= 2;
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        let wire_bytes = value[PAGE_WIRE_BYTES].as_u64().filter(|bytes| *bytes > 0);
        let page: RegistryPage<Value> = serde_json::from_value(value)
            .map_err(|error| Error::Protocol(format!("invalid registry items page: {error}")))?;
        // Estimate from bytes consumed before projection (including legacy_raw).
        // A large singleton keeps the next fetch at one; a small batch restores throughput.
        if let Some(bytes) = wire_bytes
            && !page.items.is_empty()
        {
            fetch_limit =
                (BATCH_WIRE_LIMIT * page.items.len() as u64 / bytes).clamp(1, FETCH_LIMIT);
        }
        for item in page.items {
            budget.remaining()?;
            let mut task = task_from(&item)?;
            if let Some(stage) = item["stage"].as_str() {
                task.stage = Some(stage.into());
            }
            if query.includes(&task, item["created_by"].as_str().unwrap_or_default())
                && !versions.contains_key(&task.id)
            {
                if item[crate::crypto::TASK_SEARCH_UNREADABLE] == true {
                    return Err(crate::crypto::task_search_unreadable().into());
                }
                let evidence = item["evidence"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|row| row["value"].as_str());
                let updated_at = task_search_time(&item)?;
                index.insert(&task, updated_at, evidence)?;
                versions.insert(task.id, (item["version"].as_i64(), updated_at));
            }
        }
        let Some(next) = page.cursor else { break };
        if next.is_empty() || !cursors.insert(next.clone()) {
            return Err(Error::Protocol(
                "registry items pagination did not advance".into(),
            ));
        }
        cursor = Some(next);
    }
    budget.remaining()?;
    let snapshot = TaskSearchSnapshot {
        id: crate::ulid(),
        session: backend.session.clone(),
        scope,
        opened,
        index: index.finish()?,
        versions,
    };
    let page = snapshot.page(&query)?;
    budget.remaining()?;
    if let Some(cache) = cache
        && page.cursor.is_some()
        && opened.elapsed() < SNAPSHOT_TTL
    {
        *cache.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(snapshot);
    }
    Ok(page)
}

impl TaskSearchSnapshot {
    fn page(&self, query: &TaskSearch) -> Result<TaskSearchPage> {
        let mut page = self.index.page(query)?;
        if let Some(cursor) = page.cursor.as_mut() {
            *cursor = format!("{LOCAL_CURSOR}{}:{cursor}", self.id);
        }
        Ok(page)
    }
}

fn task_search_time(item: &Value) -> Result<i64> {
    match item["updated_at"].as_str() {
        None => Ok(0),
        Some(stamp) => lockyard_core::proto::parse_rfc3339_ticks(stamp)
            .ok_or_else(|| Error::Protocol("invalid registry task updated_at".into())),
    }
}

// Reauthorize every returned record before exposing cached plaintext. A changed or
// hidden record invalidates the snapshot and requires an authoritative rebuild.
fn still_visible<T: Transport>(
    backend: &CloudBackend<T>,
    page: &TaskSearchPage,
    versions: &[(Option<i64>, i64)],
    budget: &SearchBudget,
) -> Result<bool> {
    for (hit, (version, updated_at)) in page.tasks.iter().zip(versions) {
        if version.is_none() {
            return Ok(false);
        }
        let mut call = Call::get(&backend.session, format!("{ITEMS}/{}", hit.id));
        call.strict_task_search_read = true;
        match budget.call(backend, call) {
            Ok(item)
                if item["id"].as_str() == Some(hit.id.as_str())
                    && item["version"].as_i64() == *version
                    && task_search_time(&item)? == *updated_at => {}
            Ok(_) => return Ok(false),
            Err(error) if error.status() == Some(404) => return Ok(false),
            Err(error) => return Err(error.into()),
        }
    }
    Ok(true)
}

pub(crate) fn item_by_id<T: Transport>(
    backend: &CloudBackend<T>,
    id: &str,
    blockers: bool,
) -> Result<Value> {
    let tail = if blockers { "/blockers" } else { "" };
    Ok(backend.call_cloud(&Call::get(
        &backend.session,
        format!("/api/v1/registry/items/{}{tail}", checked_string_id(id)?),
    ))?)
}

pub(crate) fn series_ulid(key: &str) -> bool {
    key.len() == 26
        && key.as_bytes()[0] <= b'7'
        && key
            .bytes()
            .all(|b| b"0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(&b))
}

pub(crate) fn series_digest(value: &Value, len: usize) -> bool {
    value.as_str().is_some_and(|s| {
        s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit()) && s.bytes().any(|b| b != b'0')
    })
}

// Reports are scoped to the authenticated actor. Never infer a role from a session label.
fn series_view(mut v: Value, id: &str) -> Result<Value> {
    let bad = || Error::Protocol("inconsistent series response; no authority".into());
    let required = v["required"].as_array().ok_or_else(bad)?;
    let passed = v["passed"].as_array().ok_or_else(bad)?;
    let commits = v["commits"].as_array().ok_or_else(bad)?;
    let reason = v["reason"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(bad)?;
    let can_accept = v["canAccept"].as_bool().ok_or_else(bad)?;
    let may_contribute = match v.get("leadMayContribute") {
        None => false,
        Some(value) => value.as_bool().ok_or_else(bad)?,
    };
    let needs_writer = matches!(
        reason,
        "resubmit"
            | "changes_required"
            | "missing_evidence"
            | "full_sha_required"
            | "await_submission"
    );
    let active = !required.is_empty();
    if v["task"] != id
        || (may_contribute
            && (!active || !needs_writer || v["mode"] != "enforce" || v["role"] != "lead"))
        || !matches!(v["mode"].as_str(), Some("observe" | "enforce"))
        || !matches!(
            v["role"].as_str(),
            Some("lead" | "reviewer" | "coordinator" | "executor" | "ordinary")
        )
        || v["version"].as_i64().unwrap_or_default() < 1
        || commits.iter().any(|c| !series_digest(c, 40))
        || (!v["snapshot"].is_null() && (!series_digest(&v["snapshot"], 64) || commits.is_empty()))
        || (!v["rejectedSnapshot"].is_null()
            && (reason != "resubmit"
                || !series_digest(&v["rejectedSnapshot"], 64)
                || v["rejectedSnapshot"] == v["snapshot"]
                || v["snapshot"].is_null()))
        || (active
            && (v["series"].as_str().is_none_or(str::is_empty)
                || !matches!(
                    v["risk"].as_str(),
                    Some(
                        "ordinary"
                            | "critical"
                            | "money"
                            | "rng"
                            | "math"
                            | "rights"
                            | "guard"
                            | "hook"
                            | "contract"
                            | "migration"
                    )
                )
                || !v["appointment"].as_str().is_some_and(series_ulid)
                || v["until"]
                    .as_str()
                    .and_then(lockyard_core::proto::parse_rfc3339)
                    .is_none()
                || !(v["required"] == json!(["glm", "grok"])
                    || (v["risk"] == "ordinary"
                        && (v["required"] == json!(["glm", "codexhigh"])
                            || v["required"] == json!(["grok", "codexhigh"]))))))
        || (!active && (reason != "unassigned" || v["role"] != "ordinary"))
        || passed
            .iter()
            .enumerate()
            .any(|(i, p)| !required.contains(p) || passed[..i].contains(p))
        || (can_accept != (reason == "ready"))
        || (can_accept
            && (v["mode"] != "enforce"
                || v["role"] != "lead"
                || passed.len() != 2
                || v["snapshot"].is_null()))
    {
        return Err(bad());
    }
    let missing: Vec<_> = required.iter().filter(|p| !passed.contains(p)).collect();
    let next = match reason {
        "ready" => "lead_accept",
        "await_reviews" => "collect_independent_reports",
        "independent_executor_required" => "use_independent_executor",
        _ if needs_writer => match v["role"].as_str() {
            Some("lead") if may_contribute => "submit_or_delegate",
            Some("lead") => "delegate_to_independent_executor",
            Some("reviewer") => "await_submission",
            _ => "submit_verified_commit",
        },
        "independent_lead_required" | "unassigned" | "lead_inactive" | "expired" | "revoked" => {
            "request_owner_appointment"
        }
        "policy_stop" => "stop_related_requests_notify_owner",
        "observation_only" | "done" => "stop",
        "lead_required" => "await_lead",
        _ => "hold",
    };
    v["missing"] = json!(missing);
    v.as_object_mut().ok_or_else(bad)?.remove("leadConfirmed");
    v["next"] = json!(next);
    Ok(v)
}

pub(crate) fn series<T: Transport>(backend: &CloudBackend<T>, id: &str) -> Result<Value> {
    let id = checked_string_id(id)?;
    let call = Call::get(&backend.session, format!("{ITEMS}/{id}/series"));
    match backend.call_cloud(&call) {
        Ok(value) => series_view(value, &id),
        Err(e) if e.status() == Some(404) && e.code() == Some("series_disabled") => Ok(
            json!({"task":id,"mode":"unavailable","role":"ordinary","reason":"series_disabled","next":"verify_server_mode","canAccept":false}),
        ),
        Err(e) if matches!(e.status(), Some(404 | 405 | 501)) => Ok(
            json!({"task":id,"mode":"unavailable","role":"ordinary","reason":"series_or_task_unavailable","next":"verify_server_and_task","canAccept":false}),
        ),
        Err(e) => Err(e.into()),
    }
}

// Pin the complete ordered public history. Include its payloads in the digest, never in stdout.
fn history_digest(events: &[Value]) -> String {
    let encoded = serde_json::to_vec(events).expect("registry history is JSON");
    ring::digest::digest(&ring::digest::SHA256, &encoded)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn stable_submission(mut item: Value) -> Value {
    if let Some(fields) = item.as_object_mut() {
        for name in ["type", "version", "updated_at"] {
            fields.remove(name);
        }
    }
    item
}

pub(crate) fn correct_code_type<T: Transport>(
    backend: &CloudBackend<T>,
    agent: &str,
    id: &str,
    version: i64,
    evidence: &str,
    confirm: Option<(&str, &str)>,
) -> Result<Value> {
    let invalid = || {
        Error::Invalid("Expected a submitted housekeeping task, exact version, commit evidence and unchanged history.".into())
    };
    let uncertain = || {
        Error::Protocol(
            "Correction unconfirmed. Read the history before retrying with the same operation key."
                .into(),
        )
    };
    let task = checked_string_id(id)?;
    if task != id
        || !(1..i32::MAX as i64).contains(&version)
        || !evidence
            .split_once(':')
            .is_some_and(|(sha, path)| series_digest(&json!(sha), 40) && !path.trim().is_empty())
        || confirm
            .is_some_and(|(digest, key)| !series_digest(&json!(digest), 64) || !series_ulid(key))
    {
        return Err(invalid());
    }
    let history = || -> Result<Vec<Value>> {
        let call = Call::get(agent, format!("{ITEMS}/{id}/history"));
        let Value::Array(events) = backend.call_cloud(&call)? else {
            return Err(uncertain());
        };
        Ok(events)
    };
    let before = item_by_id(backend, id, false)?;
    let records = history()?;
    let corrected = before["type"] == "code" && before["version"] == version + 1;
    let original = if corrected {
        records.split_last().ok_or_else(uncertain)?.1
    } else {
        &records[..]
    };
    let submitted = original.last().ok_or_else(invalid)?;
    let seq = submitted["seq"]
        .as_i64()
        .filter(|n| *n > 0)
        .ok_or_else(invalid)?;
    if (!corrected && (before["type"] != "housekeeping" || before["version"] != version))
        || before["id"] != id
        || before["actor"] != "agent"
        || before["status"] != "review"
        || before["target"] != "code_accepted"
        || before["verification"] != "auto"
        || before["paths"].as_array().is_none_or(Vec::is_empty)
        || !matches!(before["evidence"].as_array().map(Vec::as_slice), Some([e]) if e["kind"] == "commit" && e["value"] == evidence)
        || original
            .iter()
            .any(|e| e["item_id"] != id || e["op"] == "type_corrected")
        || !matches!(
            submitted["op"].as_str(),
            Some("transitioned" | "batch_transitioned")
        )
        || submitted["actor_role"] != "agent"
        || submitted["to_status"] != "review"
        || submitted["from_status"] == "review"
        || submitted["payload"]["version"] != version
        || submitted["payload"]["type"] != "housekeeping"
        || submitted["payload"]["evidence"] != before["evidence"]
    {
        return Err(invalid());
    }
    let digest = history_digest(original);
    if confirm.is_some_and(|(expected, _)| expected != digest) {
        return Err(invalid());
    }
    let mut result = json!({"task":id, "status":"review", "version":before["version"], "type":before["type"],
        "submission_seq":seq, "history_sha256":digest, "original_events":original.len(),
        "paths":before["paths"], "evidence":evidence,"applied":false});
    let (after, events) = if corrected {
        // A lost response must not trigger a second mutation. Reconcile from the event log.
        (before.clone(), records.clone())
    } else if let Some((_, key)) = confirm {
        let mut call = Call::write(
            agent,
            "POST",
            format!("{ITEMS}/{id}/correct-code-type"),
            json!({"expected_version":version}),
        );
        call.key = Some(key.into());
        let reply = backend.call_cloud(&call)?;
        let current = item_by_id(backend, id, false)?;
        if reply["id"] != id
            || reply["type"] != "code"
            || reply["version"] != version + 1
            || stable_submission(reply) != stable_submission(current.clone())
        {
            return Err(uncertain());
        }
        result["applied"] = json!(true);
        (current, history()?)
    } else {
        return Ok(result);
    };
    let (event, prefix) = events.split_last().ok_or_else(uncertain)?;
    if prefix != original
        || after["type"] != "code"
        || after["version"] != version + 1
        || stable_submission(after.clone()) != stable_submission(before)
        || event["item_id"] != id
        || event["op"] != "type_corrected"
        || event["actor_role"] != "owner"
        || event["from_status"] != "review"
        || event["to_status"] != "review"
        || event["seq"].as_i64().is_none_or(|next| next <= seq)
        || event["payload"]["previous_type"] != "housekeeping"
        || event["payload"]["submission_seq"] != seq
        || event["payload"]["version"] != version + 1
        || event["payload"]["type"] != "code"
        || event["payload"]["evidence"] != after["evidence"]
    {
        return Err(uncertain());
    }
    result["version"] = after["version"].clone();
    result["type"] = after["type"].clone();
    result["corrected_seq"] = event["seq"].clone();
    result["events"] = json!(events.len());
    result["verified_history"] = json!(true);
    Ok(result)
}

pub(crate) fn series_write<T: Transport>(
    backend: &CloudBackend<T>,
    agent: &str,
    id: &str,
    action: &str,
    body: &Value,
    key: &str,
) -> Result<Value> {
    let id = checked_string_id(id)?;
    if !matches!(action, "appointment" | "incident" | "review" | "accept")
        || !series_ulid(key)
        || !body.is_object()
        || body.to_string().len() > 65536
        || (action != "appointment" && !series_digest(&body["snapshot"], 64))
        || (action == "accept" && body["version"].as_i64().unwrap_or_default() < 1)
    {
        return Err(Error::Invalid(
            "invalid series operation, payload or ULID".into(),
        ));
    }
    // Check capability before sending any payload. The server checks authority and
    // idempotency even if the original POST succeeded and the response was lost.
    let state = series(backend, &id)?;
    if state["mode"] == "unavailable" || (action == "accept" && state["mode"] != "enforce") {
        return Err(Error::Unavailable(
            "series action unavailable; no legacy fallback".into(),
        ));
    }
    let mut call = Call::write(
        agent,
        "POST",
        format!("{ITEMS}/{id}/series/{action}"),
        body.clone(),
    );
    call.key = Some(key.to_string());
    let receipt = backend.call_cloud(&call)?;
    if receipt["task"] != id
        || receipt["canAccept"] != false
        || receipt["version"].as_i64().unwrap_or_default() < 1
        || !matches!(
            (action, receipt["reason"].as_str()),
            ("appointment", Some("appointed" | "revoked"))
                | ("review", Some("review_recorded"))
                | ("incident", Some("incident_recorded"))
                | ("accept", Some("done"))
        )
    {
        return Err(Error::Protocol(
            "uncertain series receipt; read state, retain original key".into(),
        ));
    }
    Ok(json!({"receipt":receipt,"idempotency_key":key,"next":"read_series"}))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn link_by_id<T: Transport>(
    backend: &CloudBackend<T>,
    agent: &str,
    id: &str,
    to: &str,
    kind: &str,
    version: i64,
    key: &str,
) -> Result<Value> {
    validate_link(kind, version, key)?;
    let mut call = Call::write(
        agent,
        "POST",
        format!("/api/v1/registry/items/{}/links", checked_string_id(id)?),
        json!({"kind": kind, "to_item_id": checked_string_id(to)?, "expected_version": version}),
    );
    call.key = Some(key.to_string());
    Ok(backend.call_cloud(&call)?)
}

fn validate_link(kind: &str, version: i64, key: &str) -> Result<()> {
    if !["blocks", "parent_of", "duplicate_of", "relates_to"].contains(&kind) {
        return Err(Error::Invalid(
            "link kind must be blocks, parent_of, duplicate_of or relates_to".into(),
        ));
    }
    if version <= 0
        || key.len() != 26
        || !key
            .bytes()
            .all(|b| b"0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(&b))
    {
        return Err(Error::Invalid(
            "link requires positive expected version and a 26-character ULID idempotency key"
                .into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::{FakeServer, Reply};
    use crate::{Client, WorkspaceKey};

    use lockyard_core::Backend;
    use std::sync::Mutex;

    const COMMIT_VALUE: &str = "1111111111111111111111111111111111111111:docs/source.md";
    const CORRECT_ID: &str = "FE-0086";

    struct CorrectionTransport {
        responses: Mutex<std::collections::VecDeque<Value>>,
        calls: Mutex<Vec<Call>>,
    }
    impl Transport for CorrectionTransport {
        fn call(&self, call: &Call) -> std::result::Result<Value, ClientError> {
            self.calls.lock().unwrap().push(call.clone());
            Ok(self
                .responses
                .lock()
                .unwrap()
                .pop_front()
                .expect("unexpected HTTP call"))
        }
    }
    fn correction_backend(items: Vec<Value>) -> CloudBackend<CorrectionTransport> {
        CloudBackend::new(
            CorrectionTransport {
                responses: Mutex::new(items.into()),
                calls: Mutex::new(vec![]),
            },
            "owner",
        )
    }
    fn correction_fixture() -> (Value, Value, Value, Value, String) {
        let before = json!({"id":CORRECT_ID,"type":"housekeeping","actor":"agent","version":4,
            "paths":["fixture/docs"],"status":"review","target":"code_accepted","verification":"auto",
            "evidence":[{"kind":"commit","value":COMMIT_VALUE}],"acceptance":"keep"});
        let mut after = before.clone();
        after["version"] = json!(5);
        after["type"] = json!("code");
        let submitted = json!({"seq":16,"item_id":CORRECT_ID,"op":"transitioned","actor_role":"agent",
            "from_status":"active","to_status":"review","payload":before});
        let mut payload = after.clone();
        payload["previous_type"] = json!("housekeeping");
        payload["submission_seq"] = json!(16);
        let event = json!({"seq":22,"item_id":CORRECT_ID,"op":"type_corrected","actor_role":"owner",
            "from_status":"review","to_status":"review","payload":payload});
        let digest = history_digest(std::slice::from_ref(&submitted));
        (
            before,
            json!([submitted]),
            after,
            json!([submitted, event]),
            digest,
        )
    }
    #[test]
    fn correct_code_type_requires_previewed_history_and_verifies_one_append() {
        let (before, history, after, events, digest) = correction_fixture();
        let b = correction_backend(vec![
            before.clone(),
            history.clone(),
            before,
            history,
            after.clone(),
            after.clone(),
            events.clone(),
            after,
            events,
        ]);
        let run = |confirm| {
            b.registry_correct_code_type("owner", CORRECT_ID, 4, COMMIT_VALUE, confirm)
                .unwrap()
        };
        let preview = run(None);
        assert_eq!(preview["history_sha256"], digest);
        assert_eq!(preview["applied"], false);
        assert_eq!(b.transport.calls.lock().unwrap().len(), 2);
        let apply = run(Some((&digest, SERIES_KEY)));
        let reconcile = run(Some((&digest, SERIES_KEY)));
        assert_eq!(apply["applied"], true);
        assert_eq!(reconcile["applied"], false);
        for report in [apply, reconcile] {
            assert_eq!(report["verified_history"], true);
            assert_eq!(report["events"], 2);
            assert_eq!(report["history_sha256"], digest);
            assert_eq!(report["version"], 5);
        }
        let calls = b.transport.calls.lock().unwrap();
        let posts: Vec<_> = calls.iter().filter(|c| c.method != "GET").collect();
        assert_eq!(posts.len(), 1);
        assert_eq!(posts[0].method, "POST");
        assert_eq!(
            posts[0].path,
            "/api/v1/registry/items/FE-0086/correct-code-type"
        );
        assert_eq!(posts[0].key.as_deref(), Some(SERIES_KEY));
        assert_eq!(posts[0].body, Some(json!({"expected_version":4})));
    }
    #[test]
    fn correct_code_type_fails_closed_before_mutation() {
        let (before, history, _, _, digest) = correction_fixture();
        let changed = "2".repeat(64);
        for (v, evidence, expected) in [
            (3, COMMIT_VALUE, digest.as_str()),
            (4, COMMIT_VALUE, changed.as_str()),
            (4, "1111111111111111111111111111111111111111:other", &digest),
        ] {
            let b = correction_backend(vec![before.clone(), history.clone()]);
            assert!(
                b.registry_correct_code_type(
                    "owner",
                    CORRECT_ID,
                    v,
                    evidence,
                    Some((expected, SERIES_KEY))
                )
                .is_err()
            );
            assert!(
                b.transport
                    .calls
                    .lock()
                    .unwrap()
                    .iter()
                    .all(|c| c.method == "GET")
            );
        }
    }
    #[test]
    fn correct_code_type_rejects_replaced_history_changed_submission_and_wrong_correction() {
        let (before, history, after, events, digest) = correction_fixture();
        for change in 0..5 {
            let mut observed = after.clone();
            let mut log = events.clone();
            match change {
                0 => log[0]["seq"] = json!(12),
                1 => observed["acceptance"] = json!("changed"),
                2 => log[1]["payload"]["submission_seq"] = json!(17),
                3 => log[1]["actor_role"] = json!("agent"),
                _ => log.as_array_mut().unwrap().push(events[1].clone()),
            }
            let b = correction_backend(vec![
                before.clone(),
                history.clone(),
                observed.clone(),
                observed,
                log,
            ]);
            assert!(
                b.registry_correct_code_type(
                    "owner",
                    CORRECT_ID,
                    4,
                    COMMIT_VALUE,
                    Some((&digest, SERIES_KEY))
                )
                .is_err()
            );
        }
    }

    const SERIES_KEY: &str = "01J4QNTXXT9E7QBY3R2N6KX0AZ";
    fn series_record() -> Value {
        json!({"task":"FE-0086","series":"FE-0086","role":"lead","risk":"ordinary",
            "version":9,"appointment":SERIES_KEY,"until":"2030-05-18T00:00:00+00:00",
            "commits":["a".repeat(40)],"snapshot":"b".repeat(64),"mode":"enforce",
            "required":["glm","grok"],"passed":["grok","glm"],"reason":"ready","canAccept":true})
    }
    #[test]
    fn series_routes_writers_without_reappointing_the_lead() {
        let mut v = series_record();
        v["canAccept"] = json!(false);
        v["snapshot"] = Value::Null;
        v["commits"] = json!([]);
        v["passed"] = json!([]);
        for (role, reason, next) in [
            (
                "ordinary",
                "independent_executor_required",
                "use_independent_executor",
            ),
            (
                "lead",
                "await_submission",
                "delegate_to_independent_executor",
            ),
            ("ordinary", "await_submission", "submit_verified_commit"),
            ("reviewer", "await_submission", "await_submission"),
        ] {
            v["role"] = json!(role);
            v["reason"] = json!(reason);
            let read = series_view(v.clone(), "FE-0086").unwrap();
            assert_eq!(read["next"], next);
            assert_eq!(read["canAccept"], false);
        }
    }
    #[test]
    fn series_lead_authorship_is_a_server_hint_only_when_a_writer_is_needed() {
        let mut v = series_record();
        v["canAccept"] = json!(false);
        v["passed"] = json!([]);
        for reason in [
            "resubmit",
            "changes_required",
            "missing_evidence",
            "full_sha_required",
            "await_submission",
        ] {
            v["reason"] = json!(reason);
            if reason != "changes_required" {
                v["snapshot"] = Value::Null;
                v["commits"] = json!([]);
            } else {
                v["snapshot"] = json!("c".repeat(64));
                v["commits"] = json!(["a".repeat(40)]);
            }
            v["leadMayContribute"] = json!(false);
            let legacy = series_view(v.clone(), "FE-0086").unwrap();
            assert_eq!(legacy["next"], "delegate_to_independent_executor");
            v["leadMayContribute"] = json!(true);
            let read = series_view(v.clone(), "FE-0086").unwrap();
            assert_eq!(read["next"], "submit_or_delegate");
            assert_eq!(read["canAccept"], false);
        }
        for (field, invalid) in [
            ("leadMayContribute", json!("true")),
            ("leadMayContribute", Value::Null),
            ("leadMayContribute", json!(1)),
            ("mode", json!("observe")),
            ("role", json!("executor")),
            ("role", json!("reviewer")),
            ("role", json!("ordinary")),
            ("role", json!("coordinator")),
            ("reason", json!("policy_stop")),
            ("reason", json!("revoked")),
            ("reason", json!("expired")),
            ("reason", json!("await_reviews")),
        ] {
            let mut bad = v.clone();
            bad[field] = invalid;
            assert!(series_view(bad, "FE-0086").is_err(), "{field}");
        }
        let mut ready = series_record();
        ready["leadMayContribute"] = json!(true);
        assert!(series_view(ready, "FE-0086").is_err());
    }

    #[test]
    fn series_current_and_invalid_grants() {
        let v = series_record();
        assert_eq!(
            series_view(v.clone(), "FE-0086").unwrap()["next"],
            "lead_accept"
        );
        for (k, val) in [
            ("role", json!("coordinator")),
            ("mode", json!("observe")),
            ("passed", json!(["glm", "glm"])),
            ("required", json!(["glm"])),
            ("snapshot", Value::Null),
            ("task", json!("FE-86")),
            ("until", json!("invalid")),
            ("commits", json!(["deadbeef"])),
            ("version", json!(0)),
            ("reason", json!("revoked")),
            ("appointment", Value::Null),
        ] {
            let mut bad = v.clone();
            bad[k] = val;
            assert!(series_view(bad, "FE-0086").is_err(), "{k}");
        }
    }
    #[test]
    fn series_fallback_is_visible_only_on_ordinary() {
        let mut v = series_record();
        v["passed"] = json!(["grok"]);
        v["canAccept"] = json!(false);
        v["reason"] = json!("await_reviews");
        v["required"] = json!(["grok", "codexhigh"]);
        assert_eq!(
            series_view(v.clone(), "FE-0086").unwrap()["missing"],
            json!(["codexhigh"])
        );
        v["risk"] = json!("rights");
        assert!(series_view(v, "FE-0086").is_err());
    }
    #[derive(Default)]
    struct SeriesTransport(Mutex<Vec<Call>>, bool);
    impl Transport for SeriesTransport {
        fn call(&self, c: &Call) -> std::result::Result<Value, ClientError> {
            let mut calls = self.0.lock().unwrap();
            calls.push(c.clone());
            if self.1 {
                return Err(ClientError::NotFound(crate::ApiError::parse(404, "", None)));
            }
            if c.method == "GET" {
                return Ok(series_record());
            }
            if calls.len() == 2 {
                return Err(ClientError::Transport("disconnected".into()));
            }
            Ok(json!({"task":"FE-0086","version":10,"reason":"done","canAccept":false}))
        }
    }
    #[test]
    fn series_legacy_server_and_invalid_actions_never_post() {
        let b = CloudBackend::new(SeriesTransport(Mutex::default(), true), "lead");
        let old = b.registry_series("FE-0086").unwrap();
        assert_eq!(old["canAccept"], false);
        assert_eq!(old["role"], "ordinary");
        let body = json!({"snapshot":"b".repeat(64),"version":9});
        for (action, key) in [
            ("accept", SERIES_KEY),
            ("accept", "bad"),
            ("../accept", SERIES_KEY),
        ] {
            assert!(
                b.registry_series_write("lead", "FE-0086", action, &body, key)
                    .is_err()
            );
        }
        let calls = b.transport.0.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert!(
            calls
                .iter()
                .all(|c| c.method == "GET" && c.path == "/api/v1/registry/items/FE-0086/series")
        );
    }
    #[test]
    fn series_retry_keeps_exact_operation_without_automatic_accept() {
        let b = CloudBackend::new(SeriesTransport::default(), "lead");
        let body = json!({"snapshot":"b".repeat(64),"version":9});
        let submit = || b.registry_series_write("lead", "FE-0086", "accept", &body, SERIES_KEY);
        assert!(submit().is_err());
        assert_eq!(b.transport.0.lock().unwrap().len(), 2);
        assert_eq!(submit().unwrap()["next"], "read_series");
        let calls = b.transport.0.lock().unwrap();
        assert_eq!(calls.len(), 4);
        for i in [1, 3] {
            assert_eq!(calls[i].method, "POST");
            assert_eq!(calls[i].key.as_deref(), Some(SERIES_KEY));
            assert_eq!(calls[i].body.as_ref(), Some(&body));
            assert_eq!(
                calls[i].path,
                "/api/v1/registry/items/FE-0086/series/accept"
            );
        }
    }

    #[derive(Default)]
    struct Recording(Mutex<Vec<Call>>);
    impl Transport for Recording {
        fn call(&self, call: &Call) -> std::result::Result<Value, ClientError> {
            self.0.lock().unwrap().push(call.clone());
            Ok(
                json!({"items":[{"id":"D-1","status":"blocked","links":[{"kind":"blocks","to":"D-2"}]}],"cursor":"next","encrypted_fields_not_searched":true}),
            )
        }
    }
    #[test]
    fn search_keeps_raw_dto_and_encodes_cursor_and_query() {
        let backend = CloudBackend::new(Recording::default(), "agent");
        let answer = search(
            &backend,
            &json!({"q":"x & y", "cursor":"a/b", "limit":2}),
            false,
        )
        .unwrap();
        assert_eq!(answer["items"][0]["status"], "blocked");
        assert_eq!(answer["items"][0]["links"][0]["to"], "D-2");
        assert_eq!(answer["encrypted_fields_not_searched"], true);
        let calls = backend.transport.0.lock().unwrap();
        assert!(calls[0].path.contains("q=x%20%26%20y"));
        assert!(calls[0].path.contains("cursor=a%2Fb"));
    }

    fn phrase(q: &str) -> TaskSearch {
        TaskSearch {
            q: q.into(),
            status: None,
            prefix: None,
            area: None,
            priority: None,
            author: None,
            actor: None,
            kind: None,
            limit: 10,
            cursor: None,
        }
    }

    #[test]
    fn task_text_search_uses_postgres_for_an_unencrypted_workspace_and_keeps_the_cursor() {
        let server = FakeServer::start_routed_with_capabilities(&[TASK_SEARCH_CAPABILITY]);
        let cursor = "v1:638999123450000000:FE-2";
        for (id, next) in [("FE-2", Some(cursor)), ("FE-1", None)] {
            server.enqueue(
                TEXT_SEARCH,
                Reply::json(
                    200,
                    json!({
                        "items": [], "cursor": null, "encrypted_fields_not_searched": false,
                    }),
                ),
            );
            server.enqueue(TEXT_SEARCH, Reply::json(200, json!({
                "items": [{"id":id, "status":"ready", "priority":"P2", "title":"Решение владельца",
                    "snippet":"Решёние владельца"}],
                "cursor": next, "encrypted_fields_not_searched": false,
            })));
        }
        let backend = CloudBackend::new(
            Client::new(&server.url(), "test-key".into()).unwrap(),
            "agent",
        );
        let mut query = phrase("решение владельца");
        query.status = Some("open".into());
        query.area = Some("front end".into());
        query.prefix = Some("fe-".into());
        query.priority = Some("P2".into());
        query.author = Some("lead:reviewer".into());
        query.limit = 1;
        let first = backend.task_text_search(&query).unwrap();
        assert_eq!(first.tasks[0].id, "FE-2");
        assert_eq!(first.tasks[0].snippet, "Решёние владельца");
        assert_eq!(first.cursor.as_deref(), Some(cursor));
        query.cursor = first.cursor;
        let second = backend.task_text_search(&query).unwrap();
        assert_eq!(second.tasks[0].id, "FE-1");
        assert!(second.cursor.is_none());

        let requests = server.requests();
        assert_eq!(requests.len(), 4);
        for probe in [&requests[0], &requests[2]] {
            assert_eq!(probe.path, format!("{TEXT_SEARCH}?limit=1"));
        }
        for call in [&requests[1], &requests[3]] {
            assert!(call.path.starts_with(TEXT_SEARCH));
            assert!(call.path.contains("q=%D1%80%D0%B5%D1%88"));
            for filter in [
                "prefix=fe-",
                "area=front%20end",
                "author=lead%3Areviewer",
                "priority=P2",
                "status=open",
                "limit=1",
            ] {
                assert!(call.path.contains(filter), "missing filter {filter}");
            }
        }
        assert!(
            requests[3]
                .path
                .contains("cursor=v1%3A638999123450000000%3AFE-2")
        );
    }

    #[test]
    fn task_text_search_uses_fts5_without_sending_q_when_probe_reports_encryption() {
        let server = FakeServer::start_routed_with_capabilities(&[TASK_SEARCH_CAPABILITY]);
        server.enqueue(
            TEXT_SEARCH,
            Reply::json(
                200,
                json!({
                    "items": [], "cursor": null, "encrypted_fields_not_searched": true,
                }),
            ),
        );
        server.enqueue(
            ITEMS,
            Reply::json(
                200,
                json!({
                    "items": [{"id":"FE-1", "status":"ready", "title":"Решёние владельца"}],
                    "cursor": null,
                }),
            ),
        );
        let backend = CloudBackend::new(
            Client::new(&server.url(), "test-key".into()).unwrap(),
            "agent",
        );
        let page = backend
            .task_text_search(&phrase("решение владельца"))
            .unwrap();
        assert_eq!(page.tasks[0].id, "FE-1");
        assert_eq!(page.tasks[0].snippet, "Решёние владельца");
        let routes: Vec<_> = server
            .requests()
            .into_iter()
            .map(|call| call.path)
            .collect();
        assert_eq!(
            routes,
            [
                format!("{TEXT_SEARCH}?limit=1"),
                format!("{ITEMS}?limit=100")
            ]
        );
    }

    #[test]
    fn task_text_search_keeps_the_phrase_local_if_encryption_changes_after_discovery() {
        let server = FakeServer::start_routed_with_capabilities(&[TASK_SEARCH_CAPABILITY]);
        // The first response would confirm a plaintext probe. The next call would see
        // required encryption, but by then a two-call client would already have sent q.
        for encrypted in [false, true] {
            server.enqueue(
                TEXT_SEARCH,
                Reply::json(
                    200,
                    json!({
                        "items": [], "cursor": null, "encrypted_fields_not_searched": encrypted
                    }),
                ),
            );
        }
        let key = WorkspaceKey::from_entropy([83; 32]);
        let text = key
            .encrypt("text-search-test", "body", "private & public")
            .unwrap();
        server.enqueue(
            ITEMS,
            Reply::json(
                200,
                json!({
                    "items": [{"id":"FE-1", "status":"active", "title":"Title", "body":text}],
                    "cursor": null
                }),
            ),
        );
        let backend = CloudBackend::new(
            Client::new(&server.url(), "test-key".into())
                .unwrap()
                .with_content_encryption("text-search-test", Some(key), false),
            "agent",
        );
        let mut wanted = phrase("private & public");
        wanted.status = Some("claimed".into());
        wanted.prefix = Some("FE".into());
        let page = backend.task_text_search(&wanted).unwrap();
        assert_eq!(page.tasks[0].id, "FE-1");
        assert_eq!(page.tasks[0].snippet, "private & public");
        let calls: Vec<_> = server
            .requests()
            .into_iter()
            .map(|call| call.path)
            .collect();
        assert_eq!(calls, ["/api/v1/registry/items?limit=100&status=active"]);
    }

    #[test]
    fn task_text_search_decrypts_registry_pages_without_transmitting_the_phrase() {
        let server = FakeServer::start_routed_with_capabilities(&[TASK_SEARCH_CAPABILITY]);
        server.enqueue(
            TEXT_SEARCH,
            Reply::json(
                200,
                json!({
                    "items": [], "cursor": null, "encrypted_fields_not_searched": true
                }),
            ),
        );
        let key = WorkspaceKey::from_entropy([83; 32]);
        let encrypt = |field, text| key.encrypt("text-search-test", field, text).unwrap();
        server.enqueue("/api/v1/registry/items", Reply::json(200, json!({
            "items": [
                {"id":"FE-1","status":"ready","priority":"P1","title":"Title","updated_at": "2026-11-28T11:00:00Z",
                    "acceptance":encrypt("acceptance", "Решение Владельца"),"created_by":"token:id:lead:reviewer"},
                {"id":"FE-3","status":"done","priority":"P1","title":"Closed","updated_at": "2026-11-28T13:00:00Z",
                    "body":encrypt("body", "решение владельца"),"created_by":"token:id:lead:reviewer"},
            ],
            "cursor": "page/2",
        })));
        server.enqueue("/api/v1/registry/items", Reply::json(200, json!({
            "items": [
                {"id":"FE-2","status":"review","priority":"P1","title":"Review","updated_at": "2026-11-28T12:00:00Z",
                    "evidence":[{"kind":"decision","source":"direct_owner","value":encrypt("owner_word", "Ждём решение владельца")}],"created_by":"token:id:lead:reviewer"},
                {"id":"OTHER-1","status":"ready","priority":"P1","title":"Решение владельца",
                    "created_by":"token:id:lead:reviewer"},
            ], "cursor": null,
        })));
        let client = Client::new(&server.url(), "test-key".into())
            .unwrap()
            .with_content_encryption("text-search-test", Some(key), true);
        let backend = CloudBackend::new(client, "agent");
        let mut wanted = phrase("решение владельца");
        wanted.prefix = Some("fe-".into());
        wanted.priority = Some("P1".into());
        wanted.author = Some("lead:reviewer".into());
        let page = backend.task_text_search(&wanted).unwrap();
        assert_eq!(page.tasks.len(), 2);
        assert_eq!(page.tasks[0].id, "FE-2");
        assert_eq!(page.tasks[0].snippet, "Ждём решение владельца");
        assert_eq!(page.tasks[1].id, "FE-1");
        assert_eq!(page.tasks[1].snippet, "Решение Владельца");
        assert!(page.cursor.is_none());
        let calls: Vec<_> = server
            .requests()
            .into_iter()
            .map(|call| call.path)
            .collect();
        assert_eq!(
            calls,
            [
                "/api/v1/registry/items?limit=100&priority=P1",
                "/api/v1/registry/items?cursor=page%2F2&limit=100&priority=P1",
            ]
        );
    }

    #[test]
    fn task_text_search_retries_a_large_dto_page_at_the_same_cursor_and_reuses_the_copy() {
        let server = FakeServer::start_routed_with_capabilities(&[]);
        let older = json!({"id":"FE-9", "status":"ready", "title":"Title",
            "version":7,"updated_at":"2026-11-28T12:00:00.123100Z",
            "evidence":[{"value":"ждём решение владельца"}]});
        let newer = json!({"id":"FE-1", "status":"review", "title":"Title",
            "version":9,"updated_at":"2026-11-28T12:00:00.123900Z",
            "evidence":[{"value":"решение владельца"},{"value":"второе решение владельца"}]});
        let split = json!({"id":"FE-8", "status":"ready", "title":"Title",
            "updated_at":"2026-11-28T14:00:00Z",
            "evidence":[{"value":"решение"},{"value":"владельца"}]});
        server.enqueue(
            ITEMS,
            Reply::json(200, json!({"items":[split], "cursor":"page/2"})),
        );
        let large = "\u{1}".repeat(8 * 1024);
        let evidence = vec![json!({"value":"\u{1}".repeat(1024)}); 12];
        let rows: Vec<_> = (1..=100).map(|id| json!({"id":format!("D-{id}"),
            "status":"ready", "title":"Large", "body":large, "acceptance":large, "evidence":evidence})).collect();
        let oversized = json!({"items":rows, "cursor":null});
        assert!(oversized.to_string().len() > 10 * 1024 * 1024);
        server.enqueue(ITEMS, Reply::json(200, oversized));
        server.enqueue(
            ITEMS,
            Reply::json(200, json!({"items":[older, newer], "cursor":null})),
        );
        server.enqueue("/api/v1/registry/items/FE-9", Reply::json(200, older));
        let backend = CloudBackend::new(
            Client::new(&server.url(), "test-key".into()).unwrap(),
            "agent",
        );
        let mut wanted = phrase("решение владельца");
        wanted.author = Some(" \t ".into());
        wanted.limit = 1;
        let first = backend.task_text_search(&wanted).unwrap();
        assert_eq!(first.tasks[0].id, "FE-1");
        assert_eq!(first.tasks[0].snippet, "решение владельца");
        assert!(first.cursor.is_some());
        wanted.cursor = first.cursor;
        wanted.author = None;
        let second = backend.task_text_search(&wanted).unwrap();
        assert_eq!(second.tasks[0].id, "FE-9");
        assert_eq!(second.tasks[0].snippet, "ждём решение владельца");
        assert!(second.cursor.is_none());
        let calls: Vec<_> = server
            .requests()
            .into_iter()
            .map(|call| call.path)
            .collect();
        assert_eq!(
            calls,
            [
                "/api/v1/registry/items?limit=100",
                "/api/v1/registry/items?cursor=page%2F2&limit=100",
                "/api/v1/registry/items?cursor=page%2F2&limit=50",
                "/api/v1/registry/items/FE-9"
            ]
        );
    }

    #[test]
    fn task_text_search_uses_crypto_outcomes_and_preserves_literal_markers() {
        let server = FakeServer::start_routed_with_capabilities(&[]);
        let key = WorkspaceKey::from_entropy([83; 32]);
        let marker = key
            .encrypt("text-search-test", "body", "[cannot decrypt]")
            .unwrap();
        let wrong = WorkspaceKey::from_entropy([84; 32])
            .encrypt("text-search-test", "body", "[cannot decrypt]")
            .unwrap();
        let incomplete = format!("lyenc1.{}.AA", key.key_id());
        let mut required = json!({"title":incomplete});
        assert_eq!(
            crate::crypto::open_task_search_content(
                &mut required,
                Some("text-search-test"),
                Some(&key),
                true,
                true,
            )
            .unwrap_err()
            .code(),
            Some("task_search_content_unavailable")
        );
        let items = [
            json!({"id":"FE-1", "status":"ready", "title":"[locked]", "body":marker}),
            json!({"id":"FE-2", "status":"ready", "title":incomplete, "body":"[cannot decrypt]"}),
            json!({"id":"D-3", "status":"ready", "title":"Title", "body":wrong}),
        ];
        for _ in 0..3 {
            server.enqueue(
                crate::ENCRYPTION_PATH,
                Reply::json(
                    404,
                    json!({"error":{"code":"not_found","message":"not found"}}),
                ),
            );
            server.enqueue(
                ITEMS,
                Reply::json(200, json!({"items":items, "cursor":null})),
            );
        }
        let backend = CloudBackend::new(
            Client::new(&server.url(), "test-key".into())
                .unwrap()
                .with_content_encryption("text-search-test", Some(key), false),
            "agent",
        );
        let mut wanted = phrase("cannot decrypt");
        wanted.prefix = Some("FE-".into());
        let page = backend.task_text_search(&wanted).unwrap();
        assert_eq!(page.tasks.len(), 2);
        assert!(
            page.tasks
                .iter()
                .all(|hit| hit.snippet == "[cannot decrypt]")
        );
        wanted.q = incomplete;
        assert_eq!(
            backend.task_text_search(&wanted).unwrap().tasks[0].id,
            "FE-2"
        );
        wanted.prefix = None;
        assert_eq!(
            backend.task_text_search(&wanted).unwrap_err().kind(),
            "task_search_content_unavailable"
        );
    }

    #[test]
    fn task_text_search_distinguishes_required_envelopes_from_off_mode_literals() {
        let _key_home = crate::test_support::KeyEnv::new();
        let workspace = "41e43092-7437-48ab-8349-56cdc8cab586";
        let key = WorkspaceKey::from_entropy([85; 32]);
        key.store_for_workspace(workspace).unwrap();
        let key_id = key.key_id();
        let marker = format!("lyenc1.{key_id}.AA");
        let historical = json!({"id":"FE-1", "status":"ready", "title":"решение владельца"});
        let malformed = json!({"id":"FE-2", "status":"ready", "title":marker});
        for mode in ["required", "off"] {
            let server = FakeServer::start_routed_with_capabilities(&[]);
            server.enqueue(
                crate::ENCRYPTION_PATH,
                Reply::json(
                    200,
                    json!({
                        "workspace_id":workspace, "encryption":mode,
                        "key_id":(mode == "required").then_some(&key_id)
                    }),
                ),
            );
            for _ in 0..2 {
                if mode == "off" {
                    server.enqueue(
                        crate::ENCRYPTION_PATH,
                        Reply::json(200, json!({"workspace_id":workspace, "encryption":"off"})),
                    );
                }
                server.enqueue(
                    ITEMS,
                    Reply::json(200, json!({"items":[historical, malformed], "cursor":null})),
                );
            }
            let client = Client::new(&server.url(), "test-key".into())
                .unwrap()
                .configure_content_encryption("agent")
                .unwrap();
            let backend = CloudBackend::new(client, "agent");
            let mut wanted = phrase("решение владельца");
            wanted.prefix = Some("FE-1".into());
            assert_eq!(
                backend.task_text_search(&wanted).unwrap().tasks[0].id,
                "FE-1"
            );

            wanted.prefix = None;
            if mode == "required" {
                assert_eq!(
                    backend.task_text_search(&wanted).unwrap_err().kind(),
                    "task_search_content_unavailable"
                );
            } else {
                wanted.q = marker.clone();
                assert_eq!(
                    backend.task_text_search(&wanted).unwrap().tasks[0].id,
                    "FE-2"
                );
            }
        }
    }

    #[test]
    fn task_text_search_rejects_a_required_envelope_with_a_server_valid_key_id() {
        let server = FakeServer::start_routed_with_capabilities(&[]);
        let workspace = "3f447090-8535-405d-b551-ae105890eb68";
        server.enqueue(
            crate::ENCRYPTION_PATH,
            Reply::json(
                200,
                json!({
                    "workspace_id":workspace, "encryption":"required", "key_id":"server_key-2026"
                }),
            ),
        );
        server.enqueue(
            ITEMS,
            Reply::json(
                200,
                json!({"items":[{
                    "id":"FE-1", "status":"ready", "title":"lyenc1.server_key-2026.AA",
                    "body":"решение владельца"
                }]}),
            ),
        );
        let client = Client::new(&server.url(), "test-key".into())
            .unwrap()
            .configure_content_encryption("agent")
            .unwrap();
        let backend = CloudBackend::new(client, "agent");
        assert_eq!(
            backend
                .task_text_search(&phrase("решение владельца"))
                .unwrap_err()
                .kind(),
            "task_search_content_unavailable"
        );
    }

    #[test]
    fn task_text_search_adapts_across_adjacent_large_imports_and_recovers() {
        let server = FakeServer::start_routed_with_capabilities(&[]);
        let imported = json!({
            "id":"FE-1", "status":"ready", "title":"Imported", "version":1,
            "acceptance":"Ждём решение владельца", "updated_at":"2026-11-29T00:00:01Z",
            "legacy_raw":"x".repeat(16 * 1024 * 1024)
        });
        // Some servers reject oversized pages before sending them; the separate page
        // retry test covers a large 200 response. Down to one item, the DTO must fit.
        for _ in 0..6 {
            server.enqueue(
                ITEMS,
                Reply::json(
                    413,
                    json!({"error":{"code":"too_large","message":"page too large"}}),
                ),
            );
        }
        let mut next_import = imported.clone();
        next_import["id"] = json!("D-2");
        // After the first large page, only a one-record read is safe at the next cursor.
        server.enqueue(
            ITEMS,
            Reply::json(200, json!({"items":[&imported], "cursor":"after-import"})),
        );
        server.enqueue(
            ITEMS,
            Reply::json(
                200,
                json!({"items":[next_import], "cursor":"after-second-import"}),
            ),
        );
        server.enqueue(
            ITEMS,
            Reply::json(
                200,
                json!({"items":[{
                    "id":"FE-2", "status":"ready", "title":"решение владельца", "version":1,
                    "updated_at":"2026-11-29T00:00:02Z"
                }], "cursor":"ordinary-page"}),
            ),
        );
        let ordinary = json!({
            "id":"FE-3", "status":"ready", "title":"обычная задача", "version":1
        });
        server.enqueue(
            ITEMS,
            Reply::json(200, json!({"items":[ordinary], "cursor":null})),
        );
        server.enqueue("/api/v1/registry/items/FE-1", Reply::json(200, imported));
        let backend = CloudBackend::new(
            Client::new(&server.url(), "test-key".into()).unwrap(),
            "agent",
        );
        let mut wanted = phrase("решение владельца");
        wanted.prefix = Some("FE-".into());
        wanted.limit = 1;
        let first = backend.task_text_search(&wanted).unwrap();
        assert_eq!(first.tasks[0].id, "FE-2");
        wanted.cursor = first.cursor;
        let second = backend.task_text_search(&wanted).unwrap();
        assert_eq!(second.tasks[0].id, "FE-1");
        assert_eq!(second.tasks[0].snippet, "Ждём решение владельца");
        assert!(second.cursor.is_none());
        let calls: Vec<_> = server
            .requests()
            .into_iter()
            .map(|call| call.path)
            .collect();
        assert_eq!(
            &calls[6..],
            [
                "/api/v1/registry/items?limit=1",
                "/api/v1/registry/items?cursor=after-import&limit=1",
                "/api/v1/registry/items?cursor=after-second-import&limit=1",
                "/api/v1/registry/items?cursor=ordinary-page&limit=100",
                "/api/v1/registry/items/FE-1",
            ]
        );
    }

    #[test]
    fn task_text_search_rebuilds_a_full_continuation_with_authorized_pages() {
        let server = FakeServer::start_routed_with_capabilities(&[]);
        let tasks: Vec<_> = (1..=402).rev().map(|n| json!({
            "id":format!("FE-{n}"), "status":"ready", "title":"решение владельца", "version":1,
            "updated_at":format!("2026-11-29T00:{:02}:{:02}Z", n / 60, n % 60)
        })).collect();
        // The top hit on the second page loses visibility after the first search.
        for visible in [&tasks[..], &[&tasks[..200], &tasks[201..]].concat()] {
            for (n, page) in visible.chunks(100).enumerate() {
                let cursor = (n + 1 < visible.len().div_ceil(100)).then(|| (n + 1).to_string());
                server.enqueue(
                    ITEMS,
                    Reply::json(200, json!({"items":page, "cursor":cursor})),
                );
            }
        }
        let backend = CloudBackend::new(
            Client::new(&server.url(), "test-key".into()).unwrap(),
            "agent",
        );
        let mut wanted = phrase("решение владельца");
        wanted.limit = 200;
        let first = backend.task_text_search(&wanted).unwrap();
        assert_eq!(first.tasks.len(), 200);
        wanted.cursor = first.cursor;
        let second = backend.task_text_search(&wanted).unwrap();
        assert_eq!(second.tasks.len(), 200);
        assert_eq!(second.tasks[0].id, "FE-201");
        assert_eq!(second.tasks[199].id, "FE-2");
        assert!(second.cursor.is_some());
        let calls = server.requests();
        assert_eq!(calls.len(), 10);
        assert!(
            calls
                .iter()
                .all(|call| call.path.starts_with(&format!("{ITEMS}?")))
        );
    }

    #[test]
    fn task_text_search_discards_a_snapshot_after_failed_reauthorization() {
        let server = FakeServer::start_routed_with_capabilities(&[]);
        let items = json!([
            {"id":"FE-2", "status":"ready", "title":"решение владельца", "version":1},
            {"id":"FE-1", "status":"ready", "title":"решение владельца", "version":1}
        ]);
        for _ in 0..2 {
            server.enqueue(ITEMS, Reply::json(200, json!({"items":items})));
        }
        let item_route = "/api/v1/registry/items/FE-1";
        server.enqueue(
            item_route,
            Reply::json(
                403,
                json!({
                    "error":{"code":"forbidden", "message":"forbidden"}
                }),
            ),
        );
        let backend = CloudBackend::new(
            Client::new(&server.url(), "test-key".into()).unwrap(),
            "agent",
        );
        let mut wanted = phrase("решение владельца");
        wanted.limit = 1;
        wanted.cursor = backend.task_text_search(&wanted).unwrap().cursor;
        assert!(backend.task_text_search(&wanted).is_err());
        let retried = backend.task_text_search(&wanted).unwrap();
        assert_eq!(retried.tasks[0].id, "FE-1");
        let calls: Vec<_> = server
            .requests()
            .into_iter()
            .map(|call| call.path)
            .collect();
        assert_eq!(
            calls,
            [
                "/api/v1/registry/items?limit=100",
                item_route,
                "/api/v1/registry/items?limit=100"
            ]
        );
    }

    #[test]
    fn task_text_search_ready_page_survives_an_oversized_next_record() {
        let first: Vec<_> = (1..=100)
            .map(|n| {
                json!({
                    "id":format!("D-{n}"), "status":"ready", "title":"Ready"
                })
            })
            .collect();
        let next = json!({
            "id":"D-101", "status":"ready", "title":"Imported",
            "legacy_raw":"x".repeat(16 * 1024 * 1024)
        });
        let mut all = first.clone();
        all.push(next);
        let server = FakeServer::start_routed_with_capabilities(&[]);
        const PAGE: &str = "/api/v1/registry/ready?area=general&limit=100";
        server.enqueue(
            "/api/v1/registry/ready?area=general&limit=101",
            Reply::json(200, json!(all)),
        );
        server.enqueue(PAGE, Reply::json(200, json!(first)));
        let backend = CloudBackend::new(
            Client::new(&server.url(), "test-key".into()).unwrap(),
            "agent",
        );
        let (tasks, has_more) = backend.ready_task_page(Some("general"), 100).unwrap();
        assert_eq!(tasks.len(), 100);
        assert!(tasks.iter().all(|task| task.title == "Ready"));
        assert!(has_more);
        assert_eq!(
            server
                .requests()
                .iter()
                .map(|call| call.path.as_str())
                .collect::<Vec<_>>(),
            [PAGE]
        );
    }

    #[test]
    fn task_text_search_on_a_legacy_server_and_ready_list_page_limit() {
        let server = FakeServer::start_routed_with_capabilities(&[]);
        server.enqueue(
            "/api/v1/registry/items",
            Reply::json(
                200,
                json!({
                    "items": [
                {"id":"D-01","status":"blocked","title":"Другая задача"},
                {"id":"D-2","status":"blocked","title":"Задача заблокирована"}
                    ],
                    "cursor": null,
                }),
            ),
        );
        let backend = CloudBackend::new(
            Client::new(&server.url(), "test-key".into()).unwrap(),
            "agent",
        );
        let mut wanted = phrase("blocked");
        wanted.prefix = Some("d-0".into());
        let page = backend.task_text_search(&wanted).unwrap();
        assert_eq!(page.tasks.len(), 1);
        assert_eq!(page.tasks[0].snippet, "blocked");
        assert_eq!(page.tasks[0].status, "open");
        for (count, expected) in [(100, true), (99, false)] {
            let rows: Vec<_> = (1..=count)
                .map(|n| {
                    json!({
                        "id":format!("D-{n}"),"status":"ready","title":"Ready"
                    })
                })
                .collect();
            server.enqueue("/api/v1/registry/ready", Reply::json(200, json!(rows)));
            let (tasks, has_more) = backend.ready_task_page(Some("general"), 100).unwrap();
            assert_eq!(tasks.len(), count);
            assert_eq!(has_more, expected);
        }
        let calls: Vec<_> = server
            .requests()
            .into_iter()
            .map(|call| call.path)
            .collect();
        assert_eq!(
            calls,
            [
                "/api/v1/registry/items?limit=100",
                "/api/v1/registry/ready?area=general&limit=100",
                "/api/v1/registry/ready?area=general&limit=100"
            ]
        );
    }
    #[test]
    fn bad_queries_do_not_call_transport() {
        let backend = CloudBackend::new(Recording::default(), "agent");
        assert!(search(&backend, &json!({"limit":201}), false).is_err());
        assert!(search(&backend, &json!({"q":"x"}), true).is_err());
        assert!(backend.transport.0.lock().unwrap().is_empty());
    }
    #[test]
    fn string_registry_reads_preserve_area_prefixes_and_canonicalize_numeric_aliases() {
        let backend = CloudBackend::new(Recording::default(), "agent");
        item_by_id(&backend, "FE-0319", false).unwrap();
        item_by_id(&backend, "G-SG-0012", true).unwrap();
        item_by_id(&backend, "0012", false).unwrap();
        item_by_id(&backend, "D-0012", false).unwrap();
        let calls = backend.transport.0.lock().unwrap();
        assert_eq!(calls[0].path, "/api/v1/registry/items/FE-0319");
        assert_eq!(calls[1].path, "/api/v1/registry/items/G-SG-0012/blockers");
        assert_eq!(calls[2].path, "/api/v1/registry/items/D-12");
        assert_eq!(calls[3].path, "/api/v1/registry/items/D-0012");
    }

    #[test]
    fn area_prefixed_link_preserves_both_identities_idempotency_and_version() {
        let mut backend = CloudBackend::new(Recording::default(), "agent");
        let key = "01K00000000000000000000000";
        backend
            .registry_link_by_id("me", "FE-0319", "G-SG-0012", "blocks", 4, key)
            .unwrap();
        let calls = backend.transport.0.lock().unwrap();
        assert_eq!(calls[0].path, "/api/v1/registry/items/FE-0319/links");
        assert_eq!(calls[0].key.as_deref(), Some(key));
        assert_eq!(calls[0].body.as_ref().unwrap()["to_item_id"], "G-SG-0012");
        assert_eq!(calls[0].body.as_ref().unwrap()["expected_version"], 4);
    }

    #[test]
    fn invalid_string_ids_never_reach_the_transport() {
        let backend = CloudBackend::new(Recording::default(), "agent");
        for id in ["", "0", "FE-0000", "fe-1", "FE-1/path", "../D-1", "G--SG-1"] {
            assert!(item_by_id(&backend, id, false).is_err(), "{id}");
        }
        assert!(backend.transport.0.lock().unwrap().is_empty());
    }

    #[test]
    fn link_preserves_idempotency_and_version() {
        let backend = CloudBackend::new(Recording::default(), "agent");
        let key = "01K00000000000000000000000";
        link_by_id(&backend, "me", "D-1", "D-2", "blocks", 4, key).unwrap();
        let calls = backend.transport.0.lock().unwrap();
        assert_eq!(calls[0].key.as_deref(), Some(key));
        assert_eq!(calls[0].body.as_ref().unwrap()["expected_version"], 4);
    }
}
