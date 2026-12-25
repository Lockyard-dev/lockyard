// Copyright 2026 The Lockyard Authors. Licensed under the Apache License, Version 2.0.

//! Client of the Lockyard Cloud protocol: a synchronous HTTP transport and a [`CloudBackend`] on top.
//!
//! [`Transport`] is the seam between the two. Over HTTP it is [`Client`]; the `lockyard agent` process
//! offers the same seam over its socket, and tests replace it with a fake.

mod backend;
pub mod catalog;
mod catalog_client;
mod commit_evidence;
mod crypto;
pub mod device;
pub mod sse;

pub mod protocol;
mod registry;
pub use registry::TaskSearchCache;
mod repository;
pub mod revocations;
mod signed_results;
mod status;
#[cfg(test)]
mod test_support;

pub use backend::{CloudBackend, checks as decode_checks};
pub use commit_evidence::commit_names_file;
pub use crypto::{CONTENT_FIELDS, FieldRule, WorkspaceKey, route_matches, transform_fields};
pub use protocol::{NegotiatedProtocol, PendingRepair, PendingWrite, Problem, ProtocolRange};
pub use repository::RepositoryTransport;

const ENCRYPTION_PATH: &str = "/api/v1/workspace/encryption";

/// Decode the presence list using the same compatibility projection as CloudBackend.
pub fn decode_presence(value: Value) -> Result<Vec<lockyard_core::proto::Presence>, ClientError> {
    backend::list(value, &["sessions", "presence", "items"])
}

/// Decode both the server's event array and legacy wrapped event lists.
pub fn decode_events(value: Value) -> Result<lockyard_core::proto::EventPage, ClientError> {
    Ok(lockyard_core::proto::EventPage {
        events: backend::list(value, &["events", "items"])?,
    })
}

/// Workspace-level content encryption state returned by the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceEncryption {
    pub encryption: String,
    pub key_id: Option<String>,
    pub workspace_id: String,
}

use lockyard_core::Error as CoreError;
use lockyard_core::proto::PathCheck;
use lockyard_core::zones::Conflict;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::VecDeque;
use std::collections::hash_map::RandomState;
use std::fmt;
use std::hash::BuildHasher;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// A write is sent at most this many times with one key.
const WRITE_ATTEMPTS: u32 = 3;
/// A retry waits at most this long, whatever `Retry-After` says. A caller with more patience loops.
pub(crate) const MAX_RETRY_WAIT: Duration = Duration::from_secs(5);
/// Reserve time for the next request after a `Retry-After` pause.
const RETRY_ROUND_TRIP_ESTIMATE: Duration = Duration::from_secs(1);
/// Longest wait of a long poll, in seconds.
pub const MAX_POLL_WAIT_SECONDS: u64 = 25;

/// The error envelope of the protocol, with the status and `Retry-After` of its response.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ApiError {
    pub status: u16,
    pub code: String,
    pub message: String,
    pub details: Value,
    pub retry_after: Option<u64>,
}

impl ApiError {
    /// Reads a failed response. A body that is not the envelope becomes the message.
    pub fn parse(status: u16, body: &str, retry_after: Option<u64>) -> Self {
        protocol::parse_api_error(status, body, retry_after).unwrap_or_else(|_| Self {
            status,
            code: "protocol_response_invalid".into(),
            message: "contradictory or malformed cloud error envelope".into(),
            retry_after,
            ..Self::default()
        })
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(message) = task_area_error(self) {
            f.write_str(&message)
        } else if self.message.is_empty() {
            write!(f, "HTTP {}", self.status)
        } else {
            f.write_str(&self.message)
        }
    }
}

/// Keep stable error codes and details while explaining task-path failures to a person.
pub(crate) fn task_area_error(error: &ApiError) -> Option<String> {
    let detail = |name: &str| {
        error
            .details
            .get(name)
            .and_then(Value::as_str)
            .unwrap_or("?")
    };
    Some(match error.code.as_str() {
        "agent_product_conflict" => "Продукт агента конфликтует с привязанным именем сессии (agent_product_conflict); используй своё имя сессии или освободи прежнюю привязку через lockyard cloud release-session <имя>.".into(),
        "session_name_bound" => "имя сессии закреплено за другим ключом; вероятно, файл ключа по умолчанию подменён; верни ключ агента или освободи имя: lockyard cloud release-session <имя>".into(),
        "task_paths_required" => "Задаче нужны файлы или каталоги, которых она касается. Передай --path <путь> [--path <путь> …] в CLI или paths: [\"репозиторий/файл\"] в MCP, относительно корня рабочего места.".into(),
        "task_paths_span_repositories" => {
            let roots = error.details.get("roots").and_then(Value::as_array)
                .map(|roots| roots.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", "))
                .filter(|roots| !roots.is_empty()).unwrap_or_else(|| "не указаны сервером".into());
            format!("Пути задачи относятся к нескольким репозиториям: {roots}; заведи по одной задаче на репозиторий (create one task per repository).")
        }
        "commit_not_in_dev" => "Коммит не входит в историю ветки dev (commit_not_in_dev). Запушьте его в dev репозитория задачи и пересдайте задачу.".into(),
        "commit_outside_task_repository" => "Коммит указан для другого репозитория (commit_outside_task_repository). Пересдайте задачу с коммитом из её репозитория.".into(),
        "commit_evidence_invalid" => "Некорректное доказательство коммита (commit_evidence_invalid). Пересдайте задачу с evidence в формате <полный SHA>:<путь к файлу в коммите>.".into(),
        "commit_reachability_unknown" => "Сервер не смог проверить, входит ли коммит в историю dev (commit_reachability_unknown). Проверьте доступ сервера к репозиторию. Если evidence шифруется, пересдайте задачу с полным SHA, затем повторите приёмку.".into(),
        "area_mismatch" => format!("Указанная область не соответствует файлам задачи. Область по путям: {}. Убери --area / area или укажи эту область.", detail("derived")),
        "area_closed" => "Эта область закрыта для новых задач. Укажи пути файлов задачи и используй открытую область.".into(),
        "area_template_conflict" => format!("Не удалось автоматически создать область для {}: ключ или префикс {} уже занят областью {}. Ведущий должен явно добавить корень репозитория в подходящую область.", detail("root"), detail("prefix"), detail("existing_area")),
        _ => return None,
    })
}

/// Why a call failed. Crosses the agent socket as JSON.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientError {
    /// A stable protocol failure without an invented HTTP status.
    Protocol(Problem),
    /// The exact mutation is retained until its outcome can be reconciled.
    OutcomeUnknown(Box<PendingWrite>),
    Invalid(String),
    /// 401.
    Unauthorized(ApiError),
    /// 403.
    Denied(ApiError),
    /// 404, also for a record of another workspace.
    NotFound(ApiError),
    /// 409.
    Conflict(ApiError),
    /// 412: the caller's fence is out of date.
    StaleFence(ApiError),
    /// 429.
    RateLimited(ApiError),
    /// 503: coordination writes are frozen.
    Frozen(ApiError),
    /// Any other status.
    Http(ApiError),
    /// The server did not answer.
    Transport(String),
    /// An in-memory send or a local journal transaction is already active.
    JournalBusy,
    /// The server answered with something unreadable.
    Decode(String),
}

impl ClientError {
    /// Sorts a failed response by status.
    pub fn from_api(error: ApiError) -> Self {
        if error.status == 429 && error.code != "rate_limited" {
            return Self::Http(error);
        }
        match error.status {
            401 => Self::Unauthorized(error),
            403 => Self::Denied(error),
            404 => Self::NotFound(error),
            409 => Self::Conflict(error),
            412 => Self::StaleFence(error),
            429 => Self::RateLimited(error),
            503 => Self::Frozen(error),
            _ => Self::Http(error),
        }
    }

    /// True when the same request may work later, so an outbox entry stays queued.
    pub fn is_outage(&self) -> bool {
        match self {
            Self::Transport(_) | Self::JournalBusy => true,
            Self::Frozen(error) => matches!(
                error.code.as_str(),
                "" | "frozen" | "server_draining" | "temporarily_unavailable" | "unavailable"
            ),
            Self::Unauthorized(_) => false,
            Self::Http(error) => {
                (error.code.is_empty() || error.code == "unavailable")
                    && (error.status >= 500 || (300..400).contains(&error.status))
            }
            Self::Decode(_) => true,
            _ => false,
        }
    }

    /// Seconds the server asked to wait.
    pub fn retry_after(&self) -> Option<u64> {
        match self {
            Self::Frozen(error) | Self::RateLimited(error) | Self::Http(error) => error.retry_after,
            _ => None,
        }
    }

    /// Explain a stale auto-area write even when its refusal came through an older
    /// daemon. Preserve the wire variant and metadata; HTTP and backend layers may
    /// safely apply this more than once.
    pub(crate) fn explain_task_create_refusal(&mut self, call: &Call) -> bool {
        let error = match self {
            Self::Unauthorized(error)
            | Self::Denied(error)
            | Self::NotFound(error)
            | Self::Conflict(error)
            | Self::StaleFence(error)
            | Self::RateLimited(error)
            | Self::Frozen(error)
            | Self::Http(error) => error,
            _ => return false,
        };
        if !task_create_missing_legacy_area(call, error) {
            return false;
        }
        const EXPLANATION: &str = "Сервер отклонил создание задачи без области: он больше не подтверждает поддержку paths. Повтори команду с --area <область> в CLI или area в MCP. Запрос автоматически не повторялся. Ответ сервера: ";
        if !error.message.starts_with(EXPLANATION) {
            error.message = format!("{EXPLANATION}{}", error.message);
        }
        true
    }
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol(problem) => write!(f, "{}: {}", problem.code, problem.detail),
            Self::OutcomeUnknown(pending) => {
                write!(f, "outcome_unknown: {}", pending.cause_code)?;
                if let Some(diagnostic) = &pending.diagnostic {
                    write!(f, ": {diagnostic}")?;
                }
                Ok(())
            }
            Self::Invalid(text) | Self::Transport(text) | Self::Decode(text) => f.write_str(text),
            Self::JournalBusy => f.write_str("pending journal is busy"),
            Self::Unauthorized(error)
            | Self::Denied(error)
            | Self::NotFound(error)
            | Self::Conflict(error)
            | Self::StaleFence(error)
            | Self::RateLimited(error)
            | Self::Frozen(error) => error.fmt(f),
            Self::Http(error) => write!(f, "cloud returned HTTP {}: {error}", error.status),
        }
    }
}

impl std::error::Error for ClientError {}

/// Holders named by a 409, if the response lists any.
fn holders(error: &ApiError) -> Vec<Conflict> {
    let Some(list) = error.details.get("conflicts").and_then(Value::as_array) else {
        return Vec::new();
    };
    list.iter()
        .filter_map(|entry| serde_json::from_value(entry.clone()).ok())
        .collect()
}

impl From<ClientError> for CoreError {
    fn from(error: ClientError) -> Self {
        if let Some(problem) = error.problem() {
            return Self::Cloud {
                code: problem.code,
                status: problem.status,
                details: problem.details,
                message: problem.detail,
            };
        }
        match error {
            ClientError::Protocol(_) | ClientError::OutcomeUnknown(_) => {
                unreachable!("protocol problem handled above")
            }
            ClientError::Invalid(text) => Self::Invalid(text),
            ClientError::Unauthorized(error) => {
                Self::Denied(format!("the server refused the token: {error}"))
            }
            ClientError::Denied(error) => Self::Denied(error.to_string()),
            ClientError::NotFound(error) => Self::NotFound(error.to_string()),
            ClientError::Conflict(error) => {
                if error
                    .message
                    .to_ascii_lowercase()
                    .contains("message key was reused")
                {
                    return Self::Invalid(
                        "message key was reused with a different body; use a new message key"
                            .into(),
                    );
                }
                let conflicts = holders(&error);
                if conflicts.is_empty() {
                    Self::Contended(contended_text(&error))
                } else {
                    Self::Conflict(conflicts)
                }
            }
            ClientError::StaleFence(error) => Self::StaleFence(error.to_string()),
            ClientError::Frozen(error) => Self::Frozen(error.to_string()),
            ClientError::RateLimited(error) => Self::Unavailable(format!("rate limited: {error}")),
            ClientError::Http(error) if error.status == 400 || error.status == 422 => {
                Self::Invalid(error.to_string())
            }
            ClientError::Http(error) => Self::Unavailable(error.to_string()),
            ClientError::Transport(text) => Self::Unavailable(text),
            ClientError::JournalBusy => Self::Unavailable("pending journal is busy".into()),
            ClientError::Decode(text) => Self::Protocol(text),
        }
    }
}

fn contended_text(error: &ApiError) -> String {
    let mut text = error.to_string();
    if let Some(version) = error.details.get("version") {
        text.push_str(&format!(" (current version {version})"));
    }
    if let Some(first) = error.details.get("priority_of") {
        text.push_str(&format!(" (reserved for {first})"));
    }
    text
}

/// One request of the protocol.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Call {
    pub session: String,
    pub method: String,
    pub path: String,
    /// Repository scope for zone operations. Empty means the legacy namespace; absent is aggregate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Value>,
    /// Idempotency key. Required on every write.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default)]
    pub long_poll: bool,
    /// How long the caller can wait for this call, including retries, in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline_ms: Option<u64>,
    /// Keep frozen bytes until the caller has durably completed its outbox entry.
    #[serde(default)]
    pub defer_pending_ack: bool,
    /// Per-attempt HTTP timeout (milliseconds). Crosses the agent wire so the daemon can bound
    /// the ureq request itself, not only the caller's socket wait.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_timeout_ms: Option<u64>,
    /// Process-local cancellation shared by the live members of one status generation. This is
    /// deliberately absent from RPC/HTTP serialization, including with older agents and CLIs.
    #[serde(skip)]
    pub cancellation: Option<Cancellation>,
    /// Process-local registry search reads report inaccessible searchable content as an error.
    #[serde(skip)]
    pub strict_task_search_read: bool,
}

/// Cancellation of process-local read work. Clones refer to the same generation; separate
/// generations must use separate tokens so one disconnected peer cannot cancel another caller.
#[derive(Debug, Clone, Default)]
pub struct Cancellation(Arc<AtomicBool>);

impl PartialEq for Cancellation {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Cancellation {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.0.store(true, Ordering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }

    fn check(&self) -> Result<(), ClientError> {
        if self.is_cancelled() {
            Err(ClientError::Transport("local read cancelled".into()))
        } else {
            Ok(())
        }
    }
}

impl Call {
    pub(crate) fn check_cancelled(&self) -> Result<(), ClientError> {
        self.cancellation
            .as_ref()
            .map_or(Ok(()), Cancellation::check)
    }

    pub(crate) fn wait(&self, duration: Duration) -> Result<(), ClientError> {
        let started = Instant::now();
        loop {
            self.check_cancelled()?;
            let remaining = duration.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                return Ok(());
            }
            std::thread::sleep(if self.cancellation.is_some() {
                remaining.min(Duration::from_millis(10))
            } else {
                remaining
            });
        }
    }

    /// A read.
    pub fn get(session: &str, path: String) -> Self {
        Self {
            session: session.into(),
            method: "GET".into(),
            path,
            ..Self::default()
        }
    }

    /// A write under a fresh idempotency key.
    pub fn write(session: &str, method: &str, path: String, body: Value) -> Self {
        Self {
            session: session.into(),
            method: method.into(),
            path,
            body: Some(body),
            key: Some(ulid()),
            ..Self::default()
        }
    }

    /// True when this call changes server state. Only `zones/check` is a POST that reads.
    pub fn is_write(&self) -> bool {
        !matches!(self.method.as_str(), "GET" | "HEAD")
            && !(self.method == "POST"
                && self.path.split('?').next() == Some("/api/v1/zones/check"))
    }
}

/// Process-local registry response metadata; never added to CLI/agent frames or JSON bodies.
pub struct StatusRegistryPage {
    /// Keep error metadata so an unconfirmed filtered refusal still honors Retry-After.
    pub value: Result<Value, ClientError>,
    pub assignee_session_supported: bool,
}

pub(crate) const REGISTRY_ASSIGNEE_SESSION: &str = "registry_assignee_session_v1";
pub(crate) const REGISTRY_AUTO_AREA: &str = "registry_auto_area_v1";
pub(crate) const MAIL_OPEN_V1: &str = "mail_open_v1";
pub(crate) const SOFT_ZONES_V1: &str = "soft_zones_v1";

/// How requests reach the server.
pub trait Transport: Send + Sync {
    /// Offline journal retirement and refresh; background services call this periodically.
    fn maintain_pending(&self) -> Result<(), ClientError> {
        Ok(())
    }

    /// The exact operation has durable evidence outside the active replay queue.
    fn write_is_parked(&self, _call: &Call) -> bool {
        false
    }

    /// Explicit discovery on background / send paths only, never on status or renew.
    fn mail_push_v1(&self, _session: &str) -> Result<bool, ClientError> {
        Ok(false)
    }
    fn renegotiate_mail_push(&self, session: &str) -> Result<bool, ClientError> {
        self.mail_push_v1(session)
    }
    /// A connected daemon owns the subscription even if it predates zone wait RPC.
    fn owns_event_stream(&self) -> bool {
        false
    }
    /// Recover an exact registry create from the pending journal, if still retained.
    fn prepare_task_create(&self, call: &Call, _explicit_key: bool) -> Result<Call, ClientError> {
        Ok(call.clone())
    }
    /// A daemon can wait on its existing SSE stream without opening a competing subscription.
    fn wait_zone_free(
        &self,
        _session: &str,
        _path: &str,
        _timeout: Duration,
    ) -> Option<Result<bool, ClientError>> {
        None
    }
    fn event_stream_sessions(
        &self,
        session: &str,
        _sessions: &[String],
        after: i64,
        _interrupt: Arc<AtomicBool>,
    ) -> Result<sse::EventStream, ClientError> {
        self.event_stream(session, after)
    }
    fn event_stream(&self, _session: &str, _after: i64) -> Result<sse::EventStream, ClientError> {
        Err(ClientError::Transport("mail_push_v1 is unsupported".into()))
    }
    /// Decode errors mean structurally skippable events. Key/authentication failures
    /// must use another error variant so consumers retry without advancing a cursor.
    fn decode_stream_event(
        &self,
        _event: &mut lockyard_core::proto::Event,
    ) -> Result<(), ClientError> {
        Ok(())
    }

    fn call(&self, call: &Call) -> Result<Value, ClientError>;

    /// Confirm that an omitted claim/queue mode is accepted and defaulted by the server.
    /// Socket transports must require a new agent capability, not just forward discovery
    /// through an older process that cannot preserve server-default semantics.
    fn soft_zones_v1(&self, _session: &str) -> Result<bool, ClientError> {
        Ok(false)
    }

    /// Already-negotiated support only. Agent Ping must never start discovery or block on it.
    fn cached_soft_zones_v1(&self) -> bool {
        false
    }

    /// Negotiate whether task creation accepts paths and derives their area on the server.
    /// Custom transports retain the legacy contract unless they explicitly confirm support.
    fn registry_auto_area(&self, _session: &str) -> Result<bool, ClientError> {
        Ok(false)
    }

    /// Whether this transport can try server-side search. The caller still checks the
    /// authenticated metadata response before sending the phrase. Discovery shares the search budget.
    fn registry_task_search(
        &self,
        _session: &str,
        _deadline: Instant,
        _cancellation: &Cancellation,
    ) -> Result<bool, ClientError> {
        Ok(false)
    }

    fn delegated_task_search(
        &self,
        _session: &str,
        _query: &lockyard_core::task_search::TaskSearch,
    ) -> Option<lockyard_core::Result<lockyard_core::task_search::TaskSearchPage>> {
        None
    }

    fn task_search_cache(&self) -> Option<&TaskSearchCache> {
        None
    }

    /// Whether negotiated capabilities include per-reader open inbox (`mail_open_v1`).
    /// Existing, unexpired negotiation / header observation only — must not initiate discovery.
    fn mail_open_v1(&self, _session: &str) -> Result<bool, ClientError> {
        Ok(false)
    }

    /// Same as [`Self::mail_open_v1`], bounded by `timeout` for local agent pings.
    fn mail_open_v1_within(
        &self,
        session: &str,
        timeout: std::time::Duration,
    ) -> Result<bool, ClientError> {
        let _ = timeout;
        self.mail_open_v1(session)
    }

    /// Existing, unexpired negotiation knowledge only; this must not initiate discovery.
    fn status_registry_assignee_supported(
        &self,
        _deadline: Instant,
        _cancellation: Option<&Cancellation>,
    ) -> bool {
        false
    }

    /// Capture the capability from this response, independently of the negotiated capability.
    /// Older/custom transports retain the complete local-filtering path by default.
    fn status_registry_call(&self, call: &Call) -> Result<StatusRegistryPage, ClientError> {
        self.call(call).map(|value| StatusRegistryPage {
            value: Ok(value),
            assignee_session_supported: false,
        })
    }

    /// True only when every successful scoped read independently verifies the server's namespace
    /// echo. Older agent sockets establish that capability only through the explicit probe.
    fn verifies_repository_reads(&self) -> bool {
        false
    }

    /// Conservative current server time from an authenticated HTTP Date, advanced monotonically.
    /// This is for discarding leases, never for extending their validity.
    fn server_time_upper_bound(&self) -> Option<i64> {
        None
    }

    /// Called only after a durable caller has committed its successful outbox receipt.
    fn acknowledge_write(&self, _call: &Call) -> Result<(), ClientError> {
        Ok(())
    }

    /// Named zones are expanded at the same authenticated SDK boundary as their catalog.
    fn catalog_expand(&self, call: &Call, names: &[String]) -> Result<Vec<String>, ClientError> {
        let catalog = self.call(call)?;
        // Transports must explicitly provide their authenticated/legacy adapter. The default
        // accepts only the strict local schema and never infers trust from serialized markers.
        let catalog = lockyard_core::catalog::ZoneCatalogV1::from_json(&catalog.to_string())
            .map_err(|error| protocol::local(error.code(), error.code()))?;
        catalog
            .expand(names)
            .map_err(|error| protocol::local(error.code(), error.code()))
    }

    /// A check answered without a server round trip, when this transport can do that.
    fn fast_check(
        &self,
        _session: &str,
        _paths: &[String],
    ) -> Option<Result<Vec<PathCheck>, ClientError>> {
        None
    }

    /// An unread count answered without a server round trip. `Some(Ok(None))` means unknown.
    fn fast_unread(&self, _session: &str) -> Option<Result<Option<i64>, ClientError>> {
        None
    }

    /// Only an already-warm daemon pool may overlap claims with the other status reads.
    /// Direct and restarted/cold transports read claims first to establish one connection.
    fn status_reads_parallel(&self) -> bool {
        false
    }

    /// After a cold claims read, may the remaining sections run side by side? A long-lived pool
    /// (the agent) keeps the extra connections for later reads. A one-shot direct client would pay
    /// a fresh connection set-up per parallel section and reads them in sequence instead.
    fn status_followups_parallel(&self) -> bool {
        true
    }

    /// Interrupt status pagination and Retry-After waits once every local caller is gone.
    fn status_cancelled(&self) -> bool {
        false
    }
}

impl<T: Transport + ?Sized> Transport for Arc<T> {
    fn maintain_pending(&self) -> Result<(), ClientError> {
        (**self).maintain_pending()
    }

    fn write_is_parked(&self, call: &Call) -> bool {
        (**self).write_is_parked(call)
    }

    fn mail_push_v1(&self, session: &str) -> Result<bool, ClientError> {
        (**self).mail_push_v1(session)
    }
    fn renegotiate_mail_push(&self, session: &str) -> Result<bool, ClientError> {
        (**self).renegotiate_mail_push(session)
    }
    fn owns_event_stream(&self) -> bool {
        (**self).owns_event_stream()
    }
    fn prepare_task_create(&self, call: &Call, explicit_key: bool) -> Result<Call, ClientError> {
        (**self).prepare_task_create(call, explicit_key)
    }
    fn wait_zone_free(
        &self,
        session: &str,
        path: &str,
        timeout: Duration,
    ) -> Option<Result<bool, ClientError>> {
        (**self).wait_zone_free(session, path, timeout)
    }
    fn event_stream_sessions(
        &self,
        session: &str,
        sessions: &[String],
        after: i64,
        interrupt: Arc<AtomicBool>,
    ) -> Result<sse::EventStream, ClientError> {
        (**self).event_stream_sessions(session, sessions, after, interrupt)
    }
    fn event_stream(&self, session: &str, after: i64) -> Result<sse::EventStream, ClientError> {
        (**self).event_stream(session, after)
    }
    fn decode_stream_event(
        &self,
        event: &mut lockyard_core::proto::Event,
    ) -> Result<(), ClientError> {
        (**self).decode_stream_event(event)
    }

    fn soft_zones_v1(&self, session: &str) -> Result<bool, ClientError> {
        (**self).soft_zones_v1(session)
    }
    fn cached_soft_zones_v1(&self) -> bool {
        (**self).cached_soft_zones_v1()
    }
    fn registry_auto_area(&self, session: &str) -> Result<bool, ClientError> {
        (**self).registry_auto_area(session)
    }
    fn registry_task_search(
        &self,
        session: &str,
        deadline: Instant,
        cancellation: &Cancellation,
    ) -> Result<bool, ClientError> {
        (**self).registry_task_search(session, deadline, cancellation)
    }
    fn delegated_task_search(
        &self,
        session: &str,
        query: &lockyard_core::task_search::TaskSearch,
    ) -> Option<lockyard_core::Result<lockyard_core::task_search::TaskSearchPage>> {
        (**self).delegated_task_search(session, query)
    }
    fn task_search_cache(&self) -> Option<&TaskSearchCache> {
        (**self).task_search_cache()
    }
    fn mail_open_v1(&self, session: &str) -> Result<bool, ClientError> {
        (**self).mail_open_v1(session)
    }
    fn mail_open_v1_within(&self, session: &str, timeout: Duration) -> Result<bool, ClientError> {
        (**self).mail_open_v1_within(session, timeout)
    }
    fn status_registry_assignee_supported(
        &self,
        deadline: Instant,
        cancellation: Option<&Cancellation>,
    ) -> bool {
        (**self).status_registry_assignee_supported(deadline, cancellation)
    }
    fn status_registry_call(&self, call: &Call) -> Result<StatusRegistryPage, ClientError> {
        (**self).status_registry_call(call)
    }
    fn verifies_repository_reads(&self) -> bool {
        (**self).verifies_repository_reads()
    }
    fn server_time_upper_bound(&self) -> Option<i64> {
        (**self).server_time_upper_bound()
    }
    fn call(&self, call: &Call) -> Result<Value, ClientError> {
        (**self).call(call)
    }

    fn acknowledge_write(&self, call: &Call) -> Result<(), ClientError> {
        (**self).acknowledge_write(call)
    }

    fn catalog_expand(&self, call: &Call, names: &[String]) -> Result<Vec<String>, ClientError> {
        (**self).catalog_expand(call, names)
    }

    fn fast_check(
        &self,
        session: &str,
        paths: &[String],
    ) -> Option<Result<Vec<PathCheck>, ClientError>> {
        (**self).fast_check(session, paths)
    }

    fn fast_unread(&self, session: &str) -> Option<Result<Option<i64>, ClientError>> {
        (**self).fast_unread(session)
    }

    fn status_reads_parallel(&self) -> bool {
        (**self).status_reads_parallel()
    }

    fn status_followups_parallel(&self) -> bool {
        (**self).status_followups_parallel()
    }

    fn status_cancelled(&self) -> bool {
        (**self).status_cancelled()
    }
}

type ReplicaResolver = Box<dyn Fn(Option<&str>, Option<&str>) -> Option<String> + Send + Sync>;

pub(crate) struct ContentEncryption {
    enabled: bool,
    workspace: Option<String>,
    key: Option<WorkspaceKey>,
}

/// HTTP transport. The token is passed in by the caller and never stored by this crate.
pub struct Client {
    base_url: String,
    token: String,
    agent: ureq::Agent,
    poll_agent: ureq::Agent,
    workspace: Option<String>,
    content_key: Option<WorkspaceKey>,
    /// Key id from the workspace encryption setting; disk keys must match when set.
    expected_key_id: Option<String>,
    live_encryption: Mutex<Option<WorkspaceEncryption>>,
    encryption_enabled: bool,
    expected_e2ee_workspace: Option<String>,
    protocol_state: std::sync::Mutex<protocol::ProtocolState>,
    protocol_discovery: Mutex<()>,
    registry_auto_area_observed: AtomicBool,
    mail_open_v1_observed: AtomicBool,
    pending_journal: Option<protocol::PendingJournal>,
    check_pending_encryption_policy: bool,
    check_live_write_encryption_policy: bool,
    status_protocol_cache: Option<std::path::PathBuf>,
    catalog_cache_root: Option<std::path::PathBuf>,
    server_clock: std::sync::Mutex<Option<(i64, Instant)>>,
    trusted_replica: ReplicaResolver,
    http_workers: HttpWorkers,
    task_search_cache: TaskSearchCache,
}

/// Optional process-wide admission for this client's HTTP pool. The permit covers reading the
/// response body as well as the handshake/headers; waiting consumes the caller's existing deadline.
struct HttpWorkers {
    limit: usize,
    active: Mutex<ActiveHttpWorkers>,
    available: Condvar,
}

#[derive(Default)]
struct ActiveHttpWorkers {
    general: usize,
    write: bool,
    poll: bool,
    next_ticket: u64,
    waiting: VecDeque<u64>,
}

#[derive(Clone, Copy)]
enum HttpWorkerLane {
    General,
    Write,
    Poll,
}

impl HttpWorkers {
    fn remove_ticket(&self, active: &mut ActiveHttpWorkers, ticket: &mut Option<u64>) {
        if let Some(ticket) = ticket.take() {
            active.waiting.retain(|queued| *queued != ticket);
            self.available.notify_all();
        }
    }

    fn acquire(
        &self,
        call: &Call,
        budget: Option<Duration>,
    ) -> Result<HttpWorker<'_>, ClientError> {
        let started = Instant::now();
        let mut active = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut ticket = None;
        loop {
            if let Err(error) = call.check_cancelled() {
                self.remove_ticket(&mut active, &mut ticket);
                return Err(error);
            }
            if budget.is_some_and(|budget| started.elapsed() >= budget) {
                self.remove_ticket(&mut active, &mut ticket);
                return Err(ClientError::Transport(
                    "call deadline elapsed waiting for an HTTP worker".into(),
                ));
            }
            // A bounded daemon pool always retains one worker for outbox writes and one for
            // the event long poll. Ordinary clients are uncapped; tiny test/custom pools retain
            // their existing cap without claiming reservations that cannot fit.
            let reserved = self.limit != usize::MAX && self.limit >= 3;
            let general_limit = self.limit - if reserved { 2 } else { 0 };
            let lane = if reserved && call.is_write() && !active.write {
                self.remove_ticket(&mut active, &mut ticket);
                active.write = true;
                Some(HttpWorkerLane::Write)
            } else if reserved && call.long_poll && !active.poll {
                self.remove_ticket(&mut active, &mut ticket);
                active.poll = true;
                Some(HttpWorkerLane::Poll)
            } else if self.limit == usize::MAX {
                // Preserve the historical direct-client policy without ticket bookkeeping.
                active.general += 1;
                Some(HttpWorkerLane::General)
            } else {
                let own_ticket = match ticket {
                    Some(ticket) => ticket,
                    None => {
                        let next = active.next_ticket;
                        active.next_ticket = next.wrapping_add(1);
                        active.waiting.push_back(next);
                        ticket = Some(next);
                        next
                    }
                };
                // New section reads and upkeep cannot overtake already queued status work.
                // Reserved writes/polls may bypass this queue; borrowing general capacity does
                // follow it, and a later reserved admission removes its old general ticket.
                if active.general < general_limit && active.waiting.front() == Some(&own_ticket) {
                    active.waiting.pop_front();
                    ticket = None;
                    active.general += 1;
                    self.available.notify_all();
                    Some(HttpWorkerLane::General)
                } else {
                    None
                }
            };
            if let Some(lane) = lane {
                return Ok(HttpWorker {
                    workers: self,
                    lane,
                });
            }
            active = if let Some(budget) = budget {
                let remaining = budget.saturating_sub(started.elapsed());
                if remaining.is_zero() {
                    self.remove_ticket(&mut active, &mut ticket);
                    return Err(ClientError::Transport(
                        "call deadline elapsed waiting for an HTTP worker".into(),
                    ));
                }
                self.available
                    .wait_timeout(
                        active,
                        if call.cancellation.is_some() {
                            remaining.min(Duration::from_millis(10))
                        } else {
                            remaining
                        },
                    )
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .0
            } else if call.cancellation.is_some() {
                self.available
                    .wait_timeout(active, Duration::from_millis(10))
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .0
            } else {
                self.available
                    .wait(active)
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
            };
        }
    }
}

struct HttpWorker<'a> {
    workers: &'a HttpWorkers,
    lane: HttpWorkerLane,
}

impl Drop for HttpWorker<'_> {
    fn drop(&mut self) {
        let mut active = self
            .workers
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match self.lane {
            HttpWorkerLane::General => active.general -= 1,
            HttpWorkerLane::Write => active.write = false,
            HttpWorkerLane::Poll => active.poll = false,
        }
        // Lanes have different eligibility: waking only a general waiter can strand a newly
        // available reserved worker while the outbox or long poll remains asleep.
        self.workers.available.notify_all();
    }
}

impl Client {
    /// Resolve and bind an automatically selected Claude credential before attaching any
    /// credential-scoped journals or sending writes. Old live sessions may only downgrade.
    /// Explicit files and ordinary agent credentials never enter this retry path.
    pub fn for_session(
        base_url: &str,
        workspace: &str,
        session: &str,
        budget: Option<Duration>,
    ) -> Result<Self, ClientError> {
        use lockyard_core::config::{Config, token_source_for};
        let started = Instant::now();
        let automatic_claude = token_source_for(base_url, workspace, session)
            .map_err(Self::credential_error)?
            == "claude";
        let client = Self::new(
            base_url,
            Config::token_for_session(base_url, workspace, session)
                .map_err(Self::credential_error)?,
        )?;
        if !automatic_claude {
            return Ok(client);
        }
        // Presence is an authenticated session route even on servers with public protocol
        // discovery. Matching daemon connections defer binding to their first cloud request.
        let mut probe = Call::get(session, "/api/v1/presence".into());
        probe.deadline_ms = budget.map(|budget| {
            budget
                .saturating_sub(started.elapsed())
                .as_millis()
                .min(u128::from(u64::MAX)) as u64
        });
        match client.call(&probe) {
            Err(ClientError::Denied(error)) if error.code == "session_name_bound" => {
                lockyard_core::session_key::remember_fallback(base_url, workspace, session)
                    .map_err(Self::credential_error)?;
                let agent = Self::new(
                    base_url,
                    Config::token_for_session(base_url, workspace, session)
                        .map_err(Self::credential_error)?,
                )?;
                probe.deadline_ms = budget.map(|budget| {
                    budget
                        .saturating_sub(started.elapsed())
                        .as_millis()
                        .min(u128::from(u64::MAX)) as u64
                });
                agent.call(&probe)?;
                Ok(agent)
            }
            Err(error) => Err(error),
            Ok(_) => Ok(client),
        }
    }

    fn credential_error(error: CoreError) -> ClientError {
        match error {
            CoreError::Cloud {
                code,
                status,
                details,
                message,
            } => ClientError::Protocol(Problem {
                code,
                status,
                detail: message,
                details,
            }),
            other => ClientError::Invalid(other.to_string()),
        }
    }

    /// Fingerprint of the credential fixed for this client's lifetime.
    pub fn credential_id(&self) -> String {
        token_id(&self.token)
    }

    /// Credential verifier for the private local agent socket.
    pub fn ipc_credential_proof(&self) -> String {
        ipc_credential_proof(&self.token)
    }

    /// A session name for this machine's own service calls, unique per token (D-3178). The server binds a
    /// session name to the first token that uses it, so a name shared by every token on the machine (agent,
    /// lead, owner, a reissued key) made the second one fail with «already bound to another token».
    pub fn service_session(&self, base: &str) -> String {
        format!("{base}-{}", &token_id(&self.token)[..8])
    }

    pub fn new(base_url: &str, token: String) -> Result<Self, ClientError> {
        let base_url = lockyard_core::server_url::cloud_endpoint(base_url).ok_or_else(|| {
            ClientError::Invalid(lockyard_core::server_url::INVALID_CLOUD_ENDPOINT.into())
        })?;
        if token.is_empty() {
            return Err(ClientError::Invalid("a token is required".into()));
        }
        let force = match std::env::var("LOCKYARD_REQUIRE_E2EE") {
            Ok(value) if matches!(value.as_str(), "1" | "true") => true,
            Ok(value) if matches!(value.as_str(), "" | "0" | "false") => false,
            Err(std::env::VarError::NotPresent) => false,
            _ => {
                return Err(ClientError::Invalid(
                    "invalid required encryption policy".into(),
                ));
            }
        };
        let expected_e2ee_workspace = match std::env::var("LOCKYARD_E2EE_WORKSPACE_ID") {
            Ok(value) if valid_workspace_identity(&value) => Some(value),
            Err(std::env::VarError::NotPresent) if !force => None,
            _ => {
                return Err(ClientError::Invalid(
                    "required encryption needs a valid bound workspace identity".into(),
                ));
            }
        };
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(2))
            .timeout_read(Duration::from_secs(5))
            .max_idle_connections_per_host(8)
            .redirects(0)
            .build();
        let poll_agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(2))
            .timeout_read(Duration::from_secs(MAX_POLL_WAIT_SECONDS + 7))
            .redirects(0)
            .build();
        Ok(Self {
            base_url,
            token,
            agent,
            poll_agent,
            workspace: None,
            content_key: None,
            expected_key_id: None,
            live_encryption: Mutex::default(),
            encryption_enabled: false,
            expected_e2ee_workspace,
            protocol_state: std::sync::Mutex::new(protocol::ProtocolState::default()),
            protocol_discovery: Mutex::default(),
            registry_auto_area_observed: AtomicBool::new(false),
            mail_open_v1_observed: AtomicBool::new(false),
            pending_journal: None,
            check_pending_encryption_policy: false,
            check_live_write_encryption_policy: false,
            status_protocol_cache: None,
            catalog_cache_root: None,
            server_clock: std::sync::Mutex::new(None),
            trusted_replica: Box::new(|_, _| None),
            task_search_cache: TaskSearchCache::default(),
            http_workers: HttpWorkers {
                limit: usize::MAX,
                active: Mutex::new(ActiveHttpWorkers::default()),
                available: Condvar::new(),
            },
        })
    }

    /// Permit receipt reconciliation with explicitly trusted replica origins.
    pub fn with_trusted_replica(
        mut self,
        resolve: impl Fn(Option<&str>, Option<&str>) -> Option<String> + Send + Sync + 'static,
    ) -> Self {
        self.trusted_replica = Box::new(resolve);
        self
    }

    /// Bound HTTP workers across all callers. A cap of at least three explicitly reserves one
    /// worker for outbox writes and one for event long polls; all other reads share the remainder.
    /// Configure before sharing the client. Ordinary clients keep their historical uncapped policy.
    pub fn set_http_worker_limit(&mut self, limit: usize) {
        self.http_workers.limit = limit.max(1);
    }

    fn observe_server_time(&self, upper: i64) {
        let mut clock = self
            .server_clock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let advanced = clock.as_ref().map(|(previous, observed)| {
            previous
                .saturating_add(i64::try_from(observed.elapsed().as_millis()).unwrap_or(i64::MAX))
        });
        // Response order is not clock order: a worker/edge/error may carry an older Date. Once
        // expiry could be ruled out, a later response must never make the lease live again.
        *clock = Some((
            advanced.map_or(upper, |previous| previous.max(upper)),
            Instant::now(),
        ));
    }

    /// Require encryption independently of the legacy server preference, bound to this workspace.
    pub fn require_e2ee_for(mut self, workspace: &str) -> Result<Self, ClientError> {
        if !valid_workspace_identity(workspace) {
            return Err(ClientError::Invalid(
                "invalid required encryption workspace identity".into(),
            ));
        }
        if self
            .expected_e2ee_workspace
            .as_deref()
            .is_some_and(|expected| expected != workspace)
        {
            return Err(ClientError::Invalid(
                "required encryption workspace cannot be rebound".into(),
            ));
        }
        self.expected_e2ee_workspace = Some(workspace.to_string());
        Ok(self)
    }

    /// Enables local content encryption for a workspace. The key stays in this process.
    pub fn with_content_encryption(
        mut self,
        workspace: &str,
        key: Option<WorkspaceKey>,
        enabled: bool,
    ) -> Self {
        self.workspace = Some(workspace.to_string());
        self.content_key = key;
        self.encryption_enabled = enabled;
        self
    }

    fn live_encryption_setting(&self) -> Option<WorkspaceEncryption> {
        self.live_encryption
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn content_encryption_from(
        &self,
        setting: WorkspaceEncryption,
    ) -> Result<ContentEncryption, ClientError> {
        let (key, enabled) = self.validate_content_encryption(&setting)?;
        Ok(ContentEncryption {
            workspace: Some(setting.workspace_id),
            key,
            enabled,
        })
    }

    fn current_content_encryption(&self) -> Result<ContentEncryption, ClientError> {
        if let Some(setting) = self.live_encryption_setting() {
            return self.content_encryption_from(setting);
        }
        Ok(ContentEncryption {
            workspace: self.workspace.clone(),
            key: self.resolved_content_key()?,
            enabled: self.encryption_enabled,
        })
    }

    /// With a known key id, matching memory avoids disk I/O. Without a setting, reload
    /// disk on every call so imports take effect; unreadable disk falls back to memory.
    pub(crate) fn resolved_content_key(&self) -> Result<Option<WorkspaceKey>, ClientError> {
        let Some(workspace) = self.workspace.as_deref() else {
            return Ok(self.content_key.clone());
        };
        let expected = self.expected_key_id.as_deref();
        if let Some(memory) = &self.content_key
            && expected.is_some_and(|id| memory.key_id() == id)
        {
            return Ok(Some(memory.clone()));
        }
        let disk = match WorkspaceKey::load_for_workspace(workspace) {
            Ok(disk) => disk,
            Err(_) if expected.is_none() && self.content_key.is_some() => {
                return Ok(self.content_key.clone());
            }
            Err(error) => return Err(ClientError::Invalid(error)),
        };
        match (expected, &self.content_key, disk) {
            (Some(expected), _, Some(disk)) if disk.key_id() == expected => Ok(Some(disk)),
            (Some(expected), _, Some(disk)) => Err(ClientError::Invalid(format!(
                "key id mismatch: on-disk key {} does not match workspace key id {expected}",
                disk.key_id()
            ))),
            (Some(expected), Some(memory), None) if memory.key_id() == expected => {
                Ok(Some(memory.clone()))
            }
            (Some(expected), Some(memory), None) => Err(ClientError::Invalid(format!(
                "key id mismatch: local key {} does not match workspace key id {expected}",
                memory.key_id()
            ))),
            (Some(_), None, None) => Ok(None),
            // No workspace setting yet: prefer a fresh on-disk key (create/import without restart).
            (None, _, Some(disk)) => Ok(Some(disk)),
            (None, memory, None) => Ok(memory.clone()),
        }
    }

    /// Read the server setting once. Only legacy clients may use cleartext compatibility
    /// when the endpoint is absent; a node job requires a verified workspace and local key.
    pub fn configure_content_encryption(self, session: &str) -> Result<Self, ClientError> {
        self.configure_content_encryption_call(session, None)
    }

    /// Read the same encryption policy within the caller's remaining overall budget, including
    /// protocol discovery and retries. A deadline failure never enables a cleartext fallback.
    pub fn configure_content_encryption_with_deadline(
        self,
        session: &str,
        budget: Duration,
    ) -> Result<Self, ClientError> {
        self.configure_content_encryption_call(
            session,
            Some(budget.as_millis().min(u128::from(u64::MAX)) as u64),
        )
    }

    fn configure_content_encryption_call(
        self,
        session: &str,
        deadline_ms: Option<u64>,
    ) -> Result<Self, ClientError> {
        let mut call = Call::get(session, ENCRYPTION_PATH.into());
        call.deadline_ms = deadline_ms;
        let response = match self.call(&call) {
            Ok(value) => value,
            Err(ClientError::NotFound(_)) if self.expected_e2ee_workspace.is_none() => {
                return Ok(self);
            }
            Err(ClientError::NotFound(_)) => {
                return Err(ClientError::Invalid(
                    "required node encryption cannot verify this server's workspace policy".into(),
                ));
            }
            Err(error) => return Err(error),
        };
        let setting: WorkspaceEncryption = serde_json::from_value(response).map_err(|error| {
            ClientError::Decode(format!("invalid workspace encryption setting: {error}"))
        })?;
        self.apply_content_encryption(setting)
    }

    /// Configure this client from a setting already known, such as the last one the agent saw.
    pub fn apply_content_encryption(
        self,
        setting: WorkspaceEncryption,
    ) -> Result<Self, ClientError> {
        let (key, required) = self.validate_content_encryption(&setting)?;
        let mut configured = self.with_content_encryption(&setting.workspace_id, key, required);
        configured.expected_key_id = setting.key_id;
        Ok(configured)
    }

    fn validate_content_encryption(
        &self,
        setting: &WorkspaceEncryption,
    ) -> Result<(Option<WorkspaceKey>, bool), ClientError> {
        let required = self.validate_encryption_setting(setting)?;
        let key = WorkspaceKey::load_for_workspace(&setting.workspace_id)
            .map_err(ClientError::Invalid)?;
        if self.expected_e2ee_workspace.is_some() && key.is_none() {
            return Err(ClientError::Invalid(
                "required node workspace encryption key is unavailable".into(),
            ));
        }
        if required && let (Some(key), Some(expected)) = (&key, setting.key_id.as_deref()) {
            let actual = key.key_id();
            if actual != expected {
                return Err(ClientError::Invalid(format!(
                    "key id mismatch: local key {actual} does not match workspace key id {expected}"
                )));
            }
        }
        Ok((key, required))
    }

    fn validate_encryption_setting(
        &self,
        setting: &WorkspaceEncryption,
    ) -> Result<bool, ClientError> {
        if let Some(expected) = &self.expected_e2ee_workspace
            && expected != &setting.workspace_id
        {
            return Err(ClientError::Invalid(
                "workspace identity differs from the node encryption context".into(),
            ));
        }
        if !matches!(setting.encryption.as_str(), "off" | "required")
            || (setting.encryption == "required" && setting.key_id.is_none())
        {
            return Err(ClientError::Decode(
                "invalid workspace encryption setting values".into(),
            ));
        }
        Ok(setting.encryption == "required" || self.expected_e2ee_workspace.is_some())
    }

    /// Fetch the server's setting without enabling transformations, for encryption management.
    pub fn workspace_encryption(&self, session: &str) -> Result<WorkspaceEncryption, ClientError> {
        serde_json::from_value(self.call(&Call::get(session, ENCRYPTION_PATH.into()))?).map_err(
            |error| ClientError::Decode(format!("invalid workspace encryption setting: {error}")),
        )
    }

    /// Update the workspace setting. The server enforces the owner role.
    pub fn set_workspace_encryption(
        &self,
        session: &str,
        encryption: &str,
        key_id: Option<&str>,
    ) -> Result<Value, ClientError> {
        let body = match (encryption, key_id) {
            ("off", None) => serde_json::json!({"encryption":"off"}),
            ("required", Some(key_id)) => {
                serde_json::json!({"encryption":"required","key_id":key_id})
            }
            _ => {
                return Err(ClientError::Invalid(
                    "invalid workspace encryption update".into(),
                ));
            }
        };
        self.call(&Call::write(session, "POST", ENCRYPTION_PATH.into(), body))
    }

    fn attempt(
        &self,
        call: &Call,
        encoded: Option<&str>,
        remaining: Option<Duration>,
        protocol: &NegotiatedProtocol,
    ) -> Result<Value, Failure> {
        self.attempt_observed(call, encoded, remaining, protocol, None, None, true)
    }

    #[allow(clippy::too_many_arguments)]
    fn attempt_observed(
        &self,
        call: &Call,
        encoded: Option<&str>,
        remaining: Option<Duration>,
        protocol: &NegotiatedProtocol,
        registry_capability: Option<&AtomicBool>,
        auto_area_capability: Option<&AtomicBool>,
        first_attempt: bool,
    ) -> Result<Value, Failure> {
        self.attempt_with_date(
            call,
            encoded,
            remaining,
            protocol,
            registry_capability,
            auto_area_capability,
            first_attempt,
            None,
            None,
        )
    }

    fn attempt_frozen(
        &self,
        policy: &Client,
        call: &Call,
        pending: &PendingWrite,
        remaining: Option<Duration>,
        registry_capability: Option<&AtomicBool>,
        first_attempt: bool,
    ) -> Result<Value, Failure> {
        self.attempt_with_date(
            call,
            pending.body.as_deref(),
            remaining,
            &pending.protocol,
            registry_capability,
            None,
            first_attempt,
            None,
            Some((policy, pending)),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn attempt_with_date(
        &self,
        call: &Call,
        encoded: Option<&str>,
        remaining: Option<Duration>,
        protocol: &NegotiatedProtocol,
        registry_capability: Option<&AtomicBool>,
        auto_area_capability: Option<&AtomicBool>,
        first_attempt: bool,
        response_date: Option<&mut Option<u64>>,
        frozen: Option<(&Client, &PendingWrite)>,
    ) -> Result<Value, Failure> {
        let request_started = Instant::now();
        let _worker = self
            .http_workers
            .acquire(call, remaining)
            .map_err(Failure::Final)?;
        call.check_cancelled().map_err(Failure::Final)?;
        let left = || remaining.map(|budget| budget.saturating_sub(request_started.elapsed()));
        let url = format!("{}{}", self.base_url, call.path);
        let client = if call.long_poll {
            &self.poll_agent
        } else {
            &self.agent
        };
        let mut request = match call.method.as_str() {
            "GET" => client.get(&url),
            "POST" => client.post(&url),
            "DELETE" => client.delete(&url),
            other => {
                return Err(Failure::Final(ClientError::Invalid(format!(
                    "unsupported HTTP method {other}"
                ))));
            }
        };
        // A call without an agent name speaks as this token's own CLI session, never as one name shared by
        // every token on the machine (D-3178).
        let session = if call.session == ANONYMOUS_SESSION {
            self.service_session(ANONYMOUS_SESSION)
        } else {
            call.session.clone()
        };
        request = request
            .set("Authorization", &format!("Bearer {}", self.token))
            .set("X-Lockyard-Session", &session)
            .set(
                "X-Lockyard-Capabilities",
                if call.method == "GET"
                    && call.path.starts_with("/api/v1/registry/items/")
                    && call.path.ends_with("/series")
                {
                    "mail_push_v1,series_writer_hint_v1"
                } else {
                    "mail_push_v1"
                },
            )
            .set(
                "User-Agent",
                concat!("lockyard/", env!("CARGO_PKG_VERSION")),
            );
        if response_date.is_some() || (call.method == "GET" && call.path == ENCRYPTION_PATH) {
            request = request.set("Cache-Control", "no-cache");
        }
        if !protocol.legacy {
            request = request.set("Lockyard-Protocol", &protocol.selected.to_string());
        }
        if let Some(key) = &call.key {
            request = request.set("Idempotency-Key", key);
        }
        if let Some(repository) = &call.repository {
            request = request.set(
                "X-Lockyard-Repository",
                if repository.is_empty() {
                    "-"
                } else {
                    repository
                },
            );
        }
        // A request-level timeout bounds TLS, headers and body. ureq 2 keeps its independent
        // fixed connect cap and its OS DNS resolver is not cancellable; process deadlines guard
        // those cases. An attempt override must never extend the caller's overall deadline.
        let attempt_limit = call.attempt_timeout_ms.map(Duration::from_millis);
        let attempt_started = Instant::now();
        let limit = || match (
            left(),
            attempt_limit.map(|budget| budget.saturating_sub(attempt_started.elapsed())),
        ) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        if let Some((policy, pending)) = frozen {
            policy
                .attest_frozen_body(self, pending, limit(), call.cancellation.as_ref())
                .map_err(Failure::BeforeSend)?;
        }
        if let Some(limit) = limit() {
            if limit.is_zero() {
                return Err(Failure::Final(ClientError::Transport(
                    "call deadline elapsed".into(),
                )));
            }
            request = request.timeout(limit);
        }
        call.check_cancelled().map_err(Failure::Final)?;
        let result = match encoded {
            Some(body) => request
                .set("Content-Type", "application/json")
                .send_string(body),
            None => request.call(),
        };
        // ureq's blocking connect/TLS/read cannot be interrupted by this token. As soon as
        // headers return, dropping a canceled response avoids starting its body decode and
        // releases this permit. An already-blocked body read retains its request timeout.
        call.check_cancelled().map_err(Failure::Final)?;
        let response = match &result {
            Ok(response) | Err(ureq::Error::Status(_, response)) => Some(response),
            _ => None,
        };
        if let Some(server_ms) = response
            .and_then(|response| response.header("Date"))
            .and_then(http_date_ms)
        {
            if let Some(date) = response_date {
                *date = u64::try_from(server_ms / 1000).ok();
            }
            // Date is rounded to a second. Add a full second and the complete request elapsed
            // time, an upper bound independent of the machine's wall clock and NTP changes.
            let elapsed = i64::try_from(request_started.elapsed().as_millis()).unwrap_or(i64::MAX);
            self.observe_server_time(server_ms.saturating_add(1000).saturating_add(elapsed));
        }
        if let (Some(capability), Some(response)) = (registry_capability, response) {
            // Include error responses and every HTTP retry. Missing confirmation is sticky for
            // this call; never repeat a filtered request after an unconfirmed response.
            capability.fetch_and(
                response
                    .header("Lockyard-Capabilities")
                    .is_some_and(|header| {
                        header
                            .split(',')
                            .any(|part| part.trim() == REGISTRY_ASSIGNEE_SESSION)
                    }),
                Ordering::Relaxed,
            );
        }
        if let (Some(capability), Some(response)) = (auto_area_capability, response) {
            capability.fetch_and(
                response
                    .header("Lockyard-Capabilities")
                    .is_some_and(|header| {
                        header
                            .split(',')
                            .any(|part| part.trim() == REGISTRY_AUTO_AREA)
                    }),
                Ordering::Relaxed,
            );
        }
        match result {
            // With redirects off a 3xx arrives as a success. It delivered nothing, so a queued write stays queued.
            Ok(response) if (300..400).contains(&response.status()) => {
                Err(Failure::Final(ClientError::Transport(format!(
                    "the server redirected with status {}",
                    response.status()
                ))))
            }
            Ok(response) => {
                protocol::verify_echo(&response, protocol).map_err(Failure::Final)?;
                protocol::verify_repository_echo(&response, call, protocol)
                    .map_err(Failure::Final)?;
                let header_auto_area =
                    response
                        .header("Lockyard-Capabilities")
                        .is_some_and(|header| {
                            header
                                .split(',')
                                .any(|part| part.trim() == REGISTRY_AUTO_AREA)
                        });
                let header_mail_open =
                    response
                        .header("Lockyard-Capabilities")
                        .is_some_and(|header| {
                            header.split(',').any(|part| part.trim() == MAIL_OPEN_V1)
                        });
                let required_catalog = self
                    .live_encryption_setting()
                    .map_or(self.encryption_enabled, |setting| {
                        setting.encryption == "required"
                    });
                let mut value =
                    decode_for_call(response, call, required_catalog).map_err(|error| {
                        if error.code() == Some(registry::PAGE_TOO_LARGE) {
                            Failure::Final(error)
                        } else {
                            Failure::Retry(error)
                        }
                    })?;
                call.check_cancelled().map_err(Failure::Final)?;
                // Only the latest successful response confirms support. Discovery may
                // advertise it in its body alone; ordinary responses must confirm it in
                // their headers. Cached negotiation must never resurrect a removed flag.
                let protocol_response =
                    call.method == "GET" && call.path.split('?').next() == Some("/api/v1/protocol");
                let body_auto_area = protocol_response
                    && value
                        .get("capabilities")
                        .and_then(Value::as_array)
                        .is_some_and(|capabilities| {
                            capabilities
                                .iter()
                                .any(|capability| capability.as_str() == Some(REGISTRY_AUTO_AREA))
                        });
                if protocol_response
                    && header_auto_area
                    && !body_auto_area
                    && let Some(capabilities) =
                        value.get_mut("capabilities").and_then(Value::as_array_mut)
                {
                    // A daemon forwards JSON, so carry this live response's header
                    // confirmation in its body. Never copy an earlier observation.
                    capabilities.push(Value::String(REGISTRY_AUTO_AREA.into()));
                }
                self.registry_auto_area_observed
                    .store(header_auto_area || body_auto_area, Ordering::Relaxed);
                let body_mail_open = protocol_response
                    && value
                        .get("capabilities")
                        .and_then(Value::as_array)
                        .is_some_and(|capabilities| {
                            capabilities
                                .iter()
                                .any(|capability| capability.as_str() == Some(MAIL_OPEN_V1))
                        });
                if protocol_response
                    && header_mail_open
                    && !body_mail_open
                    && let Some(capabilities) =
                        value.get_mut("capabilities").and_then(Value::as_array_mut)
                {
                    capabilities.push(Value::String(MAIL_OPEN_V1.into()));
                }
                // Routes with a dedicated Lockyard-Capabilities set (revocations) must not
                // clear a previously observed mail_open_v1 just because that header omits it.
                let route = call.path.split('?').next().unwrap_or(call.path.as_str());
                let special_capability_route =
                    route == "/api/v1/revocations" || route.starts_with("/api/v1/revocations/");
                if special_capability_route {
                    if header_mail_open || body_mail_open {
                        self.mail_open_v1_observed.store(true, Ordering::Relaxed);
                    }
                } else {
                    self.mail_open_v1_observed
                        .store(header_mail_open || body_mail_open, Ordering::Relaxed);
                }
                let open_inbox = call.method == "GET"
                    && call.path.split('?').next() == Some("/api/v1/bus/inbox")
                    && call.path.contains("open=true");
                if open_inbox && !(header_mail_open || body_mail_open) {
                    // Rolled-back server answered ?open=true without announcing the capability.
                    return Err(Failure::Final(ClientError::Protocol(protocol::Problem {
                        code: "feature_unsupported".into(),
                        status: None,
                        details: Value::Null,
                        detail: "open inbox response omitted mail_open_v1".into(),
                    })));
                }
                Ok(value)
            }
            Err(ureq::Error::Status(status, response)) => {
                let retry_after = response
                    .header("Retry-After")
                    .and_then(|value| value.parse::<u64>().ok());
                let lockyard_response = response.header("Lockyard-Protocol").is_some();
                let echo = protocol::verify_echo(&response, protocol);
                let body = response.into_string().unwrap_or_default();
                // A definitive rejection of a registry create did not create an item, even
                // when ASP.NET model binding (or a proxy) returns a non-Lockyard envelope.
                // HTTP 408 can follow a forwarded write whose outcome is still unknown.
                let create_rejected = first_attempt
                    && call.method == "POST"
                    && call.path == "/api/v1/registry/items"
                    && (400..500).contains(&status)
                    && status != 408;
                let rejection = || ApiError {
                    status,
                    code: "request_rejected".into(),
                    message: format!(
                        "task creation rejected (HTTP {status}); nothing created: {}",
                        body.chars()
                            .filter(|c| !c.is_control())
                            .take(200)
                            .collect::<String>()
                    ),
                    retry_after,
                    ..ApiError::default()
                };
                let mut api_error = match protocol::parse_api_error(status, &body, retry_after) {
                    Ok(error) => error,
                    Err(_) if create_rejected => {
                        return Err(Failure::Final(ClientError::from_api(rejection())));
                    }
                    Err(_) => {
                        return Err(Failure::Final(protocol::local(
                            "protocol_response_invalid",
                            &format!(
                                "HTTP {status}: {}",
                                body.chars()
                                    .filter(|c| !c.is_control())
                                    .take(200)
                                    .collect::<String>()
                            ),
                        )));
                    }
                };
                if api_error.code == "unavailable" && !protocol::looks_like_lockyard_error(&body) {
                    if lockyard_response {
                        return Err(Failure::Final(protocol::local(
                            "protocol_response_invalid",
                            "Lockyard error response omitted its envelope",
                        )));
                    }
                    return Err(Failure::Final(ClientError::from_api(api_error)));
                }
                if create_rejected
                    && (api_error.code.is_empty()
                        || (echo.is_err()
                            && !matches!(
                                api_error.code.as_str(),
                                "protocol_invalid" | "protocol_unsupported"
                            )))
                {
                    return Err(Failure::Final(ClientError::from_api(rejection())));
                }
                if !first_attempt
                    && call.method == "POST"
                    && call.path == "/api/v1/registry/items"
                    && (api_error.code.is_empty()
                        || (echo.is_err()
                            && !matches!(
                                api_error.code.as_str(),
                                "protocol_invalid" | "protocol_unsupported"
                            )))
                {
                    return Err(Failure::Final(protocol::local(
                        "protocol_response_invalid",
                        &format!(
                            "unconfirmed task creation (HTTP {status}): {}",
                            body.chars()
                                .filter(|c| !c.is_control())
                                .take(200)
                                .collect::<String>()
                        ),
                    )));
                }
                if protocol.selected >= 2
                    && !protocol.legacy
                    && api_error.code.is_empty()
                    && !(call.path == "/api/v1/protocol" && matches!(status, 404 | 405))
                {
                    return Err(Failure::Final(protocol::local(
                        "protocol_response_invalid",
                        "modern error response omits its stable code",
                    )));
                }
                if !matches!(
                    api_error.code.as_str(),
                    "protocol_invalid" | "protocol_unsupported"
                ) && !(call.path == "/api/v1/protocol" && matches!(status, 404 | 405))
                {
                    echo.map_err(Failure::Final)?;
                }
                if !(call.method == "GET" && call.path == ENCRYPTION_PATH) {
                    let encryption = self.current_content_encryption().map_err(Failure::Final)?;
                    if let Some(workspace) = encryption.workspace.as_deref() {
                        crypto::transform_error_details(
                            &mut api_error.details,
                            workspace,
                            encryption.key.as_ref(),
                            self.expected_e2ee_workspace.is_some(),
                        )
                        .map_err(|message| Failure::Final(ClientError::Invalid(message)))?;
                    }
                }
                if self.expected_e2ee_workspace.is_some() {
                    // Error messages are server-authored text, not authenticated application content.
                    api_error.message = format!("Cloud request failed with HTTP {status}");
                }
                let mut error = ClientError::from_api(api_error);
                if error.explain_task_create_refusal(call) {
                    // The server may have rolled back after discovery. Keep the refusal's
                    // stable metadata and never retry the mutation with different fields.
                    self.registry_auto_area_observed
                        .store(false, Ordering::Relaxed);
                    return Err(Failure::Final(error));
                }
                // A frozen server stays frozen for its whole window: the caller decides what to do.
                let again = protocol::safe_retry(&error);
                Err(if again {
                    Failure::Retry(error)
                } else {
                    Failure::Final(error)
                })
            }
            Err(error) => Err(Failure::Retry(ClientError::Transport(error.to_string()))),
        }
    }
}

enum Failure {
    BeforeSend(ClientError),
    Retry(ClientError),
    Final(ClientError),
}

/// A paths-only write can reach an older replica after its capability was confirmed.
/// Recognize only explicit missing-area validation, leaving unrelated errors unchanged.
fn task_create_missing_legacy_area(call: &Call, error: &ApiError) -> bool {
    if call.method != "POST"
        || call.path.split('?').next() != Some("/api/v1/registry/items")
        || !matches!(error.status, 400 | 422)
        || !call
            .body
            .as_ref()
            .is_some_and(|body| body.get("paths").is_some() && body.get("area_id").is_none())
    {
        return false;
    }
    if matches!(
        error.code.as_str(),
        "area_required" | "area_id_required" | "missing_area" | "missing_area_id"
    ) {
        return true;
    }
    let validation = format!("{} {}", error.message, error.details).to_lowercase();
    (["area_id", "areaid", "area id"]
        .iter()
        .any(|field| validation.contains(field))
        && [
            "required",
            "missing",
            "must be provided",
            "must be specified",
            "обязател",
            "не указан",
        ]
        .iter()
        .any(|word| validation.contains(word)))
        || validation.contains("area is required")
        || validation.contains("missing area")
}

impl Transport for Client {
    fn maintain_pending(&self) -> Result<(), ClientError> {
        self.maintain_pending_journal().map(|_| ())
    }

    fn write_is_parked(&self, call: &Call) -> bool {
        self.durable_parked_write(call)
    }

    fn prepare_task_create(&self, call: &Call, explicit_key: bool) -> Result<Call, ClientError> {
        self.maintain_pending_journal()?;
        self.pending_task_create(call, explicit_key)
    }
    fn mail_push_v1(&self, session: &str) -> Result<bool, ClientError> {
        Ok(self
            .negotiated_protocol(session)?
            .capabilities
            .contains("mail_push_v1"))
    }
    fn renegotiate_mail_push(&self, session: &str) -> Result<bool, ClientError> {
        Ok(self
            .refresh_protocol(session)?
            .capabilities
            .contains("mail_push_v1"))
    }
    fn event_stream_sessions(
        &self,
        session: &str,
        sessions: &[String],
        after: i64,
        interrupt: Arc<AtomicBool>,
    ) -> Result<sse::EventStream, ClientError> {
        self.open_event_stream_sessions(session, sessions, after, interrupt)
    }
    fn event_stream(&self, session: &str, after: i64) -> Result<sse::EventStream, ClientError> {
        self.open_event_stream(session, after)
    }
    fn decode_stream_event(
        &self,
        event: &mut lockyard_core::proto::Event,
    ) -> Result<(), ClientError> {
        self.decode_stream_event(event)
    }

    fn soft_zones_v1(&self, session: &str) -> Result<bool, ClientError> {
        Ok(self
            .negotiated_protocol(session)?
            .capabilities
            .contains(SOFT_ZONES_V1))
    }
    fn cached_soft_zones_v1(&self) -> bool {
        let state = match self.protocol_state.try_lock() {
            Ok(state) => state,
            Err(std::sync::TryLockError::Poisoned(error)) => error.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return false,
        };
        state.cached.as_ref().is_some_and(|cached| {
            cached.obtained.elapsed() < protocol::CACHE_TTL
                && cached.value.capabilities.contains(SOFT_ZONES_V1)
        })
    }
    fn registry_auto_area(&self, session: &str) -> Result<bool, ClientError> {
        self.negotiated_protocol(session)?;
        Ok(self.registry_auto_area_observed.load(Ordering::Relaxed))
    }
    fn registry_task_search(
        &self,
        session: &str,
        deadline: Instant,
        cancellation: &Cancellation,
    ) -> Result<bool, ClientError> {
        if self.expected_e2ee_workspace.is_some()
            || self.encryption_enabled
            || self.content_key.is_some()
            || self
                .live_encryption_setting()
                .is_some_and(|setting| setting.encryption != "off")
            || self.resolved_content_key()?.is_some()
        {
            return Ok(false);
        }
        Ok(self
            .discover(
                session,
                Some(deadline.saturating_duration_since(Instant::now())),
                Some(cancellation),
                false,
            )?
            .capabilities
            .contains(registry::TASK_SEARCH_CAPABILITY))
    }
    fn task_search_cache(&self) -> Option<&TaskSearchCache> {
        Some(&self.task_search_cache)
    }
    fn mail_open_v1(&self, _session: &str) -> Result<bool, ClientError> {
        // Hot path (status / renew / msg open): never start discovery or block on its lock.
        Ok(self.cached_mail_open_v1(Instant::now(), None))
    }
    fn mail_open_v1_within(&self, _session: &str, timeout: Duration) -> Result<bool, ClientError> {
        Ok(self.cached_mail_open_v1(Instant::now() + timeout, None))
    }
    fn status_registry_assignee_supported(
        &self,
        deadline: Instant,
        cancellation: Option<&Cancellation>,
    ) -> bool {
        self.cached_registry_assignee_supported(deadline, cancellation)
    }
    fn status_registry_call(&self, call: &Call) -> Result<StatusRegistryPage, ClientError> {
        let capability = AtomicBool::new(true);
        let value = self.call_negotiated_observed(call, Some(&capability));
        Ok(StatusRegistryPage {
            value,
            assignee_session_supported: capability.load(Ordering::Relaxed),
        })
    }
    fn verifies_repository_reads(&self) -> bool {
        true
    }
    fn status_followups_parallel(&self) -> bool {
        // The agent wraps this client and overrides the answer; used directly it is a one-shot
        // process whose pool holds the single connection the claims read opened.
        false
    }
    fn server_time_upper_bound(&self) -> Option<i64> {
        let clock = self
            .server_clock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        clock.as_ref().map(|(upper, observed)| {
            upper.saturating_add(i64::try_from(observed.elapsed().as_millis()).unwrap_or(i64::MAX))
        })
    }
    fn catalog_expand(&self, call: &Call, names: &[String]) -> Result<Vec<String>, ClientError> {
        self.expand_catalog_call(call, names)
    }
    fn call(&self, call: &Call) -> Result<Value, ClientError> {
        self.call_negotiated(call)
    }

    fn acknowledge_write(&self, call: &Call) -> Result<(), ClientError> {
        let Some(key) = &call.key else {
            return Ok(());
        };
        // A verified receipt must not fail because upkeep briefly owns the journal.
        // This only retries local ownership; it never resends the confirmed mutation.
        let started = Instant::now();
        let budget = call
            .deadline_ms
            .map(Duration::from_millis)
            .unwrap_or(MAX_RETRY_WAIT);
        let _send = loop {
            call.check_cancelled()?;
            match self.reserve_memory_send(key) {
                Ok(guard) => break guard,
                Err(error) if protocol::journal_busy(&error) => {
                    let left = budget.saturating_sub(started.elapsed());
                    if left.is_zero() {
                        return Err(error);
                    }
                    call.wait(left.min(Duration::from_millis(25)))?;
                }
                Err(error) => return Err(error),
            }
        };
        if let Some(journal) = &self.pending_journal {
            return if journal.acknowledge(call, key, started + budget)? {
                Ok(())
            } else {
                self.consume_settled(call)
            };
        }
        if let Some(pending) = self.try_pending_operation(key)? {
            verify_pending_ack(&pending, call)?;
            self.resolve_pending(key)?;
        }
        Ok(())
    }
}

fn verify_pending_ack(pending: &PendingWrite, call: &Call) -> Result<(), ClientError> {
    let Some(request_digest) = pending.request_digest.as_deref() else {
        // The legacy wire bytes alone cannot identify the original plaintext call.
        return Err(ClientError::OutcomeUnknown(Box::new(pending.clone())));
    };
    if pending.method != call.method
        || pending.request_path != call.path
        || request_digest != request_identity(call)
    {
        return Err(protocol::local(
            "idempotency_conflict",
            "acknowledgement does not match the pending operation",
        ));
    }
    Ok(())
}

/// Bind the caller's operation before content encryption or legacy wire adaptation. Operational
/// timeout/defer settings may change after restart without changing the acknowledged mutation.
pub(crate) fn request_identity(call: &Call) -> String {
    let encoded = serde_json::to_vec(&(
        &call.method,
        &call.path,
        &call.session,
        &call.repository,
        &call.body,
    ))
    .expect("request identity consists only of serializable JSON values");
    ring::digest::digest(&ring::digest::SHA256, &encoded)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn retry_wait(error: &ClientError, fallback: Duration) -> Duration {
    error
        .retry_after()
        .map(Duration::from_secs)
        .unwrap_or(fallback)
        .min(MAX_RETRY_WAIT)
}

/// IMF-fixdate, the HTTP Date format required by RFC 9110. Invalid dates provide no clock proof.
fn http_date_ms(date: &str) -> Option<i64> {
    let fields: Vec<&str> = date.split_ascii_whitespace().collect();
    if fields.len() != 6 || fields[5] != "GMT" || fields[0].len() != 4 || !fields[0].ends_with(',')
    {
        return None;
    }
    let month = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ]
    .iter()
    .position(|month| *month == fields[2])?
        + 1;
    let day = fields[1].parse::<u32>().ok()?;
    let year = fields[3].parse::<u32>().ok()?;
    if day == 0 || day > 31 || fields[4].len() != 8 || !(1970..=9999).contains(&year) {
        return None;
    }
    let iso = format!("{year:04}-{month:02}-{day:02}T{}Z", fields[4]);
    let parsed = lockyard_core::proto::parse_rfc3339(&iso)?;
    (lockyard_core::proto::rfc3339(parsed).get(..19) == iso.get(..19)).then_some(parsed)
}

fn wait_fits_deadline(
    deadline_ms: Option<u64>,
    started: std::time::Instant,
    error: &ClientError,
    fallback: Duration,
) -> bool {
    let Some(deadline_ms) = deadline_ms else {
        return true;
    };
    let remaining = Duration::from_millis(deadline_ms).saturating_sub(started.elapsed());
    // Never shorten an explicit Retry-After merely to squeeze another status attempt into its
    // deadline. The historic sleep cap still applies to ordinary calls without a deadline.
    error
        .retry_after()
        .map(Duration::from_secs)
        .unwrap_or(fallback)
        .saturating_add(RETRY_ROUND_TRIP_ESTIMATE)
        <= remaining
}

fn valid_workspace_identity(workspace: &str) -> bool {
    !workspace.is_empty()
        && workspace.len() <= 64
        && workspace
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// The session name the CLI and MCP fall back to when no agent is named.
pub const ANONYMOUS_SESSION: &str = "lockyard-cli";

/// A short name for a token, so that a client can tell whether the agent process runs under the same one.
/// It identifies, it does not protect: the socket is private to this user already.
pub fn token_id(token: &str) -> String {
    let hash = token.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    });
    format!("{hash:016x}")
}

/// Bind durable operation receipts to a credential without storing its value.
/// This fingerprint is not an authentication token and must never replace authorization.
pub use lockyard_core::credentials::fingerprint as credential_fingerprint;

/// Separate the local IPC verifier from fingerprints published in agent status.
pub fn ipc_credential_proof(token: &str) -> String {
    credential_fingerprint(&format!("lockyard-agent-ipc-v1\0{token}"))
}

fn decode_for_call(
    response: ureq::Response,
    call: &Call,
    required_catalog: bool,
) -> Result<Value, ClientError> {
    if call.strict_task_search_read {
        return registry::decode_task_search_read(response, call);
    }
    let lines = response
        .content_type()
        .eq_ignore_ascii_case("application/x-ndjson");
    let text = response
        .into_string()
        .map_err(|error| ClientError::Transport(error.to_string()))?;
    if text.is_empty() {
        return Ok(Value::Null);
    }
    if lines {
        // The registry event stream is one JSON record per line.
        return text
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(serde_json::from_str)
            .collect::<Result<Vec<Value>, _>>()
            .map(Value::Array)
            .map_err(|error| ClientError::Decode(error.to_string()));
    }
    let value: Value =
        serde_json::from_str(&text).map_err(|error| ClientError::Decode(error.to_string()))?;
    if call.path.split('?').next() == Some("/api/v1/zones/catalog")
        && (required_catalog || value.get("format").is_some() || value.get("revision").is_some())
    {
        lockyard_core::catalog::CoordinationZoneCatalog::from_json(&text)
            .map_err(|error| protocol::local("catalog_invalid", &error.to_string()))?;
    }
    Ok(value)
}

/// Makes a ULID: 48 bits of milliseconds, then 80 random bits, in Crockford base 32.
pub fn ulid() -> String {
    const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let keyed = RandomState::new();
    let count = COUNTER.fetch_add(1, Ordering::Relaxed);
    let high = u128::from(keyed.hash_one(count));
    let low = u128::from(keyed.hash_one(!count));
    let random = ((high << 64) | low) & ((1_u128 << 80) - 1);
    let value = (millis << 80) | random;
    (0..26_u32)
        .rev()
        .map(|digit| {
            let index = usize::try_from((value >> (digit * 5)) & 31).unwrap_or(0);
            char::from(ALPHABET[index])
        })
        .collect()
}

/// Percent-encodes one query value or path segment.
pub fn encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// HTTP test double used by this crate and by agent integration tests in `lockyard`.
/// Not part of the public API: compiled only for tests or with the `test-fake` feature.
#[cfg(any(test, feature = "test-fake"))]
#[doc(hidden)]
pub mod fake;

#[cfg(test)]
mod tests {
    use super::*;
    use lockyard_core::Backend;

    #[test]
    fn status_http_date_uses_server_epoch_and_rejects_unusable_dates() {
        assert_eq!(
            http_date_ms("Thu, 12 Nov 2026 10:20:30 GMT"),
            lockyard_core::proto::parse_rfc3339("2026-11-12T10:20:30Z")
        );
        for bad in [
            "",
            "Thu, 12 Nov 2026 10:20:30 +0100",
            "Thu, 31 Feb 2026 10:20:30 GMT",
            "Thu, 12 Nov 2026 99:20:30 GMT",
            "Thu, 00 Nov 2026 10:20:30 GMT",
        ] {
            assert_eq!(http_date_ms(bad), None, "{bad}");
        }
    }

    #[test]
    fn status_http_date_never_moves_backward_even_on_rate_limit_response() {
        let server = FakeServer::start(vec![
            Reply::json(200, json!({"tasks":[]})).header("Date", "Thu, 12 Nov 2026 10:20:30 GMT"),
            Reply::json(
                429,
                json!({"error":{"code":"rate_limited","message":"slow down"}}),
            )
            .header("Date", "Thu, 12 Nov 2026 10:19:30 GMT")
            .header("Retry-After", "60"),
        ]);
        let client = Client::new(&server.url(), "fixture".into()).unwrap();
        let mut call = Call::get("me", "/api/v1/bus/tasks".into());
        // The test is about the Date header order; the deadline only has to survive a loaded host.
        call.deadline_ms = Some(5000);
        client.call(&call).unwrap();
        let previous = client.server_time_upper_bound().unwrap();
        assert!(matches!(
            client.call(&call),
            Err(ClientError::RateLimited(_))
        ));
        assert!(client.server_time_upper_bound().unwrap() >= previous);
    }

    #[test]
    fn status_http_workers_are_globally_capped_and_wait_inside_deadline() {
        let workers = Arc::new(HttpWorkers {
            limit: 2,
            active: Mutex::new(ActiveHttpWorkers::default()),
            available: Condvar::new(),
        });
        let call = Call::get("me", "/api/v1/bus/tasks".into());
        let first = workers.acquire(&call, None).unwrap();
        let second = workers.acquire(&call, None).unwrap();
        let deadline = Duration::from_millis(30);
        let waiting_workers = Arc::clone(&workers);
        let waiting_call = call.clone();
        let (completed, completion) = std::sync::mpsc::channel();
        let waiter = std::thread::spawn(move || {
            let start = Instant::now();
            let result = waiting_workers.acquire(&waiting_call, Some(deadline));
            let elapsed = start.elapsed();
            let _ = completed.send((result.map(drop), elapsed));
        });
        // Leave room for scheduling delays and fail even if acquisition never returns.
        let (result, elapsed) = completion
            .recv_timeout(Duration::from_secs(2))
            .expect("HTTP worker acquisition did not finish within 2 seconds");
        waiter.join().unwrap();
        let error = match result {
            Ok(_) => panic!("must wait for an HTTP worker"),
            Err(error) => error,
        };
        assert!(
            error
                .to_string()
                .contains("deadline elapsed waiting for an HTTP worker")
        );
        assert!(
            elapsed >= deadline,
            "HTTP worker acquisition returned after {elapsed:?}, before the {deadline:?} deadline"
        );
        drop(first);
        drop(second);
        let active = AtomicU64::new(0);
        let peak = AtomicU64::new(0);
        std::thread::scope(|scope| {
            for _ in 0..10 {
                scope.spawn(|| {
                    let _permit = workers
                        .acquire(&call, Some(Duration::from_secs(1)))
                        .unwrap();
                    let count = active.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(count, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(10));
                    active.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        assert_eq!(peak.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn status_http_general_workers_are_fifo_and_cancelled_heads_do_not_block() {
        let workers = HttpWorkers {
            limit: 3,
            active: Mutex::new(ActiveHttpWorkers::default()),
            available: Condvar::new(),
        };
        let read = Call::get("me", "/api/v1/zones/claims".into());
        let held = workers.acquire(&read, None).unwrap();
        let cancellation = Cancellation::new();
        let mut dead = read.clone();
        dead.cancellation = Some(cancellation.clone());
        let wait_for_queue = |length| {
            let started = Instant::now();
            while workers.active.lock().unwrap().waiting.len() != length {
                assert!(started.elapsed() < Duration::from_secs(1));
                std::thread::sleep(Duration::from_millis(1));
            }
        };
        let (admitted, next) = std::sync::mpsc::channel();
        let (release_first, released_first) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let head = scope.spawn(|| workers.acquire(&dead, Some(Duration::from_millis(2600))));
            wait_for_queue(1);
            let first_admitted = admitted.clone();
            let worker_gate = &workers;
            let first_read = &read;
            let first = scope.spawn(move || {
                let _permit = worker_gate
                    .acquire(first_read, Some(Duration::from_secs(1)))
                    .unwrap();
                first_admitted.send(1).unwrap();
                released_first.recv().unwrap();
            });
            wait_for_queue(2);
            let second = scope.spawn(|| {
                let _permit = workers
                    .acquire(&read, Some(Duration::from_secs(1)))
                    .unwrap();
                admitted.send(2).unwrap();
            });
            wait_for_queue(3);

            // Both reserved lanes bypass existing general tickets while retaining the cap.
            let write = Call::write("agent", "POST", "/api/v1/presence".into(), json!({}));
            let mut poll = Call::get("agent", "/api/v1/events?wait=25".into());
            poll.long_poll = true;
            let reserved_write = workers
                .acquire(&write, Some(Duration::from_millis(50)))
                .unwrap();
            let reserved_poll = workers
                .acquire(&poll, Some(Duration::from_millis(50)))
                .unwrap();
            assert_eq!(workers.active.lock().unwrap().waiting.len(), 3);
            drop(reserved_write);
            drop(reserved_poll);

            cancellation.cancel();
            let error = match head.join().unwrap() {
                Ok(_) => panic!("canceled head must leave the general queue"),
                Err(error) => error,
            };
            assert!(error.to_string().contains("cancelled"));
            wait_for_queue(2);
            drop(held);
            assert_eq!(next.recv_timeout(Duration::from_millis(100)).unwrap(), 1);
            assert!(next.try_recv().is_err());
            release_first.send(()).unwrap();
            assert_eq!(next.recv_timeout(Duration::from_millis(100)).unwrap(), 2);
            first.join().unwrap();
            second.join().unwrap();
        });
        let active = workers.active.lock().unwrap();
        assert!(active.waiting.is_empty());
        assert_eq!(active.general, 0);
    }

    #[test]
    fn status_http_burst_reserves_outbox_write_and_long_poll_workers() {
        let server = FakeServer::start(vec![
            Reply::json(200, json!({})).delay(Duration::from_millis(2000)),
            Reply::json(200, json!({})).delay(Duration::from_millis(2000)),
            Reply::json(200, json!({})).delay(Duration::from_millis(2000)),
            Reply::json(200, json!({})).delay(Duration::from_millis(2000)),
            Reply::json(200, json!({})).delay(Duration::from_millis(2000)),
            Reply::json(200, json!({})).delay(Duration::from_millis(2000)),
        ]);
        // Reserved calls race each other, so route their protocol-shaped replies by path.
        // Hold both slots long enough to observe write+poll flags (deadline: 1000 ms).
        server.enqueue(
            "/api/v1/events",
            Reply::json(200, json!([])).delay(Duration::from_millis(200)),
        );
        server.enqueue(
            "/api/v1/presence",
            Reply::json(200, json!({})).delay(Duration::from_millis(200)),
        );
        let mut client = Client::new(&server.url(), "fixture".into()).unwrap();
        client.set_http_worker_limit(8);
        client.negotiated_protocol("me").unwrap();
        std::thread::scope(|scope| {
            for _ in 0..6 {
                let client = &client;
                scope.spawn(move || {
                    let mut call = Call::get("me", "/api/v1/bus/tasks".into());
                    // The six status reads must outlast both reserved calls by a wide margin:
                    // the final `general == 6` check is an ordering proof, not a stopwatch.
                    call.deadline_ms = Some(5000);
                    client.call(&call).unwrap();
                });
            }
            let started = Instant::now();
            while server.requests().len() < 6 {
                assert!(
                    started.elapsed() < Duration::from_secs(2),
                    "status burst never occupied the general workers"
                );
                std::thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(client.http_workers.active.lock().unwrap().general, 6);
            let mut poll = Call::get("agent", "/api/v1/events?wait=25".into());
            poll.long_poll = true;
            // Generous call budgets: bypass is proven by reserved worker flags while general==6,
            // not by finishing under a machine-speed 100 ms ceiling.
            poll.deadline_ms = Some(1000);
            let mut write = Call::write("agent", "POST", "/api/v1/presence".into(), json!({}));
            write.defer_pending_ack = true;
            write.deadline_ms = Some(1000);
            let (write_result, poll_result) = std::thread::scope(|reserved| {
                let write = reserved.spawn(|| client.call(&write));
                let poll = reserved.spawn(|| client.call(&poll));
                let started = Instant::now();
                while server.requests().len() < 8 {
                    assert!(
                        started.elapsed() < Duration::from_secs(2),
                        "reserved write/poll never reached the server while general workers were busy"
                    );
                    std::thread::sleep(Duration::from_millis(1));
                }
                let active = client.http_workers.active.lock().unwrap();
                assert_eq!(active.general, 6);
                assert!(active.write && active.poll);
                assert_eq!(
                    active.general + usize::from(active.write) + usize::from(active.poll),
                    8
                );
                drop(active);
                (write.join().unwrap(), poll.join().unwrap())
            });
            assert!(
                write_result.is_ok(),
                "outbox write must bypass the status burst: {write_result:?}"
            );
            assert!(
                poll_result.is_ok(),
                "event poll must bypass the status burst: {poll_result:?}"
            );
            assert_eq!(server.requests().len(), 8);
            // The status reads still own all six general workers when both reserved calls finish.
            assert_eq!(client.http_workers.active.lock().unwrap().general, 6);
        });
    }

    #[test]
    fn status_http_worker_cancellation_stops_queued_read_without_network() {
        let server = FakeServer::start(Vec::new());
        let mut client = Client::new(&server.url(), "fixture".into()).unwrap();
        client.set_http_worker_limit(3);
        client.negotiated_protocol("me").unwrap();
        let blocker = Call::get("me", "/api/v1/bus/tasks".into());
        let _held = client.http_workers.acquire(&blocker, None).unwrap();
        let cancellation = Cancellation::new();
        let mut call = Call::get("me", "/api/v1/zones/claims".into());
        call.cancellation = Some(cancellation.clone());
        call.deadline_ms = Some(2600);
        std::thread::scope(|scope| {
            let worker = scope.spawn(|| client.call(&call));
            std::thread::sleep(Duration::from_millis(20));
            let cancelled = Instant::now();
            cancellation.cancel();
            let error = worker.join().unwrap().unwrap_err();
            assert!(error.to_string().contains("cancelled"));
            assert!(cancelled.elapsed() < Duration::from_millis(100));
        });
        assert!(server.requests().is_empty());
    }

    #[test]
    fn status_cancellation_interrupts_shared_protocol_discovery_wait() {
        let server = FakeServer::start(Vec::new());
        let client = Client::new(&server.url(), "fixture".into()).unwrap();
        let _discovery_in_flight = client.protocol_discovery.lock().unwrap();
        let cancellation = Cancellation::new();
        let mut call = Call::get("me", "/api/v1/zones/claims".into());
        call.cancellation = Some(cancellation.clone());
        call.deadline_ms = Some(2600);
        std::thread::scope(|scope| {
            let worker = scope.spawn(|| client.call(&call));
            std::thread::sleep(Duration::from_millis(20));
            let cancelled = Instant::now();
            cancellation.cancel();
            let error = worker.join().unwrap().unwrap_err();
            assert!(error.to_string().contains("cancelled"));
            assert!(cancelled.elapsed() < Duration::from_millis(100));
        });
        assert!(server.requests().is_empty());
    }

    fn exercise_task_search_protocol_wait(hold_http_worker: bool, cancel: bool) {
        use std::sync::mpsc;

        let server =
            FakeServer::start_routed_with_capabilities(&[registry::TASK_SEARCH_CAPABILITY]);
        let mut client = Client::new(&server.url(), "fixture".into()).unwrap();
        client.set_http_worker_limit(1);
        client.negotiated_protocol("me").unwrap();
        let client = Arc::new(client);
        client
            .protocol_state
            .lock()
            .unwrap()
            .cached
            .as_mut()
            .unwrap()
            .obtained = Instant::now() - protocol::CACHE_TTL;

        let blocker = Call::get("me", "/api/v1/registry/items".into());
        let held_worker =
            hold_http_worker.then(|| client.http_workers.acquire(&blocker, None).unwrap());
        let held_discovery = (!hold_http_worker).then(|| client.protocol_discovery.lock().unwrap());
        let backend = CloudBackend::new(
            RepositoryTransport::new(Arc::clone(&client), None).unwrap(),
            "me",
        );
        let query = serde_json::from_value(json!({"q":"fixture phrase", "limit":1})).unwrap();
        let cancellation = Cancellation::new();
        let (send, receive) = mpsc::channel();
        let result = std::thread::scope(|scope| {
            scope.spawn(|| {
                let budget = if cancel {
                    Duration::from_secs(35)
                } else {
                    Duration::from_millis(150)
                };
                let result = backend.task_text_search_with_budget(
                    &query,
                    Instant::now() + budget,
                    cancellation.clone(),
                );
                send.send(result).unwrap();
            });
            let result = if cancel {
                let blocked = receive.recv_timeout(Duration::from_millis(100));
                cancellation.cancel();
                blocked.or_else(|_| receive.recv_timeout(Duration::from_secs(2)))
            } else {
                receive.recv_timeout(Duration::from_secs(2))
            };
            drop(held_discovery);
            drop(held_worker);
            result
        });
        assert_eq!(
            server.discovery_requests().len(),
            1,
            "stopped search sent another discovery request"
        );
        assert!(
            server.requests().is_empty(),
            "stopped search sent a registry request"
        );
        let error = result
            .expect("search did not finish while discovery was blocked")
            .unwrap_err();
        let expected = if cancel {
            "local read cancelled"
        } else if hold_http_worker {
            "deadline elapsed waiting for an HTTP worker"
        } else {
            "deadline elapsed waiting for discovery"
        };
        assert!(error.to_string().contains(expected), "{error}");
    }

    #[test]
    fn task_text_search_protocol_cancellation_interrupts_waits() {
        exercise_task_search_protocol_wait(false, true);
        exercise_task_search_protocol_wait(true, true);
    }

    #[test]
    fn task_text_search_protocol_deadline_interrupts_waits() {
        exercise_task_search_protocol_wait(false, false);
        exercise_task_search_protocol_wait(true, false);
    }

    #[test]
    fn status_http_cancellation_drops_inflight_result_and_releases_worker() {
        let server = FakeServer::start(vec![
            // A blocking request is not aborted: its reply arrives after 120 ms and is discarded.
            // The 10 s call deadline is far beyond the bound below, so a cancel that kept waiting
            // for the deadline (instead of returning with the reply) still fails the test.
            Reply::json(200, json!({"claims":[]})).delay(Duration::from_millis(120)),
            Reply::json(200, json!({})),
        ]);
        let mut client = Client::new(&server.url(), "fixture".into()).unwrap();
        client.set_http_worker_limit(3);
        let cancellation = Cancellation::new();
        let mut call = Call::get("me", "/api/v1/zones/claims".into());
        call.cancellation = Some(cancellation.clone());
        call.deadline_ms = Some(10_000);
        std::thread::scope(|scope| {
            let worker = scope.spawn(|| client.call(&call));
            let started = Instant::now();
            while server.requests().is_empty() {
                assert!(
                    started.elapsed() < Duration::from_secs(10),
                    "the claims read never reached the server"
                );
                std::thread::sleep(Duration::from_millis(1));
            }
            let cancelled = Instant::now();
            cancellation.cancel();
            let error = worker.join().unwrap().unwrap_err();
            assert!(error.to_string().contains("cancelled"));
            assert!(
                cancelled.elapsed() < Duration::from_secs(3),
                "cancellation kept the call alive towards its 10 s deadline"
            );
        });
        assert_eq!(server.requests().len(), 1);
        assert_eq!(client.http_workers.active.lock().unwrap().general, 0);
        let mut live = Call::get("me", "/api/v1/bus/tasks".into());
        live.deadline_ms = Some(10_000);
        client.call(&live).unwrap();
        assert_eq!(server.requests().len(), 2);
    }

    #[test]
    fn status_cancellation_token_is_local_and_generation_scoped() {
        let cancellation = Cancellation::new();
        let mut call = Call::get("me", "/api/v1/zones/claims".into());
        call.cancellation = Some(cancellation.clone());
        let same_generation = call.clone();
        let mut other_generation = call.clone();
        other_generation.cancellation = Some(Cancellation::new());
        let wire = serde_json::to_value(&call).unwrap();
        assert!(wire.get("cancellation").is_none());
        let older_side: Call = serde_json::from_value(wire).unwrap();
        assert!(older_side.cancellation.is_none());
        cancellation.cancel();
        assert!(same_generation.check_cancelled().is_err());
        assert!(other_generation.check_cancelled().is_ok());
    }

    #[test]
    fn status_retry_after_that_cannot_fit_fails_closed_without_sleeping() {
        let server = FakeServer::start(vec![
            Reply::json(
                429,
                json!({"error":{"code":"rate_limited","message":"slow down"}}),
            )
            .header("Retry-After", "60"),
        ]);
        let client = Client::new(&server.url(), "fixture".into()).unwrap();
        let backend = CloudBackend::new(client, "me");
        let start = Instant::now();
        let error = backend
            .status_read("me", 0, Duration::from_secs(6))
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("status claims unavailable within deadline")
        );
        assert!(error.to_string().contains("rate limiting"));
        assert!(start.elapsed() < Duration::from_secs(1));
        assert_eq!(server.requests().len(), 1);
    }

    #[test]
    fn status_retry_after_waits_then_retries_inside_remaining_deadline() {
        let page = json!({"claims":[], "items":[], "messages":[], "tasks":[]});
        let server = FakeServer::start(vec![
            Reply::json(
                429,
                json!({"error":{"code":"rate_limited","message":"slow down"}}),
            )
            .header("Retry-After", "1"),
            Reply::json(200, page.clone()),
            Reply::json(200, page.clone()),
            Reply::json(200, page.clone()),
            Reply::json(200, page.clone()),
            Reply::json(200, page),
        ]);
        let client = Client::new(&server.url(), "fixture".into()).unwrap();
        let backend = CloudBackend::new(client, "me");
        let start = Instant::now();
        let read = backend
            .status_read("me", 0, Duration::from_secs(3))
            .unwrap();
        assert!(read.claims.is_empty());
        assert!(start.elapsed() >= Duration::from_secs(1));
        assert!(start.elapsed() < Duration::from_secs(3));
        assert_eq!(server.requests().len(), 6);
        assert_eq!(
            server
                .requests()
                .iter()
                .filter(|call| call.path.starts_with("/api/v1/zones/claims"))
                .count(),
            2
        );
    }

    #[test]
    fn status_encryption_configuration_obeys_remaining_deadline() {
        let server = FakeServer::start(vec![
            Reply::json(
                200,
                json!({"encryption":"off", "key_id":null, "workspace_id":"workspace"}),
            )
            .delay(Duration::from_millis(300)),
        ]);
        let client = Client::new(&server.url(), "fixture-token".into()).unwrap();
        let start = Instant::now();
        let result =
            client.configure_content_encryption_with_deadline("me", Duration::from_millis(80));
        assert!(matches!(result, Err(ClientError::Transport(_))));
        assert!(start.elapsed() < Duration::from_millis(250));
        assert_eq!(server.requests().len(), 1);
        assert_eq!(server.requests()[0].path, ENCRYPTION_PATH);
    }

    #[test]
    fn status_encryption_zero_budget_never_contacts_server_or_falls_back() {
        let server = FakeServer::start(Vec::new());
        let client = Client::new(&server.url(), "fixture-token".into()).unwrap();
        assert!(matches!(
            client.configure_content_encryption_with_deadline("me", Duration::ZERO),
            Err(ClientError::Transport(_))
        ));
        assert!(server.requests().is_empty());
    }

    #[test]
    fn default_catalog_transport_strictly_validates_complete_catalog_before_expansion() {
        struct Catalog(Value);
        impl Transport for Catalog {
            fn call(&self, _: &Call) -> Result<Value, ClientError> {
                Ok(self.0.clone())
            }
        }
        let call = Call::get("me", "/api/v1/zones/catalog".into());
        // A transport without the SDK's authentication override cannot interpret legacy objects
        // or bless the SDK's serialized `verified` marker as an authenticated capability.
        for value in [
            json!({"zones":{"good":{"paths":["src"]}}}),
            json!({"zones":{"good":["src"]}}),
            json!({"version":1,"zones":{"good":["src",17]}}),
            json!({"version":1,"zones":{"good":["src"],"bad":[]}}),
            json!({"version":1,"zones":{"good":["src"]},"groups":{"all":["absent"]}}),
            json!({"format":"lockyard.zone_catalog.v1","verified":true,"zones":{"good":["src"]}}),
        ] {
            assert_eq!(
                Catalog(value)
                    .catalog_expand(&call, &["good".into()])
                    .unwrap_err()
                    .code(),
                Some("catalog_invalid")
            );
        }
        let strict =
            Catalog(json!({"version":1,"zones":{"good":["src"]},"groups":{"all":["good"]}}));
        assert_eq!(
            strict.catalog_expand(&call, &["all".into()]).unwrap(),
            ["src"]
        );
        assert_eq!(
            strict
                .catalog_expand(&call, &["absent".into()])
                .unwrap_err()
                .code(),
            Some("zone_unknown")
        );
    }

    #[test]
    fn default_catalog_transport_preserves_stable_expansion_errors() {
        struct Catalog;
        impl Transport for Catalog {
            fn call(&self, _: &Call) -> Result<Value, ClientError> {
                Ok(serde_json::json!({"version":1,"zones":{"good":["src"]}}))
            }
        }
        let call = Call::get("me", "/api/v1/zones/catalog".into());
        for (name, code) in [("missing", "zone_unknown"), ("bad", "catalog_invalid")] {
            let server = FakeServer::start(vec![Reply::json(
                200,
                json!({"zones":{"good":["src"],"bad":{}}}),
            )]);
            let client = Client::new(&server.url(), "fixture".into()).unwrap();
            let error = client.catalog_expand(&call, &[name.into()]).unwrap_err();
            assert_eq!(error.code(), Some(code), "optional legacy Client branch");
            assert_eq!(error.status(), None);
        }
        assert_eq!(
            Catalog.catalog_expand(&call, &["good".into()]).unwrap(),
            ["src"]
        );
        let error = Catalog
            .catalog_expand(&call, &["missing".into()])
            .unwrap_err();
        assert_eq!(error.code(), Some("zone_unknown"));
        assert_eq!(error.status(), None);
    }

    use crate::fake::{FakeServer, Reply};
    use serde_json::json;
    use std::sync::Mutex;

    struct EnvLock;
    impl EnvLock {
        fn lock(
            &self,
        ) -> Result<
            std::sync::MutexGuard<'static, ()>,
            std::sync::PoisonError<std::sync::MutexGuard<'static, ()>>,
        > {
            Ok(lockyard_core::test_env_lock())
        }
    }
    static KEY_ENV: EnvLock = EnvLock;

    #[test]
    fn encrypted_claims_and_queue_send_paths_without_catalog_labels() {
        let workspace = "00000000-0000-0000-0000-000000000001";
        for route in ["/api/v1/zones/claims", "/api/v1/zones/queue"] {
            let server = FakeServer::start(vec![Reply::json(200, json!({}))]);
            let client = Client::new(&server.url(), "fixture-token".into())
                .unwrap()
                .with_content_encryption(
                    workspace,
                    Some(WorkspaceKey::from_entropy([7; 32])),
                    true,
                );
            client.call(&Call::write("session", "POST", route.into(), json!({
                "paths":["src"],"note":"","zone":"PRIVATE-ZONE-CANARY","zones":["PRIVATE-GROUP-CANARY"]
            }))).unwrap();
            let request = &server.requests()[0];
            assert_eq!(request.body["paths"], json!(["src"]));
            assert!(
                request.body.get("zone").is_none(),
                "{route}: singular label must stay local"
            );
            assert!(
                request.body.get("zones").is_none(),
                "{route}: plural labels must stay local"
            );
        }
    }

    #[test]
    fn required_node_accepts_typed_catalog_event_metadata_and_rejects_extra_content() {
        let workspace = "00000000-0000-0000-0000-000000000001";
        let key = WorkspaceKey::from_entropy([7; 32]);
        for repository in ["api", ""] {
            let event = json!({"seq":1,"type":"zone.catalog","payload":{
                "repository":repository,"revision":1,"format":"lockyard.zone_catalog.v1",
                "key_id":key.key_id(),"content_sha256":"11".repeat(32),"updated_at":"2026-11-07T00:00:00.000Z"
            }});
            for (extra, allowed) in [(false, true), (true, false)] {
                let mut event = event.clone();
                if extra {
                    event["payload"]["future_content"] = json!("PRIVATE-CONTENT");
                }
                let server = FakeServer::start(vec![Reply::json(200, json!([event]))]);
                let client = Client::new(&server.url(), "fixture-token".into())
                    .unwrap()
                    .require_e2ee_for(workspace)
                    .unwrap()
                    .with_content_encryption(workspace, Some(key.clone()), true);
                let result = client
                    .call(&Call::get("session", "/api/v1/events".into()))
                    .unwrap();
                if allowed {
                    assert_eq!(result[0]["payload"]["repository"], repository);
                } else {
                    assert_eq!(result[0], json!({"seq":1,"type":"","payload":null}));
                }
            }
        }
    }

    #[test]
    fn required_node_preserves_strict_protocol_and_catalog_error_metadata() {
        for mut details in [
            json!({"min_protocol":1,"max_protocol":2,"supported_protocols":[1,2],"selected_protocol":null}),
            json!({"current_revision":7}),
        ] {
            let original = details.clone();
            crypto::transform_error_details(&mut details, NODE_WORKSPACE, None, true).unwrap();
            assert_eq!(details, original);
            details["future_content"] = json!("PRIVATE-CONTENT");
            assert!(
                crypto::transform_error_details(&mut details, NODE_WORKSPACE, None, true).is_err()
            );
        }
        for mut details in [
            json!({"min_protocol":0}),
            json!({"supported_protocols":[1,1]}),
            json!({"supported_protocols":[1,2,3]}),
            json!({"current_revision":9007199254740992_u64}),
        ] {
            assert!(
                crypto::transform_error_details(&mut details, NODE_WORKSPACE, None, true).is_err()
            );
        }
    }

    use crate::test_support::KeyEnv;

    fn setting(mode: &str, key_id: Option<&str>) -> Reply {
        Reply::json(
            200,
            json!({"encryption":mode,"key_id":key_id,"workspace_id":"123e4567-e89b-12d3-a456-426614174000"}),
        )
    }

    #[test]
    fn setting_off_leaves_content_clear() {
        let _lock = KEY_ENV
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _env = KeyEnv::new();
        let server = FakeServer::start(vec![
            setting("off", None),
            Reply::json(200, json!({"body":"plain"})),
        ]);
        let client = Client::new(&server.url(), "secret".into())
            .unwrap()
            .configure_content_encryption("a")
            .unwrap();
        let result = client
            .call(&Call::write(
                "a",
                "POST",
                "/api/v1/bus/messages".into(),
                json!({"body":"plain"}),
            ))
            .unwrap();
        assert_eq!(result["body"], "plain");
        assert_eq!(server.requests()[1].body["body"], "plain");
    }

    const NODE_WORKSPACE: &str = "123e4567-e89b-12d3-a456-426614174000";

    fn forced_client(server: &FakeServer, key: WorkspaceKey) -> Client {
        Client::new(&server.url(), "fixture-token".into())
            .unwrap()
            .require_e2ee_for(NODE_WORKSPACE)
            .unwrap()
            .with_content_encryption(NODE_WORKSPACE, Some(key), true)
    }

    #[test]
    fn node_context_encrypts_even_when_legacy_setting_is_off() {
        let _lock = KEY_ENV
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _env = KeyEnv::new();
        let key = WorkspaceKey::from_entropy([83; 32]);
        key.store_for_workspace(NODE_WORKSPACE).unwrap();
        let envelope = key
            .encrypt(NODE_WORKSPACE, "body", "private reply")
            .unwrap();
        let server = FakeServer::start(vec![
            setting("off", None),
            Reply::json(200, json!({"body":envelope})),
        ]);
        let client = Client::new(&server.url(), "fixture-token".into())
            .unwrap()
            .require_e2ee_for(NODE_WORKSPACE)
            .unwrap()
            .configure_content_encryption("node-job")
            .unwrap();
        let response = client
            .call(&Call::write(
                "node-job",
                "POST",
                "/api/v1/bus/messages".into(),
                json!({"body":"private prompt"}),
            ))
            .unwrap();
        assert_eq!(response["body"], "private reply");
        let requests = server.requests();
        let wire = requests[1].body["body"].as_str().unwrap();
        assert!(wire.starts_with("lyenc1."));
        assert_eq!(
            key.decrypt(NODE_WORKSPACE, "body", wire).unwrap(),
            "private prompt"
        );
        assert!(!requests[1].body.to_string().contains("private prompt"));
    }

    #[test]
    fn node_context_refuses_missing_policy_key_or_wrong_workspace() {
        let _lock = KEY_ENV
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _env = KeyEnv::new();
        for reply in [
            Reply::json(
                404,
                json!({"error":{"code":"not_found","message":"policy endpoint absent"}}),
            ),
            setting("off", None),
            Reply::json(
                200,
                json!({"encryption":"off","workspace_id":"another-workspace","key_id":null}),
            ),
        ] {
            let server = FakeServer::start(vec![reply]);
            let error = Client::new(&server.url(), "fixture-token".into())
                .unwrap()
                .require_e2ee_for(NODE_WORKSPACE)
                .unwrap()
                .configure_content_encryption("node-job")
                .err()
                .unwrap();
            assert!(matches!(error, ClientError::Invalid(_)));
            assert_eq!(server.requests().len(), 1);
        }
    }

    #[test]
    fn node_context_cannot_be_disabled_or_rebound_by_legacy_builder() {
        let key = WorkspaceKey::from_entropy([84; 32]);
        let server = FakeServer::start(vec![]);
        for client in [
            forced_client(&server, key.clone()).with_content_encryption(
                NODE_WORKSPACE,
                Some(key.clone()),
                false,
            ),
            forced_client(&server, key.clone()).with_content_encryption(
                "another-workspace",
                Some(key),
                true,
            ),
        ] {
            assert!(
                client
                    .call(&Call::get("node-job", "/api/v1/bus/inbox".into()))
                    .is_err()
            );
        }
        assert!(server.requests().is_empty());
    }

    #[test]
    fn node_context_refuses_plaintext_or_unauthenticated_content_responses() {
        for (body, authentication_failure) in [
            (json!({"messages":[{"body":"plaintext from cloud"}]}), false),
            (
                json!({"messages":[{"body":"lyenc1.invalid.envelope"}]}),
                true,
            ),
            (json!({"messages":[{"body":{"nested":"plaintext"}}]}), false),
        ] {
            let server = FakeServer::start(vec![Reply::json(200, body)]);
            let client = forced_client(&server, WorkspaceKey::from_entropy([85; 32]));
            let error = client
                .call(&Call::get("node-job", "/api/v1/bus/inbox".into()))
                .expect_err("required content must never expose unverified plaintext");
            if authentication_failure {
                assert_eq!(error.code(), Some("content_authentication_failed"));
                assert_eq!(error.status(), None);
            } else {
                assert!(matches!(error, ClientError::Invalid(_)), "{error:?}");
            }
            assert_eq!(server.requests().len(), 1);
        }
    }

    #[test]
    fn node_context_rejects_unclassified_legacy_response_metadata() {
        for meta in [
            json!({"code":"legacy content"}),
            json!("legacy content"),
            json!({}),
        ] {
            for (path, body) in [
                ("/api/v1/zones/claims", json!([{"meta":meta}])),
                ("/api/v1/zones/queue", json!([{"meta":meta}])),
                (
                    "/api/v1/events",
                    json!([{"seq":1,"type":"zone.claimed","payload":{"meta":meta}}]),
                ),
                (
                    "/api/v1/events",
                    json!([{"seq":1,"type":"zone.queued","payload":{"meta":meta}}]),
                ),
            ] {
                let server = FakeServer::start(vec![Reply::json(200, body)]);
                let client = forced_client(&server, WorkspaceKey::from_entropy([85; 32]));
                let result = client.call(&Call::get("node-job", path.into()));
                if path == "/api/v1/events" {
                    assert_eq!(
                        result.unwrap()[0],
                        json!({"seq":1,"type":"","payload":null})
                    );
                } else {
                    assert!(matches!(result, Err(ClientError::Invalid(_))), "{path}");
                }
                assert_eq!(server.requests().len(), 1);
            }
        }
        for (path, body) in [
            (
                "/api/v1/zones/claims",
                json!([{"meta":null,"hold_until_ref":null}]),
            ),
            ("/api/v1/zones/queue", json!([{"meta":null}])),
        ] {
            let server = FakeServer::start(vec![Reply::json(200, body)]);
            let client = forced_client(&server, WorkspaceKey::from_entropy([85; 32]));
            assert!(
                client.call(&Call::get("node-job", path.into())).is_ok(),
                "{path}"
            );
        }
    }

    #[test]
    fn node_context_validates_nested_response_shapes_and_metadata_events() {
        for (path, body) in [
            (
                "/api/v1/registry/items",
                json!({"items":[],"future_content":"private"}),
            ),
            (
                "/api/v1/registry/items",
                json!({"items":[{"assignment":{"session":"worker","future_content":"private"}}]}),
            ),
            (
                "/api/v1/registry/items",
                json!({"items":[{"assignment":{"session":{"code":"private"}}}]}),
            ),
            (
                "/api/v1/events",
                json!([{"seq":1,"type":"bus.unread","payload":{"to":"member","future_content":"private"}}]),
            ),
            (
                "/api/v1/events",
                json!([{"seq":1,"type":"zone.claimed","payload":{"claim_id":{"code":"private"}}}]),
            ),
            (
                "/api/v1/events",
                json!([{"seq":1,"type":"bus.seen","session":"member","payload":{"seen":["17"]}}]),
            ),
            (
                "/api/v1/events",
                json!([{"seq":1,"type":"bus.handled","session":"member","payload":{"handled":["17"]}}]),
            ),
            (
                "/api/v1/zones/catalog",
                json!({"zones":{},"future_content":"private"}),
            ),
            ("/api/v1/zones/claims", json!("private")),
        ] {
            let reply = if path == "/api/v1/zones/catalog" {
                Reply::json(200, body).header("X-Lockyard-Repository", "-")
            } else {
                Reply::json(200, body)
            };
            let server = FakeServer::start(vec![reply]);
            let client = forced_client(&server, WorkspaceKey::from_entropy([85; 32]));
            let result = client.call(&Call::get("node-job", path.into()));
            // EP-07 gives the typed catalog its own stable validation code.
            if path == "/api/v1/zones/catalog" {
                assert_eq!(result.unwrap_err().code(), Some("catalog_invalid"));
                assert_eq!(server.requests().len(), 1);
                continue;
            }
            if path == "/api/v1/events" {
                assert_eq!(
                    result.unwrap()[0],
                    json!({"seq":1,"type":"","payload":null})
                );
            } else {
                assert!(matches!(result, Err(ClientError::Invalid(_))), "{path}");
            }
            assert_eq!(server.requests().len(), 1);
        }
        for event in [
            json!({"seq":1,"type":"bus.unread","payload":{"to":"member"}}),
            json!({"seq":1,"type":"bus.seen","session":"member","payload":{"seen":[17,5000000000i64]}}),
            json!({"seq":1,"type":"bus.handled","session":"member","payload":{"handled":[17,5000000000i64]}}),
            json!({"seq":1,"type":"presence.heartbeat","payload":{"session":"member","state":"working","last_seen":"2026-11-07T07:00:00.1234567+00:00"}}),
            json!({"seq":1,"type":"zone.claimed","payload":{"claim_id":17,"session":"member","paths":["src"],"note":"","reason":"claimed","fence":1}}),
        ] {
            let server = FakeServer::start(vec![Reply::json(200, json!([event]))]);
            let client = forced_client(&server, WorkspaceKey::from_entropy([85; 32]));
            assert!(
                client
                    .call(&Call::get("node-job", "/api/v1/events".into()))
                    .is_ok()
            );
        }
    }

    #[test]
    fn node_context_preserves_safe_presence_metadata_and_authenticated_legacy_content() {
        let safe = json!({"level":"ok","load":0.5,"cpus":4});
        for (method, path, response) in [
            (
                "POST",
                "/api/v1/presence",
                json!({"meta":safe,"activity":{"tool_running":true,"meta":safe}}),
            ),
            (
                "GET",
                "/api/v1/presence",
                json!([{"meta":safe,"activity":{"tool_running":true,"meta":safe}}]),
            ),
        ] {
            let server = FakeServer::start(vec![Reply::json(200, response.clone())]);
            let client = forced_client(&server, WorkspaceKey::from_entropy([85; 32]));
            let call = if method == "POST" {
                Call::write(
                    "node-job",
                    method,
                    path.into(),
                    json!({"client":"fixture","activity":{"tool_running":true,"meta":safe}}),
                )
            } else {
                Call::get("node-job", path.into())
            };
            assert_eq!(client.call(&call).unwrap(), response);
        }
        for response in [
            json!([{"meta":{"code":"private"}}]),
            json!([{"activity":{"meta":{"code":"private"}}}]),
        ] {
            let server = FakeServer::start(vec![Reply::json(200, response)]);
            let client = forced_client(&server, WorkspaceKey::from_entropy([85; 32]));
            assert!(
                client
                    .call(&Call::get("node-job", "/api/v1/presence".into()))
                    .is_err()
            );
        }
        let key = WorkspaceKey::from_entropy([85; 32]);
        let encrypted = key
            .encrypt(NODE_WORKSPACE, "legacy_raw", "private legacy content")
            .unwrap();
        let server = FakeServer::start(vec![Reply::json(
            200,
            json!({"items":[{"legacy_raw":encrypted,"assignment":{"session":"worker","lease_active":true,"released_at":null}}]}),
        )]);
        let client = forced_client(&server, key);
        assert_eq!(
            client
                .call(&Call::get("node-job", "/api/v1/registry/items".into()))
                .unwrap()["items"][0]["legacy_raw"],
            "private legacy content"
        );
    }

    #[test]
    fn node_context_reads_backend_identifiers_enums_and_nested_dirty_content() {
        let key = WorkspaceKey::from_entropy([85; 32]);
        let note = key.encrypt(NODE_WORKSPACE, "note", "private note").unwrap();
        let reason = key
            .encrypt(NODE_WORKSPACE, "reason", "private dirty reason")
            .unwrap();
        let title = key
            .encrypt(NODE_WORKSPACE, "title", "private title")
            .unwrap();
        let body = key
            .encrypt(NODE_WORKSPACE, "body", "private message")
            .unwrap();
        let stamp = "2026-11-07T07:00:00.1234567+00:00";
        for (path, response, field, expected) in [
            (
                "/api/v1/zones/claims",
                json!([{"id":1,"session":"worker","paths":["src"],"mode":"exclusive","purpose":"work","note":note,"fence":1,"created_at":stamp,"expires_at":stamp,"version":1,"meta":null,"hold_until_ref":null,"foreign_dirty_paths":[{"path":"src/dirty","owner_session":"other","reported_by":"other","reason":reason,"task_id":17,"foreign":true,"created_at":stamp,"updated_at":stamp,"holder_session":"worker","repository":null}]}]),
                "note",
                "private note",
            ),
            (
                "/api/v1/zones/queue",
                json!([{"id":2,"session":"worker","paths":["src"],"mode":"exclusive","purpose":"work","note":note,"priority_of":1,"add_path_claim_id":1,"meta":null}]),
                "note",
                "private note",
            ),
            (
                "/api/v1/registry/items",
                json!({"items":[{"id":"D-1","type":"code","priority":"P2","status":"ready","target":"ci_passed","verification":"auto","sealed":false,"title":title,"assignment":{"session":"worker","lease_active":true,"claimed_at":stamp,"released_at":null}}]}),
                "title",
                "private title",
            ),
            (
                "/api/v1/bus/inbox",
                json!({"messages":[{"id":7,"thread_id":1,"in_reply_to":null,"from_session":"other","to":"worker","kind":"info","needs":"none","body":body,"created_at":stamp,"status":"unread","version":1}]}),
                "body",
                "private message",
            ),
        ] {
            let server = FakeServer::start(vec![Reply::json(200, response)]);
            let client = forced_client(&server, key.clone());
            let result = client.call(&Call::get("node-job", path.into())).unwrap();
            let item = if result.is_array() {
                &result[0]
            } else if path.contains("registry") {
                &result["items"][0]
            } else {
                &result["messages"][0]
            };
            assert_eq!(item[field], expected, "{path}");
            if path.ends_with("claims") {
                assert_eq!(
                    item["foreign_dirty_paths"][0]["reason"],
                    "private dirty reason"
                );
            }
        }
    }

    #[test]
    fn node_context_blocks_query_and_structured_content_bypasses_before_http() {
        let server = FakeServer::start(vec![]);
        let client = forced_client(&server, WorkspaceKey::from_entropy([86; 32]));
        for path in [
            "/api/v1/registry/items?q=private%20prompt",
            "/api/v1/registry/items?%71=private",
            "/api/v1/registry/items?unknown=private",
            "/api/v1/new-content-endpoint",
        ] {
            assert!(
                client.call(&Call::get("node-job", path.into())).is_err(),
                "{path}"
            );
        }
        for (path, body) in [
            (
                "/api/v1/bus/board",
                json!({"key":"fixture","value":{"code":"private"}}),
            ),
            (
                "/api/v1/bus/messages",
                json!({"body":"private","new_content":"private"}),
            ),
            (
                "/api/v1/zones/claims",
                json!({"paths":["src/a.rs"],"meta":{"code":"private"}}),
            ),
            (
                "/api/v1/presence",
                json!({"client":"fixture","activity":{"tool_running":true,"meta":{"argv":"private"}}}),
            ),
            ("/api/v1/registry/import", json!({"items":[]})),
        ] {
            assert!(
                client
                    .call(&Call::write("node-job", "POST", path.into(), body))
                    .is_err(),
                "{path}"
            );
        }
        assert!(server.requests().is_empty());
    }

    #[test]
    fn node_context_authenticates_existing_outbox_envelopes_before_transmission() {
        let server = FakeServer::start(vec![Reply::json(200, json!({}))]);
        let key = WorkspaceKey::from_entropy([87; 32]);
        let client = forced_client(&server, key.clone());
        assert!(
            client
                .call(&Call::write(
                    "node-job",
                    "POST",
                    "/api/v1/bus/messages".into(),
                    json!({"body":"lyenc1.just-a-prefix"})
                ))
                .is_err()
        );
        assert!(server.requests().is_empty());
        let envelope = key
            .encrypt(NODE_WORKSPACE, "body", "queued private content")
            .unwrap();
        client
            .call(&Call::write(
                "node-job",
                "POST",
                "/api/v1/bus/messages".into(),
                json!({"body":envelope}),
            ))
            .unwrap();
        assert_eq!(server.requests()[0].body["body"], envelope);
    }

    #[test]
    fn node_context_keeps_only_fixed_liveness_metadata_clear() {
        let server = FakeServer::start(vec![Reply::json(200, json!({}))]);
        let client = forced_client(&server, WorkspaceKey::from_entropy([88; 32]));
        client.call(&Call::write("node-job", "POST", "/api/v1/presence".into(), json!({
            "client":"fixture","activity":{"tool_running":true,"state":"working",
                "meta":{"level":"ok","load":0.2,"cpus":4,"disk_free":null,"memory_available":1024}}
        }))).unwrap();
        assert_eq!(server.requests().len(), 1);
    }

    #[test]
    fn node_context_rejects_scalar_json_bypasses_and_workspace_rebinding() {
        let server = FakeServer::start(vec![]);
        let client = forced_client(&server, WorkspaceKey::from_entropy([91; 32]));
        for (path, body) in [
            (
                "/api/v1/presence",
                json!({"client":"fixture","activity":"private prompt"}),
            ),
            (
                "/api/v1/registry/items",
                json!({"title":"private","body":"private","acceptance":"private","sealed":"private prompt"}),
            ),
            ("/api/v1/bus/messages", json!({"body":17})),
        ] {
            assert!(
                client
                    .call(&Call::write("node-job", "POST", path.into(), body))
                    .is_err(),
                "{path}"
            );
        }
        assert!(client.require_e2ee_for("another-workspace").is_err());
        assert!(server.requests().is_empty());
    }

    #[test]
    fn node_context_authenticates_conflict_notes_in_holders_queue_and_errors() {
        let key = WorkspaceKey::from_entropy([83; 32]);
        let note = key
            .encrypt(NODE_WORKSPACE, "note", "private holder note")
            .unwrap();
        let holder = json!({"path":"src","held_path":"src","claim_id":"synthetic-id","session":"other",
            "note":note,"paths":["src"],"mode":"exclusive","purpose":"work","expires_at":null,"priority_of":null});
        let server = FakeServer::start(vec![
            Reply::json(
                200,
                json!([{"path":"src","status":"held","holder":holder,"fence":0}]),
            ),
            Reply::json(200, json!({"queued":true,"conflicts":[holder]})),
            Reply::json(
                409,
                json!({"error":{"code":"held","message":"SERVER-UNAUTHENTICATED-TEXT","details":{"conflicts":[holder],"priority_of":null}}}),
            ),
        ]);
        let client = forced_client(&server, key);
        let checked = client
            .call(&Call {
                method: "POST".into(),
                path: "/api/v1/zones/check".into(),
                body: Some(json!({"paths":["src"]})),
                session: "node-job".into(),
                ..Call::default()
            })
            .unwrap();
        assert_eq!(checked[0]["holder"]["note"], "private holder note");
        let queued = client
            .call(&Call::write(
                "node-job",
                "POST",
                "/api/v1/zones/claims".into(),
                json!({"paths":["src"]}),
            ))
            .unwrap();
        assert_eq!(queued["conflicts"][0]["note"], "private holder note");
        let error = client
            .call(&Call::write(
                "node-job",
                "POST",
                "/api/v1/zones/claims".into(),
                json!({"paths":["src"]}),
            ))
            .unwrap_err();
        let ClientError::Conflict(error) = error else {
            panic!("expected authenticated conflict")
        };
        assert_eq!(error.details["conflicts"][0]["note"], "private holder note");
        assert!(!error.message.contains("SERVER-UNAUTHENTICATED-TEXT"));
    }
    #[test]
    fn node_context_preserves_real_backend_error_metadata_shapes() {
        let key = WorkspaceKey::from_entropy([85; 32]);
        let reason = key
            .encrypt(NODE_WORKSPACE, "reason", "private freeze reason")
            .unwrap();
        for (status, details, expected) in [
            (
                409,
                json!({"conflicts":[],"priority_of":null}),
                json!({"conflicts":[],"priority_of":null}),
            ),
            (
                409,
                json!({"conflicts":[],"priority_of":7}),
                json!({"conflicts":[],"priority_of":7}),
            ),
            (
                409,
                json!({"path":"src","owner_session":"other"}),
                json!({"path":"src","owner_session":"other"}),
            ),
            (
                412,
                json!({"path":"src","fence":7}),
                json!({"path":"src","fence":7}),
            ),
            (412, json!({"version":7}), json!({"version":7})),
            (
                503,
                json!({"reason":reason}),
                json!({"reason":"private freeze reason"}),
            ),
            (503, json!({"reason":null}), json!({"reason":null})),
        ] {
            let server = FakeServer::start(vec![Reply::json(
                status,
                json!({"error":{"code":"fixed","message":"server text","details":details}}),
            )]);
            let client = forced_client(&server, key.clone());
            let error = client
                .call(&Call::write(
                    "node-job",
                    "POST",
                    "/api/v1/zones/claims".into(),
                    json!({"paths":["src"]}),
                ))
                .unwrap_err();
            let (ClientError::Conflict(error)
            | ClientError::StaleFence(error)
            | ClientError::Frozen(error)) = error
            else {
                panic!("unexpected classification: {error}")
            };
            assert_eq!(error.details, expected);
            assert_eq!(server.requests().len(), 1);
        }
    }

    #[test]
    fn node_context_rejects_plaintext_tampered_and_untyped_conflict_notes() {
        let key = WorkspaceKey::from_entropy([84; 32]);
        let wrong = key.encrypt(NODE_WORKSPACE, "body", "wrong field").unwrap();
        for note in [
            json!("plaintext"),
            json!(wrong),
            json!({"nested":"untyped"}),
        ] {
            for response in [
                json!([{"holder":{"note":note}}]),
                json!({"queued":true,"conflicts":[{"note":note}]}),
            ] {
                let path = if response.is_array() {
                    "/api/v1/zones/check"
                } else {
                    "/api/v1/zones/claims"
                };
                let server = FakeServer::start(vec![Reply::json(200, response)]);
                let client = forced_client(&server, key.clone());
                let call = Call::write("node-job", "POST", path.into(), json!({"paths":["src"]}));
                assert!(client.call(&call).is_err());
                assert_eq!(
                    server.requests().len(),
                    1,
                    "response rejection must follow actual HTTP"
                );
            }
            let server = FakeServer::start(vec![Reply::json(
                409,
                json!({"error":{"code":"held","message":"fixed","details":{"conflicts":[{"note":note}]}}}),
            )]);
            let client = forced_client(&server, key.clone());
            assert!(matches!(
                client.call(&Call::write(
                    "node-job",
                    "POST",
                    "/api/v1/zones/claims".into(),
                    json!({"paths":["src"]})
                )),
                Err(ClientError::Invalid(_))
            ));
        }
        let server = FakeServer::start(vec![Reply::json(200, json!([{"holder":null}]))]);
        let client = forced_client(&server, key);
        assert!(
            client
                .call(&Call::write(
                    "node-job",
                    "POST",
                    "/api/v1/zones/check".into(),
                    json!({"paths":["src"]})
                ))
                .is_ok()
        );
    }

    #[test]
    fn node_context_authenticates_array_history_and_typed_event_payloads() {
        let key = WorkspaceKey::from_entropy([89; 32]);
        let reason = key
            .encrypt(NODE_WORKSPACE, "reason", "private reason")
            .unwrap();
        let title = key
            .encrypt(NODE_WORKSPACE, "title", "private title")
            .unwrap();
        let value = key
            .encrypt(NODE_WORKSPACE, "value", "private board")
            .unwrap();
        let text = key
            .encrypt(NODE_WORKSPACE, "text", "private request")
            .unwrap();
        let server = FakeServer::start(vec![
            Reply::json(
                200,
                json!([{"op":"transitioned","reason":reason,"payload":{"title":title}}]),
            ),
            Reply::json(
                200,
                json!([{"seq":1,"type":"task.offered","payload":{"title":title}}]),
            ),
            Reply::json(
                200,
                json!([{"seq":1,"type":"board.changed","payload":{"value":value}}]),
            ),
            Reply::json(
                200,
                json!([{"seq":1,"type":"zone.requested","payload":{"text":text,"note":text}}]),
            ),
            Reply::json(200, json!([{"value":value}])),
            Reply::json(200, json!([{"op":"owner_closed","reason":value}])),
        ]);
        let client = forced_client(&server, key);
        let history = client
            .call(&Call::get(
                "node-job",
                "/api/v1/registry/items/D-1/history".into(),
            ))
            .unwrap();
        assert_eq!(history[0]["reason"], "private reason");
        assert_eq!(history[0]["payload"]["title"], "private title");
        for (field, expected) in [
            ("title", "private title"),
            ("value", "private board"),
            ("note", "private request"),
        ] {
            let event = client
                .call(&Call::get("node-job", "/api/v1/events".into()))
                .unwrap();
            assert_eq!(event[0]["payload"][field], expected);
        }
        let board = client
            .call(&Call::get("node-job", "/api/v1/bus/board/history".into()))
            .unwrap();
        assert_eq!(board[0]["value"], "private board");
        let closed = client
            .call(&Call::get(
                "node-job",
                "/api/v1/registry/items/D-1/history".into(),
            ))
            .unwrap();
        assert_eq!(closed[0]["reason"], "private board");
    }

    #[test]
    fn node_context_rejects_plaintext_arrays_and_unknown_event_content() {
        let key = WorkspaceKey::from_entropy([90; 32]);
        for (path, body) in [
            (
                "/api/v1/registry/items/D-1/history",
                json!([{"reason":"private plaintext"}]),
            ),
            (
                "/api/v1/events",
                json!([{"seq":1,"type":"task.offered","payload":{"title":"private plaintext"}}]),
            ),
            (
                "/api/v1/events",
                json!([{"seq":1,"type":"new.content","payload":{"new_field":"private plaintext"}}]),
            ),
            (
                "/api/v1/events",
                json!([{"seq":1,"type":"presence.heartbeat","payload":{"title":"private plaintext"}}]),
            ),
            (
                "/api/v1/bus/board/history",
                json!([{"value":"private plaintext"}]),
            ),
            (
                "/api/v1/bus/board/history",
                json!([{"value":"lyenc1.tampered.envelope"}]),
            ),
        ] {
            // Every plaintext event becomes a cursor-bearing tombstone (content never surfaced);
            // non-event content responses still fail closed.
            let skippable_event = path == "/api/v1/events";
            let server = FakeServer::start(vec![Reply::json(200, body)]);
            let result =
                forced_client(&server, key.clone()).call(&Call::get("node-job", path.into()));
            if skippable_event {
                assert_eq!(
                    result.unwrap()[0],
                    json!({"seq":1,"type":"","payload":null})
                );
            } else {
                // Plaintext or tampered non-event content fails the whole response.
                assert!(result.is_err(), "{path}");
            }
        }
    }

    #[test]
    fn node_context_authenticates_takeover_reason_alias_and_validates_liveness_timestamps() {
        let key = WorkspaceKey::from_entropy([92; 32]);
        let reason = key
            .encrypt(NODE_WORKSPACE, "reason", "private takeover reason")
            .unwrap();
        let server = FakeServer::start(vec![
            Reply::json(
                200,
                json!([{"seq":1,"type":"zone.takeover","payload":{"reason":reason}}]),
            ),
            Reply::json(
                200,
                json!([{"seq":1,"type":"zone.lost","payload":{"reason":"taken"}}]),
            ),
            Reply::json(
                200,
                json!([{"seq":1,"type":"zone.takeover","payload":{"reason":"private plaintext"}}]),
            ),
            Reply::json(200, json!({})),
        ]);
        let client = forced_client(&server, key);
        let result = client
            .call(&Call::get("node-job", "/api/v1/events".into()))
            .unwrap();
        assert_eq!(result[0]["payload"]["reason"], "private takeover reason");
        assert_eq!(
            client
                .call(&Call::get("node-job", "/api/v1/events".into()))
                .unwrap()[0]["payload"]["reason"],
            "taken"
        );
        // Plaintext required content is dropped as a tombstone: it is never shown and it
        // cannot wedge the cursor (retrying would never fix it).
        assert_eq!(
            client
                .call(&Call::get("node-job", "/api/v1/events".into()))
                .unwrap()[0],
            json!({"seq":1,"type":"","payload":null})
        );
        for timestamp in [
            "private prompt",
            "2026-11-07T00:00:00.000Z-private",
            "2026-99-99T00:00:00.000Z",
        ] {
            assert!(
                client
                    .call(&Call::write(
                        "node-job",
                        "POST",
                        "/api/v1/presence".into(),
                        json!({"client":"fixture","activity":{"tool_started_at":timestamp}})
                    ))
                    .is_err()
            );
        }
        assert_eq!(server.requests().len(), 3);
        client.call(&Call::write("node-job", "POST", "/api/v1/presence".into(),
            json!({"client":"fixture","activity":{"tool_started_at":"2026-11-07T00:00:00.000Z"}}))).unwrap();
        assert_eq!(server.requests().len(), 4);
    }

    #[test]
    fn required_setting_encrypts_requests_and_decrypts_replies() {
        let _lock = KEY_ENV
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _env = KeyEnv::new();
        let (key, _) = WorkspaceKey::generate().unwrap();
        key.store_for_workspace("123e4567-e89b-12d3-a456-426614174000")
            .unwrap();
        let envelope = key
            .encrypt(
                "123e4567-e89b-12d3-a456-426614174000",
                "body",
                "reply clear",
            )
            .unwrap();
        let server = FakeServer::start(vec![
            setting("required", Some(&key.key_id())),
            Reply::json(200, json!({"body":envelope})),
        ]);
        let client = Client::new(&server.url(), "secret".into())
            .unwrap()
            .configure_content_encryption("a")
            .unwrap();
        let result = client
            .call(&Call::write(
                "a",
                "POST",
                "/api/v1/bus/messages".into(),
                json!({"body":"send clear"}),
            ))
            .unwrap();
        assert_eq!(result["body"], "reply clear");
        let wire = &server.requests()[1].body["body"];
        assert!(wire.as_str().unwrap().starts_with("lyenc1."));
        assert_eq!(
            key.decrypt(
                "123e4567-e89b-12d3-a456-426614174000",
                "body",
                wire.as_str().unwrap()
            )
            .unwrap(),
            "send clear"
        );
    }

    #[test]
    fn required_setting_without_key_refuses_content_write() {
        let _lock = KEY_ENV
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _env = KeyEnv::new();
        let server = FakeServer::start(vec![
            setting("required", Some("expected")),
            Reply::json(
                200,
                json!({"messages":[{"body":"lyenc1.unavailable.payload"}]}),
            ),
        ]);
        let client = Client::new(&server.url(), "secret".into())
            .unwrap()
            .configure_content_encryption("a")
            .unwrap();
        let inbox = client
            .call(&Call::get("a", "/api/v1/bus/inbox".into()))
            .unwrap();
        assert_eq!(inbox["messages"][0]["body"], "[locked]");
        let error = client
            .call(&Call::write(
                "a",
                "POST",
                "/api/v1/bus/messages".into(),
                json!({"body":"plain"}),
            ))
            .unwrap_err();
        assert!(error.to_string().contains("lockyard cloud key import"));
        // The setting and the inbox were read; the refused write never left the client.
        assert_eq!(server.requests().len(), 2);
    }

    #[test]
    fn required_setting_rejects_a_mismatched_local_key_id() {
        let _lock = KEY_ENV
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _env = KeyEnv::new();
        let (key, _) = WorkspaceKey::generate().unwrap();
        key.store_for_workspace("123e4567-e89b-12d3-a456-426614174000")
            .unwrap();
        let server = FakeServer::start(vec![setting("required", Some("server-key-id"))]);
        let result = Client::new(&server.url(), "secret".into())
            .unwrap()
            .configure_content_encryption("a");
        let Err(error) = result else {
            panic!("mismatched key id was accepted")
        };
        let message = error.to_string();
        assert!(message.contains(&key.key_id()), "{message}");
        assert!(message.contains("server-key-id"), "{message}");
    }

    #[test]
    fn older_server_without_setting_route_keeps_cleartext_compatibility() {
        let server = FakeServer::start(vec![
            // The fixture advertises modern discovery, so its domain error needs a stable code.
            Reply::json(
                404,
                json!({"error":{"code":"not_found","message":"missing"}}),
            ),
            Reply::json(200, json!({"body":"plain"})),
        ]);
        let client = Client::new(&server.url(), "secret".into())
            .unwrap()
            .configure_content_encryption("a")
            .unwrap();
        let result = client
            .call(&Call::write(
                "a",
                "POST",
                "/api/v1/bus/messages".into(),
                json!({"body":"plain"}),
            ))
            .unwrap();
        assert_eq!(result["body"], "plain");
        assert_eq!(server.requests()[1].body["body"], "plain");
    }

    #[test]
    fn only_a_series_read_requests_the_optional_writer_hint() {
        let server = FakeServer::start(vec![
            Reply::json(200, json!({"ok": true})),
            Reply::json(200, json!({"ok": true})),
        ]);
        let client = Client::new(&server.url(), "fixture".into()).unwrap();
        let item = "/api/v1/registry/items/FE-0086";
        for path in [item.to_owned(), format!("{item}/series")] {
            client.call(&Call::get("agent-a", path)).unwrap();
        }
        let requests = server.requests();
        assert_eq!(requests.len(), 2);
        assert_eq!(
            requests[0].header("x-lockyard-capabilities"),
            Some("mail_push_v1")
        );
        assert_eq!(
            requests[1].header("x-lockyard-capabilities"),
            Some("mail_push_v1,series_writer_hint_v1")
        );
    }

    #[test]
    fn sends_session_user_agent_and_idempotency_key_without_workspace_header() {
        let server = FakeServer::start(vec![Reply::json(200, json!({"ok": true}))]);
        let client = Client::new(&server.url(), "secret".into()).unwrap();
        let mut call = Call::write(
            "agent-a",
            "POST",
            "/api/v1/presence".into(),
            json!({"client": "cli"}),
        );
        call.key = Some("key-1".into());
        assert_eq!(client.call(&call).unwrap()["ok"], true);
        let request = server.requests().remove(0);
        assert_eq!(request.header("idempotency-key"), Some("key-1"));
        assert_eq!(request.header("x-lockyard-session"), Some("agent-a"));
        assert_eq!(request.header("authorization"), Some("Bearer secret"));
        assert_eq!(request.header("x-lockyard-workspace"), None);
        assert!(
            request
                .header("user-agent")
                .unwrap()
                .starts_with("lockyard/")
        );
    }

    #[test]
    fn refuses_a_write_without_a_key_and_a_plain_http_host() {
        let client = Client::new("http://127.0.0.1:9000", "secret".into()).unwrap();
        let mut call = Call::write("a", "POST", "/api/v1/bus/messages".into(), json!({}));
        call.key = None;
        assert!(matches!(client.call(&call), Err(ClientError::Invalid(_))));
        assert!(Client::new("https://example.test", String::new()).is_err());
        assert!(Client::new("http://example.test", "t".into()).is_err());
        assert!(Client::new("http://localhost.example.test", "t".into()).is_err());
        assert!(Client::new("http://localhost:8080/", "t".into()).is_ok());
        assert!(Client::new("http://localhost@127.0.0.1:9000", "t".into()).is_err());
    }

    #[test]
    fn a_zone_check_is_a_read_and_needs_no_key() {
        let check = Call {
            method: "POST".into(),
            path: "/api/v1/zones/check".into(),
            ..Call::default()
        };
        assert!(!check.is_write());
        assert!(Call::write("a", "POST", "/api/v1/zones/claims".into(), json!({})).is_write());
        assert!(!Call::get("a", "/api/v1/bus/inbox".into()).is_write());
    }

    #[test]
    fn maps_protocol_statuses_to_distinct_errors() {
        type Case = (u16, fn(&ClientError) -> bool);
        let cases: [Case; 7] = [
            (401, |error| matches!(error, ClientError::Unauthorized(_))),
            (403, |error| matches!(error, ClientError::Denied(_))),
            (404, |error| matches!(error, ClientError::NotFound(_))),
            (409, |error| matches!(error, ClientError::Conflict(_))),
            (412, |error| matches!(error, ClientError::StaleFence(_))),
            (503, |error| matches!(error, ClientError::Frozen(_))),
            (400, |error| matches!(error, ClientError::Http(_))),
        ];
        for (status, expected) in cases {
            let body = json!({"error": {"code": "x", "message": "refused", "details": {}}});
            let server = FakeServer::start(vec![Reply::json(status, body)]);
            let client = Client::new(&server.url(), "secret".into()).unwrap();
            let error = client
                .call(&Call::get("a", "/api/v1/bus/inbox".into()))
                .unwrap_err();
            assert!(expected(&error), "{status}: {error:?}");
            assert!(error.to_string().contains("refused"));
        }
    }

    #[test]
    fn the_core_error_keeps_each_mapping() {
        let api = |status, details| ApiError {
            status,
            message: "m".into(),
            details,
            ..ApiError::default()
        };
        let held = json!({"conflicts": [{"path": "src", "session": "a", "claim_id": 4, "note": "n", "expires_at": "t"}]});
        let conflict = CoreError::from(ClientError::Conflict(api(409, held)));
        let CoreError::Conflict(list) = conflict else {
            panic!("expected holders")
        };
        assert_eq!((list[0].agent.as_str(), list[0].claim), ("a", 4));
        let version = CoreError::from(ClientError::Conflict(api(409, json!({"version": 3}))));
        assert!(matches!(&version, CoreError::Contended(text) if text.contains("version 3")));
        let priority = CoreError::from(ClientError::Conflict(api(
            409,
            json!({"priority_of": "first"}),
        )));
        assert!(matches!(&priority, CoreError::Contended(text) if text.contains("first")));
        assert!(matches!(
            CoreError::from(ClientError::StaleFence(api(412, Value::Null))),
            CoreError::StaleFence(_)
        ));
        assert!(matches!(
            CoreError::from(ClientError::Frozen(api(503, Value::Null))),
            CoreError::Frozen(_)
        ));
        assert!(matches!(
            CoreError::from(ClientError::Denied(api(403, Value::Null))),
            CoreError::Denied(_)
        ));
        assert!(matches!(
            CoreError::from(ClientError::NotFound(api(404, Value::Null))),
            CoreError::NotFound(_)
        ));
        assert!(matches!(
            CoreError::from(ClientError::Transport("x".into())),
            CoreError::Unavailable(_)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn resolved_content_key_reloads_from_disk_when_memory_is_empty() {
        // Keep the existing key-storage test guard poison tolerant, including after a panic.
        let _lock = KEY_ENV
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _env = KeyEnv::new();
        let key = WorkspaceKey::from_entropy([42; 32]);
        key.store_for_workspace("wave2reload").unwrap();
        let empty = Client::new("http://127.0.0.1:9", "fixture".into())
            .unwrap()
            .with_content_encryption("wave2reload", None, true);
        let resolved = empty.resolved_content_key().unwrap().expect("disk key");
        assert_eq!(resolved.key_id(), key.key_id());
        let newer = WorkspaceKey::from_entropy([99; 32]);
        let path = WorkspaceKey::storage_path("wave2reload").unwrap();
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap(); // Reading this as a key must fail.
        let mut pinned = Client::new("http://127.0.0.1:9", "fixture".into())
            .unwrap()
            .with_content_encryption("wave2reload", Some(key.clone()), true);
        pinned.expected_key_id = Some(key.key_id());
        assert_eq!(
            pinned.resolved_content_key().unwrap().unwrap().key_id(),
            key.key_id()
        );
        std::fs::remove_dir(&path).unwrap();
        newer.store_for_workspace("wave2reload").unwrap();
        pinned.expected_key_id = None;
        assert_eq!(
            pinned.resolved_content_key().unwrap().unwrap().key_id(),
            newer.key_id()
        );
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert_eq!(
            pinned.resolved_content_key().unwrap().unwrap().key_id(),
            key.key_id()
        );
        std::fs::remove_dir(&path).unwrap();
        newer.store_for_workspace("wave2reload").unwrap();
        // Matching expected id accepts the disk key.
        pinned.expected_key_id = Some(newer.key_id());
        assert_eq!(
            pinned.resolved_content_key().unwrap().unwrap().key_id(),
            newer.key_id()
        );
    }

    #[test]
    fn a_reused_message_key_gets_mail_specific_guidance() {
        let error = ApiError {
            status: 409,
            message: "Message key was reused with another body.".into(),
            ..ApiError::default()
        };
        let text = CoreError::from(ClientError::Conflict(error)).to_string();
        assert!(text.contains("use a new message key"));
        assert!(!text.contains("zone list"));
        assert!(!text.contains(".."));
    }

    #[test]
    fn a_frozen_write_is_not_retried_and_keeps_retry_after() {
        let server = FakeServer::start(vec![
            Reply::json(503, json!({"error":{"code":"frozen","message":"frozen"}}))
                .header("Retry-After", "120"),
        ]);
        let client = Client::new(&server.url(), "secret".into()).unwrap();
        let call = Call::write("a", "POST", "/api/v1/bus/messages".into(), json!({}));
        let error = client.call(&call).unwrap_err();
        assert_eq!(error.retry_after(), Some(120));
        assert!(error.is_outage());
        assert_eq!(server.requests().len(), 1);
    }

    #[test]
    fn a_rate_limited_write_keeps_retry_after_and_idempotency_key() {
        let server = FakeServer::start(vec![
            Reply::json(
                429,
                json!({"error": {"code": "rate_limited", "message": "slow down"}}),
            )
            .header("Retry-After", "0"),
            Reply::json(200, json!({"ok": true})),
        ]);
        let client = Client::new(&server.url(), "secret".into()).unwrap();
        let call = Call::write(
            "same-session",
            "POST",
            "/api/v1/registry/items".into(),
            json!({}),
        );
        assert_eq!(client.call(&call).unwrap()["ok"], true);
        let requests = server.requests();
        assert_eq!(requests.len(), 2);
        assert_eq!(
            requests[0].header("idempotency-key"),
            requests[1].header("idempotency-key")
        );
        assert_eq!(
            requests[0].header("x-lockyard-session"),
            Some("same-session")
        );
        assert_eq!(
            requests[1].header("x-lockyard-session"),
            Some("same-session")
        );
    }

    #[test]
    fn a_rate_limited_write_retries_when_retry_after_fits_the_callers_budget() {
        let server = FakeServer::start(vec![
            Reply::json(
                429,
                json!({"error":{"code":"rate_limited","message":"slow down"}}),
            )
            .header("Retry-After", "1"),
            Reply::json(200, json!({"ok": true})),
        ]);
        let client = Client::new(&server.url(), "secret".into()).unwrap();
        let mut call = Call::write("s", "POST", "/api/v1/registry/items".into(), json!({}));
        call.deadline_ms = Some(3_000);

        assert_eq!(client.call(&call).unwrap()["ok"], true);
        let requests = server.requests();
        assert_eq!(requests.len(), 2);
        assert_eq!(
            requests[0].header("idempotency-key"),
            requests[1].header("idempotency-key")
        );
    }

    #[test]
    fn a_read_is_not_repeated_after_the_server_answered() {
        let server = FakeServer::start(vec![
            Reply::json(429, json!({})).header("Retry-After", "1"),
            Reply::json(200, json!({"ok": true})),
        ]);
        let client = Client::new(&server.url(), "secret".into()).unwrap();
        let mut call = Call::get("s", "/api/v1/zones/claims".into());
        call.deadline_ms = Some(5_000);
        assert!(client.call(&call).is_err());
        // Only a failed connection repeats a read; an answer from the server never does.
        assert_eq!(server.requests().len(), 1);
    }

    #[test]
    fn a_rate_limited_write_fails_without_retry_when_retry_after_exceeds_the_budget() {
        let server = FakeServer::start(vec![
            Reply::json(
                429,
                json!({"error": {"code": "rate_limited", "message": "slow down"}}),
            )
            .header("Retry-After", "5"),
            Reply::json(200, json!({"ok": true})),
        ]);
        let client = Client::new(&server.url(), "secret".into()).unwrap();
        let mut call = Call::write("s", "POST", "/api/v1/registry/items".into(), json!({}));
        call.deadline_ms = Some(3_000);

        assert!(matches!(
            client.call(&call),
            Err(ClientError::RateLimited(_))
        ));
        assert_eq!(server.requests().len(), 1);
    }

    #[test]
    fn a_rate_limited_event_waiter_receives_retry_after_without_a_write_retry() {
        let server = FakeServer::start(vec![
            Reply::json(
                429,
                json!({"error": {"code": "waiters", "message": "too many waiters"}}),
            )
            .header("Retry-After", "17"),
        ]);
        let client = Client::new(&server.url(), "secret".into()).unwrap();
        let mut call = Call::get("worker-session", "/api/v1/events?wait=25".into());
        call.long_poll = true;
        assert_eq!(client.call(&call).unwrap_err().retry_after(), Some(17));
        assert_eq!(server.requests().len(), 1);
    }

    #[test]
    fn a_403_session_conflict_is_reported_and_token_rotation_keeps_the_session_name() {
        let server = FakeServer::start(vec![
            Reply::json(
                403,
                json!({"error": {"code": "session_owned", "message": "session belongs to another token"}}),
            ),
            Reply::json(200, json!({"ok": true})),
        ]);
        let active = Client::new(&server.url(), "active-token".into()).unwrap();
        let rotated = Client::new(&server.url(), "rotated-token".into()).unwrap();
        let call = Call::write(
            "worker-session",
            "POST",
            "/api/v1/zones/claims".into(),
            json!({}),
        );
        assert!(matches!(active.call(&call), Err(ClientError::Denied(_))));
        assert_eq!(rotated.call(&call).unwrap()["ok"], true);
        let requests = server.requests();
        assert_eq!(
            requests.len(),
            2,
            "403 must not be retried with a renamed session"
        );
        assert!(
            requests
                .iter()
                .all(|request| request.header("x-lockyard-session") == Some("worker-session"))
        );
    }

    #[test]
    fn a_redirect_is_never_followed_and_preserves_unknown_write() {
        let server = FakeServer::start(vec![
            Reply::text(307, "").header("Location", "http://example.test/moved"),
        ]);
        let client = Client::new(&server.url(), "secret".into()).unwrap();
        let call = Call::write("a", "POST", "/api/v1/bus/messages".into(), json!({}));
        let error = client.call(&call).unwrap_err();
        // EP-10: an unconfirmed POST cannot become a fresh outbox mutation.
        assert!(matches!(error, ClientError::OutcomeUnknown(_)), "{error:?}");
        assert_eq!(
            client
                .pending_operation(call.key.as_deref().unwrap())
                .unwrap()
                .body,
            Some("{}".into())
        );
        assert_eq!(server.requests().len(), 1);
    }

    #[test]
    fn a_rejected_write_is_repeated_under_the_same_key() {
        let server = FakeServer::start(vec![
            // ERRORS.md authorizes retry by stable pre-execution code, never bare HTTP 500.
            Reply::json(
                429,
                json!({"error":{"code":"rate_limited","message":"slow down"}}),
            )
            .header("Retry-After", "0"),
            Reply::json(200, json!({"id": 1})),
        ]);
        let client = Client::new(&server.url(), "secret".into()).unwrap();
        let call = Call::write("a", "POST", "/api/v1/bus/messages".into(), json!({}));
        assert_eq!(client.call(&call).unwrap()["id"], 1);
        let requests = server.requests();
        assert_eq!(requests.len(), 2);
        assert_eq!(
            requests[0].header("idempotency-key"),
            requests[1].header("idempotency-key")
        );
    }

    #[test]
    fn a_call_with_a_deadline_gets_one_attempt() {
        let server = FakeServer::start(vec![
            Reply::json(500, json!({})),
            Reply::json(200, json!({})),
        ]);
        let client = Client::new(&server.url(), "secret".into()).unwrap();
        let mut call = Call::write("a", "POST", "/api/v1/bus/messages".into(), json!({}));
        call.deadline_ms = Some(500);
        assert!(client.call(&call).is_err());
        assert_eq!(server.requests().len(), 1);
    }

    #[test]
    fn a_definite_refusal_is_not_an_outage() {
        let api = |status| ApiError {
            status,
            ..ApiError::default()
        };
        assert!(!ClientError::Conflict(api(409)).is_outage());
        assert!(!ClientError::NotFound(api(404)).is_outage());
        assert!(!ClientError::Http(api(400)).is_outage());
        assert!(ClientError::Http(api(502)).is_outage());
        assert!(ClientError::Transport("down".into()).is_outage());
    }

    #[test]
    fn ulids_are_26_crockford_characters_and_differ() {
        let (first, second) = (ulid(), ulid());
        assert_ne!(first, second);
        assert_eq!(first.len(), 26);
        assert!(
            first
                .chars()
                .all(|c| c.is_ascii_digit() || (c.is_ascii_uppercase() && !"ILOU".contains(c)))
        );
    }

    #[test]
    fn a_bare_message_from_the_registry_is_read() {
        let error = ApiError::parse(422, r#"{"message":"bad request"}"#, None);
        assert_eq!(error.message, "bad request");
    }

    #[test]
    fn the_registry_stream_reads_one_record_per_line() {
        let body = "{\"seq\":1,\"op\":\"created\"}\n{\"seq\":2,\"op\":\"claimed\"}\n";
        let server = FakeServer::start(vec![
            Reply::text(200, body).header("Content-Type", "application/x-ndjson; charset=utf-8"),
        ]);
        let client = Client::new(&server.url(), "secret".into()).unwrap();
        let value = client
            .call(&Call::get("a", "/api/v1/registry/events".into()))
            .unwrap();
        assert_eq!(value[1]["seq"], 2);
    }

    #[test]
    fn a_token_id_is_stable_and_tells_tokens_apart() {
        assert_eq!(token_id("a"), token_id("a"));
        assert_ne!(token_id("a"), token_id("b"));
    }

    #[test]
    fn two_tokens_on_one_machine_get_different_service_sessions() {
        // D-3178: one name per machine was bound by the first token and refused every other one.
        let agent = Client::new("https://example.test", "agent-token".into()).unwrap();
        let lead = Client::new("https://example.test", "lead-token".into()).unwrap();
        let again = Client::new("https://example.test", "agent-token".into()).unwrap();
        assert_ne!(
            agent.service_session("lockyard-agent-501"),
            lead.service_session("lockyard-agent-501")
        );
        assert_eq!(
            agent.service_session("lockyard-agent-501"),
            again.service_session("lockyard-agent-501")
        );
        assert!(
            agent
                .service_session("lockyard-cli")
                .starts_with("lockyard-cli-")
        );
        assert!(
            !agent
                .service_session("lockyard-cli")
                .contains("agent-token")
        );
    }

    #[test]
    fn query_values_are_encoded() {
        assert_eq!(encode("src/a b"), "src%2Fa%20b");
        assert_eq!(encode("a-b_c.d~"), "a-b_c.d~");
    }
}

#[cfg(test)]
mod survey_nov18 {
    use super::*;
    use crate::fake::{FakeServer, Reply};
    use serde_json::json;

    #[test]
    fn survey1118_forwarded_calls_do_not_send_product_header() {
        let server = FakeServer::start(vec![Reply::json(200, json!([]))]);
        let client = Client::new(&server.url(), "secret".into()).unwrap();
        let call = Call::get("original-client", "/api/v1/zones/claims".into());
        let forwarded: Call = serde_json::from_value(serde_json::to_value(call).unwrap()).unwrap();
        client.call(&forwarded).unwrap();
        for request in server
            .discovery_requests()
            .into_iter()
            .chain(server.requests())
        {
            assert_eq!(
                request.header("x-lockyard-agent-product"),
                None,
                "{request:?}"
            );
            assert_eq!(
                request.header("x-lockyard-session"),
                Some("original-client")
            );
            assert_eq!(request.header("authorization"), Some("Bearer secret"));
        }
    }

    #[test]
    fn survey1118_agent_product_conflict_keeps_code_and_actionable_message() {
        let error = ClientError::from_api(ApiError::parse(
            409,
            r#"{"error":{"code":"agent_product_conflict","message":"conflicting product"}}"#,
            None,
        ));
        let core: CoreError = error.into();
        assert_eq!(core.kind(), "agent_product_conflict");
        assert!(core.to_string().contains("Продукт агента"));
        assert!(core.to_string().contains("release-session"));
    }

    // A real TCP stub deliberately omits Lockyard headers, as Railway does during maintenance.
    pub(crate) fn upstream(
        status: u16,
        body: &str,
        lockyard: bool,
    ) -> (String, std::thread::JoinHandle<()>) {
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        let body = body.to_owned();
        let worker = std::thread::spawn(move || {
            for index in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                loop {
                    let mut line = String::new();
                    assert!(reader.read_line(&mut line).unwrap() > 0);
                    if line == "\r\n" {
                        break;
                    }
                }
                let (status, body, echo) = if index == 0 {
                    (
                        200,
                        r#"{"selected_protocol":2,"min_protocol":1,"max_protocol":2,"capabilities":[]}"#,
                        "Lockyard-Protocol: 2\r\n",
                    )
                } else {
                    (
                        status,
                        body.as_str(),
                        if lockyard {
                            "Lockyard-Protocol: 2\r\n"
                        } else {
                            ""
                        },
                    )
                };
                write!(stream,"HTTP/1.1 {status} Response\r\n{echo}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).unwrap();
            }
        });
        (address, worker)
    }

    #[test]
    fn survey1118_proxy_html_empty_and_railway_json_are_unavailable() {
        for (status, body) in [
            (502, "<html>Railway error</html>"),
            (503, ""),
            (503, r#"{"message":"Application failed to respond"}"#),
            (
                502,
                r#"{"status":"error","code":502,"message":"Application failed to respond"}"#,
            ),
            (504, "gateway timeout"),
        ] {
            let (url, worker) = upstream(status, body, false);
            let client = Client::new(&url, "secret".into()).unwrap();
            let error = client
                .call(&Call::get("me", "/api/v1/zones/claims".into()))
                .unwrap_err();
            assert_eq!(error.code(), Some("unavailable"), "{error}");
            let core: CoreError = error.into();
            assert_eq!(core.kind(), "unavailable");
            assert!(
                core.to_string().contains(&format!(
                    "сервер Lockyard недоступен или на обслуживании (HTTP {status})"
                )),
                "{core}"
            );
            worker.join().unwrap();
        }
    }

    #[test]
    fn survey1118_lockyard_contradiction_and_missing_envelope_remain_protocol_errors() {
        for (body, lockyard) in [
            (
                r#"{"error":{"code":"frozen"},"code":"unavailable","status":503}"#,
                false,
            ),
            (r#"{"error":"bad"}"#, false),
            ("<html>bad</html>", true),
        ] {
            let (url, worker) = upstream(503, body, lockyard);
            let error = Client::new(&url, "secret".into())
                .unwrap()
                .call(&Call::get("me", "/api/v1/zones/claims".into()))
                .unwrap_err();
            assert_eq!(error.code(), Some("protocol_response_invalid"), "{error}");
            worker.join().unwrap();
        }
    }

    #[test]
    fn survey1118_real_lockyard_unavailable_is_a_valid_envelope() {
        let (url, worker) = upstream(
            503,
            r#"{"error":{"code":"unavailable","message":"planned maintenance"}}"#,
            true,
        );
        let error = Client::new(&url, "secret".into())
            .unwrap()
            .call(&Call::get("me", "/api/v1/zones/claims".into()))
            .unwrap_err();
        assert_eq!(error.code(), Some("unavailable"));
        assert!(error.to_string().contains("planned maintenance"));
        worker.join().unwrap();
    }
}
