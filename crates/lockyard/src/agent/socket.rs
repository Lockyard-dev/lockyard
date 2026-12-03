// Copyright 2026 The Lockyard Authors. Licensed under the Apache License, Version 2.0.

//! Client side of the agent socket. A connection carries one request: connecting costs microseconds, and
//! nothing can be left half-read for the next caller.

use super::wire::{AgentStatus, CredentialProof, Envelope, Reply, Request};
use lockyard_cloud_client::{Call, ClientError, Transport};
use lockyard_core::proto::PathCheck;
use serde_json::Value;
#[cfg(unix)]
use std::fs;
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::fd::{FromRawFd, OwnedFd};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[cfg(windows)]
use lockyard_core::windows::ipc::LocalStream as UnixStream;

pub struct AgentSocket {
    path: PathBuf,
    workspace: String,
    url: Option<String>,
    timeout: Duration,
    prepare_task_create_v1: bool,
    task_search: Option<(String, bool)>,
    hook_mail_state_dir: Option<PathBuf>,
    fallback_session: Option<(String, String)>,
    credential: Option<CallerCredential>,
    #[cfg(windows)]
    state_root: PathBuf,
}

#[derive(Clone)]
pub struct CallerCredential {
    pub id: String,
    proof: CredentialProof,
}

impl CallerCredential {
    pub fn from_token(token: &str) -> Self {
        Self {
            id: lockyard_cloud_client::token_id(token),
            proof: CredentialProof(lockyard_cloud_client::ipc_credential_proof(token)),
        }
    }

    pub fn from_client(client: &lockyard_cloud_client::Client) -> Self {
        Self {
            id: client.credential_id(),
            proof: CredentialProof(client.ipc_credential_proof()),
        }
    }
}

impl AgentSocket {
    /// Bind lazily: local cache reads and outbox writes require no preliminary HTTP request.
    pub(crate) fn with_auto_claude_fallback(
        mut self,
        url: &str,
        session: &str,
        automatic: bool,
    ) -> Self {
        if automatic {
            self.fallback_session = Some((url.into(), session.into()));
        }
        self
    }

    pub(crate) fn remember_session_fallback(
        &self,
        selected: &str,
        error: &ClientError,
    ) -> Result<bool, ClientError> {
        if error.status() == Some(403)
            && error.code() == Some("session_name_bound")
            && let Some((url, session)) = &self.fallback_session
            && session == selected
        {
            lockyard_core::session_key::remember_fallback(url, &self.workspace, session)
                .map_err(|error| ClientError::Invalid(error.to_string()))?;
            return Ok(true);
        }
        Ok(false)
    }

    /// A cold hook uses the same authenticated binding check and sticky fallback
    /// as Transport::call. Warm cached mail never needs this network probe.
    pub(crate) fn probe_hook_binding(
        &self,
        session: &str,
        budget: Duration,
    ) -> Result<bool, ClientError> {
        if self.fallback_session.is_none() {
            return Ok(false);
        }
        let cached = self
            .ask_with_timeout(
                &Request::PeekMail {
                    session: session.into(),
                },
                budget,
            )
            .map_err(|error| ClientError::Transport(error.to_string()))?;
        if cached.messages.is_some() {
            return Ok(false);
        }
        let mut call = Call::get(session, "/api/v1/presence".into());
        call.deadline_ms = Some(budget.as_millis() as u64);
        call.attempt_timeout_ms = call.deadline_ms;
        let reply = self
            .ask_with_timeout(&Request::Call { call }, budget)
            .map_err(|error| ClientError::Transport(error.to_string()))?;
        if let Some(error) = reply.error {
            return self.remember_session_fallback(session, &error);
        }
        Ok(false)
    }

    fn fallback_client(
        &self,
        session: &str,
    ) -> Result<Option<lockyard_cloud_client::Client>, ClientError> {
        let Some((url, selected)) = &self.fallback_session else {
            return Ok(None);
        };
        if selected != session
            || !lockyard_core::session_key::is_fallback(url, &self.workspace, session)
                .map_err(|error| ClientError::Invalid(error.to_string()))?
        {
            return Ok(None);
        }
        crate::open::direct_client_for_session(url, &self.workspace, session)
            .and_then(|client| Ok(client.configure_content_encryption(session)?))
            .map(Some)
            .map_err(|error| ClientError::Invalid(error.to_string()))
    }

    /// Connects to the agent serving `url` and `workspace`. `None` when there is no such process.
    #[cfg(test)]
    pub fn connect(path: &Path, url: &str, workspace: &str, timeout: Duration) -> Option<Self> {
        let socket = Self {
            path: path.to_path_buf(),
            workspace: workspace.to_string(),
            url: Some(url.to_owned()),
            timeout,
            prepare_task_create_v1: false,
            task_search: None,
            hook_mail_state_dir: None,
            fallback_session: None,
            credential: None,
            #[cfg(windows)]
            state_root: super::state_root().ok()?,
        };
        socket.match_target(url, workspace, None, false)
    }

    pub fn connect_for_credential(
        path: &Path,
        url: &str,
        workspace: &str,
        credential: Option<&CallerCredential>,
        timeout: Duration,
    ) -> Option<Self> {
        Self {
            path: path.to_path_buf(),
            workspace: workspace.to_string(),
            url: Some(url.to_owned()),
            timeout,
            prepare_task_create_v1: false,
            task_search: None,
            hook_mail_state_dir: None,
            fallback_session: None,
            credential: None,
            #[cfg(windows)]
            state_root: super::state_root().ok()?,
        }
        .match_target(url, workspace, credential, true)
    }

    /// Probes once, within `timeout`, for a status-capable daemon using this target and, when
    /// available locally, this exact token. Tokenless callers retain the existing daemon-only mode.
    /// Old daemons are a fast miss, so the caller can use a bounded direct network read instead.
    pub fn connect_status(
        path: &Path,
        url: &str,
        workspace: &str,
        credential: Option<&CallerCredential>,
        timeout: Duration,
    ) -> Option<Self> {
        let socket = Self {
            path: path.to_path_buf(),
            workspace: workspace.to_string(),
            url: Some(url.to_owned()),
            timeout,
            prepare_task_create_v1: false,
            task_search: None,
            hook_mail_state_dir: None,
            fallback_session: None,
            credential: credential.cloned(),
            #[cfg(windows)]
            state_root: super::state_root().ok()?,
        };
        let status = socket.ping().ok()?;
        (status.url.trim_end_matches('/') == url.trim_end_matches('/')
            && status.workspace == workspace
            && status.project_key_binding_v1
            && status.accepts_caller_token(credential.map(|key| key.id.as_str()))
            && status.status_read_v1
            // The abandoned worker cannot be interrupted inside ureq. With independent
            // credentials, preserve the full direct budget rather than spending 1.5s here.
            // A tokenless caller still needs this authenticated daemon, so keep its route.
            && !(credential.is_some() && status.status_read_abandoned == Some(true)))
        .then_some(socket)
    }

    /// Reads all cloud status sections through the daemon with one end-to-end local deadline.
    /// Claims are always read from the server; the daemon's zone mirror is never lock authority here.
    pub fn status_read(
        &self,
        session: &str,
        repository: Option<&str>,
        budget: Duration,
    ) -> Result<lockyard_core::StatusRead, ClientError> {
        let request = Request::StatusRead {
            session: session.to_string(),
            repository: repository.map(str::to_string),
            deadline_ms: u64::try_from(budget.as_millis()).unwrap_or(u64::MAX),
        };
        let reply = self
            .ask_with_timeout(&request, budget)
            .map_err(|error| ClientError::Transport(format!("agent status deadline: {error}")))?;
        if let Some(error) = reply.error {
            return Err(error);
        }
        reply.status_read.ok_or_else(|| {
            ClientError::Decode("the agent sent no authoritative status response".into())
        })
    }

    fn match_target(
        mut self,
        url: &str,
        workspace: &str,
        credential: Option<&CallerCredential>,
        check_credential: bool,
    ) -> Option<Self> {
        let status = self.ping().ok()?;
        if check_credential
            && (!status.project_key_binding_v1
                || !status.accepts_caller_token(credential.map(|key| key.id.as_str())))
        {
            return None;
        }
        self.credential = credential.cloned();
        self.prepare_task_create_v1 = status.prepare_task_create_v1;
        self.task_search = Some((url.into(), status.task_search_v1));
        self.hook_mail_state_dir = status.hook_mail_state_dir;
        (status.url.trim_end_matches('/') == url.trim_end_matches('/')
            && status.workspace == workspace)
            .then_some(self)
    }

    #[cfg(all(test, windows))]
    pub(crate) fn connect_in_state(
        path: &Path,
        url: &str,
        workspace: &str,
        timeout: Duration,
        state_root: &Path,
    ) -> Option<Self> {
        Self {
            path: path.to_path_buf(),
            workspace: workspace.to_string(),
            url: Some(url.to_owned()),
            timeout,
            prepare_task_create_v1: false,
            task_search: None,
            hook_mail_state_dir: None,
            fallback_session: None,
            credential: None,
            state_root: state_root.to_path_buf(),
        }
        .match_target(url, workspace, None, false)
    }

    pub fn supports_peek_mail(&self) -> bool {
        self.ping().is_ok_and(|status| status.peek_mail_v1)
    }

    pub fn hook_mail_dir(&self) -> io::Result<PathBuf> {
        self.hook_mail_state_dir
            .clone()
            .ok_or_else(|| io::Error::other("agent omitted hook mail state directory"))
    }

    /// Asks the process at `path` how it is, whichever workspace it serves.
    pub fn status(path: &Path, timeout: Duration) -> io::Result<AgentStatus> {
        Self {
            path: path.to_path_buf(),
            workspace: String::new(),
            url: None,
            timeout,
            prepare_task_create_v1: false,
            task_search: None,
            hook_mail_state_dir: None,
            fallback_session: None,
            credential: None,
            #[cfg(windows)]
            state_root: super::state_root()?,
        }
        .ping()
    }

    fn ping(&self) -> io::Result<AgentStatus> {
        self.trust_folder()?;
        self.ask(&Request::Ping)?
            .status
            .ok_or_else(|| io::Error::other("the agent sent no status"))
    }

    /// The default folder sits in `/tmp`, where anyone could prepare it first. A process listening in a
    /// folder this user does not alone control could pose as the agent and read mail, so it is refused.
    #[cfg(unix)]
    fn trust_folder(&self) -> io::Result<()> {
        let folder = self
            .path
            .parent()
            .ok_or_else(|| io::Error::other("the socket has no folder"))?;
        let found = fs::symlink_metadata(folder)?;
        if found.is_dir() && found.uid() == super::uid() && found.mode() & 0o077 == 0 {
            return Ok(());
        }
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is not private to this user", folder.display()),
        ))
    }

    #[cfg(windows)]
    fn trust_folder(&self) -> io::Result<()> {
        trust_windows_endpoint(&self.path, &self.state_root)
    }

    fn line(&self, request: &Request) -> io::Result<Vec<u8>> {
        let credential = self
            .credential
            .as_ref()
            .filter(|_| !matches!(request, Request::Ping));
        let envelope = Envelope {
            workspace: self.workspace.clone(),
            url: self.url.clone(),
            expected_token_id: credential.map(|key| key.id.clone()),
            credential_proof: credential.map(|key| key.proof.clone()),
            delegated: std::env::var_os("LOCKYARD_PARENT_CLAIM").is_some(),
            request: request.clone(),
        };
        let mut line = serde_json::to_vec(&envelope).map_err(io::Error::other)?;
        line.push(b'\n');
        Ok(line)
    }

    fn open(&self) -> io::Result<UnixStream> {
        #[cfg(windows)]
        self.trust_folder()?;
        let stream = connect_bounded(&self.path, self.timeout)?;
        stream.set_read_timeout(Some(self.timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;
        Ok(stream)
    }

    pub fn wait_mail(&self, session: &str, since: i64, timeout: Duration) -> io::Result<Reply> {
        if timeout.is_zero() || !self.ping()?.wait_mail_v1 {
            return Ok(Reply::default());
        }
        self.ask_with_timeout(
            &Request::WaitMail {
                session: session.into(),
                since,
                timeout_ms: timeout.as_millis().min(u64::MAX as u128) as u64,
            },
            timeout.saturating_add(Duration::from_millis(250)),
        )
    }

    /// Sends one request and reads its answer.
    pub fn ask(&self, request: &Request) -> io::Result<Reply> {
        self.ask_with_timeout(request, self.timeout)
    }

    fn ask_with_timeout(&self, request: &Request, budget: Duration) -> io::Result<Reply> {
        let deadline = Instant::now() + budget;
        #[cfg(windows)]
        self.trust_folder()?;
        let mut stream = connect_bounded(&self.path, remaining(deadline)?)?;
        let line = self.line(request)?;
        let mut pending = line.as_slice();
        while !pending.is_empty() {
            apply_deadline(stream.set_write_timeout(Some(remaining(deadline)?)))?;
            let written = stream.write(pending)?;
            if written == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "the agent closed the socket",
                ));
            }
            pending = &pending[written..];
        }
        let mut answer = Vec::new();
        let mut chunk = [0_u8; 8192];
        loop {
            // A peer that trickles bytes must not restart the deadline on every read.
            apply_deadline(stream.set_read_timeout(Some(remaining(deadline)?)))?;
            let count = stream.read(&mut chunk)?;
            if count == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "the agent closed the socket before its answer ended",
                ));
            }
            if let Some(end) = chunk[..count].iter().position(|byte| *byte == b'\n') {
                answer.extend_from_slice(&chunk[..end]);
                remaining(deadline)?;
                return serde_json::from_slice(&answer).map_err(io::Error::other);
            }
            answer.extend_from_slice(&chunk[..count]);
        }
    }

    /// Sends one request without waiting for the answer.
    pub fn tell(&self, request: &Request) -> io::Result<()> {
        self.open()?.write_all(&self.line(request)?)
    }

    fn ask_for(&self, request: &Request) -> Result<Reply, ClientError> {
        let reply = self
            .ask(request)
            .map_err(|error| ClientError::Transport(format!("agent socket: {error}")))?;
        match reply.error {
            Some(error) => Err(error),
            None => Ok(reply),
        }
    }
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "agent socket deadline exceeded",
        ))
    } else {
        Ok(left)
    }
}

/// Applies a deadline update to the stream.
///
/// macOS answers `EINVAL` to `setsockopt` once the peer has shut its end down. An agent that
/// replies and closes before the client updates the read deadline would then lose an answer
/// that is already in the buffer. The deadline set by the previous update stays in force, so
/// the call remains bounded.
fn apply_deadline(result: io::Result<()>) -> io::Result<()> {
    match result {
        #[cfg(target_os = "macos")]
        Err(error) if error.raw_os_error() == Some(libc::EINVAL) => Ok(()),
        other => other,
    }
}

#[cfg(windows)]
fn trust_windows_endpoint(path: &Path, state_root: &Path) -> io::Result<()> {
    use lockyard_core::windows;
    // A named pipe has no filesystem parent. Its environment is the agent's
    // private state directory and its current-user SID namespace.
    windows::require_private_directory(state_root)?;
    let text = path.to_string_lossy();
    let pipe = if text.starts_with(r"\\.\pipe\") {
        path.to_path_buf()
    } else {
        // Match ipc::endpoint for callers that name a pipe with an opaque path.
        windows::pipe_path(&text)?
    };
    let prefix = format!(r"\\.\pipe\lockyard-{}-", windows::user_id()?);
    let pipe = pipe.to_string_lossy();
    if pipe.strip_prefix(&prefix).is_some_and(|suffix| {
        suffix.len() == 16 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
    }) {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "agent endpoint is outside this user's pipe namespace",
    ))
}

#[cfg(unix)]
fn connect_bounded(path: &Path, timeout: Duration) -> io::Result<UnixStream> {
    let bytes = path.as_os_str().as_bytes();
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.len() >= address.sun_path.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "socket path is too long",
        ));
    }
    address.sun_family = libc::AF_UNIX as _;
    unsafe {
        std::ptr::copy_nonoverlapping(
            bytes.as_ptr(),
            address.sun_path.as_mut_ptr().cast::<u8>(),
            bytes.len(),
        );
    }
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let length =
        (std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1) as libc::socklen_t;
    #[cfg(target_os = "macos")]
    {
        address.sun_len = length as u8;
    }
    let result = unsafe {
        libc::connect(
            fd,
            (&address as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
            length,
        )
    };
    if result < 0 {
        let error = io::Error::last_os_error();
        // AF_UNIX EAGAIN means the listener queue is full and this socket did not start
        // connecting. POLLOUT/SO_ERROR=0 can still be reported on that unconnected socket;
        // only EINPROGRESS represents a connection whose completion we can poll.
        if error.raw_os_error() != Some(libc::EINPROGRESS) {
            return Err(error);
        }
        let millis = timeout.as_millis().min(i32::MAX as u128) as i32;
        let mut poll = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut poll, 1, millis) };
        if ready == 0 {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "agent socket connect timed out",
            ));
        }
        if ready < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut socket_error: libc::c_int = 0;
        let mut size = std::mem::size_of_val(&socket_error) as libc::socklen_t;
        let result = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&mut socket_error as *mut libc::c_int).cast(),
                &mut size,
            )
        };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        if socket_error != 0 {
            return Err(io::Error::from_raw_os_error(socket_error));
        }
    }
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(UnixStream::from(owned))
}

#[cfg(windows)]
fn connect_bounded(path: &Path, timeout: Duration) -> io::Result<UnixStream> {
    UnixStream::connect_timeout(path, timeout)
}

impl Transport for AgentSocket {
    fn mail_push_v1(&self, session: &str) -> Result<bool, ClientError> {
        // Sending groups/urgent depends on server negotiation, including during SSE fallback.
        // Forward discovery with a bounded budget instead of testing daemon stream health.
        let mut call = Call::get(session, "/api/v1/protocol".into());
        call.deadline_ms = Some(2000);
        let value = self.call(&call)?;
        Ok(value["capabilities"]
            .as_array()
            .is_some_and(|caps| caps.iter().any(|cap| cap == "mail_push_v1")))
    }
    fn soft_zones_v1(&self, _session: &str) -> Result<bool, ClientError> {
        // A protocol GET forwarded by an old daemon is not proof that the daemon
        // implements default-mode negotiation. Only the new Ping flag is proof.
        self.ping()
            .map(|status| status.soft_zones_v1)
            .map_err(|error| ClientError::Transport(format!("agent capability ping: {error}")))
    }
    fn registry_auto_area(&self, session: &str) -> Result<bool, ClientError> {
        match self.call(&Call::get(session, "/api/v1/protocol".into())) {
            Ok(value) => Ok(value["capabilities"].as_array().is_some_and(|values| {
                values
                    .iter()
                    .any(|capability| capability == "registry_auto_area_v1")
            })),
            Err(error) if matches!(error.status(), Some(404 | 405)) => Ok(false),
            Err(error) => Err(error),
        }
    }
    fn delegated_task_search(
        &self,
        session: &str,
        query: &lockyard_core::task_search::TaskSearch,
    ) -> Option<lockyard_core::Result<lockyard_core::task_search::TaskSearchPage>> {
        use lockyard_core::{Backend, Error};
        let (url, supported) = self.task_search.as_ref()?;
        let direct = || -> lockyard_core::Result<_> {
            let client = crate::open::direct_client_for_session(url, &self.workspace, session)?
                .configure_content_encryption(session)?;
            lockyard_cloud_client::CloudBackend::new(client, session).task_text_search(query)
        };
        Some((|| {
            if let Some(client) = self.fallback_client(session)? {
                return lockyard_cloud_client::CloudBackend::new(client, session)
                    .task_text_search(query);
            }
            if !supported {
                return direct();
            }
            let reply = self.ask_for(&Request::TaskSearch {
                session: session.into(),
                query: query.clone(),
            });
            let reply = match reply {
                Ok(reply) => reply,
                Err(error) if self.remember_session_fallback(session, &error)? => return direct(),
                Err(error) => return Err(error.into()),
            };
            serde_json::from_value(reply.value.unwrap_or(Value::Null)).map_err(|error| {
                Error::Protocol(format!("invalid agent task search page: {error}"))
            })
        })())
    }
    fn mail_open_v1(&self, _session: &str) -> Result<bool, ClientError> {
        // Already-cached negotiation on the agent (ping/status), never GET /api/v1/protocol.
        self.mail_open_v1_within(_session, self.timeout)
    }
    fn mail_open_v1_within(&self, _session: &str, timeout: Duration) -> Result<bool, ClientError> {
        let reply = self
            .ask_with_timeout(&Request::Ping, timeout)
            .map_err(|error| ClientError::Transport(error.to_string()))?;
        if let Some(error) = reply.error {
            return Err(error);
        }
        Ok(reply
            .status
            .map(|status| status.mail_open_v1)
            .unwrap_or(false))
    }
    fn call(&self, call: &Call) -> Result<Value, ClientError> {
        if let Some(client) = self.fallback_client(&call.session)? {
            return client.call(call);
        }
        // attempt_timeout_ms also crosses the wire (serialized on Call) so the daemon can bound
        // ureq. Still cap the local socket wait so a stalled agent cannot sit on CLI_TIMEOUT.
        let budget = call
            .attempt_timeout_ms
            .map(Duration::from_millis)
            .map(|limit| limit.min(self.timeout))
            .unwrap_or(self.timeout);
        let reply = self
            .ask_with_timeout(&Request::Call { call: call.clone() }, budget)
            .map_err(|error| ClientError::Transport(format!("agent socket: {error}")))?;
        if let Some(error) = reply.error {
            if self.remember_session_fallback(&call.session, &error)?
                && let Some(client) = self.fallback_client(&call.session)?
            {
                return client.call(call);
            }
            return Err(error);
        }
        let value = reply.value.unwrap_or(Value::Null);
        if let Some(repository) = call.repository.as_deref().filter(|id| !id.is_empty())
            && call.method == "GET"
            && call.path.starts_with("/api/v1/zones/claims?")
            && call.path.ends_with("&namespace_probe=1")
            && (value["repository_namespace_supported"] != true
                || value["repository"] != repository)
        {
            return Err(ClientError::Invalid(
                "this agent does not confirm repository namespace support; restart or upgrade the agent before using repository-scoped coordination".into(),
            ));
        }
        Ok(value)
    }

    fn catalog_expand(&self, call: &Call, names: &[String]) -> Result<Vec<String>, ClientError> {
        if let Some(client) = self.fallback_client(&call.session)? {
            return client.catalog_expand(call, names);
        }
        let status = self
            .ping()
            .map_err(|e| ClientError::Transport(e.to_string()))?;
        if !status.catalog_expansion_v1 {
            return Err(ClientError::Protocol(lockyard_cloud_client::Problem {
                code: "feature_unsupported".into(),
                status: None,
                details: Value::Null,
                detail: "restart or upgrade the local agent for verified catalog expansion".into(),
            }));
        }
        let reply = self.ask_for(&Request::ExpandCatalog {
            call: call.clone(),
            names: names.to_vec(),
        })?;
        serde_json::from_value(reply.value.unwrap_or(Value::Null))
            .map_err(|e| ClientError::Decode(e.to_string()))
    }

    fn fast_check(
        &self,
        session: &str,
        paths: &[String],
    ) -> Option<Result<Vec<PathCheck>, ClientError>> {
        match self.fallback_client(session) {
            Ok(Some(_)) => return None,
            Err(error) => return Some(Err(error)),
            Ok(None) => {}
        }

        let request = Request::Check {
            session: session.to_string(),
            paths: paths.to_vec(),
        };
        Some(
            self.ask_for(&request)
                .map(|reply| reply.checks.unwrap_or_default()),
        )
    }

    fn owns_event_stream(&self) -> bool {
        true
    }
    fn prepare_task_create(&self, call: &Call, explicit_key: bool) -> Result<Call, ClientError> {
        if let Some(client) = self.fallback_client(&call.session)? {
            return client.prepare_task_create(call, explicit_key);
        }
        if !self.prepare_task_create_v1 {
            return Ok(call.clone());
        }
        let reply = self.ask_for(&Request::PrepareTaskCreate {
            call: call.clone(),
            explicit_key,
        })?;
        serde_json::from_value(reply.value.unwrap_or(Value::Null))
            .map_err(|e| ClientError::Decode(e.to_string()))
    }
    fn wait_zone_free(
        &self,
        session: &str,
        path: &str,
        timeout: Duration,
    ) -> Option<Result<bool, ClientError>> {
        match self.ping() {
            Ok(status) if status.wait_zone_free_v1 => {}
            Ok(_) => return None,
            Err(error) => return Some(Err(ClientError::Transport(error.to_string()))),
        }
        let request = Request::WaitZoneFree {
            session: session.into(),
            path: path.into(),
            timeout_ms: timeout.as_millis().min(u64::MAX as u128) as u64,
        };
        Some(
            self.ask_with_timeout(&request, timeout.saturating_add(Duration::from_secs(1)))
                .map_err(|e| ClientError::Transport(e.to_string()))
                .and_then(|reply| {
                    if let Some(error) = reply.error {
                        return Err(error);
                    }
                    reply
                        .value
                        .and_then(|v| v["free"].as_bool())
                        .ok_or_else(|| ClientError::Decode("agent omitted zone wait result".into()))
                }),
        )
    }

    fn acknowledge_write(&self, call: &Call) -> Result<(), ClientError> {
        if let Some(client) = self.fallback_client(&call.session)? {
            return client.acknowledge_write(call);
        }
        self.ask_for(&Request::AcknowledgeWrite { call: call.clone() })
            .map(|_| ())
    }

    fn fast_unread(&self, session: &str) -> Option<Result<Option<i64>, ClientError>> {
        match self.fallback_client(session) {
            Ok(Some(_)) => return None,
            Err(error) => return Some(Err(error)),
            Ok(None) => {}
        }

        let request = Request::Unread {
            attention_ack: Vec::new(),
            attention: false,
            session: session.to_string(),
        };
        Some(self.ask_for(&request).map(|reply| reply.unread))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::{BufRead, BufReader};
    use std::os::{fd::AsRawFd, unix::net::UnixListener};

    #[test]
    fn survey_r5_claim_and_queue_defaults_cross_old_and_new_agent_frames() {
        use lockyard_cloud_client::CloudBackend;
        use lockyard_core::{
            Backend,
            proto::{ClaimMode, ClaimRequest, QueueRequest},
        };

        for soft in [false, true] {
            for mode in [None, Some(ClaimMode::Shared), Some(ClaimMode::Exclusive)] {
                let dir = tempfile::tempdir().unwrap();
                crate::agent::private_dir(dir.path()).unwrap();
                let path = dir.path().join("agent.sock");
                let listener = UnixListener::bind(&path).unwrap();
                let peer = std::thread::spawn(move || {
                    let mut writes = Vec::new();
                    while writes.len() < 2 {
                        let mut stream = fixture_accept(&listener);
                        let mut line = String::new();
                        BufReader::new(stream.try_clone().unwrap())
                            .read_line(&mut line)
                            .unwrap();
                        let envelope: Envelope = serde_json::from_str(&line).unwrap();
                        let answer = match envelope.request {
                            Request::Ping => {
                                let mut status =
                                    serde_json::to_value(AgentStatus::default()).unwrap();
                                // A 0.3.12 process omits this flag, even if its server is newer.
                                status.as_object_mut().unwrap().remove("soft_zones_v1");
                                if soft {
                                    status["soft_zones_v1"] = json!(true);
                                }
                                json!({"status":status})
                            }
                            Request::Call { call } => {
                                let route = call.path.as_str();
                                assert!(matches!(
                                    route,
                                    "/api/v1/zones/claims" | "/api/v1/zones/queue"
                                ));
                                writes.push(call.body.unwrap());
                                json!({"value":{"id":7,"session":"me","paths":["src"]}})
                            }
                            other => panic!("unexpected agent request: {other:?}"),
                        };
                        serde_json::to_writer(&mut stream, &answer).unwrap();
                        stream.write_all(b"\n").unwrap();
                    }
                    writes
                });
                let socket = AgentSocket {
                    path,
                    workspace: "team".into(),
                    url: None,
                    timeout: Duration::from_secs(2),
                    prepare_task_create_v1: false,
                    task_search: None,
                    hook_mail_state_dir: None,
                    fallback_session: None,
                    credential: None,
                };
                let mut backend = CloudBackend::new(socket, "me");
                backend
                    .claim(
                        "me",
                        &ClaimRequest {
                            paths: vec!["src".into()],
                            mode,
                            queue_wait_seconds: Some(1),
                            ..Default::default()
                        },
                        0,
                    )
                    .unwrap();
                backend
                    .queue_add(
                        "me",
                        &QueueRequest {
                            paths: vec!["src".into()],
                            mode,
                            ..Default::default()
                        },
                    )
                    .unwrap();
                let writes = peer.join().unwrap();
                for body in writes {
                    let expected = mode
                        .or((!soft).then_some(ClaimMode::Exclusive))
                        .map(|mode| serde_json::to_value(mode).unwrap());
                    assert_eq!(body.get("mode"), expected.as_ref(), "soft={soft}: {body}");
                }
            }
        }
    }

    fn fixture_accept(listener: &UnixListener) -> UnixStream {
        listener.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    return stream;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    assert!(
                        Instant::now() < deadline,
                        "fixture received no socket request"
                    );
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(error) => panic!("fixture accept: {error}"),
            }
        }
    }

    fn socket_reply(call: Call, value: Value) -> Result<Value, ClientError> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let expected = call.clone();
        let peer = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(stream.try_clone().unwrap())
                .read_line(&mut line)
                .unwrap();
            let envelope: Envelope = serde_json::from_str(&line).unwrap();
            let Request::Call { call } = envelope.request else {
                panic!("expected a call")
            };
            assert_eq!(call.path, expected.path);
            assert_eq!(call.repository, expected.repository);
            serde_json::to_writer(
                &mut stream,
                &Reply {
                    value: Some(value),
                    ..Reply::default()
                },
            )
            .unwrap();
            stream.write_all(b"\n").unwrap();
        });
        let answer = AgentSocket {
            path,
            workspace: "test".into(),
            url: None,
            timeout: Duration::from_secs(2),
            prepare_task_create_v1: false,
            task_search: None,
            hook_mail_state_dir: None,
            fallback_session: None,
            credential: None,
        }
        .call(&call);
        peer.join().unwrap();
        answer
    }

    #[test]
    fn repository_probe_requires_an_explicit_matching_capability_from_the_agent() {
        let mut probe = Call::get(
            "alice",
            "/api/v1/zones/claims?path=.lockyard-repository%2Fapi&namespace_probe=1".into(),
        );
        probe.repository = Some("api".into());
        for unsupported in [
            json!([]),
            json!({}),
            json!({"repository_namespace_supported":true}),
            json!({"repository_namespace_supported":false,"repository":"api"}),
            json!({"repository_namespace_supported":true,"repository":"web"}),
        ] {
            let error = socket_reply(probe.clone(), unsupported).unwrap_err();
            assert!(matches!(error, ClientError::Invalid(_)));
            assert!(error.to_string().contains("namespace support"));
        }
        let supported = json!({"repository_namespace_supported":true,"repository":"api"});
        assert_eq!(socket_reply(probe, supported.clone()).unwrap(), supported);
        assert_eq!(
            socket_reply(Call::get("alice", "/api/v1/zones/claims".into()), json!([])).unwrap(),
            json!([])
        );
    }

    #[test]
    fn a_full_unix_listener_queue_does_not_block_connect() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.sock");
        let listener = UnixListener::bind(&path).unwrap();
        // The platform's default backlog can exceed the process's descriptor limit.
        // Keep this fixture small so it fills the listener queue rather than the FD table.
        assert_eq!(
            unsafe { libc::listen(listener.as_raw_fd(), 1) },
            0,
            "cannot set fixture listener backlog: {}",
            io::Error::last_os_error()
        );
        let mut connected = Vec::new();
        let mut bounded = false;
        for _ in 0..16 {
            match connect_bounded(&path, Duration::from_millis(20)) {
                Ok(stream) => {
                    assert!(
                        stream.peer_addr().is_ok(),
                        "connect returned an unconnected socket"
                    );
                    connected.push(stream);
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::ConnectionRefused
                    ) =>
                {
                    bounded = true;
                    break;
                }
                Err(error) => panic!("unexpected connect error: {error}"),
            }
        }
        assert!(bounded, "listener backlog never filled");
    }

    #[test]
    fn status_probe_absent_agent_returns_without_waiting_for_its_budget() {
        let dir = tempfile::tempdir().unwrap();
        crate::agent::private_dir(dir.path()).unwrap();
        let started = Instant::now();
        assert!(
            AgentSocket::connect_status(
                &dir.path().join("absent.sock"),
                "https://example.test",
                "team",
                Some(&CallerCredential::from_token("token")),
                Duration::from_millis(100),
            )
            .is_none()
        );
        assert!(started.elapsed() < Duration::from_millis(100));
    }

    #[test]
    fn status_probe_hung_agent_returns_within_its_small_budget() {
        let dir = tempfile::tempdir().unwrap();
        crate::agent::private_dir(dir.path()).unwrap();
        let path = dir.path().join("agent.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let peer = std::thread::spawn(move || {
            let stream = fixture_accept(&listener);
            // Hold the connection open without ever answering the capability probe.
            std::thread::sleep(Duration::from_millis(200));
            drop(stream);
        });
        let started = Instant::now();
        assert!(
            AgentSocket::connect_status(
                &path,
                "https://example.test",
                "team",
                Some(&CallerCredential::from_token("token")),
                Duration::from_millis(30),
            )
            .is_none()
        );
        assert!(started.elapsed() < Duration::from_millis(150));
        peer.join().unwrap();
    }

    #[test]
    fn status_probe_uses_one_ping_and_rejects_old_or_wrong_token_daemons() {
        for (supports_status, token, expected, abandoned, accepted) in [
            (false, "token", Some("token"), false, false),
            (true, "other-token", Some("token"), false, false),
            (true, "token", Some("token"), false, true),
            (true, "daemon-only-token", None, false, true),
            (true, "token", Some("token"), true, false),
            (true, "daemon-only-token", None, true, true),
        ] {
            let dir = tempfile::tempdir().unwrap();
            crate::agent::private_dir(dir.path()).unwrap();
            let path = dir.path().join("agent.sock");
            let listener = UnixListener::bind(&path).unwrap();
            let (ready, listening) = std::sync::mpsc::channel();
            let peer = std::thread::spawn(move || {
                ready.send(()).unwrap();
                let mut stream = fixture_accept(&listener);
                let mut line = String::new();
                BufReader::new(stream.try_clone().unwrap())
                    .read_line(&mut line)
                    .unwrap();
                let request: Envelope = serde_json::from_str(&line).unwrap();
                assert_eq!(request.request, Request::Ping);
                let mut value = json!({
                    "status": {
                        "url": "https://example.test/", "workspace": "team", "token_id": lockyard_cloud_client::token_id(token),
                        "pid": 42, "view_fresh": false, "view_age_ms": null,
                        "claims": 0, "board": 0, "sessions": 0, "outbox": 0,
                        "coordination_seq": 0, "registry_seq": 0,
                        "requires_matching_token": false, "project_key_binding_v1": true
                    }
                });
                if supports_status {
                    value["status"]["status_read_v1"] = json!(true);
                }
                if abandoned {
                    value["status"]["status_read_abandoned"] = json!(true);
                }
                serde_json::to_writer(&mut stream, &value).unwrap();
                stream.write_all(b"\n").unwrap();
                listener.set_nonblocking(true).unwrap();
                assert!(
                    listener.accept().is_err(),
                    "the probe must use only one ping"
                );
            });
            listening.recv_timeout(Duration::from_secs(1)).unwrap();
            assert_eq!(
                AgentSocket::connect_status(
                    &path,
                    "https://example.test",
                    "team",
                    expected.map(CallerCredential::from_token).as_ref(),
                    Duration::from_millis(100),
                )
                .is_some(),
                accepted,
                "capability={supports_status}, token={token}, expected={expected:?}, abandoned={abandoned}",
            );
            peer.join().unwrap();
        }
    }

    #[test]
    fn status_local_deadline_is_not_extended_by_trickled_reply_bytes() {
        let dir = tempfile::tempdir().unwrap();
        crate::agent::private_dir(dir.path()).unwrap();
        let path = dir.path().join("agent.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let peer = std::thread::spawn(move || {
            let mut stream = fixture_accept(&listener);
            for _ in 0..20 {
                if stream.write_all(b" ").is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        });
        let socket = AgentSocket {
            path,
            workspace: "team".into(),
            url: None,
            timeout: Duration::from_secs(1),
            prepare_task_create_v1: false,
            task_search: None,
            hook_mail_state_dir: None,
            fallback_session: None,
            credential: None,
        };
        let started = Instant::now();
        let error = socket
            .status_read("me", None, Duration::from_millis(40))
            .unwrap_err();
        assert!(error.to_string().contains("deadline"));
        assert!(started.elapsed() < Duration::from_millis(150));
        peer.join().unwrap();
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use lockyard_core::windows;

    #[test]
    fn endpoint_trust_requires_a_private_state_directory_and_our_pipe_namespace() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        let endpoint = windows::pipe_path("trust-regression").unwrap();
        assert!(trust_windows_endpoint(&endpoint, &state).is_err());
        windows::private_dir(&state).unwrap();
        trust_windows_endpoint(&endpoint, &state).unwrap();
        assert!(
            trust_windows_endpoint(
                Path::new(r"\\.\pipe\lockyard-S-1-1-0-0123456789abcdef"),
                &state
            )
            .is_err()
        );
        assert!(trust_windows_endpoint(Path::new(r"\\.\pipe\foreign-agent"), &state).is_err());
        let grant = std::process::Command::new("icacls.exe")
            .arg(&state)
            .args(["/grant", "*S-1-1-0:(OI)(CI)R"])
            .status()
            .unwrap();
        assert!(grant.success(), "cannot expose fixture directory");
        assert!(trust_windows_endpoint(&endpoint, &state).is_err());
    }
}
