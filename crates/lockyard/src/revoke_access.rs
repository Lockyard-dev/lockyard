// Copyright 2026 The Lockyard Authors. Licensed under the Apache License, Version 2.0.
//! One durable owner action, shared by CLI and both MCP surfaces.
use lockyard_cloud_client::{
    Client,
    revocations::{RevocationError, RevocationReceipt, RevocationTarget, RevocationTrust, hex},
};
use lockyard_core::{Error, Result, config::Config, credentials, paths::find_root};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    path::{Path, PathBuf},
};

#[derive(clap::Subcommand)]
pub(crate) enum RevokeCommand {
    Token {
        token_id: String,
        #[arg(long)]
        node_config: Option<PathBuf>,
    },
    Identity {
        node_id: String,
        #[arg(long)]
        credential_id: String,
        #[arg(long)]
        certificate_sha256: String,
        #[arg(long)]
        node_config: Option<PathBuf>,
    },
    CertPin {
        certificate_sha256: String,
        #[arg(long)]
        node_config: Option<PathBuf>,
    },
    SsoSession {
        token_id: String,
        #[arg(long)]
        node_config: Option<PathBuf>,
    },
}
impl RevokeCommand {
    pub(crate) fn parts(self) -> (RevocationTarget, Option<PathBuf>) {
        match self {
            Self::Token {
                token_id,
                node_config,
            } => (RevocationTarget::Token { token_id }, node_config),
            Self::Identity {
                node_id,
                credential_id,
                certificate_sha256,
                node_config,
            } => (
                RevocationTarget::Machine {
                    node_id,
                    credential_id,
                    certificate_sha256,
                },
                node_config,
            ),
            Self::CertPin {
                certificate_sha256,
                node_config,
            } => (
                RevocationTarget::CertPin { certificate_sha256 },
                node_config,
            ),
            Self::SsoSession {
                token_id,
                node_config,
            } => (RevocationTarget::SsoSession { token_id }, node_config),
        }
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    version: u8,
    protocol: u8,
    path: String,
    origin: String,
    workspace_id: String,
    // A project may select its workspace by label instead of the signer's UUID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    workspace_label: Option<String>,
    key: String,
    body: String,
    created_at_ms: i64,
    /// Persisted before handing bytes to HTTP. A crash preserves an uncertain write.
    attempted: bool,
    receipt: Option<RevocationReceipt>,
}
impl Pending {
    fn matches_operation(&self, url: &str, workspace_id: &str, body: &str) -> bool {
        self.version == 1
            && self.protocol == 1
            && self.path == "/api/v1/revocations"
            && self.origin == url
            && self.workspace_id == workspace_id
            && self.body == body
    }
}
#[derive(Default, Serialize, Deserialize)]
pub(crate) struct Direct {
    pub(crate) acked: Vec<String>,
    pub(crate) pending: Vec<String>,
}
#[derive(Serialize, Deserialize)]
pub(crate) struct Outcome {
    pub(crate) epoch: Option<u64>,
    pub(crate) cloud_committed: Option<bool>,
    pub(crate) local_applied: bool,
    pub(crate) direct: Direct,
    pub(crate) propagation_complete: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) hint: Option<String>,
}
impl Outcome {
    pub(crate) fn exit(&self) -> u8 {
        if self.cloud_committed != Some(true) {
            1
        } else if !self.propagation_complete {
            2
        } else {
            0
        }
    }
}
fn failed(code: &str, committed: Option<bool>, epoch: Option<u64>, peers: Vec<String>) -> Outcome {
    Outcome {
        epoch,
        cloud_committed: committed,
        local_applied: false,
        direct: Direct {
            acked: vec![],
            pending: peers,
        },
        propagation_complete: false,
        code: Some(code.into()),
        hint: (code == "revocation_signer_untrusted").then(|| {
            "Configure signer trust with lockyard node revocation-trust --config <node-config> --output <trusted-node-config>, then pass --node-config <trusted-node-config> to revoke (node_config in MCP).".into()
        }),
    }
}
fn client_error(e: RevocationError, prior_unknown: bool, peers: Vec<String>) -> Outcome {
    let unknown = prior_unknown || e.commit_unknown;
    failed(
        if unknown {
            "revocation_commit_unknown"
        } else {
            e.code()
        },
        if unknown { None } else { Some(false) },
        None,
        peers,
    )
}
pub(crate) fn execute(
    cwd: &Path,
    target: RevocationTarget,
    node_config: Option<PathBuf>,
) -> Outcome {
    match try_execute(cwd, target, node_config) {
        Ok(outcome) => outcome,
        Err(Error::NoProject) => local_failure("no_project", None, vec![]),
        Err(_) => failed("revocation_commit_unknown", None, None, vec![]),
    }
}

fn local_failure(code: &str, epoch: Option<u64>, peers: Vec<String>) -> Outcome {
    let mut outcome = failed(code, Some(epoch.is_some()), epoch, peers);
    outcome.hint = match code {
        credentials::WRONG_PROJECT_CODE => Some(credentials::WRONG_PROJECT.into()),
        credentials::UNBOUND_KEY_CODE => Some(credentials::UNBOUND_KEY.into()),
        "cloud_server_untrusted" => {
            Some("Run `lockyard cloud trust <server-url>` for this project.".into())
        }
        _ => outcome.hint,
    };
    outcome
}

// None leaves workspace selection to the independently provisioned signer pin.
fn requested_workspace_id(workspace: &str) -> std::result::Result<Option<String>, &'static str> {
    let project_id = workspace.to_ascii_lowercase();
    if lockyard_core::catalog::canonical_workspace_id(&project_id) {
        return Ok(Some(project_id));
    }
    match std::env::var("LOCKYARD_E2EE_WORKSPACE_ID") {
        Ok(value) => {
            let node_id = value.to_ascii_lowercase();
            if lockyard_core::catalog::canonical_workspace_id(&node_id) {
                Ok(Some(node_id))
            } else {
                Err("revocation_workspace_unknown")
            }
        }
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err("revocation_workspace_unknown"),
    }
}

fn try_execute(
    cwd: &Path,
    target: RevocationTarget,
    node_config: Option<PathBuf>,
) -> Result<Outcome> {
    if let Err(e) = target.validate() {
        return Ok(failed(e.code(), Some(false), None, vec![]));
    }
    let root = find_root(cwd).ok_or(Error::NoProject)?;
    let directory = root.join(".lockyard/private-revocations");
    let body = json!({"target":target,"reason_code":"owner_request"}).to_string();
    let endpoint = Config::load(&root).and_then(|config| {
        let (url, workspace) = crate::open::endpoint(&config)?;
        let url = lockyard_cloud_client::revocations::canonical_origin(&url)
            .map_err(|error| Error::Invalid(error.to_string()))?;
        Ok((url, workspace))
    });
    let (url, workspace) = match endpoint {
        Ok(endpoint) => endpoint,
        Err(error) => {
            return Ok(unscoped_failure(
                error.kind(),
                vec![],
                &directory,
                None,
                &body,
            ));
        }
    };
    let requested_id = match requested_workspace_id(&workspace) {
        Ok(id) => id,
        Err(code) => {
            return Ok(unscoped_failure(
                code,
                vec![],
                &directory,
                Some((&url, None)),
                &body,
            ));
        }
    };
    let scope = Some((url.as_str(), requested_id.as_deref()));
    let (node_trust, peers) = match node_context(node_config.as_deref()) {
        Ok(context) => context,
        Err(error) => {
            return Ok(unscoped_failure(
                error.kind(),
                vec![],
                &directory,
                scope,
                &body,
            ));
        }
    };
    // An explicitly selected node cannot inherit the project-local pin.
    let trust = if node_config.is_some() {
        node_trust
    } else {
        let path = directory.join(format!("trust-{}.json", digest(url.as_bytes())));
        read_private_json::<RevocationTrust>(&path).ok()
    };
    let Some(trust) = trust.filter(|trust| {
        trust.server_origin == url
            && requested_id
                .as_ref()
                .is_none_or(|id| id == &trust.workspace_id)
            && trust.validate().is_ok()
    }) else {
        return Ok(unscoped_failure(
            "revocation_signer_untrusted",
            peers,
            &directory,
            scope,
            &body,
        ));
    };
    private_directory(&directory)?;
    let identity = operation_id(&url, &trust.workspace_id, &body);
    let _lock = operation_lock(&directory.join(format!("{identity}.lock")))?;
    let pending_path = directory.join(format!("{identity}.json"));
    let mut pending = match read_private_json::<Pending>(&pending_path) {
        Ok(pending) => pending,
        Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => Pending {
            version: 1,
            protocol: 1,
            path: "/api/v1/revocations".into(),
            origin: trust.server_origin.clone(),
            workspace_id: trust.workspace_id.clone(),
            workspace_label: None,
            key: lockyard_cloud_client::ulid(),
            body: body.clone(),
            created_at_ms: crate::now_ms(),
            attempted: false,
            receipt: None,
        },
        Err(error) => return Err(error),
    };
    if !pending.matches_operation(&url, &trust.workspace_id, &body) {
        return Ok(failed("idempotency_conflict", None, None, peers));
    }
    let epoch = match pending.receipt.as_ref() {
        Some(receipt) => {
            if requested_id.is_none()
                && pending.workspace_label.as_deref() != Some(workspace.as_str())
            {
                return Ok(failed("revocation_commit_unknown", None, None, peers));
            }
            if lockyard_cloud_client::revocations::verify_receipt(receipt, &target, &trust, &url)
                .is_err()
            {
                return Ok(failed("revocation_commit_unknown", None, None, peers));
            }
            Some(receipt.epoch)
        }
        // After a restart the server's idempotency retention cannot be assumed.
        None if pending.attempted => {
            return Ok(failed("revocation_commit_unknown", None, None, peers));
        }
        None => None,
    };
    let mut client = match crate::open::direct_client(&url, &workspace) {
        Ok(client) => client,
        Err(error) => return Ok(local_failure(error.kind(), epoch, peers)),
    };
    if let Some(path) = node_config.as_deref() {
        let node = match lockyard_node::host::NodeConfig::load(path) {
            Ok(node) => node,
            Err(_) => return Ok(local_failure("invalid", epoch, peers)),
        };
        let agent = match lockyard_node::cloud::NodeCloudClient::revocation_http_agent(&node) {
            Ok(agent) => agent,
            Err(error) => {
                let code = if error.to_string() == "revocation_signer_untrusted" {
                    "revocation_signer_untrusted"
                } else {
                    "revocation_state_unavailable"
                };
                return Ok(local_failure(code, epoch, peers));
            }
        };
        client = client.with_revocation_agent(agent);
    }
    #[cfg(all(test, unix))]
    let client = tests::with_test_transport(client);
    let session = client.service_session("lockyard-revoke");
    if pending.receipt.is_none() {
        pending.workspace_label =
            (!workspace.eq_ignore_ascii_case(&trust.workspace_id)).then(|| workspace.clone());
        pending.attempted = true;
        if save(&pending_path, &pending).is_err() {
            return Ok(local_failure("revocation_state_unavailable", None, peers));
        }
        match post_once_with_retry(&client, &session, &target, &pending.key, &trust) {
            Ok(receipt) => {
                let epoch = receipt.epoch;
                pending.receipt = Some(receipt);
                if save(&pending_path, &pending).is_err() {
                    return Ok(failed(
                        "revocation_state_unavailable",
                        Some(true),
                        Some(epoch),
                        peers,
                    ));
                }
            }
            Err(e) => {
                if !e.commit_unknown {
                    pending.attempted = false;
                    // The HTTP outcome remains definite even if clearing the local attempt marker
                    // fails. The old marker remains conservative for the next process.
                    let _ = save(&pending_path, &pending);
                }
                return Ok(client_error(e, false, peers));
            }
        }
    }
    let receipt = pending
        .receipt
        .as_ref()
        .expect("receipt after successful POST");
    let documents = match client.revocation_refresh_documents(
        &session,
        receipt.epoch.saturating_sub(1),
        &trust,
    ) {
        Ok(docs) => docs,
        Err(e) => return Ok(failed(e.code(), Some(true), Some(receipt.epoch), peers)),
    };
    let mut includes_target = false;
    for document in &documents {
        let page = match lockyard_cloud_client::revocations::verify_document(document, &trust, &url)
        {
            Ok(page) => page,
            Err(_) => {
                return Ok(failed(
                    "protocol_response_invalid",
                    Some(true),
                    Some(receipt.epoch),
                    peers,
                ));
            }
        };
        if page.epoch < receipt.epoch {
            return Ok(failed(
                "protocol_response_invalid",
                Some(true),
                Some(receipt.epoch),
                peers,
            ));
        }
        includes_target |= page
            .entries
            .iter()
            .any(|entry| entry.epoch == receipt.epoch && entry.target == target);
    }
    if !includes_target {
        return Ok(failed(
            "protocol_response_invalid",
            Some(true),
            Some(receipt.epoch),
            peers,
        ));
    }
    let Some(path) = node_config else {
        return Ok(failed(
            "revocation_state_unavailable",
            Some(true),
            Some(receipt.epoch),
            peers,
        ));
    };
    let applied = apply_local(&path, documents);
    match applied {
        Ok(value) => {
            let local_applied = value
                .get("local_applied")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let direct: Direct =
                serde_json::from_value(value.get("direct").cloned().unwrap_or(Value::Null))
                    .unwrap_or(Direct {
                        acked: vec![],
                        pending: peers.clone(),
                    });
            let propagation_complete = local_applied && direct.pending.is_empty();
            Ok(Outcome {
                epoch: Some(receipt.epoch),
                cloud_committed: Some(true),
                local_applied,
                direct,
                propagation_complete,
                code: None,
                hint: None,
            })
        }
        Err(_) => Ok(failed(
            "revocation_state_unavailable",
            Some(true),
            Some(receipt.epoch),
            peers,
        )),
    }
}
fn operation_id(url: &str, workspace_id: &str, body: &str) -> String {
    digest(format!("{url}\n{workspace_id}\n{body}").as_bytes())
}

// When configuration or signer trust is unavailable, preserve uncertain earlier attempts.
fn unscoped_failure(
    code: &str,
    peers: Vec<String>,
    directory: &Path,
    scope: Option<(&str, Option<&str>)>,
    body: &str,
) -> Outcome {
    if matches!(journal_may_have_attempt(directory, scope, body), Ok(false)) {
        local_failure(code, None, peers)
    } else {
        failed("revocation_commit_unknown", None, None, peers)
    }
}

fn journal_may_have_attempt(
    directory: &Path,
    scope: Option<(&str, Option<&str>)>,
    body: &str,
) -> Result<bool> {
    match fs::symlink_metadata(directory) {
        Ok(metadata) if metadata.is_dir() => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
        Ok(_) => return Err(Error::Invalid("unsafe revocation state".into())),
    }
    private_directory(directory)?;
    if let Some((url, Some(workspace_id))) = scope {
        let id = operation_id(url, workspace_id, body);
        let _lock = operation_lock(&directory.join(format!("{id}.lock")))?;
        return match read_private_json::<Pending>(&directory.join(format!("{id}.json"))) {
            Ok(pending) => Ok(!pending.matches_operation(url, workspace_id, body)
                || pending.attempted
                || pending.receipt.is_some()),
            Err(Error::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(err),
        };
    }
    // A label alone cannot identify a legacy journal. Inspect all possible matches.
    for entry in fs::read_dir(directory)? {
        let path = entry?.path();
        let is_operation = path
            .extension()
            .is_some_and(|ext| ext == "json" || ext == "lock")
            && path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .is_some_and(|stem| {
                    stem.len() == 64 && stem.bytes().all(|byte| byte.is_ascii_hexdigit())
                });
        if is_operation {
            let _lock = operation_lock(&path.with_extension("lock"))?;
            if path.extension().is_some_and(|ext| ext == "lock") {
                // A writer takes the lock before creating its first journal entry.
                continue;
            }
            let pending = read_private_json::<Pending>(&path)?;
            // With a known server but no workspace UUID, a completed receipt cannot
            // identify this operation. An outstanding attempt still makes it uncertain.
            let uncertain = match &pending.receipt {
                Some(_) => scope.is_none(),
                None => pending.attempted,
            };
            if scope.is_none_or(|(url, _)| pending.origin == url)
                && pending.body == body
                && uncertain
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn post_once_with_retry(
    client: &Client,
    session: &str,
    target: &RevocationTarget,
    key: &str,
    trust: &RevocationTrust,
) -> std::result::Result<RevocationReceipt, RevocationError> {
    match client.revocation_post(session, target, key, trust) {
        Err(first) if first.commit_unknown => {
            // Immediate recovery of this ongoing request uses identical target, serialization and key.
            // If the bearer revoked itself, the retry's 401 still cannot prove the first outcome.
            client
                .revocation_post(session, target, key, trust)
                .map_err(|mut next| {
                    next.commit_unknown = true;
                    next
                })
        }
        result => result,
    }
}
fn digest(bytes: &[u8]) -> String {
    hex(ring::digest::digest(&ring::digest::SHA256, bytes).as_ref())
}
fn node_context(path: Option<&Path>) -> Result<(Option<RevocationTrust>, Vec<String>)> {
    match path {
        None => Ok((None, vec![])),
        Some(path) => {
            let config = lockyard_node::host::NodeConfig::load(path)
                .map_err(|_| Error::Invalid("invalid node configuration".into()))?;
            Ok((
                config.revocations.as_ref().map(|r| r.trust.clone()),
                config.peers.iter().map(|p| p.node_id.clone()).collect(),
            ))
        }
    }
}

fn apply_local(
    path: &Path,
    docs: Vec<lockyard_cloud_client::revocations::SignedDocument>,
) -> Result<Value> {
    tokio::runtime::Runtime::new()?
        .block_on(lockyard_node::host::local_revocations(path, docs))
        .map_err(|_| Error::Invalid("revocation_state_unavailable".into()))
}

#[cfg(unix)]
fn private_directory(path: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    let m = fs::symlink_metadata(path)?;
    if !m.is_dir()
        || m.file_type().is_symlink()
        || m.uid() != unsafe { libc::geteuid() }
        || m.mode() & 0o077 != 0
    {
        return Err(Error::Invalid(
            "revocation state directory must be private".into(),
        ));
    }
    Ok(())
}
#[cfg(unix)]
fn operation_lock(path: &Path) -> Result<File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let m = f.metadata()?;
    if !m.is_file()
        || m.uid() != unsafe { libc::geteuid() }
        || m.mode() & 0o077 != 0
        || m.nlink() != 1
        || f.try_lock().is_err()
    {
        return Err(Error::Invalid(
            "revocation operation is locked or state is unsafe".into(),
        ));
    }
    Ok(f)
}
#[cfg(unix)]
fn read_private_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let m = f.metadata()?;
    if !m.is_file()
        || m.uid() != unsafe { libc::geteuid() }
        || m.mode() & 0o077 != 0
        || m.nlink() != 1
        || m.len() > 1_048_576
    {
        return Err(Error::Invalid("unsafe revocation state".into()));
    }
    let mut bytes = Vec::new();
    f.take(1_048_577).read_to_end(&mut bytes)?;
    serde_json::from_slice(&bytes).map_err(|_| Error::Invalid("invalid revocation state".into()))
}
fn save(path: &Path, value: &impl Serialize) -> Result<()> {
    let bytes =
        serde_json::to_vec(value).map_err(|_| Error::Invalid("invalid revocation state".into()))?;
    lockyard_core::fsio::replace(path, &bytes, 0o600)?;
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeArguments {
    target: RevocationTarget,
    node_config: Option<PathBuf>,
}
pub(crate) fn mcp(cwd: &Path, args: &Value) -> Value {
    let outcome = match serde_json::from_value::<RevokeArguments>(args.clone()) {
        Ok(args) => execute(cwd, args.target, args.node_config),
        Err(_) => failed("invalid_revocation_request", Some(false), None, vec![]),
    };
    let failed = outcome.exit() != 0;
    let value = serde_json::to_value(outcome)
        .unwrap_or_else(|_| json!({"code":"protocol_response_invalid"}));
    json!({"content":[{"type":"text","text":value.to_string()}],"structuredContent":value,"isError":failed})
}

#[cfg(windows)]
fn private_directory(path: &Path) -> Result<()> {
    Ok(lockyard_core::windows::private_dir(path)?)
}

#[cfg(windows)]
fn operation_lock(path: &Path) -> Result<File> {
    let file = lockyard_core::windows::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .open(path)?;
    file.try_lock()
        .map_err(|_| Error::Invalid("revocation operation already running".into()))?;
    Ok(file)
}

#[cfg(windows)]
fn read_private_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T> {
    let bytes = lockyard_core::windows::read_private(path, 1_048_576)?;
    serde_json::from_slice(&bytes).map_err(|_| Error::Invalid("invalid revocation state".into()))
}

#[cfg(unix)]
use std::fs::OpenOptions;

#[cfg(unix)]
use std::io::Read;

#[cfg(all(test, unix))]
#[path = "revoke_access/tests.rs"]
mod tests;
