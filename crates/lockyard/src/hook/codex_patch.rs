// Copyright 2026 The Lockyard Authors. Licensed under the Apache License, Version 2.0.

//! A Codex patch can write several paths. The ordinary edit check only rules out
//! a conflict. Here every target must also belong to the calling session.
//! This guard covers PreToolUse events named `apply_patch` with patch text in
//! `tool_input.command`. Check claims separately for manual edits, shell
//! redirects and commands such as `sed -i`, which do not use this route.
//!
//! This is a PreToolUse snapshot. Neither filesystem names nor claim leases
//! can be locked across the handoff to Codex. A release or a path replacement
//! after its last observation requires enforcement by the writer itself.

use super::{Backend, Config, Mode, Path, Result, Store, Value, Write, ZonePath, emit, json};
use lockyard_cloud_client::{
    Call, Client, ClientError, CloudBackend, RepositoryTransport, Transport,
};
use lockyard_core::proto::{CheckStatus, Claim, ClaimMode, ClaimQuery, Stamp, parse_rfc3339};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Component;
use std::time::{Duration, Instant};

fn deny(reason: &str, out: &mut dyn Write) -> Result<()> {
    emit(
        out,
        &json!({"hookSpecificOutput": {
            "hookEventName": "PreToolUse", "permissionDecision": "deny",
            "permissionDecisionReason": reason
        }})
        .to_string(),
    )
}

pub(super) fn unreadable(out: &mut dyn Write) -> Result<()> {
    deny(
        "Lockyard could not read the Codex event. Check the hook configuration.",
        out,
    )
}

pub(super) fn guard(
    event: &Value,
    override_agent: Option<&str>,
    now: i64,
    out: &mut dyn Write,
) -> Result<()> {
    let started = Instant::now();
    let Some(session) = event["session_id"]
        .as_str()
        .filter(|s| !s.trim().is_empty() && s.trim() == *s)
    else {
        return deny("Lockyard needs a Codex session_id for apply_patch.", out);
    };
    if override_agent.is_some_and(|name| name != session) {
        return deny(
            "Lockyard session mismatch. Check LOCKYARD_AGENT or --agent and claim paths using this Codex session_id.",
            out,
        );
    }
    let Some(cwd) = event["cwd"]
        .as_str()
        .map(Path::new)
        .filter(|p| p.is_absolute())
    else {
        return unreadable(out);
    };
    let Some(root) = lockyard_core::paths::find_root(cwd) else {
        return deny("Lockyard cannot find this project for apply_patch.", out);
    };
    let Some(targets) = event
        .pointer("/tool_input/command")
        .and_then(Value::as_str)
        .filter(|_| event["hook_event_name"] == "PreToolUse")
        .and_then(parse)
        .and_then(|names| {
            names
                .into_iter()
                .map(|name| Some((name, resolve(&root, cwd, name)?)))
                .collect::<Option<Vec<_>>>()
        })
    else {
        return deny(
            "Lockyard could not verify all apply_patch paths. Check the patch format, project root and symlinks.",
            out,
        );
    };
    let paths: BTreeSet<String> = targets.iter().map(|(_, path)| path.clone()).collect();
    let finalize = || {
        for path in &paths {
            let _ = lockyard_core::outside::announce(&root, session, path, now);
        }
        unchanged(&root, cwd, &targets)
    };
    // Do not forward backend errors (which may include private workspace details) to Codex.
    match authorized(&root, session, &paths, now, started, finalize) {
        Ok(true) => Ok(()),
        Ok(false) => deny(
            "Lockyard requires stable paths and a current exclusive claim for every apply_patch path, including both ends of a move. Check symlinks and this session's claims.",
            out,
        ),
        Err(_) => deny(
            "Lockyard could not confirm apply_patch ownership. Check connectivity, claim fences and doctor before retrying.",
            out,
        ),
    }
}

// Compare each original name separately, including aliases and both ends of a move.
fn unchanged(root: &Path, cwd: &Path, targets: &[(&str, String)]) -> bool {
    lockyard_core::paths::find_root(cwd).as_deref() == Some(root)
        && targets
            .iter()
            .all(|(name, path)| resolve(root, cwd, name).as_ref() == Some(path))
}

fn authorized(
    root: &Path,
    session: &str,
    paths: &BTreeSet<String>,
    now: i64,
    started: Instant,
    finalize: impl FnOnce() -> bool,
) -> Result<bool> {
    let config = Config::load(root)?;
    let backend: Box<dyn Backend> = if config.mode == Mode::Local {
        Box::new(Store::open(root)?)
    } else {
        // Use authenticated, bounded reads, never the daemon's advisory mail
        // snapshot. Fenced checks go to the registry, including in E2EE mode.
        let (url, workspace) = crate::open::endpoint(&config)?;
        crate::open::trusted_url(&url)?;
        let deadline = started + Duration::from_millis(2400);
        let left = || deadline.saturating_duration_since(Instant::now());
        let client = Client::for_session(&url, &workspace, session, Some(left()))?
            .configure_content_encryption_with_deadline(session, left())?;
        let transport = RepositoryTransport::new(
            crate::notifications::DirectTransport { client, deadline },
            config.repository.as_deref(),
        )?;
        Box::new(CloudBackend::new(PatchTransport(transport), session))
    };
    let clock = || now.saturating_add(started.elapsed().as_millis() as i64);
    verify(
        backend.as_ref(),
        config.mode,
        session,
        paths,
        clock,
        finalize,
    )
}

// The general CLI tolerates legacy claim responses without a mode and lets
// the server choose a check mode. Neither is proof of an exclusive write.
struct PatchTransport<T>(T);

impl<T: Transport> Transport for PatchTransport<T> {
    fn call(&self, request: &Call) -> std::result::Result<Value, ClientError> {
        let mut request = request.clone();
        if request.path == "/api/v1/zones/check" {
            let Some(body) = request.body.as_mut() else {
                return Err(ClientError::Invalid("missing patch check".into()));
            };
            body["mode"] = json!("exclusive");
        }
        let value = self.0.call(&request)?;
        if request.method == "GET" && request.path.split('?').next() == Some("/api/v1/zones/claims")
        {
            let claims = value
                .as_array()
                .or_else(|| value["claims"].as_array())
                .or_else(|| value["items"].as_array());
            if claims.is_none_or(|items| items.iter().any(|claim| claim["mode"].as_str().is_none()))
            {
                return Err(ClientError::Decode("missing claim mode".into()));
            }
        }
        Ok(value)
    }
}

fn verify(
    backend: &dyn Backend,
    mode: Mode,
    session: &str,
    paths: &BTreeSet<String>,
    clock: impl Fn() -> i64,
    finalize: impl FnOnce() -> bool,
) -> Result<bool> {
    if paths.is_empty() {
        return Ok(false);
    }
    if mode == Mode::Local {
        // Local SQLite reports Free even for owned paths. Read the actual claims
        // last, so a release during a long conflict check cannot count as Own.
        let batch: Vec<_> = paths.iter().cloned().collect();
        if !confirmed(backend, session, &batch, None, clock())? {
            return Ok(false);
        }
    }
    let query = ClaimQuery {
        session: Some(session.into()),
        path: None,
    };
    let claims = backend.claims(&query, clock())?;
    let mut groups: BTreeMap<i64, Vec<String>> = BTreeMap::new();
    let mut local = Vec::new();
    let mut expires = i64::MAX;
    for path in paths {
        let zone = ZonePath::stored(path.clone());
        let Some((claim, until)) = claims
            .iter()
            .filter_map(|claim| {
                let until = expiry(claim, session, &zone)?;
                (until > clock()).then_some((claim, until))
            })
            .max_by_key(|(claim, _)| claim.fence)
        else {
            return Ok(false);
        };
        if mode == Mode::Cloud {
            if claim.fence <= 0 || claim.holder_available != Some(true) {
                return Ok(false);
            }
            groups.entry(claim.fence).or_default().push(path.clone());
        } else {
            local.push((zone, claim.id));
        }
        expires = expires.min(until);
    }
    for (fence, paths) in groups {
        if !confirmed(backend, session, &paths, Some(fence), clock())? {
            return Ok(false);
        }
    }
    if clock() >= expires || !finalize() {
        return Ok(false);
    }
    if mode == Mode::Local {
        // SQLite has no fence check. Re-read after journal and filesystem I/O.
        // A replacement lease (even under the same session) needs a fresh request.
        let current = backend.claims(&query, clock())?;
        for (zone, id) in local {
            let Some(until) = current
                .iter()
                .find(|claim| claim.id == id)
                .and_then(|claim| expiry(claim, session, &zone))
            else {
                return Ok(false);
            };
            expires = expires.min(until);
        }
    }
    Ok(clock() < expires)
}

fn confirmed(
    backend: &dyn Backend,
    session: &str,
    paths: &[String],
    fence: Option<i64>,
    now: i64,
) -> Result<bool> {
    let checks = backend.check(session, paths, fence, now)?;
    let expected = if fence.is_some() {
        CheckStatus::Own
    } else {
        CheckStatus::Free
    };
    Ok(checks.len() == paths.len()
        && checks.iter().zip(paths).all(|(check, path)| {
            check.path == *path
                && check.status == expected
                && check.holder.is_none()
                && check.mode == Some(ClaimMode::Exclusive)
        }))
}

fn expiry(claim: &Claim, session: &str, path: &ZonePath) -> Option<i64> {
    if claim.session != session
        || claim.mode != ClaimMode::Exclusive
        || claim.holder_available == Some(false)
        || !claim.fully_covers_with_case(path, claim.folds_path_case())
    {
        return None;
    }
    match &claim.expires_at {
        Stamp::Millis(time) => Some(*time),
        Stamp::Text(time) => parse_rfc3339(time),
    }
}

// Walk existing components before accepting a missing suffix. Resolving
// symlinks only to their destination is wrong for deletes and moves.
fn resolve(root: &Path, cwd: &Path, name: &str) -> Option<String> {
    let base = cwd.canonicalize().ok()?;
    let target = base.join(name);
    let relative = target.strip_prefix(root).ok()?;
    let mut current = root.to_path_buf();
    for component in relative.components() {
        match component {
            Component::Normal(part) => current.push(part),
            Component::CurDir => continue,
            _ => return None,
        }
        match current.symlink_metadata() {
            Ok(meta) if meta.is_symlink() => return None,
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return None,
        }
    }
    let path = ZonePath::resolve(root, &base, name).ok()??;
    (path.as_str() != ".").then(|| path.as_str().to_string())
}

fn header<'a>(line: &'a str, prefix: &str) -> Option<&'a str> {
    line.strip_prefix(prefix).filter(|s| {
        !s.is_empty() && s.trim() == *s && !s.contains('\\') && !s.chars().any(char::is_control)
    })
}

fn parse(raw: &str) -> Option<Vec<&str>> {
    let lines: Vec<_> = raw.trim().lines().collect();
    let body = match lines.as_slice() {
        ["<<EOF" | "<<'EOF'" | "<<\"EOF\"", body @ .., "EOF"] => body,
        lines => lines,
    };
    let ["*** Begin Patch", body @ .., "*** End Patch"] = body else {
        return None;
    };
    let mut lines = body.iter().copied().peekable();
    let mut paths = Vec::new();
    while let Some(line) = lines.next() {
        if let Some(path) = header(line, "*** Delete File: ") {
            paths.push(path);
        } else if let Some(path) = header(line, "*** Add File: ") {
            paths.push(path);
            while lines.next_if(|l| l.starts_with('+')).is_some() {}
        } else {
            paths.push(header(line, "*** Update File: ")?);
            if let Some(line) = lines.next_if(|l| l.starts_with("*** Move to: ")) {
                paths.push(header(line, "*** Move to: ")?);
            }
            let mut chunk = None;
            while let Some(line) = lines.next_if(|l| !l.starts_with("*** ")) {
                if line == "@@" || line.starts_with("@@ ") {
                    if chunk == Some(false) {
                        return None;
                    }
                    chunk = Some(false);
                } else if line.trim_start().starts_with("*** ")
                    || !(line.is_empty() || line.starts_with(['+', '-', ' ']))
                {
                    return None;
                } else {
                    chunk = Some(true);
                }
            }
            if chunk != Some(true) {
                return None;
            }
            lines.next_if_eq(&"*** End of File");
        }
    }
    (!paths.is_empty()).then_some(paths)
}

#[cfg(test)]
#[path = "tests/codex_patch.rs"]
mod tests;
