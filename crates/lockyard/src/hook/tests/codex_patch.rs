// Copyright 2026 The Lockyard Authors. Licensed under the Apache License, Version 2.0.

use super::*;
use crate::hook::{Tool, run};

fn event(store: &Store, body: &str) -> Value {
    json!({"hook_event_name":"PreToolUse","session_id":"me","tool_name":"apply_patch",
        "cwd":store.root(),"tool_input":{"command":format!("*** Begin Patch\n{body}\n*** End Patch\n")}})
}

fn denied(input: &Value, agent: Option<&str>, now: i64) -> bool {
    let mut out = Vec::new();
    run(
        Tool::Codex,
        &input.to_string(),
        agent.map(str::to_owned),
        Path::new("/"),
        now,
        &mut out,
    )
    .unwrap();
    if out.is_empty() {
        return false;
    }
    let decision: Value = serde_json::from_slice(&out).unwrap();
    let payload = &decision["hookSpecificOutput"];
    assert_eq!(payload["hookEventName"], "PreToolUse");
    assert_eq!(payload["permissionDecision"], "deny");
    assert!(
        payload["permissionDecisionReason"]
            .as_str()
            .is_some_and(|reason| !reason.is_empty())
    );
    true
}

#[test]
fn all_operations_require_own_exclusive_coverage_of_every_path() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::init(dir.path()).unwrap();
    store
        .claim("me", &[ZonePath::stored("owned".into())], "", 5, 1)
        .unwrap();
    store
        .claim("other", &[ZonePath::stored("held".into())], "", 5, 1)
        .unwrap();
    for (prefix, should_deny) in [("held", true), ("free", true), ("owned", false)] {
        for body in [
            format!("*** Add File: {prefix}/new dir/add.rs\n+ok"),
            format!("*** Delete File: {prefix}/delete.rs"),
            format!("*** Update File: {prefix}/edit.rs\n@@\n-one\n+two"),
            format!("*** Update File: {prefix}/edit.rs\n@@\n-one\n+two\n*** End of File"),
            format!("*** Update File: owned/file\n*** Move to: {prefix}/new\n@@\n-x\n+y"),
            format!("*** Update File: {prefix}/old\n*** Move to: owned/new\n@@\n-x\n+y"),
            format!(
                "*** Add File: owned/doc\n+*** Delete File: held/x\n*** Delete File: {prefix}/x"
            ),
        ] {
            let mut input = event(&store, &body);
            assert_eq!(denied(&input, None, 2), should_deny, "{body}");
            let patch = input["tool_input"]["command"].as_str().unwrap().to_owned();
            for start in ["<<EOF", "<<'EOF'", "<<\"EOF\""] {
                input["tool_input"]["command"] =
                    json!(format!("{start}\n{patch}EOF").replace('\n', "\r\n"));
                assert_eq!(denied(&input, Some("me"), 2), should_deny, "{start} {body}");
            }
        }
    }
    let mut input = event(&store, "*** Add File: owned/ok\n+data");
    assert!(denied(&input, None, 300001));
    assert!(denied(&input, Some("other"), 2));
    input["session_id"] = Value::Null;
    assert!(denied(&input, Some("me"), 2));
}

#[test]
fn unsupported_heredoc_forms_are_denied_even_for_owned_paths() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::init(dir.path()).unwrap();
    store
        .claim("me", &[ZonePath::stored("owned".into())], "", 5, 1)
        .unwrap();
    let mut input = event(&store, "*** Add File: owned/doc\n+x");
    let patch = input["tool_input"]["command"]
        .as_str()
        .unwrap()
        .trim_end()
        .to_owned();
    for (start, end) in [
        ("<<-EOF\n", "\nEOF"),
        ("<< EOF\n", "\nEOF"),
        ("<<\tEOF\n", "\nEOF"),
        ("<<EOF \n", "\nEOF"),
        ("<<EOF\t\n", "\nEOF"),
        ("", "\nEOF"),
        ("<<EOF\n", ""),
        ("<<EOF\n", "EOF"),
        ("<<EOF\n", "\nEND"),
        ("<<EOF\n", "\n EOF"),
        ("<<EOF\n", "\n\tEOF"),
        ("<<EOF\n", "\nEOF\nextra"),
    ] {
        input["tool_input"]["command"] = json!(format!("{start}{patch}{end}"));
        assert!(denied(&input, None, 2), "start={start:?}, end={end:?}");
    }
}

#[test]
fn mismatched_owner_and_malformed_tool_names_do_not_use_another_route() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::init(dir.path()).unwrap();
    store
        .claim("inherited", &[ZonePath::stored("owned".into())], "", 5, 1)
        .unwrap();
    let mut input = event(&store, "*** Add File: owned/doc\n+x");
    assert!(denied(&input, Some("inherited"), 2));
    for name in ["", " ", " apply_patch", "apply_patch\n", "Apply_Patch"] {
        input["tool_name"] = json!(name);
        assert!(denied(&input, None, 2), "{name}");
    }
    input["tool_name"] = json!("Read");
    input["tool_input"] = json!({"file_path":"owned/doc"});
    assert!(!denied(&input, None, 2));
}

#[test]
fn local_rechecks_original_lease_and_deadline_after_journal_io() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::init(dir.path()).unwrap();
    let root = Store::open(store.root()).unwrap();
    let zone = ZonePath::stored("owned".into());
    let lease = store
        .claim("me", std::slice::from_ref(&zone), "", 5, 1)
        .unwrap();
    let paths = BTreeSet::from(["owned/doc".to_owned()]);
    let now = std::cell::Cell::new(2);
    assert!(
        !verify(
            &root,
            Mode::Local,
            "me",
            &paths,
            || now.get(),
            || {
                now.set(lease.expires_at);
                true
            }
        )
        .unwrap()
    );
    assert_eq!(now.get(), lease.expires_at);
    for replace in [true, false] {
        assert!(
            !verify(
                &root,
                Mode::Local,
                "me",
                &paths,
                || 2,
                || {
                    assert_eq!(store.release("me", None, 2).unwrap(), 1);
                    if replace {
                        store
                            .claim("me", std::slice::from_ref(&zone), "", 5, 2)
                            .unwrap();
                    }
                    true
                }
            )
            .unwrap()
        );
    }
    assert!(store.claims(2).unwrap().is_empty());
}

#[cfg(unix)]
#[test]
fn changed_link_target_or_new_link_during_verification_is_denied() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::init(dir.path()).unwrap();
    store
        .claim("me", &[ZonePath::stored(".".into())], "", 5, 1)
        .unwrap();
    let root = store.root();
    let cwd = root.join("current");
    std::fs::create_dir(root.join("first")).unwrap();
    std::fs::create_dir(root.join("second")).unwrap();
    symlink("first", &cwd).unwrap();
    let name = "nested/doc";
    let targets = [(name, resolve(root, &cwd, name).unwrap())];
    let paths = BTreeSet::from([targets[0].1.clone()]);
    assert!(unchanged(root, &cwd, &targets));
    assert!(
        !verify(
            &store,
            Mode::Local,
            "me",
            &paths,
            || 2,
            || {
                std::fs::remove_file(&cwd).unwrap();
                symlink("second", &cwd).unwrap();
                unchanged(root, &cwd, &targets)
            }
        )
        .unwrap()
    );
    assert!(!unchanged(root, &cwd, &targets));
    let cwd = root.join("first");
    assert!(unchanged(root, &cwd, &targets));
    symlink("../second", cwd.join("nested")).unwrap();
    assert!(!unchanged(root, &cwd, &targets));
}

#[test]
fn rejects_ambiguous_paths_broken_hunks_and_missing_backend() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::init(dir.path()).unwrap();
    store
        .claim("me", &[ZonePath::stored(".".into())], "", 5, 1)
        .unwrap();
    for body in [
        "",
        "*** Delete File: ",
        "*** Update File: doc\n@@",
        "*** Add File: a\nbogus",
        "*** Delete File: ../other",
        "*** Delete File: doc\n*** Unexpected: b",
        "*** Update File: a\n@@\n@@\n+x",
        "*** Update File: a\n*** Move to: \n+x",
        "*** Update File: a\n@@\n+x\n *** Delete File: hidden",
        "*** Delete File: a\n*** End Patch\n*** Begin Patch\n*** Delete File: b",
    ] {
        assert!(denied(&event(&store, body), None, 2), "{body}");
    }
    let mut input = event(&store, "*** Delete File: doc");
    input["tool_input"]["command"] = json!({"unexpected":true});
    assert!(denied(&input, None, 2));
    assert!(denied(&json!({}), None, 2));
    assert!(denied(&json!({"hook_event_name":"PreToolUse"}), None, 2));
    let mut input = event(&store, "*** Delete File: doc");
    let no_project = tempfile::tempdir().unwrap();
    input["cwd"] = json!(no_project.path());
    assert!(denied(&input, None, 2));
    let mut out = Vec::new();
    run(Tool::Codex, "{", None, store.root(), 2, &mut out).unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&out).unwrap()["hookSpecificOutput"]["permissionDecision"],
        "deny"
    );
}

#[cfg(unix)]
#[test]
fn refuses_symlinks_and_accepts_absolute_and_nested_paths() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::init(dir.path()).unwrap();
    store
        .claim("me", &[ZonePath::stored("owned".into())], "", 5, 1)
        .unwrap();
    let owned = store.root().join("owned");
    std::fs::create_dir(&owned).unwrap();
    std::os::unix::fs::symlink("../missing", owned.join("alias")).unwrap();
    assert!(denied(
        &event(&store, "*** Add File: owned/alias/a\n+x"),
        None,
        2
    ));
    let file = owned.join("new/child");
    assert!(!denied(
        &event(&store, &format!("*** Add File: {}\n+x", file.display())),
        None,
        2
    ));
    let mut input = event(&store, "*** Add File: new/child\n+x");
    input["cwd"] = json!(owned);
    assert!(!denied(&input, None, 2));
}

#[test]
fn shared_partial_and_foreign_grants_are_not_authority() {
    let mut claim: Claim = serde_json::from_value(json!({
        "id":7, "session":"me", "mode":"exclusive", "expires_at":"2030-01-01T00:00:00Z",
        "paths":["src/file", "dir"], "excluded_paths":["dir/gap"]
    }))
    .unwrap();
    let path = ZonePath::stored("src/file".into());
    assert!(expiry(&claim, "me", &path).is_some());
    assert!(expiry(&claim, "other", &path).is_none());
    assert!(expiry(&claim, "me", &ZonePath::stored("src".into())).is_none());
    assert!(expiry(&claim, "me", &ZonePath::stored("dir/gap/file".into())).is_none());
    claim.mode = ClaimMode::Shared;
    assert!(expiry(&claim, "me", &path).is_none());
    claim.mode = ClaimMode::Exclusive;
    claim.holder_available = Some(false);
    assert!(expiry(&claim, "me", &path).is_none());
}

#[test]
fn claim_mode_is_required_with_or_without_query_parameters() {
    struct Fixture(Value);
    impl Transport for Fixture {
        fn call(&self, _: &Call) -> std::result::Result<Value, ClientError> {
            Ok(self.0.clone())
        }
    }
    for query in ["", "?session=me", "?path=src&session=me"] {
        let request = Call::get("me", format!("/api/v1/zones/claims{query}"));
        let claim = json!({"id":1,"session":"me","paths":["src"]});
        for reply in [
            json!([claim]),
            json!({"claims":[claim]}),
            json!({"items":[claim]}),
        ] {
            let result = PatchTransport(Fixture(reply)).call(&request);
            assert!(
                matches!(result, Err(ClientError::Decode(_))),
                "{}",
                request.path
            );
        }
        let valid = json!([{"id":1,"session":"me","paths":["src"],"mode":"exclusive"}]);
        assert_eq!(
            PatchTransport(Fixture(valid.clone()))
                .call(&request)
                .unwrap(),
            valid
        );
    }
}

#[test]
fn cloud_requires_current_server_fence_and_exact_answers() {
    struct Fixture {
        mode: Value,
        reply: Option<Value>,
    }
    impl Transport for Fixture {
        fn call(&self, request: &Call) -> std::result::Result<Value, ClientError> {
            assert_eq!(request.session, "me");
            if request.path == "/api/v1/zones/claims?session=me" {
                return Ok(
                    json!([{"id":1,"session":"me","paths":["src"],"mode":self.mode,"expires_at":100000,"fence":17,"holder_available":true}]),
                );
            }
            assert_eq!(request.path, "/api/v1/zones/check");
            assert_eq!(
                request.body,
                Some(json!({"paths":["src/new"], "mode":"exclusive", "fence":17}))
            );
            self.reply
                .clone()
                .ok_or_else(|| ClientError::Transport("unreachable".into()))
        }
    }
    let paths = BTreeSet::from(["src/new".to_string()]);
    let verify_reply = |mode, reply| {
        let backend = CloudBackend::new(PatchTransport(Fixture { mode, reply }), "me");
        verify(&backend, Mode::Cloud, "me", &paths, || 1, || true)
    };
    let own = json!([{"path":"src/new","mode":"exclusive","status":"own"}]);
    assert!(verify_reply(json!("exclusive"), Some(own.clone())).unwrap());
    assert!(!verify_reply(json!("shared"), Some(own.clone())).unwrap());
    assert!(verify_reply(Value::Null, Some(own)).is_err());
    assert!(verify_reply(json!("exclusive"), None).is_err());
    for reply in [
        json!([]),
        json!([{"path":"src/new","status":"own"}]),
        json!([{"path":"src/new","mode":"exclusive","status":"free"}]),
        json!([{"path":"src/new","mode":"exclusive","status":"held"}]),
        json!([{"path":"src/other","mode":"exclusive","status":"own"}]),
    ] {
        assert!(!verify_reply(json!("exclusive"), Some(reply)).unwrap());
    }
}
