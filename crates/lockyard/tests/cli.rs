// Copyright 2026 The Lockyard Authors. Licensed under the Apache License, Version 2.0.

//! Drives the real binary, the way agents do: separate processes on one project.

use serde_json::{Value, json};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn lockyard(dir: &Path, agent: &str, args: &[&str]) -> Output {
    Command::new(
        std::env::var_os("LOCKYARD_TEST_BINARY")
            .unwrap_or_else(|| env!("CARGO_BIN_EXE_lockyard").into()),
    )
    .args(args)
    .current_dir(dir)
    .env("LOCKYARD_AGENT", agent)
    .env("XDG_STATE_HOME", dir.join(".test-state"))
    .env("XDG_CONFIG_HOME", dir.join(".test-config"))
    .env_remove("LOCKYARD_AGENT_ROOT")
    .env_remove("LOCKYARD_TOKEN")
    .env_remove("LOCKYARD_TOKEN_FILE")
    .env_remove("CLAUDE_CODE_SESSION_ID")
    .output()
    .unwrap()
}

fn ok(dir: &Path, agent: &str, args: &[&str]) -> String {
    let result = lockyard(dir, agent, args);
    assert!(
        result.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    String::from_utf8(result.stdout).unwrap()
}

fn project() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    ok(dir.path(), "setup", &["init"]);
    dir
}

#[test]
fn version_about_and_usage_errors() {
    let dir = tempfile::tempdir().unwrap();
    let version = ok(dir.path(), "a", &["--version"]);
    assert_eq!(
        version.trim(),
        format!("lockyard {}", lockyard_core::BUILD_VERSION)
    );
    assert!(ok(dir.path(), "a", &["about"]).contains(lockyard_core::HOMEPAGE));
    assert_eq!(lockyard(dir.path(), "a", &["nope"]).status.code(), Some(2));
    assert_eq!(lockyard(dir.path(), "a", &[]).status.code(), Some(2));
}

#[test]
fn node_signed_result_resume_help_and_job_id_validation() {
    let dir = tempfile::tempdir().unwrap();
    let help = ok(dir.path(), "a", &["node", "resume-signed-result", "--help"]);
    assert!(help.contains("quota-suspended signed result"), "{help}");
    assert!(help.contains("Retry-After"), "{help}");
    let invalid = lockyard(
        dir.path(),
        "a",
        &["node", "resume-signed-result", "not-a-job"],
    );
    assert_eq!(invalid.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("invalid job ID"));
}

#[test]
fn version_and_every_doctor_path_show_the_same_build_identity() {
    let dir = project();
    let version = ok(dir.path(), "a", &["--version"]);
    assert!(version.contains("git="), "{version}");
    assert!(version.contains("built="), "{version}");
    let mut identity = None;
    for arguments in [
        vec!["--json", "doctor"],
        vec!["--json", "doctor", "--smoke"],
    ] {
        let result = lockyard(dir.path(), "a", &arguments);
        let report: Value = serde_json::from_slice(&result.stdout).unwrap();
        let build = &report["build"];
        assert_eq!(build["semver"], lockyard_core::VERSION, "{report}");
        let sha = build["git_sha"].as_str().unwrap();
        let timestamp = build["built_at_unix"].as_str().unwrap();
        assert!(
            sha == "unknown" || (sha.len() >= 40 && sha.bytes().all(|b| b.is_ascii_hexdigit()))
        );
        assert!(timestamp.parse::<u64>().is_ok_and(|time| time > 0));
        assert!(version.contains(&format!("git={sha}")), "{version}");
        assert!(version.contains(&format!("built={timestamp}")), "{version}");
        if let Some(previous) = &identity {
            assert_eq!(build, previous);
        }
        identity = Some(build.clone());
    }
}

#[test]
fn commands_outside_a_project_say_so() {
    let dir = tempfile::Builder::new()
        .prefix("lockyard-no-project-")
        .tempdir()
        .unwrap();
    if lockyard_core::paths::find_root(dir.path()).is_some() {
        return;
    }
    let result = lockyard(dir.path(), "a", &["zone", "list"]);
    assert_eq!(result.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&result.stderr).contains("lockyard init"));
}

#[test]
fn a_write_without_an_agent_name_is_refused() {
    let dir = project();
    let result = Command::new(env!("CARGO_BIN_EXE_lockyard"))
        .args(["zone", "claim", "src"])
        .current_dir(dir.path())
        .env_remove("LOCKYARD_AGENT")
        .env_remove("CLAUDE_CODE_SESSION_ID")
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&result.stderr).contains("LOCKYARD_AGENT"));
}

#[test]
fn zones_collide_across_folders_and_exit_with_the_conflict_code() {
    let dir = project();
    let deep = dir.path().join("src/deep");
    std::fs::create_dir_all(&deep).unwrap();
    ok(
        dir.path(),
        "a",
        &["zone", "claim", "src", "--note", "refactor"],
    );

    let refused = lockyard(&deep, "b", &["zone", "claim", "src/deep/x.rs"]);
    assert_eq!(refused.status.code(), Some(3));
    let message = String::from_utf8_lossy(&refused.stderr);
    assert!(message.contains("src/deep/x.rs is held by a"));
    assert!(message.contains("refactor"));

    assert_eq!(
        lockyard(&deep, "b", &["zone", "check", "src/deep/x.rs"])
            .status
            .code(),
        Some(3)
    );
    assert_eq!(
        ok(&deep, "a", &["zone", "check", "src/deep/x.rs"]).trim(),
        "free"
    );

    ok(dir.path(), "a", &["zone", "release"]);
    ok(&deep, "b", &["zone", "claim", "x.rs"]);
}

#[test]
fn a_path_outside_the_project_cannot_be_claimed() {
    let dir = project();
    let result = lockyard(dir.path(), "a", &["zone", "claim", "../elsewhere"]);
    assert_eq!(result.status.code(), Some(1));
}

#[test]
fn one_process_wins_a_race_for_a_path() {
    let dir = project();
    let racers: Vec<_> = (0..12)
        .map(|index| {
            Command::new(env!("CARGO_BIN_EXE_lockyard"))
                .args(["zone", "claim", "src"])
                .current_dir(dir.path())
                .env("LOCKYARD_AGENT", format!("agent-{index}"))
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap()
        })
        .collect();
    let codes: Vec<_> = racers
        .into_iter()
        .map(|mut racer| racer.wait().unwrap().code())
        .collect();
    assert_eq!(codes.iter().filter(|code| **code == Some(0)).count(), 1);
    assert_eq!(codes.iter().filter(|code| **code == Some(3)).count(), 11);
}

#[test]
fn a_full_conversation_and_task_cycle_over_json() {
    let dir = project();
    let root = dir.path();
    ok(root, "lead", &["who"]);
    ok(root, "worker", &["zone", "list"]);
    ok(root, "lead", &["zone", "list"]);

    let added = ok(
        root,
        "lead",
        &["--json", "task", "add", "ship it", "--body", "details"],
    );
    let added: Value = serde_json::from_str(&added).unwrap();
    assert_eq!(added["status"], "open");
    let id = added["id"].as_str().unwrap().to_string();

    ok(root, "worker", &["task", "claim", &id]);
    ok(
        root,
        "worker",
        &["task", "submit", &id, "--evidence", "ran the tests"],
    );
    let own = lockyard(root, "worker", &["task", "accept", &id]);
    assert_eq!(own.status.code(), Some(1));
    let early = lockyard(root, "claude", &["task", "accept", &id]);
    assert_eq!(early.status.code(), Some(1));
    ok(
        root,
        "codex",
        &["task", "review", &id, "--decision", "pass"],
    );
    // EP-12 keeps T-n only as a local ingress alias; the returned ID is already D-n.
    let local_alias = format!("T-{}", id.strip_prefix("D-").unwrap());
    ok(root, "claude", &["task", "accept", &local_alias]);
    assert_eq!(ok(root, "lead", &["task", "list"]).trim(), "no tasks");
    assert!(ok(root, "lead", &["task", "show", &id]).contains("ran the tests"));
}

#[test]
fn status_only_shows_the_current_agents_claims_and_tasks() {
    let dir = project();
    let root = dir.path();
    ok(root, "alice", &["zone", "claim", "src"]);
    ok(root, "bob", &["zone", "claim", "docs"]);
    ok(root, "alice", &["task", "add", "alice task"]);
    ok(root, "bob", &["task", "add", "bob task"]);
    ok(root, "alice", &["task", "claim", "D-1"]);
    ok(root, "bob", &["task", "claim", "D-2"]);
    ok(root, "alice", &["task", "add", "alice review"]);
    ok(root, "alice", &["task", "claim", "D-3"]);
    ok(
        root,
        "alice",
        &["task", "submit", "D-3", "--evidence", "review evidence"],
    );
    ok(root, "alice", &["task", "add", "alice open"]);
    ok(root, "alice", &["task", "add", "alice cancelled"]);
    ok(root, "alice", &["task", "claim", "D-5"]);
    ok(root, "alice", &["task", "cancel", "D-5"]);
    lockyard_core::Store::open(root)
        .unwrap()
        .record_unannounced("docs/outside.rs", "bob", 99, 1_000)
        .unwrap();
    let status = ok(root, "alice", &["--json", "status"]);
    let status: Value = serde_json::from_str(&status).unwrap();
    assert_eq!(status["claims"].as_array().unwrap().len(), 1);
    assert_eq!(status["claims"][0]["session"], "alice");
    assert_eq!(status["tasks"].as_array().unwrap().len(), 2);
    assert_eq!(status["tasks"][0]["title"], "alice task");
    assert_eq!(status["tasks"][0]["status"], "claimed");
    assert_eq!(status["tasks"][1]["title"], "alice review");
    assert_eq!(status["tasks"][1]["status"], "review");
    assert!(status.get("backlog").is_none());
    assert!(status["unannounced"].as_array().unwrap().is_empty());
    let text = ok(root, "alice", &["status"]);
    assert!(text.contains("alice task"), "{text}");
    assert!(text.contains("alice review"), "{text}");
    for excluded in ["bob task", "alice open", "alice cancelled"] {
        assert!(!text.contains(excluded), "{text}");
    }
}

/// Exercise the cloud CLI against actual HTTP responses, without an agent or live credentials.
fn cloud_status(claims: Value, work: Value, json_output: bool) -> String {
    cloud_status_with_registry(claims, work, json!([]), json_output, false)
}

fn cloud_status_with_registry(
    claims: Value,
    work: Value,
    items: Value,
    json_output: bool,
    mcp: bool,
) -> String {
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let registry_routes = Arc::new(Mutex::new(Vec::new()));
    let seen_routes = Arc::clone(&registry_routes);
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let claims = claims.clone();
            let work = work.clone();
            let items = items.clone();
            let seen_routes = Arc::clone(&seen_routes);
            // Status reads are independent and may arrive in either order. Route each socket
            // by its request path instead of making the fixture's response order significant.
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut first = String::new();
                reader.read_line(&mut first).unwrap();
                let mut protocol = None;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                        break;
                    }
                    if let Some((name, value)) = line.split_once(':')
                        && name.eq_ignore_ascii_case("Lockyard-Protocol")
                    {
                        protocol = Some(value.trim().to_string());
                    }
                }
                assert_eq!(protocol.as_deref(), Some("2"));
                let path = first.split_whitespace().nth(1).unwrap();
                if path.starts_with("/api/v1/registry/items") {
                    seen_routes.lock().unwrap().push(path.to_string());
                    assert!(
                        matches!(
                            path,
                            "/api/v1/registry/items?status=active&limit=200"
                                | "/api/v1/registry/items?status=review&limit=200"
                        ),
                        "status must use a bounded server-side status filter: {path}"
                    );
                }
                let answer = match path.split('?').next().unwrap() {
                    // EP-10 requires discovery and selected-version/repository echoes before reads.
                    "/api/v1/protocol" => {
                        json!({"selected_protocol":2,"min_protocol":1,"max_protocol":2,"capabilities":[]})
                    }
                    "/api/v1/workspace/encryption" => json!({"encryption":"off", "key_id":null,
                    "workspace_id":"00000000-0000-0000-0000-000000000001"}),
                    // MCP checks first-call presence before dispatching status. Model an already-live
                    // session so this read-only fixture does not need to publish a heartbeat.
                    "/api/v1/presence" if first.starts_with("GET ") => {
                        json!({"sessions":[{"session":"alice", "client":"mcp"}]})
                    }
                    "/api/v1/zones/claims" => claims.clone(),
                    "/api/v1/zones/lost" => json!([]),
                    "/api/v1/bus/inbox" => json!({"messages":[], "skipped":0}),
                    "/api/v1/bus/tasks" => work.clone(),
                    "/api/v1/registry/items" => {
                        let status = if path.contains("status=active&") {
                            "active"
                        } else {
                            "review"
                        };
                        let rows: Vec<_> = items
                            .as_array()
                            .unwrap()
                            .iter()
                            .filter(|item| item["status"] == status)
                            .cloned()
                            .collect();
                        json!({"items":rows, "cursor":null})
                    }
                    other => panic!("unexpected status route: {other}"),
                };
                let body = answer.to_string();
                write!(stream, "HTTP/1.1 200 OK\r\nLockyard-Protocol: 2\r\nX-Lockyard-Repository: -\r\nCache-Control: no-store\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
            });
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let runtime = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(runtime.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    std::fs::create_dir(dir.path().join(".lockyard")).unwrap();
    std::fs::write(
        dir.path().join(".lockyard/config.toml"),
        format!("mode = 'cloud'\nurl = '{url}'\nworkspace = 'team'\n"),
    )
    .unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_lockyard"));
    let bindings = dir.path().join("bindings.toml");
    lockyard_core::credentials::bind_in(&bindings, &url, "team", "test-token").unwrap();
    command.env("LOCKYARD_CREDENTIALS", bindings);
    if json_output && !mcp {
        command.arg("--json");
    }
    command
        .current_dir(dir.path())
        .env("LOCKYARD_AGENT", "alice")
        .env("LOCKYARD_TOKEN", "test-token")
        .env("LOCKYARD_URL", url)
        .env("XDG_RUNTIME_DIR", runtime.path())
        .env("XDG_STATE_HOME", runtime.path().join("state"))
        .env_remove("LOCKYARD_TOKEN_FILE")
        .env_remove("CLAUDE_CODE_SESSION_ID");
    let result = if mcp {
        let mut child = command
            .args(["mcp", "--tools", "full"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        writeln!(
            child.stdin.take().unwrap(),
            "{}",
            json!({"jsonrpc":"2.0", "id":1, "method":"tools/call", "params":{"name":"status", "arguments":{}}})
        )
        .unwrap();
        child.wait_with_output().unwrap()
    } else {
        command.arg("status").output().unwrap()
    };
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let mut actual_registry_routes = registry_routes.lock().unwrap().clone();
    actual_registry_routes.sort_unstable();
    assert_eq!(
        actual_registry_routes,
        [
            "/api/v1/registry/items?status=active&limit=200",
            "/api/v1/registry/items?status=review&limit=200",
        ],
        "MCP mode: {mcp}; response: {}",
        String::from_utf8_lossy(&result.stdout)
    );
    String::from_utf8(result.stdout).unwrap()
}

#[test]
fn cloud_cli_and_mcp_status_keep_only_owned_tasks_without_a_backlog() {
    let item = |id, status, executor| {
        json!({"id":id, "title":format!("registry {id}"), "status":status,
            "assignment":{"executor":executor}, "created_by":"token:lead:lead",
            "links":[{"to":"D-9", "kind":"blocks"}], "priority":"P1"})
    };
    let items = json!([
        item("D-1", "active", "token:a:alice"),
        item("D-2", "active", "token:b:bob"),
        item("D-3", "review", "token:a:alice"),
        item("D-4", "review", "token:b:bob"),
        {"id":"D-5", "title":"unassigned backlog", "status":"ready"}
    ]);
    let claims = json!([{"id":42, "session":"alice", "paths":["owned/path"],
        "expires_at":"2099-01-01T00:00:00Z"}]);
    let work = json!([
        {"id":"BT-1", "title":"owned work", "status":"claimed", "assignee":"alice", "to":"*", "version":1}
    ]);
    let cli: Value = serde_json::from_str(&cloud_status_with_registry(
        claims.clone(),
        work.clone(),
        items.clone(),
        true,
        false,
    ))
    .unwrap();
    let mcp: Value = serde_json::from_str(&cloud_status_with_registry(
        claims,
        work,
        items.clone(),
        true,
        true,
    ))
    .unwrap();
    assert_ne!(mcp["result"]["isError"], true, "{mcp}");
    let mcp = &mcp["result"]["structuredContent"];
    for status in [&cli, mcp] {
        assert!(status.get("backlog").is_none(), "{status}");
        assert_eq!(status["claims"][0]["id"], 42);
        assert_eq!(status["work"][0]["id"], "BT-1");
        let tasks = status["tasks"].as_array().unwrap();
        assert_eq!(tasks.len(), 2, "{status}");
        assert_eq!(tasks[0]["id"], "D-1");
        assert_eq!(tasks[0]["raw_status"], "active");
        assert_eq!(tasks[1]["id"], "D-3");
        assert_eq!(tasks[1]["raw_status"], "review");
        assert_eq!(tasks[0]["assignee"], "alice");
        assert_eq!(tasks[0]["links"], items[0]["links"]);
    }
    assert_eq!(mcp["tasks"], cli["tasks"]);
    let text = cloud_status_with_registry(json!([]), json!([]), items, false, false);
    assert!(text.contains("registry D-1"), "{text}");
    assert!(text.contains("registry D-3"), "{text}");
    for excluded in ["registry D-2", "registry D-4", "unassigned backlog"] {
        assert!(!text.contains(excluded), "{text}");
    }
}

#[test]
fn cloud_status_only_lists_active_relevant_work_in_json_and_text() {
    let task = |id, status, to, assignee| {
        json!({"id":format!("BT-{id}"), "title":format!("work-{id}"),
        "status":status, "to":to, "assignee":assignee, "version":1})
    };
    let work = json!([
        task(1, "claimed", "*", "alice"), task(2, "offered", "alice", ""),
        task(3, "claimed", "bob", "bob"), task(4, "accepted", "alice", "alice"),
        task(5, "offered", "*", ""), task(6, "failed", "alice", "alice"),
        task(7, "expired", "alice", "alice"), task(8, "cancelled", "alice", "alice"),
        {"id":"BT-9", "title":"work-9", "status":"review", "to":"bob", "lead":"alice", "version":1},
        {"id":"BT-10", "title":"work-10", "status":"claimed", "to":"*", "executor":"alice", "version":1}
    ]);
    let status: Value = serde_json::from_str(&cloud_status(json!([]), work.clone(), true)).unwrap();
    let ids: Vec<_> = status["work"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["BT-1", "BT-2", "BT-9", "BT-10"]);
    let text = cloud_status(json!([]), work, false);
    for id in [1, 2, 9, 10] {
        assert!(text.contains(&format!("work-{id}")), "{text}");
    }
    for id in [3, 4, 5, 6, 7, 8] {
        assert!(!text.contains(&format!("work-{id}")), "{text}");
    }
}

#[test]
fn cloud_status_bounds_work_after_filtering() {
    let mut work = vec![
        json!({"id":"BT-1", "title":"foreign-final", "status":"accepted", "to":"*", "version":1}),
    ];
    work.extend((2..17).map(|id| {
        json!({"id":format!("BT-{id}"), "title":format!("work-{id}"),
        "status":"offered", "to":"alice", "version":1})
    }));
    let status: Value = serde_json::from_str(&cloud_status(json!([]), json!(work), true)).unwrap();
    let work = status["work"].as_array().unwrap();
    assert_eq!(work.len(), 10);
    assert_eq!(work[0]["id"], "BT-2");
    assert_eq!(work[9]["id"], "BT-11");
}

#[test]
fn cloud_status_separates_incoming_handover_offers_from_owned_claims() {
    let claims = json!([
        {"id":41, "session":"bob", "paths":["incoming/path"], "note":"please take over", "handover_to":"alice", "offered_to_you":true,
            "expires_at":"2099-01-01T00:00:00Z"},
        {"id":42, "session":"alice", "paths":["owned/path"], "expires_at":"2099-01-01T00:00:00Z"}
    ]);
    let status: Value =
        serde_json::from_str(&cloud_status(claims.clone(), json!([]), true)).unwrap();
    assert_eq!(status["claims"].as_array().unwrap().len(), 1);
    assert_eq!(status["claims"][0]["id"], 42);
    assert_eq!(status["offers"].as_array().unwrap().len(), 1);
    assert_eq!(status["offers"][0]["id"], 41);
    assert_eq!(status["offers"][0]["from"], "bob");
    assert_eq!(status["offers"][0]["paths"], json!(["incoming/path"]));
    let text = cloud_status(claims, json!([]), false);
    assert!(text.contains("Z-41 offered to you by bob"), "{text}");
    assert!(text.contains("incoming/path"), "{text}");
    assert!(text.contains("Z-42  alice  owned/path"), "{text}");
    assert!(!text.contains("Z-41  bob"), "{text}");
}

#[test]
fn task_commands_print_the_registry_identifier_once() {
    let dir = project();
    let added = ok(dir.path(), "lead", &["task", "add", "ship"]);
    assert!(added.starts_with("D-1  "), "{added}");
    assert!(!added.starts_with("T-D-1"));
}

#[test]
fn task_cancel_help_matches_author_permissions() {
    let dir = project();
    let help = ok(dir.path(), "lead", &["task", "cancel", "--help"]);
    assert!(help.contains("Cancel a task you wrote"), "{help}");
}

#[test]
fn task_lookup_errors_include_the_requested_identifier() {
    let dir = project();
    let output = lockyard(dir.path(), "lead", &["task", "show", "ZZ-9999"]);
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("ZZ-9999"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn a_closed_status_pipe_exits_quietly() {
    let dir = project();
    for index in 0..80 {
        let path = format!("src/long-path-{index:03}-with-some-extra-content.rs");
        ok(dir.path(), "alice", &["zone", "claim", &path]);
    }
    let mut child = Command::new(env!("CARGO_BIN_EXE_lockyard"))
        .args(["status"])
        .current_dir(dir.path())
        .env("LOCKYARD_AGENT", "alice")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "{:?}", output.status);
    assert!(
        output.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn repeated_case_insensitive_claims_reuse_one_claim() {
    let dir = project();
    let first: Value = serde_json::from_str(&ok(
        dir.path(),
        "alice",
        &["--json", "zone", "claim", "Auth/a.cs"],
    ))
    .unwrap();
    let second: Value = serde_json::from_str(&ok(
        dir.path(),
        "alice",
        &["--json", "zone", "claim", "auth/a.cs"],
    ))
    .unwrap();
    assert_eq!(first["id"], second["id"]);
    let claims: Value =
        serde_json::from_str(&ok(dir.path(), "alice", &["--json", "zone", "list"])).unwrap();
    assert_eq!(claims.as_array().unwrap().len(), 1);
}

#[test]
fn mail_needs_a_known_addressee_and_reads_once() {
    let dir = project();
    let root = dir.path();
    let unknown = lockyard(root, "a", &["msg", "send", "ghost", "hi"]);
    assert_eq!(unknown.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&unknown.stderr).contains("ghost"));
    ok(root, "b", &["msg", "inbox", "--mark-read"]);
    ok(root, "a", &["msg", "send", "b", "hi there"]);
    assert!(ok(root, "b", &["msg", "inbox", "--peek"]).contains("hi there"));
    assert!(ok(root, "b", &["status"]).contains("unread mail: 1"));
    assert!(ok(root, "b", &["msg", "inbox", "--mark-read"]).contains("hi there"));
    assert!(ok(root, "b", &["msg", "inbox"]).contains("no new mail"));
}

#[test]
fn zone_release_errors_name_the_missing_claim_and_keep_live_claims() {
    let dir = project();
    let root = dir.path();
    let claim: Value =
        serde_json::from_str(&ok(root, "alice", &["--json", "zone", "claim", "src"])).unwrap();
    let actual_id = claim["id"].as_i64().unwrap();

    let missing = lockyard(root, "alice", &["zone", "release", "999999"]);

    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("Z-999999"));
    let claims: Value =
        serde_json::from_str(&ok(root, "alice", &["--json", "zone", "list"])).unwrap();
    assert!(
        claims
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["id"] == actual_id)
    );
}

#[test]
fn the_board_and_presence_work_in_local_mode() {
    let dir = project();
    let root = dir.path();
    ok(root, "a", &["board", "set", "deploy", "ready"]);
    assert_eq!(
        ok(root, "a", &["board", "get", "deploy"]).trim(),
        "deploy = ready"
    );
    let listed: Value = serde_json::from_str(&ok(root, "a", &["--json", "board", "list"])).unwrap();
    assert_eq!(listed[0]["value"], "ready");
    ok(root, "a", &["presence", "beat"]);
    assert!(ok(root, "a", &["presence", "list"]).contains("cli"));
    ok(root, "a", &["board", "rm", "deploy"]);
    assert_eq!(
        lockyard(root, "a", &["board", "get", "deploy"])
            .status
            .code(),
        Some(1)
    );
}

#[test]
fn cloud_only_commands_explain_themselves_in_local_mode() {
    let dir = project();
    let root = dir.path();
    for args in [
        &["zone", "wait", "src"][..],
        &["zone", "queue", "src"],
        &["zone", "queue"],
        &["zone", "unwait", "1"],
        &["zone", "request", "src", "--text", "please"],
        &["zone", "answer", "1"],
        &["zone", "handover", "1", "--to", "b"],
        &["zone", "accept", "1"],
        &["zone", "narrow", "1", "src"],
        &["zone", "add-path", "1", "src"],
        &["zone", "takeover", "1", "--reason", "gone"],
        &["zone", "dirty", "list"],
        &["zone", "claim", "src", "--shared"],
        &["msg", "ack", "1"],
        &["msg", "thread", "1"],
        &["events"],
        &["work", "list"],
        &["cloud", "export"],
        &["agent"],
    ] {
        let result = lockyard(root, "a", args);
        assert_eq!(result.status.code(), Some(1), "{args:?}");
        let message = String::from_utf8_lossy(&result.stderr);
        assert!(message.contains("needs cloud mode"), "{args:?}: {message}");
    }
}

#[test]
fn errors_are_json_under_the_json_flag() {
    let dir = project();
    let result = lockyard(dir.path(), "a", &["--json", "work", "list"]);
    let error: Value = serde_json::from_slice(&result.stderr).unwrap();
    assert_eq!(error["error"]["kind"], "needs_cloud");
}

/// Runs the binary with a home folder of its own and an empty search path, so detection answers
/// from the folders the test made and never from the machine running it.
fn lockyard_at_home(dir: &Path, home: &Path, agent: &str, args: &[&str]) -> Output {
    let empty = home.join("empty-bin");
    std::fs::create_dir_all(&empty).unwrap();
    Command::new(env!("CARGO_BIN_EXE_lockyard"))
        .args(args)
        .current_dir(dir)
        .env("LOCKYARD_AGENT", agent)
        .env("PATH", &empty)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("CODEX_HOME", home.join(".codex"))
        .env("COPILOT_HOME", home.join(".copilot"))
        .env_remove("CLAUDE_CODE_SESSION_ID")
        .output()
        .unwrap()
}

fn ok_at_home(dir: &Path, home: &Path, agent: &str, args: &[&str]) -> String {
    let result = lockyard_at_home(dir, home, agent, args);
    assert!(
        result.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    String::from_utf8(result.stdout).unwrap()
}

/// Gemini stands in for the clients here: its files sit in folders a sandbox will let a test
/// create, while `.claude/` and `.cursor/` are refused by some hosts.
#[test]
fn setup_writes_a_client_config_and_uninstall_takes_it_back() {
    let dir = project();
    let root = dir.path();
    let home = root.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let settings = root.join(".gemini/settings.json");
    let instructions = root.join("GEMINI.md");
    std::fs::write(&instructions, "# House rules\n").unwrap();

    let dry = ok_at_home(
        root,
        &home,
        "a",
        &["setup", "--client", "gemini", "--dry-run"],
    );
    assert!(dry.contains("would create"), "{dry}");
    assert!(!settings.exists(), "a dry run writes nothing");

    let done = ok_at_home(root, &home, "a", &["setup", "--client", "gemini"]);
    assert!(done.contains("create"), "{done}");
    let written = std::fs::read_to_string(&settings).unwrap();
    assert!(written.contains("\"lockyard\""));
    let block = std::fs::read_to_string(&instructions).unwrap();
    assert!(block.starts_with("# House rules\n"));
    assert!(block.contains("lockyard:start"));

    let again = ok_at_home(root, &home, "a", &["setup", "--client", "gemini"]);
    assert!(
        !again.contains("create") && !again.contains("update"),
        "a second run must change nothing: {again}"
    );

    let health: Value =
        serde_json::from_str(&ok_at_home(root, &home, "a", &["--json", "doctor"])).unwrap();
    assert_eq!(health["ok"], true, "{health}");

    ok_at_home(
        root,
        &home,
        "a",
        &["setup", "--client", "gemini", "--uninstall"],
    );
    assert!(
        !settings.exists(),
        "a file Lockyard created alone goes away"
    );
    assert_eq!(
        std::fs::read_to_string(&instructions).unwrap(),
        "# House rules\n"
    );
}

#[test]
fn doctor_fails_outside_a_project_and_names_the_fix() {
    let dir = tempfile::Builder::new()
        .prefix("lockyard-no-project-")
        .tempdir()
        .unwrap();
    if lockyard_core::paths::find_root(dir.path()).is_some() {
        return;
    }
    let result = lockyard_at_home(dir.path(), dir.path(), "a", &["doctor"]);
    assert_eq!(result.status.code(), Some(1));
    let text = String::from_utf8_lossy(&result.stdout);
    assert!(text.contains("lockyard init"), "{text}");
}

#[test]
fn every_new_command_accepts_the_json_flag() {
    let dir = project();
    let setup: Value = serde_json::from_str(&ok(
        dir.path(),
        "a",
        &["--json", "setup", "--print", "--client", "claude"],
    ))
    .unwrap();
    assert!(
        setup["setup"]
            .as_str()
            .unwrap()
            .contains("lockyard hook claude")
    );
    let board: Value =
        serde_json::from_str(&ok(dir.path(), "a", &["--json", "board", "list"])).unwrap();
    assert!(board.is_array());
}

#[test]
fn printed_mail_is_marked_after_the_output_and_peek_marks_nothing() {
    let dir = project();
    let root = dir.path();
    ok(root, "b", &["msg", "inbox", "--mark-read"]);
    ok(root, "a", &["msg", "send", "b", "hello"]);
    assert_eq!(ok(root, "b", &["msg", "unread"]).trim(), "unread mail: 1");
    ok(root, "b", &["msg", "inbox", "--peek"]);
    assert_eq!(ok(root, "b", &["msg", "unread"]).trim(), "unread mail: 1");
    ok(root, "b", &["msg", "inbox", "--mark-read"]);
    assert_eq!(ok(root, "b", &["msg", "unread"]).trim(), "unread mail: 0");
}

fn hook(dir: &Path, event: &Value) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_lockyard"))
        .args(["hook", "claude"])
        .current_dir(dir)
        .env_remove("LOCKYARD_AGENT")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(event.to_string().as_bytes()).unwrap();
    drop(stdin);
    child.wait_with_output().unwrap()
}

#[cfg(unix)]
#[test]
fn required_e2ee_cloud_hooks_never_contact_a_legacy_agent() {
    use std::io::Read;
    use std::os::unix::{fs::PermissionsExt, net::UnixListener};

    // On macOS a long TMPDIR can make the fixture socket exceed SUN_LEN.
    let dir = if cfg!(target_os = "macos") {
        tempfile::tempdir_in("/private/tmp")
    } else {
        tempfile::tempdir()
    }
    .unwrap();
    let state = dir.path().join(".lockyard");
    std::fs::create_dir(&state).unwrap();
    std::fs::write(
        state.join("config.toml"),
        "mode = 'cloud'\nurl = 'https://example.test'\nworkspace = 'team'\n",
    )
    .unwrap();
    let runtime = dir.path().join("runtime");
    let socket_dir = runtime.join("lockyard");
    std::fs::create_dir_all(&socket_dir).unwrap();
    std::fs::set_permissions(&socket_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let listener = UnixListener::bind(socket_dir.join("agent.sock")).unwrap();
    listener.set_nonblocking(true).unwrap();

    let run = |tool: &str, event: &Value, marker: Option<(&str, &str)>| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_lockyard"));
        command
            .args(["hook", tool])
            .current_dir(dir.path())
            .env("XDG_RUNTIME_DIR", &runtime)
            .env("XDG_CONFIG_HOME", dir.path().join("config"))
            .env("LOCKYARD_CREDENTIALS", dir.path().join("credentials"))
            .env("HOME", dir.path())
            .env_remove("LOCKYARD_TOKEN")
            .env_remove("LOCKYARD_TOKEN_FILE")
            .env_remove("LOCKYARD_CLAUDE_TOKEN_FILE")
            .env_remove("LOCKYARD_PARENT_CLAIM")
            .env_remove("CLAUDE_CODE_SESSION_ID")
            .env_remove("LOCKYARD_AGENT")
            .env_remove("LOCKYARD_REQUIRE_E2EE")
            .env_remove("LOCKYARD_E2EE_WORKSPACE_ID")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some((name, value)) = marker {
            command.env(name, value);
        }
        let mut child = command.spawn().unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(event.to_string().as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };
    for tool in ["claude", "codex", "cursor"] {
        for marker in [
            ("LOCKYARD_REQUIRE_E2EE", ""),
            ("LOCKYARD_REQUIRE_E2EE", "0"),
            ("LOCKYARD_E2EE_WORKSPACE_ID", ""),
            ("LOCKYARD_E2EE_WORKSPACE_ID", "invalid workspace"),
        ] {
            for event_name in ["PreToolUse", "UserPromptSubmit"] {
                let event = json!({"hook_event_name":event_name,"session_id":"worker",
                    "cwd":dir.path(),"tool_name":"Write",
                    "tool_input":{"file_path":dir.path().join("src/file.rs")}});
                let result = run(tool, &event, Some(marker));
                assert!(result.status.success(), "{tool} {marker:?}");
                if event_name == "PreToolUse" {
                    let answer: Value = serde_json::from_slice(&result.stdout).unwrap();
                    let decision = if tool == "cursor" {
                        &answer["permission"]
                    } else {
                        &answer["hookSpecificOutput"]["permissionDecision"]
                    };
                    assert_eq!(decision, "deny", "{tool} {marker:?}");
                    let reason = if tool == "cursor" {
                        &answer["agent_message"]
                    } else {
                        &answer["hookSpecificOutput"]["permissionDecisionReason"]
                    };
                    assert!(
                        reason.as_str().unwrap().contains("required E2EE"),
                        "{tool} {marker:?}: {reason}"
                    );
                } else {
                    assert!(result.stdout.is_empty(), "{tool} {marker:?}");
                }
                assert!(
                    String::from_utf8_lossy(&result.stderr)
                        .contains("cloud coordination unavailable in required E2EE mode")
                );
                assert_eq!(
                    listener.accept().unwrap_err().kind(),
                    std::io::ErrorKind::WouldBlock,
                    "unexpected socket contact for {tool} {marker:?} {event_name}"
                );
            }
        }
    }

    // Positive control: the same socket is reachable without the required markers.
    let peer = std::thread::spawn(move || {
        let accept = || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            loop {
                match listener.accept() {
                    Ok((stream, _)) => return stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(
                            std::time::Instant::now() < deadline,
                            "socket was not contacted"
                        );
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(error) => panic!("socket accept failed: {error}"),
                }
            }
        };
        let read_request = |stream: &mut std::os::unix::net::UnixStream| {
            // A tell closes immediately. Darwin can reject SO_RCVTIMEO after that close,
            // so bound reads with nonblocking I/O rather than configuring a closed peer.
            stream.set_nonblocking(true).unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            let mut bytes = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                match stream.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(count) => {
                        bytes.extend_from_slice(&chunk[..count]);
                        if bytes.contains(&b'\n') {
                            break;
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(
                            std::time::Instant::now() < deadline,
                            "socket request did not arrive"
                        );
                        std::thread::sleep(std::time::Duration::from_millis(2));
                    }
                    Err(error) => panic!("socket read failed: {error}"),
                }
            }
            serde_json::from_slice::<Value>(&bytes).unwrap()
        };
        let mut stream = accept();
        assert_eq!(read_request(&mut stream)["op"], "ping");
        writeln!(stream, "{}", json!({"status": {"url":"https://example.test", "workspace":"team", "pid":1, "project_key_binding_v1":true, "requires_matching_token":false, "view_fresh":true, "view_age_ms":0, "claims":0, "board":0, "sessions":0, "outbox":0, "coordination_seq":0, "registry_seq":0}})).unwrap();
        let mut stream = accept();
        assert_eq!(read_request(&mut stream)["op"], "touch");
    });
    let result = run(
        "claude",
        &json!({"hook_event_name":"SessionEnd", "session_id":"worker", "cwd":dir.path()}),
        None,
    );
    assert!(result.status.success());
    peer.join().unwrap();
}

#[test]
fn required_e2ee_marker_preserves_local_hook_coordination() {
    let dir = project();
    ok(dir.path(), "other", &["zone", "claim", "src"]);
    for marker in ["LOCKYARD_REQUIRE_E2EE", "LOCKYARD_E2EE_WORKSPACE_ID"] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_lockyard"))
            .args(["hook", "claude"])
            .current_dir(dir.path())
            .env_remove("LOCKYARD_AGENT")
            .env_remove("LOCKYARD_REQUIRE_E2EE")
            .env_remove("LOCKYARD_E2EE_WORKSPACE_ID")
            .env(marker, "")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let event = json!({"hook_event_name":"PreToolUse", "session_id":"worker", "cwd":dir.path(), "tool_name":"Write", "tool_input":{"file_path":dir.path().join("src/file.rs")}});
        child
            .stdin
            .take()
            .unwrap()
            .write_all(event.to_string().as_bytes())
            .unwrap();
        let result = child.wait_with_output().unwrap();
        assert!(result.status.success());
        let answer: Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(answer["hookSpecificOutput"]["permissionDecision"], "deny");
    }
}

#[test]
fn the_hook_process_denies_a_held_path_in_the_shape_claude_code_reads() {
    let dir = project();
    ok(dir.path(), "other", &["zone", "claim", "src"]);
    let result = hook(
        dir.path(),
        &json!({
            "hook_event_name": "PreToolUse",
            "session_id": "me",
            "cwd": dir.path(),
            "tool_name": "Write",
            "tool_input": { "file_path": dir.path().join("src/new.rs") },
        }),
    );
    assert!(result.status.success());
    let answer: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(answer["hookSpecificOutput"]["permissionDecision"], "deny");
}

#[test]
fn a_broken_project_never_blocks_the_agent() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join(".lockyard");
    std::fs::create_dir(&state).unwrap();
    std::fs::write(state.join("lockyard.db"), "not a database, not at all").unwrap();
    let result = hook(
        dir.path(),
        &json!({ "hook_event_name": "PostToolUse", "session_id": "me", "cwd": dir.path() }),
    );
    assert!(result.status.success());
    assert!(result.stdout.is_empty());
    assert!(String::from_utf8_lossy(&result.stderr).contains("lockyard hook"));
}

#[test]
fn failed_hook_checks_deny_edits_for_every_client() {
    for failure in ["database", "path"] {
        let dir = project();
        if failure == "database" {
            // A retained WAL is part of the database and can recover its main file. Break the
            // entire fixture so the hook still exercises a genuinely unreadable database.
            for sidecar in ["lockyard.db-wal", "lockyard.db-shm"] {
                match std::fs::remove_file(dir.path().join(".lockyard").join(sidecar)) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => panic!("failed to remove corruption-fixture sidecar: {error}"),
                }
            }
            std::fs::write(
                dir.path().join(".lockyard/lockyard.db"),
                "not a database, not at all",
            )
            .unwrap();
        }
        for tool in ["claude", "codex", "cursor"] {
            let event = json!({
                "hook_event_name": "PreToolUse",
                "session_id": "worker",
                "cwd": dir.path(),
                "tool_name": "Write",
                "tool_input": {"file_path": if failure == "path" {
                    String::new()
                } else {
                    dir.path().join("src/new.rs").to_str().unwrap().to_string()
                }},
            });
            let mut child = Command::new(env!("CARGO_BIN_EXE_lockyard"))
                .args(["hook", tool])
                .current_dir(dir.path())
                .env_remove("LOCKYARD_AGENT")
                .env_remove("CLAUDE_CODE_SESSION_ID")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            child
                .stdin
                .take()
                .unwrap()
                .write_all(event.to_string().as_bytes())
                .unwrap();
            let result = child.wait_with_output().unwrap();
            assert!(result.status.success(), "{tool} {failure}: {result:?}");
            let answer: Value = serde_json::from_slice(&result.stdout).unwrap_or_else(|error| {
                panic!("{tool} {failure}: edit received no denial: {error}; {result:?}")
            });
            let decision = if tool == "cursor" {
                &answer["permission"]
            } else {
                &answer["hookSpecificOutput"]["permissionDecision"]
            };
            assert_eq!(decision, "deny", "{tool} {failure}: {answer}");
        }
    }
}

fn mcp(dir: &Path, agent: &str, input: &str) -> Output {
    mcp_with(dir, agent, &[], &[], input)
}

/// The same server with extra flags or environment, for the two tool surfaces.
fn mcp_with(dir: &Path, agent: &str, extra: &[&str], env: &[(&str, &str)], input: &str) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_lockyard"));
    command.arg("mcp").args(extra);
    if let Some((_, token)) = env.iter().find(|(name, _)| *name == "LOCKYARD_TOKEN")
        && let Some((_, url)) = env.iter().find(|(name, _)| *name == "LOCKYARD_URL")
    {
        let bindings = dir.join("bindings.toml");
        lockyard_core::credentials::bind_in(&bindings, url, "team", token).unwrap();
        command.env("LOCKYARD_CREDENTIALS", bindings);
    }
    for (key, value) in env {
        command.env(key, value);
    }
    let mut child = command
        .current_dir(dir)
        .env("LOCKYARD_AGENT", agent)
        .env_remove("CLAUDE_CODE_SESSION_ID")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A refused invocation (an unknown --tools value) exits before reading its input; the
    // broken pipe is that exit racing this write, and the caller judges the output and status.
    if let Err(error) = child.stdin.take().unwrap().write_all(input.as_bytes()) {
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe, "{error}");
    }
    child.wait_with_output().unwrap()
}

#[test]
fn mcp_stdio_initializes_lists_claims_and_reports_conflicts_and_parse_errors() {
    let dir = project();
    let init = mcp(
        dir.path(),
        "first",
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}\n",
    );
    let init: Value = serde_json::from_slice(&init.stdout).unwrap();
    assert_eq!(init["result"]["protocolVersion"], "2025-06-18");

    let list = mcp(
        dir.path(),
        "first",
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n",
    );
    let list: Value = serde_json::from_slice(&list.stdout).unwrap();
    let compact = list["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = compact
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "revoke_access",
            "start_work",
            "check",
            "update",
            "handover",
            "finish_work",
            "status",
            "tasks",
            "task_bulk",
            "registry_import",
            "area_list",
            "area_create",
            "area_update",
            "cloud_protocol",
            "task_add",
            "zone_renew",
            "keepalive",
            "zone_wait_free"
        ],
        "the default surface is the short one"
    );

    let claim = mcp(
        dir.path(),
        "first",
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"zone_claim\",\"arguments\":{\"paths\":[\"src\"]}}}\n",
    );
    let claim: Value = serde_json::from_slice(&claim.stdout).unwrap();
    assert_eq!(claim["result"]["isError"], false);

    let conflict = mcp(
        dir.path(),
        "second",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"zone_claim\",\"arguments\":{\"paths\":[\"src/file.rs\"]}}}\n",
    );
    let conflict: Value = serde_json::from_slice(&conflict.stdout).unwrap();
    assert_eq!(conflict["result"]["isError"], true);
    assert!(
        conflict["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("first")
    );

    let bad = mcp(dir.path(), "first", "{bad json}\n");
    let bad: Value = serde_json::from_slice(&bad.stdout).unwrap();
    assert_eq!(bad["error"]["code"], -32700);
}

#[test]
fn the_full_tool_surface_is_a_flag_or_an_environment_variable_away() {
    let dir = project();
    let list = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n";
    let count = |out: Output| -> usize {
        let value: Value = serde_json::from_slice(&out.stdout).unwrap();
        value["result"]["tools"].as_array().unwrap().len()
    };
    let compact = count(mcp(dir.path(), "a", list));
    let by_flag = count(mcp_with(dir.path(), "a", &["--tools", "full"], &[], list));
    let by_env = count(mcp_with(
        dir.path(),
        "a",
        &[],
        &[("LOCKYARD_MCP_TOOLS", "full")],
        list,
    ));
    assert_eq!(
        compact, 18,
        "the compact surface includes task creation, claim renewal, and keepalive"
    );
    assert!(by_flag > 50, "the full surface keeps every tool: {by_flag}");
    assert_eq!(by_flag, by_env, "the flag and the variable agree");
    // The flag wins, so a client can ask for the short surface on a machine set to full.
    assert_eq!(
        count(mcp_with(
            dir.path(),
            "a",
            &["--tools", "compact"],
            &[("LOCKYARD_MCP_TOOLS", "full")],
            list,
        )),
        compact
    );
    let bad = mcp_with(dir.path(), "a", &["--tools", "nope"], &[], list);
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("compact"));
}

#[test]
fn a_composite_tool_claims_and_finishes_a_whole_piece_of_work() {
    let dir = project();
    let start = mcp(
        dir.path(),
        "first",
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"start_work\",\"arguments\":{\"paths\":[\"src/api\"],\"note\":\"rewrite\"}}}\n",
    );
    let start: Value = serde_json::from_slice(&start.stdout).unwrap();
    assert_eq!(start["result"]["isError"], false, "{start}");

    let refused = mcp(
        dir.path(),
        "second",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"start_work\",\"arguments\":{\"paths\":[\"src/api/routes.rs\"]}}}\n",
    );
    let refused: Value = serde_json::from_slice(&refused.stdout).unwrap();
    assert_eq!(
        refused["result"]["isError"], true,
        "a composite refuses a held path exactly as the plain claim does"
    );

    let finish = mcp(
        dir.path(),
        "first",
        "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"finish_work\",\"arguments\":{\"paths\":[\"src/api\"]}}}\n",
    );
    let finish: Value = serde_json::from_slice(&finish.stdout).unwrap();
    assert_eq!(finish["result"]["isError"], false, "{finish}");

    let after = mcp(
        dir.path(),
        "second",
        "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"start_work\",\"arguments\":{\"paths\":[\"src/api/routes.rs\"]}}}\n",
    );
    let after: Value = serde_json::from_slice(&after.stdout).unwrap();
    assert_eq!(after["result"]["isError"], false, "the release frees it");
}

#[test]
fn logout_forgets_one_server_and_login_refuses_a_plain_http_one() {
    let dir = project();
    let credentials = dir.path().join("credentials.toml");
    let run = |args: &[&str]| -> Output {
        Command::new(env!("CARGO_BIN_EXE_lockyard"))
            .args(args)
            .current_dir(dir.path())
            .env("LOCKYARD_AGENT", "a")
            .env("LOCKYARD_CREDENTIALS", &credentials)
            .env_remove("CLAUDE_CODE_SESSION_ID")
            .output()
            .unwrap()
    };

    let empty = run(&["--json", "cloud", "logout", "--url", "https://cloud.test"]);
    assert!(empty.status.success());
    let empty: Value = serde_json::from_slice(&empty.stdout).unwrap();
    assert_eq!(empty["removed"], false);

    lockyard_core::fsio::replace(
        &credentials,
        b"[servers.\"https://cloud.test\"]\ntoken = \"lk_1\"\nworkspace_name = \"Team\"\n",
        0o600,
    )
    .unwrap();
    let gone = run(&["--json", "cloud", "logout", "--url", "https://cloud.test/"]);
    let gone: Value = serde_json::from_slice(&gone.stdout).unwrap();
    assert_eq!(gone["removed"], true);
    assert!(
        !credentials.exists(),
        "the last login takes the file with it"
    );

    // A token must never travel over plain HTTP, and that is decided before anything is sent.
    let insecure = run(&["cloud", "login", "--url", "http://cloud.test"]);
    assert!(!insecure.status.success());
    assert!(String::from_utf8_lossy(&insecure.stderr).contains("HTTPS"));

    // Without a URL and outside cloud mode there is nothing to log in to, and saying so beats
    // guessing a server.
    let guessing = run(&["cloud", "login"]);
    assert!(!guessing.status.success());
}

#[test]
fn corrupt_credentials_are_redacted_on_stderr_and_logout_moves_them_aside() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // Recovery requires a private parent for the create-only backup on Windows.
    #[cfg(windows)]
    lockyard_core::windows::private_dir(root).unwrap();
    let credentials = root.join("credentials.toml");
    let url = "https://cloud.test";
    let token = "lk_fake_cli_parse_error_token";
    let broken = format!("[servers.'{url}']\ntoken = [{token}]\n");
    lockyard_core::fsio::replace(&credentials, broken.as_bytes(), 0o600).unwrap();
    let project = root.join(".lockyard");
    std::fs::create_dir(&project).unwrap();
    std::fs::write(
        project.join("config.toml"),
        format!("mode = 'cloud'\nurl = '{url}'\nworkspace = 'team'\n"),
    )
    .unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_lockyard"))
            .args(args)
            .current_dir(root)
            .env_clear()
            .env("HOME", root)
            .env("USERPROFILE", root)
            .env("XDG_CONFIG_HOME", root.join("config"))
            .env("XDG_STATE_HOME", root.join("state"))
            .env("XDG_RUNTIME_DIR", root)
            .env("LOCKYARD_CREDENTIALS", &credentials)
            .env("LOCKYARD_URL", url)
            .env("LOCKYARD_AGENT", "credential-test")
            .output()
            .unwrap()
    };

    let plain = run(&["cloud", "protocol"]);
    let json = run(&["--json", "cloud", "protocol"]);
    for output in [&plain, &json] {
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stderr.contains(token));
        assert!(stderr.contains("(line 2, column 10)"), "{stderr}");
        assert!(stderr.contains("lockyard cloud logout --url"), "{stderr}");
    }
    let error: Value = serde_json::from_slice(&json.stderr).unwrap();
    assert_eq!(error["error"]["code"], "invalid");

    let logout = run(&["cloud", "logout", "--url", url]);
    assert!(logout.status.success(), "{:?}", logout.stderr);
    assert!(logout.stderr.is_empty());
    let notice = String::from_utf8_lossy(&logout.stdout);
    assert!(!notice.contains(token));
    assert!(notice.contains("credentials.toml.corrupt"), "{notice}");
    assert!(notice.contains("log in again to each server"), "{notice}");
    assert!(!credentials.exists());
    let backup = root.join("credentials.toml.corrupt");
    assert_eq!(std::fs::read_to_string(&backup).unwrap(), broken);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            backup.metadata().unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    // A second recovery also handles invalid UTF-8 and preserves the first backup.
    let second_broken = b"token = 'fake_second_parse_error_token\xff'\n";
    lockyard_core::fsio::replace(&credentials, second_broken, 0o600).unwrap();
    let logout = run(&["--json", "cloud", "logout", "--url", url]);
    assert!(logout.status.success(), "{:?}", logout.stderr);
    assert!(logout.stderr.is_empty());
    let result: Value = serde_json::from_slice(&logout.stdout).unwrap();
    let second_backup = root.join("credentials.toml.corrupt.1");
    assert_eq!(
        result["credentials_backup"],
        json!(second_backup.to_string_lossy())
    );
    assert!(result["removed"].is_null());
    assert!(!credentials.exists());
    assert_eq!(std::fs::read_to_string(backup).unwrap(), broken);
    assert_eq!(std::fs::read(second_backup).unwrap(), second_broken);
}

#[test]
fn a_sender_can_see_whether_mail_was_delivered_read_or_answered() {
    let dir = project();
    let root = dir.path();
    ok(root, "b", &["msg", "inbox", "--mark-read"]);
    let sent_output = ok(
        root,
        "a",
        &["--json", "msg", "send", "b", "take src/api\u{202e}spoof"],
    );
    assert!(!sent_output.contains('\u{202e}'), "{sent_output}");
    let sent: Value = serde_json::from_str(&sent_output).unwrap();
    assert_eq!(sent["body"], "take src/api\\u{202e}spoof");
    let id = sent["id"].as_i64().unwrap();

    let status = |expected: &str| {
        let stdout = ok(root, "a", &["--json", "msg", "sent"]);
        assert!(!stdout.contains('\u{202e}'), "{stdout}");
        let list: Value = serde_json::from_str(&stdout).unwrap();
        let line = list
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["id"] == id)
            .unwrap_or_else(|| panic!("M-{id} is missing from msg sent"))
            .clone();
        assert_eq!(line["status"], expected, "{line}");
        assert_eq!(line["body"], "take src/api\\u{202e}spoof");
    };
    status("sent");
    ok(root, "b", &["msg", "inbox", "--peek"]);
    status("delivered");
    ok(root, "b", &["msg", "inbox", "--mark-read"]);
    status("read");
    ok(root, "b", &["msg", "reply", &format!("M-{id}"), "on it"]);
    status("replied");

    let text = ok(root, "a", &["msg", "sent"]);
    assert!(text.contains("replied"), "{text}");
    assert!(text.contains("\\u{202e}"), "{text}");
    assert!(!text.contains('\u{202e}'), "{text}");
}

#[test]
fn json_mailbox_outputs_escape_bidi_controls_and_remain_valid_json() {
    let dir = project();
    let root = dir.path();
    ok(root, "b", &["msg", "inbox", "--peek"]);
    let sent: Value = serde_json::from_str(&ok(
        root,
        "a",
        &["--json", "msg", "send", "b", "safe\u{202e}hidden"],
    ))
    .unwrap();
    assert_eq!(sent["body"], "safe\\u{202e}hidden");

    let inbox = ok(root, "b", &["--json", "msg", "inbox", "--peek"]);
    assert!(!inbox.contains('\u{202e}'), "{inbox}");
    let messages: Value = serde_json::from_str(&inbox).unwrap();
    assert_eq!(messages[0]["body"], "safe\\u{202e}hidden");

    let receipts = ok(root, "a", &["--json", "msg", "sent"]);
    assert!(!receipts.contains('\u{202e}'), "{receipts}");
    let receipts: Value = serde_json::from_str(&receipts).unwrap();
    assert_eq!(receipts[0]["body"], "safe\\u{202e}hidden");
}

#[test]
fn survey_0013_task_json_round_trips_control_characters_and_title_search() {
    let dir = project();
    let title = "look here\nline\r\ttab\u{001b}\u{0001}\u{202e}";
    ok(
        dir.path(),
        "a",
        &["task", "add", title, "--body", "body\nwith\tcontrols"],
    );
    let raw = ok(dir.path(), "a", &["task", "list", "--json"]);
    let tasks: Value = serde_json::from_str(&raw).unwrap();
    assert!(
        tasks
            .as_array()
            .unwrap()
            .iter()
            .any(|task| task["title"] == title)
    );
    assert_eq!(tasks[0]["body"], "body\nwith\tcontrols");
    let text = ok(dir.path(), "a", &["task", "list"]);
    assert!(
        !text.contains('\u{001b}') && !text.contains('\u{202e}'),
        "{text:?}"
    );
}

#[test]
fn task_text_search_cli_preserves_unicode_in_the_snippet_and_resumes() {
    let dir = project();
    let body = format!("{} ЗЕЛЁНЫЙ ЁЖ {}", "ф".repeat(150), "ж".repeat(150));
    ok(dir.path(), "a", &["task", "add", "First", "--body", &body]);
    ok(dir.path(), "a", &["task", "add", "Зелёный ёж"]);
    let mut params = vec![
        "task",
        "search",
        "зеленый еж",
        "--status",
        "open",
        "--prefix",
        "d-",
        "--limit",
        "1",
        "--json",
    ];
    let first: Value = serde_json::from_str(&ok(dir.path(), "a", &params)).unwrap();
    assert_eq!(first["tasks"][0]["title"], "Зелёный ёж");
    params.extend(["--cursor", first["cursor"].as_str().unwrap()]);
    let next: Value = serde_json::from_str(&ok(dir.path(), "a", &params)).unwrap();
    assert_eq!(next["tasks"][0]["id"], "D-1");
    let snippet = next["tasks"][0]["snippet"].as_str().unwrap();
    assert_eq!(snippet.chars().count(), 200);
    assert!(snippet.contains("ЗЕЛЁНЫЙ ЁЖ"), "{snippet}");
    assert!(next["cursor"].is_null());
    let literal = ok(
        dir.path(),
        "a",
        &["task", "search", "еж\" OR \"first", "--json"],
    );
    assert_eq!(
        serde_json::from_str::<Value>(&literal).unwrap()["tasks"],
        json!([])
    );
}

#[test]
fn task_text_search_cli_keeps_accents_significant() {
    let dir = project();
    ok(dir.path(), "a", &["task", "add", "Un café noir"]);
    for (query, expected) in [("bistro cafe", 0), ("cafe noir", 0), ("CAFÉ NOIR", 1)] {
        let output = ok(dir.path(), "a", &["task", "search", query, "--json"]);
        let page: Value = serde_json::from_str(&output).unwrap();
        assert_eq!(page["tasks"].as_array().unwrap().len(), expected, "{query}");
    }
}

#[test]
fn task_text_search_mcp_cloud_list_labels_possible_continuation() {
    use lockyard_cloud_client::fake::{FakeServer, Reply};
    let server = FakeServer::start_routed_with_capabilities(&[]);
    let url = server.url();
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join(".lockyard")).unwrap();
    std::fs::write(
        dir.path().join(".lockyard/config.toml"),
        format!("mode = 'cloud'\nurl = '{url}'\nworkspace = 'team'\n"),
    )
    .unwrap();
    for _ in 0..2 {
        server.enqueue(
            "/api/v1/workspace/encryption",
            Reply::json(
                200,
                json!({
                    "encryption":"off", "workspace_id":"00000000-0000-0000-0000-000000000001"
                }),
            ),
        );
    }
    server.enqueue(
        "/api/v1/presence",
        Reply::json(200, json!({"sessions":[{"session":"alice"}]})),
    );
    server.enqueue(
        "/api/v1/registry/ready?limit=1",
        Reply::json(
            200,
            json!([
                {"id":"FE-1", "status":"ready", "title":"Only ready task"}
            ]),
        ),
    );
    let input = json!({"jsonrpc":"2.0", "id":1, "method":"tools/call", "params":{
        "name":"tasks", "arguments":{"action":"list", "limit":1}
    }});
    let result = mcp_with(
        dir.path(),
        "alice",
        &["--tools", "compact"],
        &[
            ("LOCKYARD_TOKEN", "test-token"),
            ("LOCKYARD_URL", &url),
            ("XDG_RUNTIME_DIR", dir.path().to_str().unwrap()),
        ],
        &format!("{input}\n"),
    );
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let response: Value = serde_json::from_slice(&result.stdout).unwrap();
    let result = &response["result"];
    assert_eq!(result["isError"], false, "{response}");
    assert_eq!(result["structuredContent"]["has_more"], true);
    assert_eq!(result["structuredContent"]["has_more_is_estimate"], true);
    let continuation: Value =
        serde_json::from_str(result["content"][1]["text"].as_str().unwrap()).unwrap();
    assert_eq!(
        continuation,
        json!({"has_more":true,"has_more_is_estimate":true})
    );
}

#[test]
fn task_text_search_cli_can_still_search_raw_registry_metadata() {
    use lockyard_cloud_client::fake::{FakeServer, Reply};
    let server = FakeServer::start_routed_with_capabilities(&["registry_task_search_v1"]);
    let url = server.url();
    for _ in 0..2 {
        server.enqueue("/api/v1/workspace/encryption", Reply::json(200, json!({
            "encryption":"off", "key_id":null, "workspace_id":"00000000-0000-0000-0000-000000000001"
        })));
    }
    let item = json!({"id":"FE-1", "status":"blocked", "title":"Title",
        "links":[{"kind":"blocks","to_item_id":"FE-9"}]});
    server.enqueue(
        "/api/v1/registry/items",
        Reply::json(200, json!({"items":[item],"cursor":"raw/next"})),
    );
    server.enqueue(
        "/api/v1/registry/items",
        Reply::json(200, json!({"items":[item],"cursor":null})),
    );
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join(".lockyard")).unwrap();
    std::fs::write(
        dir.path().join(".lockyard/config.toml"),
        format!("mode = 'cloud'\nurl = '{url}'\nworkspace = 'team'\n"),
    )
    .unwrap();
    let bindings = dir.path().join("bindings.toml");
    lockyard_core::credentials::bind_in(&bindings, &url, "team", "test-token").unwrap();
    for (id, cursor) in [("FE-1", None), ("FE-9", Some("raw/next"))] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_lockyard"));
        command
            .args(["task", "search", id, "--metadata", "--json"])
            .current_dir(dir.path())
            .env("LOCKYARD_TOKEN", "test-token")
            .env("LOCKYARD_CREDENTIALS", &bindings)
            .env("LOCKYARD_URL", &url)
            .env("LOCKYARD_AGENT", "alice")
            .env("XDG_RUNTIME_DIR", dir.path())
            .env("XDG_STATE_HOME", dir.path().join("state"))
            .env("XDG_CONFIG_HOME", dir.path().join("config"));
        if let Some(cursor) = cursor {
            command.args(["--cursor", cursor]);
        }
        let result = command.output().unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let result: Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(result["items"][0], item);
        assert_eq!(
            result["cursor"].as_str(),
            cursor.is_none().then_some("raw/next")
        );
    }
    let calls: Vec<_> = server
        .requests()
        .into_iter()
        .map(|call| call.path)
        .filter(|path| path.starts_with("/api/v1/registry/items"))
        .collect();
    assert_eq!(
        calls,
        [
            "/api/v1/registry/items?limit=50&q=FE-1",
            "/api/v1/registry/items?cursor=raw%2Fnext&limit=50&q=FE-9"
        ]
    );
}

#[test]
fn survey_0015_claims_are_workspace_relative_and_ttl_uses_minutes() {
    let dir = project();
    let nested = dir.path().join("meta");
    std::fs::create_dir(&nested).unwrap();
    let claim: Value = serde_json::from_str(&ok(
        &nested,
        "a",
        &["zone", "claim", "src", "--ttl", "10", "--json"],
    ))
    .unwrap();
    assert_eq!(claim["paths"], json!(["src"]));
    let id = claim["id"].as_i64().unwrap().to_string();
    let refused = lockyard(&nested, "a", &["zone", "renew", &id, "--ttl", "1800"]);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("minutes"));
}

#[test]
fn zone_wait_free_returns_zero_for_free_and_one_for_timeout_without_claiming() {
    let dir = project();
    let free = lockyard(
        dir.path(),
        "alice",
        &["--json", "zone", "wait-free", "src", "--timeout", "0"],
    );
    assert!(
        free.status.success(),
        "{}",
        String::from_utf8_lossy(&free.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&free.stdout).unwrap()["free"],
        true
    );
    ok(dir.path(), "bob", &["zone", "claim", "src"]);
    let held = lockyard(
        dir.path(),
        "alice",
        &["--json", "zone", "wait-free", "src", "--timeout", "0"],
    );
    assert_eq!(held.status.code(), Some(1));
    assert_eq!(
        serde_json::from_slice::<Value>(&held.stdout).unwrap()["timed_out"],
        true
    );
    let claims = lockyard(dir.path(), "alice", &["--json", "zone", "list"]);
    assert_eq!(
        serde_json::from_slice::<Value>(&claims.stdout)
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn zone_wait_free_errors_exit_two_before_and_after_open() {
    let empty = tempfile::tempdir().unwrap();
    let no_project = Command::new(env!("CARGO_BIN_EXE_lockyard"))
        .current_dir(empty.path().ancestors().last().unwrap())
        .env("HOME", empty.path())
        .env("LOCKYARD_AGENT", "alice")
        .args(["zone", "wait-free", "src", "--timeout", "0"])
        .output()
        .unwrap();
    assert_eq!(no_project.status.code(), Some(2));
    let dir = project();
    let outside = lockyard(
        dir.path(),
        "alice",
        &[
            "zone",
            "wait-free",
            empty.path().to_str().unwrap(),
            "--timeout",
            "0",
        ],
    );
    assert_eq!(outside.status.code(), Some(2));
}

#[test]
fn zone_takeover_force_is_sent_only_when_set_for_cli_and_mcp() {
    use lockyard_cloud_client::fake::{FakeServer, Reply};
    let server = FakeServer::start_routed_with_capabilities(&[]);
    let url = server.url();
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join(".lockyard")).unwrap();
    std::fs::write(
        dir.path().join(".lockyard/config.toml"),
        format!("mode = 'cloud'\nurl = '{url}'\nworkspace = 'team'\n"),
    )
    .unwrap();
    let claim = json!({"id": 5, "session": "alice", "paths": ["src"], "fence": 2});
    for _ in 0..8 {
        server.enqueue(
            "/api/v1/workspace/encryption",
            Reply::json(
                200,
                json!({
                    "encryption": "off",
                    "key_id": null,
                    "workspace_id": "00000000-0000-0000-0000-000000000001"
                }),
            ),
        );
        server.enqueue(
            "/api/v1/zones/claims/5/takeover",
            Reply::json(200, claim.clone()),
        );
    }
    let bindings = dir.path().join("bindings.toml");
    lockyard_core::credentials::bind_in(&bindings, &url, "team", "test-token").unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_lockyard"))
            .args(args)
            .current_dir(dir.path())
            .env("LOCKYARD_TOKEN", "test-token")
            .env("LOCKYARD_CREDENTIALS", &bindings)
            .env("LOCKYARD_URL", &url)
            .env("LOCKYARD_AGENT", "alice")
            .env("XDG_RUNTIME_DIR", dir.path())
            .env("XDG_STATE_HOME", dir.path().join("state"))
            .env("XDG_CONFIG_HOME", dir.path().join("config"))
            .env_remove("LOCKYARD_TOKEN_FILE")
            .env_remove("CLAUDE_CODE_SESSION_ID")
            .output()
            .unwrap()
    };
    let plain = run(&["zone", "takeover", "5", "--reason", "holder is gone"]);
    assert!(
        plain.status.success(),
        "{}",
        String::from_utf8_lossy(&plain.stderr)
    );
    let forced = run(&[
        "zone",
        "takeover",
        "5",
        "--reason",
        "holder is gone",
        "--force",
    ]);
    assert!(
        forced.status.success(),
        "{}",
        String::from_utf8_lossy(&forced.stderr)
    );
    let blank = run(&["zone", "takeover", "5", "--reason", "  ", "--force"]);
    assert!(!blank.status.success());
    let blank_error = String::from_utf8_lossy(&blank.stderr);
    assert!(
        blank_error.contains("a takeover needs a reason"),
        "{blank_error}"
    );
    let takeovers: Vec<_> = server
        .requests()
        .into_iter()
        .filter(|seen| seen.path == "/api/v1/zones/claims/5/takeover")
        .collect();
    assert_eq!(takeovers.len(), 2, "{:?}", server.requests());
    assert_eq!(takeovers[0].body, json!({"reason": "holder is gone"}));
    assert!(takeovers[0].body.get("force").is_none());
    assert_eq!(
        takeovers[1].body,
        json!({"reason": "holder is gone", "force": true})
    );
    let state = dir.path().join("state");
    let config = dir.path().join("config");
    server.enqueue(
        "/api/v1/presence",
        Reply::json(200, json!({"sessions":[{"session":"alice"}]})),
    );
    let input = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{
        "name":"zone_takeover",
        "arguments":{"id":5,"reason":"holder is gone","paths":["src"],"force":true}
    }});
    let mcp = mcp_with(
        dir.path(),
        "alice",
        &["--tools", "full"],
        &[
            ("LOCKYARD_TOKEN", "test-token"),
            ("LOCKYARD_URL", &url),
            ("XDG_RUNTIME_DIR", dir.path().to_str().unwrap()),
            ("XDG_STATE_HOME", state.to_str().unwrap()),
            ("XDG_CONFIG_HOME", config.to_str().unwrap()),
        ],
        &format!("{input}\n"),
    );
    assert!(
        mcp.status.success(),
        "{}",
        String::from_utf8_lossy(&mcp.stderr)
    );
    let response: Value = serde_json::from_slice(&mcp.stdout).unwrap();
    assert_eq!(response["result"]["isError"], false, "{response}");
    let takeovers: Vec<_> = server
        .requests()
        .into_iter()
        .filter(|seen| seen.path == "/api/v1/zones/claims/5/takeover")
        .collect();
    assert_eq!(takeovers.len(), 3, "{:?}", server.requests());
    assert_eq!(
        takeovers[2].body,
        json!({"paths": ["src"], "reason": "holder is gone", "force": true})
    );
}
