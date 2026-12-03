// Copyright 2026 The Lockyard Authors. Licensed under the Apache License, Version 2.0.

use super::*;
use crate::{Cli, mcp::Surface};
use clap::Parser;
use std::{
    cell::RefCell,
    os::unix::fs::PermissionsExt,
    process::Command,
    sync::{Arc, Mutex},
};

const URL: &str = "https://example.test";
const OTHER: &str = "https://other.test";
const WORKSPACE_ID: &str = "11111111-1111-4111-8111-111111111111";
const TARGET: &str = "44444444-4444-4444-8444-444444444444";

thread_local! {
    static TRANSPORT: RefCell<Option<ureq::Agent>> = const { RefCell::new(None) };
}

pub(super) fn with_test_transport(client: Client) -> Client {
    match TRANSPORT.with(|transport| transport.borrow().clone()) {
        Some(transport) => client.with_revocation_agent(transport),
        None => client,
    }
}

fn configure(root: &Path, url: &str, workspace: &str) {
    fs::write(
        root.join(".lockyard/config.toml"),
        format!("mode = 'cloud'\nurl = '{url}'\nworkspace = '{workspace}'\n"),
    )
    .unwrap();
}

fn invoke(root: &Path, surface: Option<Surface>) -> Value {
    if let Some(surface) = surface {
        let reply = crate::mcp::handle(
            &json!({
                "jsonrpc":"2.0", "id":1, "method":"tools/call",
                "params":{"name":"revoke_access", "arguments":{"target":{"kind":"token","token_id":TARGET}}}
            }),
            None,
            root,
            surface,
        )
        .unwrap();
        assert_eq!(reply["result"]["isError"], true, "{reply}");
        reply["result"]["structuredContent"].clone()
    } else {
        let cli = Cli::try_parse_from(["lockyard", "revoke", "token", TARGET, "--json"]).unwrap();
        let output = crate::run(cli, root).unwrap();
        assert_eq!(output.exit, 1);
        output.json
    }
}

#[test]
fn bind_key_then_revoke_cli_and_mcp_match_the_canonical_server_scope() {
    const CHILD: &str = "LOCKYARD_TEST_REVOKE_SCOPE_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let root = tempfile::tempdir().unwrap();
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "revoke_access::tests::bind_key_then_revoke_cli_and_mcp_match_the_canonical_server_scope",
            ])
            .env_clear()
            .env(CHILD, "1")
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", root.path())
            .env("TMPDIR", root.path())
            .env("LOCKYARD_TOKEN", "scope-test-fixture")
            .current_dir(root.path())
            .output()
            .unwrap();
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{output:?}"
        );
        return;
    }
    let root = std::env::current_dir().unwrap();
    let directory = root.join(".lockyard");
    fs::create_dir(&directory).unwrap();
    let state = directory.join("private-revocations");
    private_directory(&state).unwrap();
    let public_key = [7; 32];
    let key_id = digest(&public_key);
    let public_key = hex(&public_key);
    for url in [URL, OTHER] {
        let trust = RevocationTrust {
            workspace_id: WORKSPACE_ID.into(),
            key_id: key_id.clone(),
            public_key: public_key.clone(),
            server_origin: url.into(),
        };
        save(
            &state.join(format!("trust-{}.json", digest(url.as_bytes()))),
            &trust,
        )
        .unwrap();
    }
    let trusted = root.join(".config/lockyard");
    fs::create_dir_all(&trusted).unwrap();
    let trusted = trusted.join("trusted-servers");
    fs::write(&trusted, "https://EXAMPLE.test:443/\nhttps://other.test\n").unwrap();
    fs::set_permissions(&trusted, fs::Permissions::from_mode(0o600)).unwrap();

    configure(&root, "https://EXAMPLE.test:443/", "team");
    let bind = Cli::try_parse_from(["lockyard", "cloud", "bind-key", "--environment"]).unwrap();
    assert_eq!(crate::run(bind, &root).unwrap().json["bound"], true);

    let observed = Arc::new(Mutex::new(Vec::new()));
    let seen = observed.clone();
    let agent = ureq::builder()
        .middleware(move |request: ureq::Request, _: ureq::MiddlewareNext<'_>| {
            assert_eq!(request.header("Authorization"), Some("Bearer scope-test-fixture"));
            seen.lock().unwrap().push((request.method().to_owned(), request.url().to_owned()));
            if request.method() == "GET" {
                let body = json!({
                    "workspace_id":WORKSPACE_ID, "key_id":key_id, "algorithm":"Ed25519", "public_key":public_key,
                });
                format!(
                    "HTTP/1.1 200 OK\r\nLockyard-Capabilities: revocations_v1\r\nContent-Length: {}\r\n\r\n{body}",
                    body.to_string().len()
                ).parse()
            } else {
                ureq::Response::new(403, "Forbidden", r#"{"status":403,"code":"test_transport_refused"}"#)
            }
        })
        .build();
    TRANSPORT.set(Some(agent));

    for surface in [None, Some(Surface::Compact), Some(Surface::Full)] {
        configure(&root, URL, "team");
        let outcome = invoke(&root, surface);
        assert_eq!(outcome["code"], "test_transport_refused", "{outcome}");
        assert_eq!(outcome["cloud_committed"], false);
        assert_eq!(
            std::mem::take(&mut *observed.lock().unwrap()),
            [
                ("GET".into(), format!("{URL}/api/v1/revocations/key")),
                ("POST".into(), format!("{URL}/api/v1/revocations")),
            ],
        );
        for (url, workspace) in [(OTHER, "team"), ("https://EXAMPLE.test:443", "other")] {
            configure(&root, url, workspace);
            let outcome = invoke(&root, surface);
            assert_eq!(
                outcome["code"],
                credentials::WRONG_PROJECT_CODE,
                "{outcome}"
            );
            assert_eq!(outcome["cloud_committed"], false);
            assert!(observed.lock().unwrap().is_empty());
        }
    }
}
