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
        let exit = if output.json["cloud_committed"] == true {
            2
        } else {
            1
        };
        assert_eq!(output.exit, exit);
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

#[test]
fn revoke_preflight_uses_the_durable_outcome() {
    check_in_clean_process(
        "revoke_access::tests::revoke_preflight_uses_the_durable_outcome",
        |root| {
            configure(root, URL, "team");
            let state = root.join(".lockyard/private-revocations");
            private_directory(&state).unwrap();
            let key = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
            use ring::signature::KeyPair;
            let public_key = key.public_key().as_ref();
            let trust = RevocationTrust {
                workspace_id: WORKSPACE_ID.into(),
                key_id: digest(public_key),
                public_key: hex(public_key),
                server_origin: URL.into(),
            };
            save(
                &state.join(format!("trust-{}.json", digest(URL.as_bytes()))),
                &trust,
            )
            .unwrap();
            let target = RevocationTarget::Token {
                token_id: TARGET.into(),
            };
            let body = json!({"target":target,"reason_code":"owner_request"}).to_string();
            let identity = digest(format!("{URL}\n{WORKSPACE_ID}\n{body}").as_bytes());
            let path = state.join(format!("{identity}.json"));
            let mut pending = Pending {
                version: 1,
                protocol: 1,
                path: "/api/v1/revocations".into(),
                origin: URL.into(),
                workspace_id: WORKSPACE_ID.into(),
                key: "test-key".into(),
                body,
                created_at_ms: crate::now_ms(),
                attempted: true,
                receipt: None,
            };
            let transport = ureq::builder()
                .middleware(|_: ureq::Request, _: ureq::MiddlewareNext<'_>| {
                    panic!("local refusal must not use HTTP")
                })
                .build();
            TRANSPORT.set(Some(transport));
            let expect = |committed, code: &str, epoch| {
                for surface in [None, Some(Surface::Compact), Some(Surface::Full)] {
                    let outcome = invoke(root, surface);
                    assert_eq!(outcome["cloud_committed"], committed, "{outcome}");
                    assert_eq!(outcome["code"], code, "{outcome}");
                    assert_eq!(outcome["epoch"], epoch, "{outcome}");
                }
            };
            expect(json!(false), credentials::UNBOUND_KEY_CODE, Value::Null);
            save(&path, &pending).unwrap();
            expect(Value::Null, "revocation_commit_unknown", Value::Null);

            let trust_path = state.join(format!("trust-{}.json", digest(URL.as_bytes())));
            fs::remove_file(&trust_path).unwrap();
            expect(Value::Null, "revocation_commit_unknown", Value::Null);
            save(&trust_path, &trust).unwrap();

            let lock = operation_lock(&state.join(format!("{identity}.lock"))).unwrap();
            expect(Value::Null, "revocation_commit_unknown", Value::Null);
            drop(lock);
            lockyard_core::fsio::replace(&path, b"damaged", 0o600).unwrap();
            expect(Value::Null, "revocation_commit_unknown", Value::Null);

            use lockyard_cloud_client::revocations::{
                RevocationEntry, RevocationPage, SignedDocument,
            };
            let payload = serde_json::to_vec(&RevocationPage {
                schema: 1,
                workspace_id: WORKSPACE_ID.into(),
                from_epoch: 0,
                epoch: 1,
                snapshot_id: "22222222-2222-4222-8222-222222222222".into(),
                issued_at_ms: pending.created_at_ms as u64,
                valid_until_ms: pending.created_at_ms as u64 + 60_000,
                nonce: String::new(),
                page_index: 0,
                next_cursor: None,
                entries: vec![RevocationEntry {
                    epoch: 1,
                    ordinal: 0,
                    target,
                    revoked_at_ms: pending.created_at_ms as u64,
                }],
            })
            .unwrap();
            let mut signed = b"lockyard-revocations-v1\0".to_vec();
            signed.extend_from_slice(&(payload.len() as u64).to_be_bytes());
            signed.extend_from_slice(&payload);
            pending.receipt = Some(RevocationReceipt {
                epoch: 1,
                already_revoked: false,
                document: SignedDocument {
                    version: 1,
                    algorithm: "Ed25519".into(),
                    key_id: trust.key_id,
                    payload: base64(&payload),
                    signature: base64(key.sign(&signed).as_ref()),
                },
            });
            save(&path, &pending).unwrap();
            expect(json!(true), credentials::UNBOUND_KEY_CODE, json!(1));
        },
    );
}

#[test]
fn bind_key_and_trust_refuse_unusable_endpoints_without_writes() {
    check_in_clean_process(
        "revoke_access::tests::bind_key_and_trust_refuse_unusable_endpoints_without_writes",
        |root| {
            let command = |args| crate::run(Cli::try_parse_from(args).unwrap(), root);
            let bindings = credentials::path().unwrap();
            let trusted = bindings.with_file_name("trusted-servers");
            for url in [
                "example.test",
                "http://example.test",
                "https://example.test?query=1",
            ] {
                configure(root, url, "team");
                let rejected = command(["lockyard", "cloud", "bind-key", "--environment"]);
                assert!(rejected.is_err(), "bind-key accepted {url}");
                assert!(
                    command(["lockyard", "cloud", "trust", url]).is_err(),
                    "trust accepted {url}"
                );
                assert!(!bindings.parent().unwrap().exists());
                assert!(!trusted.exists());
            }
            configure(root, URL, "team");
            assert_eq!(
                command(["lockyard", "cloud", "trust", URL]).unwrap().json["trusted"],
                URL
            );
            assert_eq!(
                command(["lockyard", "cloud", "bind-key", "--environment"])
                    .unwrap()
                    .json["bound"],
                true
            );
        },
    );
}

fn check_in_clean_process(name: &str, check: impl FnOnce(&Path)) {
    const CHILD: &str = "LOCKYARD_TEST_LOCAL_PREFLIGHT_CHILD";
    if let Some(root) = std::env::var_os(CHILD) {
        let root = PathBuf::from(root);
        fs::create_dir(root.join(".lockyard")).unwrap();
        check(&root);
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--nocapture"])
        .env_clear()
        .env(CHILD, root.path())
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", root.path())
        .env("TMPDIR", root.path())
        .env("LOCKYARD_URL", URL)
        .env("LOCKYARD_TOKEN", "local-preflight-fixture")
        .current_dir(root.path())
        .output()
        .unwrap();
    assert!(
        output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

fn base64(bytes: &[u8]) -> String {
    const DIGITS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::new();
    for chunk in bytes.chunks(3) {
        let a = chunk[0];
        let b = chunk.get(1).copied().unwrap_or_default();
        let c = chunk.get(2).copied().unwrap_or_default();
        text.push(DIGITS[(a >> 2) as usize] as char);
        text.push(DIGITS[((a & 3) << 4 | b >> 4) as usize] as char);
        text.push(if chunk.len() > 1 {
            DIGITS[((b & 15) << 2 | c >> 6) as usize] as char
        } else {
            '='
        });
        text.push(if chunk.len() > 2 {
            DIGITS[(c & 63) as usize] as char
        } else {
            '='
        });
    }
    text
}
