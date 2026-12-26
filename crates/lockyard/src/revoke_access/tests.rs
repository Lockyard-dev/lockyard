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
const NODE_WORKSPACE_ID: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const TARGET: &str = "44444444-4444-4444-8444-444444444444";

thread_local! {
    static TRANSPORT: RefCell<Option<ureq::Agent>> = const { RefCell::new(None) };
}

// Test handlers supply a response or panic. Only the ureq boundary needs its error type.
fn test_agent<F>(reply: F) -> ureq::Agent
where
    F: Fn(ureq::Request) -> ureq::Response + Send + Sync + 'static,
{
    struct InMemory<F>(F);

    impl<F> ureq::Middleware for InMemory<F>
    where
        F: Fn(ureq::Request) -> ureq::Response + Send + Sync + 'static,
    {
        fn handle(
            &self,
            request: ureq::Request,
            _: ureq::MiddlewareNext<'_>,
        ) -> std::result::Result<ureq::Response, ureq::Error> {
            Ok((self.0)(request))
        }
    }

    ureq::builder().middleware(InMemory(reply)).build()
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
    invoke_target(
        root,
        surface,
        json!({"kind":"token","token_id":TARGET}),
        ["token", TARGET],
    )
}

fn invoke_target(root: &Path, surface: Option<Surface>, target: Value, args: [&str; 2]) -> Value {
    if let Some(surface) = surface {
        let reply = crate::mcp::handle(
            &json!({
                "jsonrpc":"2.0", "id":1, "method":"tools/call",
                "params":{"name":"revoke_access", "arguments":{"target":target}}
            }),
            None,
            root,
            surface,
        )
        .unwrap();
        assert_eq!(reply["result"]["isError"], true, "{reply}");
        reply["result"]["structuredContent"].clone()
    } else {
        let cli = Cli::try_parse_from(["lockyard", "revoke", args[0], args[1], "--json"]).unwrap();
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
    let agent = test_agent(move |request| {
        assert_eq!(
            request.header("Authorization"),
            Some("Bearer scope-test-fixture")
        );
        seen.lock()
            .unwrap()
            .push((request.method().to_owned(), request.url().to_owned()));
        if request.method() == "GET" {
            let body = json!({
                "workspace_id":WORKSPACE_ID, "key_id":key_id, "algorithm":"Ed25519", "public_key":public_key,
            });
            format!(
                    "HTTP/1.1 200 OK\r\nLockyard-Capabilities: revocations_v1\r\nContent-Length: {}\r\n\r\n{body}",
                    body.to_string().len()
                ).parse().expect("valid capabilities response")
        } else {
            ureq::Response::new(
                403,
                "Forbidden",
                r#"{"status":403,"code":"test_transport_refused"}"#,
            )
            .expect("valid refusal response")
        }
    });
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
        None,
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
                workspace_label: Some("team".into()),
                key: "test-key".into(),
                body,
                created_at_ms: crate::now_ms(),
                attempted: true,
                receipt: None,
            };
            let transport = test_agent(|_| panic!("local refusal must not use HTTP"));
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

            pending.receipt = Some(signed_receipt(target, &key, pending.created_at_ms));
            save(&path, &pending).unwrap();
            expect(json!(true), credentials::UNBOUND_KEY_CODE, json!(1));
            configure(root, URL, "another-team");
            expect(Value::Null, "revocation_commit_unknown", Value::Null);
            configure(root, URL, "team");
            pending.workspace_label = None;
            save(&path, &pending).unwrap();
            expect(Value::Null, "revocation_commit_unknown", Value::Null);
            configure(root, URL, WORKSPACE_ID);
            expect(json!(true), credentials::UNBOUND_KEY_CODE, json!(1));
        },
    );
}

fn signed_receipt(
    target: RevocationTarget,
    key: &ring::signature::Ed25519KeyPair,
    created_at_ms: i64,
) -> RevocationReceipt {
    use lockyard_cloud_client::revocations::{RevocationEntry, RevocationPage, SignedDocument};
    use ring::signature::KeyPair;
    let payload = serde_json::to_vec(&RevocationPage {
        schema: 1,
        workspace_id: WORKSPACE_ID.into(),
        from_epoch: 0,
        epoch: 1,
        snapshot_id: "22222222-2222-4222-8222-222222222222".into(),
        issued_at_ms: created_at_ms as u64,
        valid_until_ms: created_at_ms as u64 + 60_000,
        nonce: String::new(),
        page_index: 0,
        next_cursor: None,
        entries: vec![RevocationEntry {
            epoch: 1,
            ordinal: 0,
            target,
            revoked_at_ms: created_at_ms as u64,
        }],
    })
    .unwrap();
    let mut signed = b"lockyard-revocations-v1\0".to_vec();
    signed.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    signed.extend_from_slice(&payload);
    RevocationReceipt {
        epoch: 1,
        already_revoked: false,
        document: SignedDocument {
            version: 1,
            algorithm: "Ed25519".into(),
            key_id: digest(key.public_key().as_ref()),
            payload: base64(&payload),
            signature: base64(key.sign(&signed).as_ref()),
        },
    }
}

fn save_signed_receipt(root: &Path, target: RevocationTarget, label: Option<&str>) -> Pending {
    use ring::signature::KeyPair;
    let state = root.join(".lockyard/private-revocations");
    private_directory(&state).unwrap();
    let key = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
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

    let body = json!({"target":target,"reason_code":"owner_request"}).to_string();
    let identity = digest(format!("{URL}\n{WORKSPACE_ID}\n{body}").as_bytes());
    let now = crate::now_ms();
    let pending = Pending {
        version: 1,
        protocol: 1,
        path: "/api/v1/revocations".into(),
        origin: URL.into(),
        workspace_id: WORKSPACE_ID.into(),
        workspace_label: label.map(str::to_owned),
        key: "cert-pin-fixture".into(),
        body,
        created_at_ms: now,
        attempted: true,
        receipt: Some(signed_receipt(target, &key, now)),
    };
    save(&state.join(format!("{identity}.json")), &pending).unwrap();
    TRANSPORT.set(Some(test_agent(|_| {
        panic!("workspace preflight must finish before HTTP")
    })));
    pending
}

#[test]
fn signed_cert_pin_receipt_is_scoped_to_the_configured_workspace() {
    check_in_clean_process(
        "revoke_access::tests::signed_cert_pin_receipt_is_scoped_to_the_configured_workspace",
        None,
        |root| {
            let fingerprint = "ab".repeat(32);
            let target = RevocationTarget::CertPin {
                certificate_sha256: fingerprint.clone(),
            };
            let pending = save_signed_receipt(root, target.clone(), None);
            let state = root.join(".lockyard/private-revocations");
            for surface in [None, Some(Surface::Compact), Some(Surface::Full)] {
                let invoke =
                    || invoke_target(root, surface, json!(target), ["cert-pin", &fingerprint]);
                configure(root, URL, WORKSPACE_ID);
                let original = invoke();
                assert_eq!(original["cloud_committed"], true, "{original}");
                assert_eq!(original["epoch"], 1);
                configure(root, URL, NODE_WORKSPACE_ID);
                let other = invoke();
                assert_eq!(other["cloud_committed"], false, "{other}");
                assert!(other["epoch"].is_null());
                assert_eq!(other["code"], "revocation_signer_untrusted");

                // If B has its own in-flight operation, stale trust for A cannot prove a refusal.
                let id_b = operation_id(URL, NODE_WORKSPACE_ID, &pending.body);
                let lock = operation_lock(&state.join(format!("{id_b}.lock"))).unwrap();
                let busy = invoke();
                assert!(busy["cloud_committed"].is_null());
                assert!(busy["epoch"].is_null());
                assert_eq!(busy["code"], "revocation_commit_unknown");
                drop(lock);
            }
        },
    );
}

fn check_node_workspace_receipt(root: &Path, surface: Option<Surface>) {
    let target = RevocationTarget::Token {
        token_id: TARGET.into(),
    };
    let pending = save_signed_receipt(root, target, Some("team"));
    configure(root, URL, "team");
    let other = invoke(root, surface);
    assert_eq!(other["cloud_committed"], false, "{other}");
    assert_eq!(other["epoch"], Value::Null);
    assert_eq!(other["code"], "revocation_signer_untrusted");

    let id = operation_id(URL, NODE_WORKSPACE_ID, &pending.body);
    let lock =
        operation_lock(&root.join(format!(".lockyard/private-revocations/{id}.lock"))).unwrap();
    let busy = invoke(root, surface);
    assert_eq!(busy["cloud_committed"], Value::Null);
    assert_eq!(busy["epoch"], Value::Null);
    assert_eq!(busy["code"], "revocation_commit_unknown");
    drop(lock);

    configure(root, URL, WORKSPACE_ID);
    let original = invoke(root, surface);
    assert_eq!(original["cloud_committed"], true, "{original}");
    assert_eq!(original["epoch"], 1);
}

#[test]
fn node_workspace_receipt_cli() {
    check_in_clean_process(
        "revoke_access::tests::node_workspace_receipt_cli",
        Some(NODE_WORKSPACE_ID),
        |root| check_node_workspace_receipt(root, None),
    );
}

#[test]
fn node_workspace_receipt_compact() {
    check_in_clean_process(
        "revoke_access::tests::node_workspace_receipt_compact",
        Some(NODE_WORKSPACE_ID),
        |root| check_node_workspace_receipt(root, Some(Surface::Compact)),
    );
}

#[test]
fn node_workspace_receipt_full() {
    check_in_clean_process(
        "revoke_access::tests::node_workspace_receipt_full",
        Some(NODE_WORKSPACE_ID),
        |root| check_node_workspace_receipt(root, Some(Surface::Full)),
    );
}

#[test]
fn node_workspace_receipt_with_legacy_journal() {
    check_in_clean_process(
        "revoke_access::tests::node_workspace_receipt_with_legacy_journal",
        Some(WORKSPACE_ID),
        |root| {
            let target = RevocationTarget::Token {
                token_id: TARGET.into(),
            };
            save_signed_receipt(root, target, None);
            configure(root, URL, "team");
            for surface in [None, Some(Surface::Compact), Some(Surface::Full)] {
                let outcome = invoke(root, surface);
                assert_eq!(outcome["cloud_committed"], true, "{outcome}");
                assert_eq!(outcome["epoch"], 1);
            }
        },
    );
}

#[test]
fn node_workspace_receipt_with_invalid_node_uuid() {
    check_in_clean_process(
        "revoke_access::tests::node_workspace_receipt_with_invalid_node_uuid",
        Some("team"),
        |root| {
            let target = RevocationTarget::Token {
                token_id: TARGET.into(),
            };
            save_signed_receipt(root, target, Some("team"));
            configure(root, URL, "team");
            for surface in [None, Some(Surface::Compact), Some(Surface::Full)] {
                let outcome = invoke(root, surface);
                assert_eq!(outcome["cloud_committed"], false, "{outcome}");
                assert_eq!(outcome["code"], "revocation_workspace_unknown");
                assert_eq!(outcome["epoch"], Value::Null);
            }
        },
    );
}

#[test]
fn node_workspace_receipt_without_uuid_or_signer_binding() {
    check_in_clean_process(
        "revoke_access::tests::node_workspace_receipt_without_uuid_or_signer_binding",
        None,
        |root| {
            let target = RevocationTarget::Token {
                token_id: TARGET.into(),
            };
            let pending = save_signed_receipt(root, target, Some("team"));
            let state = root.join(".lockyard/private-revocations");
            fs::remove_file(state.join(format!("trust-{}.json", digest(URL.as_bytes())))).unwrap();
            configure(root, URL, "team");
            for surface in [None, Some(Surface::Compact), Some(Surface::Full)] {
                let outcome = invoke(root, surface);
                assert_eq!(outcome["cloud_committed"], false, "{outcome}");
                assert_eq!(outcome["code"], "revocation_signer_untrusted");
                assert_eq!(outcome["epoch"], Value::Null);
            }
            // Another workspace may still be writing its first entry at this origin.
            let id = operation_id(URL, NODE_WORKSPACE_ID, &pending.body);
            let _lock = operation_lock(&state.join(format!("{id}.lock"))).unwrap();
            for surface in [None, Some(Surface::Compact), Some(Surface::Full)] {
                let busy = invoke(root, surface);
                assert_eq!(busy["cloud_committed"], Value::Null);
                assert_eq!(busy["code"], "revocation_commit_unknown");
                assert_eq!(busy["epoch"], Value::Null);
            }
        },
    );
}

#[test]
fn bind_key_and_trust_refuse_unusable_endpoints_without_writes() {
    check_in_clean_process(
        "revoke_access::tests::bind_key_and_trust_refuse_unusable_endpoints_without_writes",
        None,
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

fn check_in_clean_process(name: &str, node_workspace: Option<&str>, check: impl FnOnce(&Path)) {
    const CHILD: &str = "LOCKYARD_TEST_LOCAL_PREFLIGHT_CHILD";
    if let Some(root) = std::env::var_os(CHILD) {
        let root = PathBuf::from(root);
        fs::create_dir(root.join(".lockyard")).unwrap();
        check(&root);
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap());
    child
        .args(["--exact", name, "--nocapture"])
        .env_clear()
        .env(CHILD, root.path())
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", root.path())
        .env("TMPDIR", root.path())
        .env("LOCKYARD_URL", URL)
        .env("LOCKYARD_TOKEN", "local-preflight-fixture")
        .current_dir(root.path());
    if let Some(workspace) = node_workspace {
        child.env("LOCKYARD_E2EE_WORKSPACE_ID", workspace);
    }
    let output = child.output().unwrap();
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
