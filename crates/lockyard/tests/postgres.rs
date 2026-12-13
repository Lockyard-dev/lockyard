// Copyright 2026 The Lockyard Authors. Licensed under the Apache License, Version 2.0.

//! CLI checks without a project. To include the disposable PostgreSQL 17+ test, prepend the
//! server's bin directory to PATH and run cargo test -p lockyard --test postgres -- --include-ignored.
#![cfg(unix)]

use serde_json::Value;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};

fn command(root: &Path, create: bool, json: bool) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_lockyard"));
    cmd.current_dir(root).env_clear().env("PATH", root);
    if json {
        cmd.arg("--json");
    }
    if create {
        cmd.args(["db", "create-postgres"]);
    } else {
        cmd.arg("doctor");
    }
    cmd.arg("--postgres-socket")
        .arg(root)
        .arg("--postgres-port")
        .arg(port().to_string())
        .args(["--postgres-role", "tester"]);
    cmd
}

// No TCP listener. Each run has a private Unix socket directory; vary the port
// as well so simultaneous clusters do not share a port-derived IPC identifier.
fn port() -> u32 {
    49152 + std::process::id() % 16384
}

fn cli(root: &Path, create: bool) -> Command {
    command(root, create, true)
}

fn stub(root: &Path, tool: &str, code: &str) {
    let path = root.join(tool);
    fs::write(&path, format!("#!/bin/sh\nset -eu\n{code}\n")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

fn report(output: Output, success: bool) -> Value {
    assert_eq!(output.status.success(), success, "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap_or_else(|_| panic!("{output:?}"))
}

#[test]
fn doctor_uses_read_only_psql_without_inherited_settings_or_server_diagnostics() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    stub(
        root,
        "psql",
        r#"
test -z "${PGSERVICE-}${PGPASSWORD-}"
case "$PGOPTIONS" in *default_transaction_read_only=on*) ;; *) exit 1 ;; esac
case "$*" in *"--port "*" --username tester"*"--dbname probe"*) ;; *) exit 1 ;; esac
/bin/cat > probe.sql
echo private-diagnostic >&2
echo '{"database":"probe","encoding":"UTF8","ctype":"C.UTF-8","cyrillic_letters":true,"trigrams":null}'
"#,
    );
    let mut cmd = cli(root, false);
    let out = cmd
        .env("PGSERVICE", "wrong")
        .env("PGPASSWORD", "dummy")
        .args(["--postgres-database", "probe"])
        .output()
        .unwrap();
    assert!(!String::from_utf8_lossy(&out.stderr).contains("private-diagnostic"));
    let sql = fs::read_to_string(root.join("probe.sql")).unwrap();
    assert!(sql.contains("READ ONLY;"));
    assert!(!sql.contains("CREATE "));
    assert_eq!(report(out, false)["code"], "missing_pg_trgm");
    assert!(!root.join(".lockyard").exists());
}

#[test]
fn doctor_requires_letters_even_with_nonempty_trigrams_and_formats_plain_text() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    stub(
        root,
        "psql",
        r#"
/bin/cat >/dev/null
echo '{"database":"lockyard","encoding":"UTF8","ctype":"C.UTF-8","locale":"C.UTF-8","cyrillic_letters":false,"trigrams":7}'
"#,
    );
    let row = report(cli(root, false).output().unwrap(), false);
    assert_eq!(row["code"], "no_cyrillic_letters");
    assert_eq!(row["healthy"], false);
    let out = command(root, false, false).output().unwrap();
    assert!(!out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        text.contains("encoding=UTF8, LC_CTYPE=C.UTF-8, locale=C.UTF-8"),
        "{text}"
    );
}

#[test]
fn errors_describe_failed_stage_without_printing_connection_details() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let assert_error = |create, expected: &str| {
        let out = cli(root, create).output().unwrap();
        assert!(!out.status.success());
        let message = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(message.contains(expected), "{message}");
        assert!(!message.contains("private-diagnostic"));
    };
    assert_error(false, "cannot start psql");
    assert_error(true, "cannot start createdb");
    stub(
        root,
        "createdb",
        "echo 'permission denied to create database private-diagnostic' >&2; exit 1",
    );
    assert_error(true, "creation privilege");
    stub(
        root,
        "createdb",
        "echo 'createdb: error: connection to server on socket private-diagnostic failed' >&2; exit 1",
    );
    assert_error(
        true,
        "createdb connection failed; check local socket, port and role",
    );
    stub(root, "createdb", "exit 0");
    assert_error(true, "database retained");
    for (code, expected) in [
        (2, "connection"),
        (3, "schema privileges"),
        (1, "psql failed"),
    ] {
        stub(
            root,
            "psql",
            &format!("echo private-diagnostic >&2; exit {code}"),
        );
        assert_error(false, expected);
        assert_error(true, "database retained");
    }
    stub(root, "psql", "/bin/cat >/dev/null; echo private-diagnostic");
    assert_error(false, "invalid PostgreSQL diagnostic output");
    assert_error(true, "verification failed");
}

#[test]
fn refuse_duplicate_database_before_touching_extensions() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    stub(
        root,
        "createdb",
        "echo attempted > createdb-called; echo 'database already exists' >&2; exit 1",
    );
    stub(root, "psql", "echo attempted > unexpected-psql; exit 1");
    let output = cli(root, true).output().unwrap();
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("already exists")
            || String::from_utf8_lossy(&output.stdout).contains("already exists")
    );
    assert!(root.join("createdb-called").exists());
    assert!(!root.join("unexpected-psql").exists());
}

#[test]
fn rejects_ambiguous_or_nonlocal_targets_before_contact() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    stub(root, "psql", "echo attempted > unexpected-psql; exit 1");
    for args in [
        vec!["--postgres-port", "5432"],
        vec!["--postgres-socket", "relative"],
        vec!["--postgres-socket", "/tmp,second"],
        vec![
            "--postgres-socket",
            "/tmp",
            "--postgres-database",
            "dbname=other",
        ],
        vec!["--postgres-socket", "/tmp", "--repair-pending"],
        vec!["--postgres-socket", "/tmp", "--smoke"],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_lockyard"))
            .current_dir(root)
            .env_clear()
            .env("PATH", root)
            .arg("doctor")
            .args(args)
            .output()
            .unwrap();
        assert!(!out.status.success(), "{out:?}");
    }
    assert!(!root.join("unexpected-psql").exists());
}

#[test]
#[ignore = "requires PostgreSQL 17+ utilities on PATH and permission to start an isolated Unix socket"]
fn disposable_postgres_creation_locale_relocation_and_duplicate() {
    let tmp = tempfile::Builder::new()
        .prefix("ly-pg-")
        .tempdir_in("/tmp")
        .unwrap();
    let canonical = tmp.path().canonicalize().unwrap();
    let root = canonical.as_path();
    let data = root.join("data");
    let log = root.join("postgres.log");
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    let path = std::env::var_os("PATH").unwrap();
    let pg = |tool: &str, args: &[&str]| {
        let out = Command::new(tool)
            .current_dir(root)
            .env_clear()
            .env("PATH", &path)
            .env("LC_ALL", "C")
            .env("HOME", root)
            .env("TMPDIR", root)
            .args(args)
            .output()
            .unwrap();
        if !out.status.success() {
            let journal = fs::read_to_string(&log).unwrap_or_default();
            let lines: Vec<_> = journal.lines().collect();
            let tail = lines[lines.len().saturating_sub(8)..].join("\n");
            panic!("{tool}: {out:?}\nTemporary postgres.log:\n{tail}");
        }
    };
    pg(
        "initdb",
        &[
            "-D",
            data.to_str().unwrap(),
            "-U",
            "tester",
            "--auth-host=reject",
            "--auth-local=trust",
            "--locale=C",
            "--encoding=UTF8",
        ],
    );
    let mut config = fs::OpenOptions::new()
        .append(true)
        .open(data.join("postgresql.conf"))
        .unwrap();
    writeln!(
        config,
        "\nlisten_addresses=''\nport={}\nunix_socket_directories='{}'\nunix_socket_permissions=0700\nshared_buffers='32MB'",
        port(),
        root.display()
    )
    .unwrap();
    drop(config);
    struct Stop<'a>(&'a Path);
    impl Drop for Stop<'_> {
        fn drop(&mut self) {
            let _ = Command::new("pg_ctl")
                .current_dir(self.0)
                .env_clear()
                .env("PATH", std::env::var_os("PATH").unwrap())
                .arg("-D")
                .arg(self.0.join("data"))
                .args(["-m", "fast", "-w", "stop"])
                .output();
        }
    }
    let _guard = Stop(root);
    pg(
        "pg_ctl",
        &[
            "-D",
            data.to_str().unwrap(),
            "-l",
            log.to_str().unwrap(),
            "-w",
            "start",
        ],
    );
    let sql = |db: &str, query: &str| {
        pg(
            "psql",
            &[
                "-X",
                "-w",
                "-h",
                root.to_str().unwrap(),
                "-p",
                &port().to_string(),
                "-U",
                "tester",
                "-d",
                db,
                "-c",
                query,
            ],
        )
    };
    let inspect = |name: &str, ok| {
        report(
            cli(root, false)
                .env("PATH", &path)
                .args(["--postgres-database", name])
                .output()
                .unwrap(),
            ok,
        )
    };
    let create = || cli(root, true).env("PATH", &path).output().unwrap();
    sql(
        "postgres",
        &format!(
            "SELECT 1 / (current_setting('data_directory') = '{}' AND current_setting('listen_addresses') = '')::int",
            data.display()
        ),
    );
    assert_eq!(inspect("postgres", false)["code"], "missing_pg_trgm");
    sql("postgres", "CREATE EXTENSION pg_trgm");
    assert_eq!(inspect("postgres", false)["code"], "no_cyrillic_trigrams");
    let created = report(create(), true);
    assert_eq!(created["created"], true);
    assert_eq!(created["encoding"], "UTF8");
    assert_eq!(created["provider"], "b");
    for field in ["locale", "collate", "ctype"] {
        assert_eq!(created[field], "C.UTF-8", "{field}");
    }
    assert_eq!(created["cyrillic_letters"], true);
    assert!(created["trigrams"].as_u64().unwrap() > 0);
    sql(
        "lockyard",
        r#"CREATE SCHEMA "Search Extensions"; ALTER EXTENSION pg_trgm SET SCHEMA "Search Extensions""#,
    );
    assert_eq!(inspect("lockyard", true)["code"], "ok");
    sql("lockyard", "DROP EXTENSION pg_trgm");
    assert!(!create().status.success());
    assert_eq!(inspect("lockyard", false)["code"], "missing_pg_trgm");
}
