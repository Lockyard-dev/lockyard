// Copyright 2026 The Lockyard Authors. Licensed under the Apache License, Version 2.0.

//! Explicit local PostgreSQL provisioning and read-only diagnostics, independent of project state.

use super::*;
use std::process::{Command as Process, Stdio};

#[derive(Args)]
pub(super) struct PostgresOptions {
    /// Local PostgreSQL port number.
    #[arg(long, requires = "postgres_socket", default_value_t = 5432, value_parser = clap::value_parser!(u16).range(1..))]
    postgres_port: u16,
    /// Local socket authentication role.
    #[arg(long, requires = "postgres_socket", default_value = "postgres")]
    postgres_role: String,
    /// Database name, never a connection string.
    #[arg(long, requires = "postgres_socket", default_value = "lockyard")]
    postgres_database: String,
}

// psql's quoted identifier syntax handles a relocated extension. A missing extension gives NULL,
// distinct from an installed pg_trgm returning no Cyrillic trigrams under the libc C locale.
const PROBE: &str = r#"
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SELECT (SELECT n.nspname FROM pg_extension e JOIN pg_namespace n ON n.oid=e.extnamespace
        WHERE e.extname='pg_trgm') AS trgm_schema \gset
\if :{?trgm_schema}
SELECT cardinality(:"trgm_schema".show_trgm('решение'::text)) AS trigrams \gset
\else
\set trigrams NULL
\endif
SELECT json_build_object('database', datname, 'encoding', pg_encoding_to_char(encoding),
                         'provider', datlocprovider, 'collate', datcollate, 'ctype', datctype,
                         'locale', datlocale, 'cyrillic_letters', 'решение' ~ '^[[:alpha:]]+$',
                         'trigrams', :trigrams) FROM pg_database WHERE datname=current_database();
COMMIT;
"#;

impl PostgresOptions {
    fn client(&self, tool: &str, socket: &Path, read_only: bool) -> Result<Process> {
        // A comma in a libpq host can add a second (including TCP) destination.
        if !cfg!(unix)
            || !socket.is_absolute()
            || socket.as_os_str().as_encoded_bytes().contains(&b',')
        {
            return Err(Error::Invalid(
                "use one absolute Unix socket directory".into(),
            ));
        }
        for id in [&self.postgres_role, &self.postgres_database] {
            if id.is_empty()
                || id.len() > 63
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            {
                return Err(Error::Invalid("use a simple PostgreSQL role and database name (1-63 ASCII letters, digits, '-' or '_')".into()));
            }
        }
        let mut cmd = Process::new(tool);
        let mut options = "-c statement_timeout=30000 -c search_path=pg_catalog".to_string();
        if read_only {
            options.push_str(" -c default_transaction_read_only=on");
        }
        cmd.env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("PGPASSFILE", "/dev/null")
            .env("PGCLIENTENCODING", "UTF8")
            .env("LC_MESSAGES", "C")
            .env("PGCONNECT_TIMEOUT", "5")
            .env("PGOPTIONS", options)
            .arg("--no-password")
            .arg("--host")
            .arg(socket)
            .arg("--port")
            .arg(self.postgres_port.to_string())
            .arg("--username")
            .arg(&self.postgres_role)
            .stderr(Stdio::null());
        Ok(cmd)
    }

    fn inspect(&self, socket: &Path, created: bool) -> Result<Output> {
        let mut child = self
            .client("psql", socket, true)?
            .args([
                "-X",
                "-Aqt",
                "-v",
                "ON_ERROR_STOP=1",
                "--dbname",
                &self.postgres_database,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|_| {
                Error::Invalid("cannot start psql; check PostgreSQL 17+ tools on PATH".into())
            })?;
        let write = child.stdin.take().unwrap().write_all(PROBE.as_bytes());
        let result = child.wait_with_output()?;
        if !result.status.success() {
            // psql documents separate exit codes for connection and ON_ERROR_STOP
            // failures. Its own diagnostics may contain private connection details.
            let reason = match result.status.code() {
                Some(2) => {
                    "PostgreSQL connection failed; check local socket, port, database and role"
                }
                Some(3) => {
                    "read-only probe rejected; check PostgreSQL 17+ and pg_trgm schema privileges"
                }
                _ => "psql failed during the read-only PostgreSQL probe",
            };
            return Err(Error::Invalid(reason.into()));
        }
        if write.is_err() {
            return Err(Error::Invalid(
                "cannot send the read-only probe to psql".into(),
            ));
        }
        let mut report: Value = serde_json::from_slice(&result.stdout)
            .map_err(|_| Error::Invalid("invalid PostgreSQL diagnostic output".into()))?;
        if report["database"].as_str() != Some(self.postgres_database.as_str())
            || !report["encoding"].is_string()
            || !report["cyrillic_letters"].is_boolean()
            || !report
                .get("trigrams")
                .is_some_and(|count| count.is_null() || count.is_u64())
        {
            return Err(Error::Invalid(
                "unexpected PostgreSQL diagnostic fields".into(),
            ));
        }
        let (code, message) = if report["encoding"] != "UTF8" {
            ("not_utf8", "database encoding must be UTF8")
        } else if report["trigrams"].is_null() {
            (
                "missing_pg_trgm",
                "pg_trgm is not installed in this database",
            )
        } else if report["trigrams"].as_u64().unwrap_or_default() == 0 {
            (
                "no_cyrillic_trigrams",
                "show_trgm('решение') is empty; the database locale does not index Cyrillic",
            )
        } else if report["cyrillic_letters"] == false {
            (
                "no_cyrillic_letters",
                "database locale does not recognize Cyrillic letters",
            )
        } else {
            ("ok", "pg_trgm indexes Cyrillic")
        };
        let healthy = code == "ok";
        report["healthy"] = json!(healthy);
        report["code"] = json!(code);
        report["created"] = json!(created);
        let mut rendered = output(
            &report,
            format!(
                "PostgreSQL {}: {message} (encoding={}, LC_CTYPE={}, locale={}, Cyrillic letters={}, trigrams={})",
                self.postgres_database,
                report["encoding"].as_str().unwrap_or("unknown"),
                report["ctype"].as_str().unwrap_or("unknown"),
                report["locale"].as_str().unwrap_or("default"),
                report["cyrillic_letters"],
                report["trigrams"]
            ),
        )?;
        if !healthy {
            rendered.exit = EXIT_FAILURE;
        }
        Ok(rendered)
    }

    pub(super) fn doctor(&self, socket: &Path) -> Result<Output> {
        self.inspect(socket, false)
    }

    pub(super) fn create(&self, socket: &Path) -> Result<Output> {
        // PostgreSQL's built-in C.UTF-8 is Unicode-aware without relying on installed OS locales.
        // CREATE DATABASE is the exclusive creation gate; never attach to a pre-existing database.
        let result = self
            .client("createdb", socket, false)?
            .args([
                "--maintenance-db=postgres",
                "--template=template0",
                "--encoding=UTF8",
                "--locale-provider=builtin",
                "--locale=C.UTF-8",
                "--",
                &self.postgres_database,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .map_err(|_| {
                Error::Invalid("cannot start createdb; check PostgreSQL 17+ tools on PATH".into())
            })?;
        if !result.status.success() {
            // createdb returns the same status for different errors. Only ever
            // expose fixed hints, with a generic fallback for unknown messages.
            let detail = String::from_utf8_lossy(&result.stderr);
            let reason = if detail.contains("already exists") {
                "createdb failed; database already exists"
            } else if detail.contains("permission denied to create database") {
                "createdb failed; check database creation privilege"
            } else if detail.contains("connection to server") {
                "createdb connection failed; check local socket, port and role"
            } else {
                "createdb failed; check database name, PostgreSQL 17+, local socket and creation privileges"
            };
            return Err(Error::Invalid(reason.into()));
        }
        let installed = self
            .client("psql", socket, false)?
            .args([
                "-X",
                "-q",
                "-v",
                "ON_ERROR_STOP=1",
                "--dbname",
                &self.postgres_database,
                "-c",
                "CREATE EXTENSION pg_trgm WITH SCHEMA public",
            ])
            .stdout(Stdio::null())
            .status();
        if !installed.is_ok_and(|status| status.success()) {
            return Err(Error::Invalid("database created but pg_trgm installation failed; database retained, check psql and extension availability".into()));
        }
        self.inspect(socket, true).map_err(|_| Error::Invalid(
            "database created but verification failed; database retained, run doctor --postgres-socket".into()
        ))
    }
}
