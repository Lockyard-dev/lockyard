// Copyright 2026 The Lockyard Authors. Licensed under the Apache License, Version 2.0.

use super::*;
use lockyard_node::secrets::{SecretBinding, SecretSource};
use std::path::PathBuf;

const URL: &str = "https://cloud.example.invalid";
const WORKSPACE: &str = "actual-workspace-id";
const BEARER: &str = "synthetic-repository-bearer";
const ROTATED: &str = "synthetic-unbound-rotation";
const PASSTHROUGH: &str = "FIXTURE_FORWARDED";
const CHILD_ROOT: &str = "LOCKYARD_BEARER_TEST_ROOT";

const GIT_SHIM: &str = r#"#!/bin/sh
set -eu
root=${0%/*}
export PATH=${PATH#*:}
case "${5:-}" in
    worktree|hash-object)
        if [ -f "$root/pause-$5" ]; then
            : > "$root/entered-$5"
            for unused in $(seq 1 120); do
                if [ -f "$root/release-$5" ]; then
                    exec git "$@"
                fi
                sleep 0.1
            done
            exit 91
        fi
        ;;
esac
exec git "$@"
"#;

const RUNTIME_SHIM: &str = r#"#!/usr/bin/python3
import os
import pathlib
import sys
import time

args = sys.argv[1:]
root = pathlib.Path(__file__).parent
if args[1] == 'info':
    print('[]' if 'SecurityOptions' in args[-1] else 'true true true')
elif args[1:3] == ['image', 'inspect']:
    print(args[-1] if '{{.Id}}' in args else 'null')
elif args[1:3] == ['container', 'rm']:
    pass
elif args[1] == 'run':
    entrypoint = args[args.index('--entrypoint') + 1]
    if entrypoint == '/usr/bin/git':
        os.chdir(args[args.index('--workdir') + 1])
        os.environ.update(HOME=str(root), GIT_CONFIG_GLOBAL='/dev/null', GIT_CONFIG_NOSYSTEM='1')
        image = next(i for i, arg in enumerate(args) if arg.startswith('sha256:') or '@sha256:' in arg)
        os.execve(entrypoint, ['git'] + args[image + 1:], os.environ)
    (root / 'workload-started').touch()
    envfile = pathlib.Path(args[args.index('--env-file') + 1])
    assert envfile == pathlib.Path.cwd() / 'runtime-secrets' / '.environment'
    assert any(arg.endswith('dst=/run/lockyard-secrets,readonly') for arg in args)
    assert 'LOCKYARD_TOKEN' not in os.environ
    values = dict(line.split('=', 1) for line in envfile.read_text().splitlines())
    # Count the workload's Authorization header at an in-process sink with no sockets.
    headers = {'Authorization': 'Bearer ' + values['LOCKYARD_TOKEN']}
    (root / 'authorization-count').write_text(str(len(headers)))
    for _ in range(200):
        if (root / 'release-runtime').exists():
            sys.exit(0)
        time.sleep(0.05)
    sys.exit(92)
else:
    sys.exit(93)
"#;

fn executable(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

// Each scenario gets its own PATH and passthrough value without changing the shared test process.
fn isolated(test: &str, scenario: impl FnOnce(&Path)) {
    if let Some(root) = std::env::var_os(CHILD_ROOT) {
        scenario(Path::new(&root));
        return;
    }
    let root = tempfile::tempdir().unwrap();
    executable(&root.path().join("git"), GIT_SHIM);
    executable(&root.path().join("runtime"), RUNTIME_SHIM);
    let path = std::env::join_paths(
        [root.path().to_path_buf()]
            .into_iter()
            .chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
    )
    .unwrap();
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture"])
        // On macOS TMPDIR can start with /var, but the runtime sees /private/var
        // in getcwd(). Use the physical fixture root before constructing job paths.
        .env(CHILD_ROOT, root.path().canonicalize().unwrap())
        .env("PATH", path)
        .env(PASSTHROUGH, "fixture-forwarded-value")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn private_file(path: &Path, value: &str) {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(value.as_bytes())
        .unwrap();
}

fn cloud_fixture(root: &Path, workspace: &str) -> (ExecutorConfig, PathBuf) {
    let mut config = fixture(root);
    let token = root.join("synthetic-bearer");
    private_file(&token, BEARER);
    config.repositories.get_mut("repo").unwrap().cloud = Some(CloudConfig {
        url: URL.into(),
        workspace: workspace.into(),
        repository: "repo".into(),
        token_file: Some(token.clone()),
    });
    fs::create_dir(&config.state_dir).unwrap();
    fs::set_permissions(&config.state_dir, fs::Permissions::from_mode(0o700)).unwrap();
    lockyard_core::credentials::bind_in(
        &config.state_dir.join("cloud-credential-bindings.toml"),
        URL,
        WORKSPACE,
        BEARER,
    )
    .unwrap();
    config
        .runners
        .get_mut("python")
        .unwrap()
        .container
        .runtime_program = root.join("runtime");
    (config, token)
}

fn add_runner_secrets(root: &Path, config: &mut ExecutorConfig) {
    let file = root.join("source-file-secret");
    let env = root.join("source-environment-secret");
    private_file(&file, "fixture-file-value");
    private_file(&env, "fixture-environment-value");
    let runner = config.runners.get_mut("python").unwrap();
    runner.credential_repositories = vec!["repo".into()];
    runner.env_passthrough = vec![PASSTHROUGH.into()];
    runner.secrets = vec![
        SecretBinding {
            name: "file-secret".into(),
            source: SecretSource::LocalFile { path: file },
            environment: None,
        },
        SecretBinding {
            name: "environment-secret".into(),
            source: SecretSource::LocalFile { path: env },
            environment: Some("FIXTURE_SECRET".into()),
        },
    ];
}

fn submit(root: &Path, mut config: ExecutorConfig, timeout: u64) -> (Executor, JobSpec, PathBuf) {
    let mut request = spec(23, "runtime fixture");
    request.timeout_seconds = Some(timeout);
    approve_external_fixture(root, &mut config, &mut request);
    let job_dir = config.state_dir.join("jobs").join(&request.id);
    let executor = Executor::new_with_workspace_key(
        config,
        WORKSPACE.into(),
        WorkspaceKey::from_entropy([77; 32]),
    )
    .unwrap();
    executor.submit(request.clone(), &caller()).unwrap();
    (executor, request, job_dir)
}

fn wait_for_marker(executor: &Executor, request: &JobSpec, marker: &Path) -> JobRecord {
    let record = wait(executor, &request.id, |record| {
        marker.is_file() || record.state.is_terminal()
    });
    assert!(
        marker.is_file(),
        "missing marker {}: {:?}, error={:?}, patch_error={:?}",
        marker.display(),
        record.state,
        record.error_code,
        record.patch_error,
    );
    record
}

fn assert_no_runtime_bearer(root: &Path, job: &Path, record: &JobRecord) {
    assert_eq!(record.pid, None);
    assert!(!root.join("workload-started").exists());
    assert!(
        !root.join("authorization-count").exists(),
        "expected zero Authorization headers"
    );
    let directory = job.join("runtime-secrets");
    let bearer_on_disk = fs::read_to_string(directory.join(".environment")).is_ok_and(|env| {
        env.lines()
            .any(|line| line.strip_prefix("LOCKYARD_TOKEN=") == Some(BEARER))
    });
    assert!(
        fs::symlink_metadata(&directory)
            .is_err_and(|err| err.kind() == std::io::ErrorKind::NotFound),
        "{:?} ({:?}): runtime-secrets still exists (bearer in .environment: {bearer_on_disk})",
        record.state,
        record.patch_error,
    );
}

#[test]
fn bound_bearer_coexists_with_runner_secrets() {
    isolated(
        "repository_bearer::bound_bearer_coexists_with_runner_secrets",
        |root| {
            let (mut config, token) = cloud_fixture(root, WORKSPACE);
            add_runner_secrets(root, &mut config);
            fs::write(root.join("pause-hash-object"), "").unwrap();
            let (executor, request, job) = submit(root, config, 10);

            wait_for_marker(&executor, &request, &root.join("entered-hash-object"));
            let staged_during_setup = job.join("runtime-secrets").exists();
            // Rotate after the early binding check. The job must stage the already approved bytes.
            fs::write(&token, ROTATED).unwrap();
            fs::write(root.join("release-hash-object"), "").unwrap();
            let count = root.join("authorization-count");
            wait_for_marker(&executor, &request, &count);
            assert_eq!(fs::read_to_string(count).unwrap(), "1");
            assert!(
                !staged_during_setup,
                "secrets staged before checkout setup finished"
            );

            let directory = job.join("runtime-secrets");
            let envfile = directory.join(".environment");
            let binding = directory.join(".project-key-bindings.toml");
            let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&directory), 0o700);
            for path in [
                envfile.as_path(),
                binding.as_path(),
                &directory.join("file-secret"),
                &directory.join("environment-secret"),
            ] {
                assert_eq!(mode(path), 0o600, "{}", path.display());
            }
            assert!(fs::read(directory.join("file-secret")).unwrap() == b"fixture-file-value");
            assert!(
                fs::read(directory.join("environment-secret")).unwrap()
                    == b"fixture-environment-value"
            );
            let environment = fs::read_to_string(&envfile).unwrap();
            let mut entries: Vec<_> = environment.lines().collect();
            entries.sort_unstable();
            assert!(
                entries
                    == [
                        "FIXTURE_FORWARDED=fixture-forwarded-value",
                        "FIXTURE_SECRET=fixture-environment-value",
                        "LOCKYARD_CREDENTIALS=/run/lockyard-secrets/.project-key-bindings.toml",
                        "LOCKYARD_TOKEN=synthetic-repository-bearer",
                    ],
                "expected exactly one entry for every configured environment name"
            );
            lockyard_core::credentials::require_binding_in(&binding, URL, WORKSPACE, BEARER)
                .unwrap();
            assert!(
                lockyard_core::credentials::require_binding_in(&binding, URL, WORKSPACE, ROTATED)
                    .is_err()
            );

            fs::write(root.join("release-runtime"), "").unwrap();
            let record = finished(&executor, &request.id);
            assert_eq!(record.state, JobState::Succeeded, "{record:?}");
            assert_eq!(record.exit_code, Some(0));
            assert!(!directory.exists());
        },
    );
}

fn abort_setup(root: &Path, phase: &str, cancel: bool, expected: JobState) {
    let (config, _) = cloud_fixture(root, WORKSPACE);
    fs::write(root.join(format!("pause-{phase}")), "").unwrap();
    let (executor, request, job) = submit(root, config, if cancel { 10 } else { 1 });
    let starting = wait_for_marker(&executor, &request, &root.join(format!("entered-{phase}")));
    assert_eq!(starting.state, JobState::Starting);
    assert_eq!(starting.worktree.is_some(), phase == "hash-object");
    if cancel {
        assert_eq!(
            executor.cancel(&request.id, &caller()).unwrap().state,
            JobState::Starting
        );
        if phase == "hash-object" {
            fs::write(root.join("release-hash-object"), "").unwrap();
        }
    }
    let record = finished(&executor, &request.id);
    assert_eq!(record.state, expected, "{record:?}");
    assert_eq!(
        record.patch_error.as_deref(),
        Some(if phase == "worktree" {
            "job_setup_incomplete"
        } else {
            "job_not_started"
        })
    );
    assert_no_runtime_bearer(root, &job, &record);
    assert_eq!(executor.submit(request, &caller()).unwrap().state, expected);
}

#[test]
fn cancellation_during_worktree_keeps_bearer_off_disk() {
    isolated(
        "repository_bearer::cancellation_during_worktree_keeps_bearer_off_disk",
        |root| {
            abort_setup(root, "worktree", true, JobState::Cancelled);
        },
    );
}

#[test]
fn timeout_during_worktree_keeps_bearer_off_disk() {
    isolated(
        "repository_bearer::timeout_during_worktree_keeps_bearer_off_disk",
        |root| {
            abort_setup(root, "worktree", false, JobState::TimedOut);
        },
    );
}

#[test]
fn cancellation_after_worktree_keeps_bearer_off_disk() {
    isolated(
        "repository_bearer::cancellation_after_worktree_keeps_bearer_off_disk",
        |root| {
            abort_setup(root, "hash-object", true, JobState::Cancelled);
        },
    );
}

#[test]
fn cloud_job_succeeds_after_worktree_delay() {
    isolated(
        "repository_bearer::cloud_job_succeeds_after_worktree_delay",
        |root| {
            let (config, _) = cloud_fixture(root, WORKSPACE);
            fs::write(root.join("pause-hash-object"), "").unwrap();
            let (executor, request, job) = submit(root, config, 1);
            let starting = wait_for_marker(&executor, &request, &root.join("entered-hash-object"));
            assert_eq!(starting.state, JobState::Starting);
            assert!(starting.worktree.is_some());

            // Keep post-checkout setup blocked past the worktree's one-second budget.
            thread::sleep(Duration::from_millis(1200));
            let secrets = job.join("runtime-secrets");
            assert!(!secrets.exists());
            fs::write(root.join("release-runtime"), "").unwrap();
            fs::write(root.join("release-hash-object"), "").unwrap();

            let record = finished(&executor, &request.id);
            assert_eq!(
                record.state,
                JobState::Succeeded,
                "error={:?}, patch_error={:?}, workload started={}",
                record.error_code,
                record.patch_error,
                root.join("workload-started").exists()
            );
            assert_eq!(record.exit_code, Some(0));
            assert!(root.join("workload-started").exists());
            assert_eq!(
                fs::read_to_string(root.join("authorization-count")).unwrap(),
                "1"
            );
            assert!(!secrets.exists());
        },
    );
}

#[test]
fn conflicting_pair_is_denied_before_worktree_and_authorization() {
    isolated(
        "repository_bearer::conflicting_pair_is_denied_before_worktree_and_authorization",
        |root| {
            let (config, _) = cloud_fixture(root, "different-workspace");
            let (executor, request, job) = submit(root, config, 10);
            let record = finished(&executor, &request.id);
            assert_eq!(record.state, JobState::Failed);
            assert_eq!(
                record.error_code.as_deref(),
                Some("cloud_token_file_requires_matching_binding")
            );
            assert!(!job.join("runtime-config").exists());
            assert!(!job.join("repository.git").exists());
            assert!(!job.join("worktree").exists());
            assert_no_runtime_bearer(root, &job, &record);
        },
    );
}

#[test]
fn protected_bearer_environment_names_are_rejected() {
    let root = tempfile::tempdir().unwrap();
    let (mut config, _) = cloud_fixture(root.path(), WORKSPACE);
    add_runner_secrets(root.path(), &mut config);
    for name in [
        "LOCKYARD_TOKEN",
        "LOCKYARD_CREDENTIALS",
        "LOCKYARD_TOKEN_FILE",
        "LOCKYARD_URL",
        "LOCKYARD_WORKSPACE",
    ] {
        let mut passthrough = config.clone();
        passthrough
            .runners
            .get_mut("python")
            .unwrap()
            .env_passthrough = vec![name.into()];
        assert!(
            matches!(Executor::new(passthrough), Err(error) if error.0 == "invalid_runner_profile")
        );

        let mut secret = config.clone();
        secret.runners.get_mut("python").unwrap().secrets[1].environment = Some(name.into());
        assert!(
            matches!(Executor::new(secret), Err(error) if error.0 == "invalid_secret_environment_name")
        );
    }
}
