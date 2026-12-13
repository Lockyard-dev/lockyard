// Copyright 2026 The Lockyard Authors. Licensed under the Apache License, Version 2.0.

use super::*;
use lockyard_core::paths::nfc_path;

pub(super) fn run_hook(command: HookCommand, agent: Option<String>, cwd: &Path) -> Result<Output> {
    if let HookCommand::Check { path } = &command {
        let agent = resolve_agent(agent.as_ref())?;
        let opened = open::open(cwd, Some(&agent))?;
        let path = opened.zone_path(cwd, path)?;
        let mut checks =
            opened
                .backend
                .check(&agent, std::slice::from_ref(&path), None, now_ms())?;
        if checks.len() != 1 || nfc_path(&checks[0].path) != path {
            return Err(Error::Unavailable(
                "the zone check did not answer this path".into(),
            ));
        }
        let check = checks.pop().expect("one path checked above");
        match check.status {
            CheckStatus::Held => {
                return match check.holder {
                    Some(holder) => Err(Error::Conflict(vec![holder])),
                    None => Err(Error::Contended(format!("{path} is held"))),
                };
            }
            CheckStatus::Unknown => {
                return Err(Error::Unavailable(
                    "the zone view is not fresh enough to check this edit".into(),
                ));
            }
            CheckStatus::Free | CheckStatus::Own => {}
        }
        return output(&json!({"free": true}), "free");
    }
    let tool = match command {
        HookCommand::Claude => hook::Tool::Claude,
        HookCommand::Codex => hook::Tool::Codex,
        HookCommand::Cursor => hook::Tool::Cursor,
        HookCommand::Check { .. } => unreachable!(),
    };
    let mut input = String::new();
    let read = std::io::stdin().read_to_string(&mut input);
    let mut out = std::io::stdout().lock();
    let answer = if tool == hook::Tool::Codex && read.is_err() {
        hook::run(tool, "", None, cwd, now_ms(), &mut out)
    } else {
        read.map_err(Error::Io).and_then(|_| {
            hook::run(
                tool,
                &input,
                agent.or_else(env_agent_explicit),
                cwd,
                now_ms(),
                &mut out,
            )
        })
    };
    // Parsed PreToolUse edits turn failed checks into permission denials in hook::run.
    // Mail and presence stay advisory; keep their failures visible for troubleshooting.
    if let Err(error) = answer {
        eprintln!("lockyard hook: {error}");
    }
    output(&Value::Null, "")
}

pub(super) fn setup(client: SetupClient) -> String {
    let server = setup::merge::mcp_snippet(matches!(client, SetupClient::Claude));
    let mut sections = match client {
        SetupClient::Claude => vec![
            format!("Add to .claude/settings.json:\n{}", hook::SETTINGS),
            format!("Add to .mcp.json:\n{server}"),
        ],
        SetupClient::Codex => vec![
            "Add to ~/.codex/config.toml:\n[mcp_servers.lockyard]\ncommand = \"lockyard\"\nargs = [\"mcp\"]"
                .to_string(),
            format!("Add to .codex/hooks.json:\n{}\n{}", setup::merge::codex_hooks_set("hooks.json", None).unwrap_or_default(), setup::CODEX_HOOK_SCOPE),
        ],
        SetupClient::Cursor => vec![format!("Add to .cursor/mcp.json:\n{server}")],
    };
    if matches!(client, SetupClient::Cursor) {
        sections.push("Set LOCKYARD_AGENT to a unique name for each agent.".to_string());
    }
    sections.join("\n\n")
}

pub(super) fn onboarding_output(mut data: Value) -> Result<Output> {
    if let Some(checks) = data.get_mut("checks").and_then(Value::as_array_mut) {
        for check in checks {
            check["check"] = check["name"].clone();
            check["ok"] = json!(check["state"] != "failed");
            check["detail"] = check["message"].clone();
        }
    }
    let mut result = output(&data, onboarding::text(&data))?;
    if data["ok"] == false {
        result.exit = EXIT_FAILURE;
    }
    Ok(result)
}

/// The clients a run covers: the named ones, or every one found in this project and home.
pub(super) fn chosen_clients(args: &SetupArgs, site: &setup::Site) -> Result<Vec<setup::Client>> {
    if args.clients.iter().any(|name| name == "all") {
        return Ok(setup::ALL.to_vec());
    }
    if args.clients.is_empty() {
        return Ok(setup::ALL
            .into_iter()
            .filter(|client| client.installed(site))
            .collect());
    }
    args.clients
        .iter()
        .map(|name| {
            setup::Client::parse(name).ok_or_else(|| {
                Error::Invalid(format!(
                    "unknown client {name:?}: use claude, codex, cursor, gemini, copilot or all"
                ))
            })
        })
        .collect()
}

pub(super) fn run_setup(args: SetupArgs, cwd: &Path) -> Result<Output> {
    if let Some(client) = args.client {
        if args.dry_run || args.uninstall || args.print {
            return Err(Error::Invalid("use --preview/--remove with positional CLIENT, or --client CLIENT for legacy setup options".into()));
        }
        if !(args.apply || args.check || args.remove || args.preview) {
            let text = setup(client);
            return output(&json!({"setup": text}), text);
        }
        let client = match client {
            SetupClient::Claude => "claude",
            SetupClient::Codex => "codex",
            SetupClient::Cursor => "cursor",
        };
        let action = if args.apply {
            onboarding::SetupAction::Apply
        } else if args.check {
            onboarding::SetupAction::Check
        } else if args.remove {
            onboarding::SetupAction::Remove
        } else {
            onboarding::SetupAction::Preview
        };
        return onboarding_output(onboarding::setup(cwd, client, action)?);
    }
    // Setup configures one project, so it needs one: the files it writes name this folder.
    let root = lockyard_core::paths::find_root(cwd).ok_or(Error::NoProject)?;
    let site = setup::Site::discover(&root)?;
    let clients = chosen_clients(&args, &site)?;
    if args.print {
        let text = clients
            .iter()
            .map(|client| format!("# {}\n{}", client.label(), client.snippet(&site)))
            .collect::<Vec<_>>()
            .join("\n\n");
        return output(&json!({"setup": text}), text);
    }
    let changes = setup::plan(&clients, &site, args.uninstall)?;
    let done = setup::apply(&changes, args.dry_run)?;
    let mut text = setup::describe(&done, args.dry_run);
    if !args.dry_run && !args.uninstall && !done.is_empty() {
        text.push_str("\n\nRestart the clients you had open.");
        if clients
            .iter()
            .any(|client| !matches!(client, setup::Client::Claude | setup::Client::Codex))
        {
            text.push_str(
                " Set LOCKYARD_AGENT to a unique name for each Cursor, Gemini or Copilot agent.",
            );
        }
        if clients.contains(&setup::Client::Codex) {
            text.push(' ');
            text.push_str(setup::CODEX_HOOK_SCOPE);
        }
    }
    if !args.uninstall {
        for change in changes
            .iter()
            .filter(|change| change.client == setup::Client::Claude && change.part == "mcp")
        {
            if let Some(config) = change
                .before
                .as_deref()
                .and_then(|source| serde_json::from_str::<Value>(source).ok())
                && let Some(warning) =
                    setup::merge::claude_env_warning(&config["mcpServers"]["lockyard"]["env"])
            {
                // Stderr keeps the warning visible in both text and JSON modes.
                eprintln!("lockyard setup: {warning}");
            }
        }
    }
    output(&setup::as_json(&done), text)
}

pub(super) fn run_doctor(cwd: &Path, agent: Option<&String>) -> Result<Output> {
    use lockyard_core::config::{Config, Mode};
    let mut findings = Vec::new();
    let root = lockyard_core::paths::find_root(cwd);
    let Some(root) = root else {
        findings.push(setup::Finding::missing_project(cwd));
        return doctor_output(findings);
    };
    findings.push(setup::Finding::ok_check(
        "project",
        format!("{} holds the Lockyard store", root.display()),
    ));
    match Store::open(&root).and_then(|mut store| {
        // A read-only store would fail only at the first claim, which is the worst moment.
        lockyard_core::Backend::touch_agent(&mut store, "lockyard-doctor", now_ms())
    }) {
        Ok(()) => findings.push(setup::Finding::ok_check("store", "writable")),
        Err(error) => findings.push(setup::Finding::failed("store", error.to_string())),
    }
    let name = agent.cloned().or_else(env_agent);
    findings.push(match &name {
        Some(name) => setup::Finding::ok_check("agent name", name.to_string()),
        None => setup::Finding::failed(
            "agent name",
            "unset: export LOCKYARD_AGENT=<name> so your work is attributed",
        ),
    });

    let config = Config::load(&root)?;
    for (label, source) in crate::onboarding::project_sources(&root, &config, name.as_deref()) {
        findings.push(setup::Finding::ok_check(label, source));
    }
    if config.mode == Mode::Cloud {
        let cloud = cloud_finding(&config, name.as_deref());
        findings.push(
            match lockyard_core::config::token_source_for(
                config.url.as_deref().unwrap_or(""),
                config.workspace.as_deref().unwrap_or(""),
                name.as_deref().unwrap_or("lockyard-cli"),
            ) {
                Ok(source) => setup::Finding::ok_check("selected key", source),
                Err(_) => setup::Finding::failed("selected key", "Selection state is unavailable."),
            },
        );
        for (label, mcp) in [("Claude key (CLI)", false), ("Claude key (MCP)", true)] {
            findings.push(
                match lockyard_core::config::claude_key_reason_for(
                    config.url.as_deref().unwrap_or(""),
                    config.workspace.as_deref().unwrap_or(""),
                    name.as_deref().unwrap_or("lockyard-cli"),
                    mcp,
                ) {
                    Ok(reason) => setup::Finding::ok_check(label, reason),
                    Err(_) => setup::Finding::failed(label, "selection state is unavailable"),
                },
            );
        }
        if cloud.ok
            && let Ok((url, workspace)) = open::endpoint(&config)
        {
            match open::default_token_role(&url, &workspace, Duration::from_millis(500)).as_deref() {
                Some("agent") => {}
                Some(_) => findings.push(setup::Finding::failed(
                    "default token",
                    "ключ по умолчанию должен быть ключом агента",
                )),
                None => findings.push(setup::Finding::ok_check(
                    "default token",
                    "Роль не подтверждена. В стандартном файле должен быть ключ агента, lead/owner храните отдельно.",
                )),
            }
        }
        findings.push(cloud);
    } else {
        findings.push(setup::Finding::ok_check(
            "local_store",
            "Project storage is available.",
        ));
    }

    let site = setup::Site::discover(&root)?;
    let detected: Vec<setup::Client> = setup::ALL
        .into_iter()
        .filter(|client| client.installed(&site))
        .collect();
    if detected.is_empty() {
        // Not a failure: Lockyard is useful from the command line with no agent tool installed.
        findings.push(setup::Finding::ok_check(
            "clients",
            "none detected; name one with `lockyard setup --client <name>`",
        ));
    }
    for client in detected {
        findings.extend(setup::inspect(client, &site)?);
    }

    findings.push(setup::Finding::ok_check(
        "file watch",
        format!(
            "{} (events accelerate; a 10s reconcile is the source of truth)",
            monitor::backend_name(&root)
        ),
    ));
    if let Ok(store) = Store::open(&root) {
        let recent = store.unannounced(now_ms().saturating_sub(24 * 60 * 60 * 1000))?;
        if recent.is_empty() {
            findings.push(setup::Finding::ok_check(
                "outside writes",
                "none recorded in the last day",
            ));
        } else {
            findings.push(setup::Finding::failed(
                "outside writes",
                format!(
                    "{} path(s) changed under a claim without a hook — detection only, see `lockyard status`",
                    recent.len()
                ),
            ));
        }
    }

    doctor_output(findings)
}

/// Probe a trusted cloud project only after local validation. Report fixed categories.
fn cloud_finding(config: &lockyard_core::config::Config, agent: Option<&str>) -> setup::Finding {
    let Ok((url, workspace)) = open::endpoint(config) else {
        return setup::Finding::failed("cloud", "Cloud configuration is incomplete.");
    };
    if open::trusted_url(&url).is_err() {
        return setup::Finding::failed(
            "cloud",
            "The configured URL must be trusted with lockyard cloud trust.",
        );
    }
    let session = agent.unwrap_or("lockyard-doctor");
    let binding = lockyard_core::config::optional_session_token(&url, &workspace, session);
    if !matches!(binding, Ok(Some(_))) {
        return setup::Finding::failed("cloud", crate::onboarding::binding_detail(&binding));
    }
    let result = open::direct_client_for_session(&url, &workspace, session).and_then(|client| {
        use lockyard_cloud_client::{Call, Transport};
        Ok(client.call(&Call::get(session, "/api/v1/presence".into()))?)
    });
    match result {
        Ok(_) => setup::Finding::ok_check("cloud", "The server answered the authenticated check."),
        Err(_) => setup::Finding::failed("cloud", "The authenticated server check failed."),
    }
}

pub(super) fn doctor_output(findings: Vec<setup::Finding>) -> Result<Output> {
    let text = findings
        .iter()
        .map(|finding| {
            format!(
                "{} {:<24} {}",
                if finding.ok { "ok  " } else { "FAIL" },
                finding.check,
                finding.detail
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    let healthy = findings.iter().all(|finding| finding.ok);
    let checks: Vec<Value> = findings
        .iter()
        .map(|finding| {
            json!({
                "ok": finding.ok, "check": finding.check, "detail": finding.detail,
                "name": finding.check, "state": if finding.ok { "ok" } else { "failed" },
                "message": finding.detail,
            })
        })
        .collect();
    let network_authorization_verified = findings
        .iter()
        .any(|finding| finding.check == "cloud" && finding.ok);
    let mut out = output(
        &json!({"ok": healthy, "checks": checks, "smoke": null, "network_authorization_verified": network_authorization_verified, "build": lockyard_core::build_info()}),
        format!("Lockyard {}\n{text}", lockyard_core::BUILD_VERSION),
    )?;
    if !healthy {
        out.exit = EXIT_FAILURE;
    }
    Ok(out)
}
