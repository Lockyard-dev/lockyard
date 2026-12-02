// Copyright 2026 The Lockyard Authors. Licensed under the Apache License, Version 2.0.

    #[test]
    fn the_default_surface_lists_compact_tools_and_full_lists_them_all() {
        let dir = project();
        let compact = listed(Surface::Compact, &dir);
        assert_eq!(
            compact,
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
            ]
        );
        let full = listed(Surface::Full, &dir);
        assert!(
            full.len() >= 61,
            "the full surface lost tools: {}",
            full.len()
        );
        for name in ["zone_claim", "msg_inbox", "task_submit", "work_offer"] {
            assert!(full.contains(&name.to_string()), "{name}");
        }
        // A compact description costs the model context on every turn; keep them one line.
        for tool in tools(Surface::Compact) {
            let description = tool["description"].as_str().unwrap();
            let limit = match tool["name"].as_str() {
                Some("start_work") => 200, // Includes the required idle-release warning.
                Some("finish_work") => 160, // Explains the explicit bulk-release opt-in.
                Some("task_add") => 180, // Required P0 category list and area fallback.
                _ => 110,
            };
            assert!(description.len() <= limit && !description.contains('\n'), "{description}");
        }
    }

    #[test]
    fn compact_task_creation_requires_an_explicit_nonempty_area() {
        let dir = project();
        for arguments in [
            json!({"title": "ship"}),
            json!({"title": "ship", "area": null}),
            json!({"title": "ship", "area": ""}),
            json!({"title": "ship", "area": "  "}),
            json!({"title": "ship", "area": 42}),
        ] {
            let response = handle(
                &json!({
                    "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": "task_add", "arguments": arguments}
                }),
                Some("lead"), dir.path(), Surface::Compact,
            ).unwrap();
            assert_eq!(response["result"]["isError"], true);
            assert!(text(&response["result"]).contains("requires a non-empty area"));
        }
        // Full integrations retain their existing optional-area behavior.
        let added = call(&dir, "lead", "task_add", json!({"title": "legacy"}));
        assert_eq!(added["isError"], false);
        let listed = call(&dir, "lead", "task_list", json!({}));
        assert_eq!(
            listed["structuredContent"]["tasks"].as_array().unwrap().len(),
            1
        );
    }

    fn compact_call(dir: &tempfile::TempDir, agent: &str, name: &str, arguments: Value) -> Value {
        handle(
            &json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": name, "arguments": arguments}
            }),
            Some(agent), dir.path(), Surface::Compact,
        ).unwrap()["result"].clone()
    }

    #[test]
    fn compact_local_task_creation_uses_the_explicit_general_area_prefix() {
        let dir = project();
        let added = compact_call(
            &dir, "lead", "task_add", json!({"title": "local task", "area": "general"}),
        );
        assert_eq!(added["isError"], false, "{}", text(&added));
        assert_eq!(added["structuredContent"]["id"], "D-1");
        let listed = call(&dir, "lead", "task_list", json!({}));
        let tasks = listed["structuredContent"]["tasks"].as_array().unwrap();
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0]["id"], "D-1");
        assert_eq!(tasks[0]["title"], "local task");
    }

    #[test]
    fn task_text_search_returns_a_filtered_cyrillic_phrase_and_cursor() {
        let dir = project();
        for body in [
            "ЁЖ ждёт РЕШЕНИЕ ВЛАДЕЛЬЦА.",
            "решение владельца получено",
            "решение принято другим владельцем",
        ] {
            let added = call(
                &dir,
                "lead",
                "task_add",
                json!({"title": "Задача", "body": body}),
            );
            assert_eq!(added["isError"], false, "{added}");
        }
        let mut args = json!({
            "action": "search", "q": "решение владельца", "status": "open", "prefix": "D", "limit": 1
        });
        let first = compact_call(&dir, "lead", "tasks", args.clone());
        assert_eq!(first["isError"], false, "{first}");
        let first = &first["structuredContent"];
        assert_eq!(first["tasks"][0]["id"], "D-2");
        assert_eq!(first["tasks"][0]["snippet"], "решение владельца получено");
        args["cursor"] = first["cursor"].clone();
        assert!(args["cursor"].is_string(), "{first}");
        let next = compact_call(&dir, "lead", "tasks", args);
        assert_eq!(next["isError"], false, "{next}");
        let next = &next["structuredContent"];
        assert_eq!(next["tasks"][0]["id"], "D-1");
        assert_eq!(next["tasks"][0]["snippet"], "ЁЖ ждёт РЕШЕНИЕ ВЛАДЕЛЬЦА.");
        assert!(next["cursor"].is_null(), "{next}");

        let folded = compact_call(
            &dir,
            "lead",
            "tasks",
            json!({"action":"search","q":"еж ждет","author":" \t "}),
        );
        assert_eq!(
            folded["structuredContent"]["tasks"][0]["id"], "D-1",
            "{folded}"
        );
        for args in [
            json!({"action":"search","q":" "}),
            json!({"action":"search","q":"еж","limit":0}),
            json!({"action":"search","q":"еж","cursor":"invalid"}),
        ] {
            let result = compact_call(&dir, "lead", "tasks", args);
            assert_eq!(result["isError"], true, "{result}");
        }
    }

    #[test]
    fn task_text_search_compact_list_announces_remaining_ready_tasks() {
        let dir = project();
        let mut store = Store::open(dir.path()).unwrap();
        for n in 1..=101 {
            store.add_task("lead", "Ready", "", n).unwrap();
        }
        let listed = compact_call(&dir, "lead", "tasks", json!({"action":"list"}));
        assert_eq!(listed["isError"], false, "{listed}");
        let text: Value = serde_json::from_str(listed["content"][0]["text"].as_str().unwrap()).unwrap();
        assert!(text.is_array(), "the first text item must be a task array");
        assert_eq!(text, listed["structuredContent"]["tasks"]);
        let more: Value = serde_json::from_str(listed["content"][1]["text"].as_str().unwrap()).unwrap();
        assert_eq!(more, json!({"has_more":true}));
        let listed = &listed["structuredContent"];
        assert_eq!(listed["tasks"].as_array().unwrap().len(), 100);
        assert_eq!(listed["has_more"], true);
    }

    #[test]
    fn start_work_forwards_task_lease_ttl_with_and_without_paths() {
        for with_paths in [false, true] {
            let dir = project();
            let added = call(&dir, "lead", "task_add", json!({"title": "ttl regression"}));
            let id = &added["structuredContent"]["id"];
            assert!(id.is_string(), "{added}");
            let mut args = json!({"task": id});
            if with_paths {
                args["paths"] = json!(["src"]);
            }
            for ttl in [0, 241] {
                args["ttl"] = json!(ttl);
                let result = compact_call(&dir, "worker", "start_work", args.clone());
                assert_eq!(result["isError"], true, "start_work accepted ttl {ttl}: {result}");
                assert_eq!(text(&result), "ttl must be 1 to 240 minutes");
            }
            let shown = compact_call(&dir, "worker", "tasks", json!({"action": "show", "id": id}));
            assert_eq!(shown["structuredContent"]["task"]["status"], "open");
            args["ttl"] = json!(1);
            let result = compact_call(&dir, "worker", "start_work", args);
            assert_eq!(result["isError"], false, "{}", text(&result));
            let lease = &result["structuredContent"]["task"];
            let until = lease["lease_until"].as_i64().unwrap();
            let updated = lease["updated_at"].as_i64().unwrap();
            assert_eq!(until - updated, 60_000, "{lease}");
        }
    }

    #[test]
    fn compact_renewal_validates_optional_fence_and_bounds_ttl_in_minutes() {
        let dir = project();
        for (arguments, expected) in [
            (json!({"fence": "1"}), "fence must be an integer"),
            (json!({"fence": true}), "fence must be an integer"),
            (json!({"ttl": 0}), "ttl must be 1 to 240 minutes"),
            (json!({"ttl": 241}), "ttl must be 1 to 240 minutes"),
        ] {
            let response = compact_call(&dir, "lead", "zone_renew", arguments);
            assert_eq!(response["isError"], true);
            assert_eq!(text(&response), expected);
        }
    }

    #[test]
    fn full_local_renewal_keeps_its_existing_fence_refusal() {
        let dir = project();
        let started = call(&dir, "lead", "start_work", json!({"paths": ["src"]}));
        assert_eq!(started["isError"], false);
        let id = started["structuredContent"]["claim"]["id"].as_i64().unwrap();
        let refused = call(&dir, "lead", "zone_renew", json!({"id": id, "fence": 0}));
        assert_eq!(refused["isError"], true);
        assert!(text(&refused).starts_with("a fence needs cloud mode."));
        let renewed = call(&dir, "lead", "zone_renew", json!({"id": id}));
        assert_eq!(renewed["isError"], false);
        assert_eq!(renewed["structuredContent"]["renewed"], 1);
    }

    #[test]
    fn compact_local_renewal_extends_a_live_claim_without_a_cloud_fence() {
        for fence in [None, Some(json!(null)), Some(json!(0))] {
            let dir = project();
            let started = compact_call(
                &dir, "lead", "start_work", json!({"paths": ["src"], "ttl": 1}),
            );
            assert_eq!(started["isError"], false, "{}", text(&started));
            let claim = &started["structuredContent"]["claim"];
            let id = claim["id"].as_i64().unwrap();
            let original_expiry = claim["expires_at"].as_i64().unwrap();
            let mut arguments = json!({"id": id});
            if let Some(fence) = fence {
                arguments["fence"] = fence;
            }
            let before = crate::now_ms();
            let renewed = compact_call(&dir, "lead", "zone_renew", arguments);
            let after = crate::now_ms();
            assert_eq!(renewed["isError"], false, "{}", text(&renewed));
            assert_eq!(renewed["structuredContent"]["renewed"], 1);
            let claims = call(&dir, "lead", "zone_list", json!({}));
            let stored = &claims["structuredContent"][0];
            assert_eq!(stored["id"], id);
            assert_eq!(stored["session"], "lead");
            let expiry = stored["expires_at"].as_i64().unwrap();
            assert!(expiry > original_expiry);
            assert!((before + 30 * 60_000..=after + 30 * 60_000).contains(&expiry));
        }
    }

    #[test]
    fn the_surface_comes_from_the_flag_then_the_environment_then_the_default() {
        let _guard = lockyard_core::test_env_lock();
        assert_eq!(Surface::choose(Some("full")).unwrap(), Surface::Full);
        assert_eq!(Surface::choose(Some("compact")).unwrap(), Surface::Compact);
        assert!(Surface::choose(Some("some")).is_err());
        // SAFETY: single-threaded test process; the variable is removed before it returns.
        unsafe { std::env::set_var("LOCKYARD_MCP_TOOLS", "full") };
        assert_eq!(Surface::choose(None).unwrap(), Surface::Full);
        assert_eq!(
            Surface::choose(Some("compact")).unwrap(),
            Surface::Compact,
            "the flag wins over the environment"
        );
        unsafe { std::env::remove_var("LOCKYARD_MCP_TOOLS") };
        assert_eq!(Surface::choose(None).unwrap(), Surface::Compact);
    }

    #[test]
    fn start_work_claims_and_is_still_refused_when_another_agent_holds_the_path() {
        let dir = project();
        let started = call(
            &dir,
            "a",
            "start_work",
            json!({"paths": ["src"], "note": "auth"}),
        );
        assert_eq!(started["isError"], false);
        assert!(text(&started).contains("\"unread\":0"));
        let refused = call(&dir, "b", "start_work", json!({"paths": ["src/api"]}));
        assert_eq!(refused["isError"], true);
        assert!(text(&refused).contains("held by a"));
    }

    #[test]
    fn compact_start_work_accepts_handover_and_requires_a_target() {
        let dir = project();
        let no_args = call(&dir, "a", "start_work", json!({}));
        assert_eq!(no_args["isError"], true);
        assert!(text(&no_args).contains("needs paths or zones"));
        let opened = call(&dir, "a", "start_work", json!({"paths": ["src"]}));
        let id: i64 = serde_json::from_str::<Value>(text(&opened)).unwrap()["claim"]["id"]
            .as_i64()
            .unwrap();
        let accepted = call(&dir, "b", "start_work", json!({"handover_id": id}));
        assert_eq!(
            accepted["isError"], true,
            "local mode has no handover offers"
        );
    }

    #[test]
    fn compact_start_work_can_claim_a_task_without_paths() {
        let dir = project();
        call(&dir, "lead", "task_add", json!({"title": "ship"}));
        let started = call(&dir, "worker", "start_work", json!({"task": "D-1"}));
        assert_eq!(started["isError"], false);
        assert!(text(&started).contains("\"status\":\"claimed\""));
    }

    #[test]
    fn status_only_returns_the_callers_claims() {
        let dir = project();
        call(&dir, "a", "start_work", json!({"paths": ["src"]}));
        call(&dir, "b", "start_work", json!({"paths": ["docs"]}));
        let status = call(&dir, "a", "status", json!({}));
        let parsed: Value = serde_json::from_str(text(&status)).unwrap();
        assert!(
            parsed["claims"]
                .as_array()
                .unwrap()
                .iter()
                .all(|c| c["session"] == "a")
        );
    }

    #[test]
    fn registry_task_ids_are_strings_after_legacy_integer_ingress() {
        let dir = project();
        call(&dir, "lead", "task_add", json!({"title":"canonical"}));
        let shown = call(&dir, "lead", "task_show", json!({"id":1}));
        assert_eq!(shown["isError"], false);
        assert_eq!(serde_json::from_str::<Value>(text(&shown)).unwrap()["task"]["id"], "D-1");
        let error = call(&dir, "lead", "task_show", json!({"id": 12}));
        assert!(text(&error).contains("D-12"));
        let compact = tools(Surface::Compact);
        let start = compact
            .iter()
            .find(|tool| tool["name"] == "start_work")
            .unwrap();
        assert_eq!(start["inputSchema"]["properties"]["task"]["type"], "string");
        let finish = compact
            .iter()
            .find(|tool| tool["name"] == "finish_work")
            .unwrap();
        assert_eq!(
            finish["inputSchema"]["properties"]["task"]["type"],
            "string"
        );
    }

    #[test]
    fn compact_registry_list_and_bulk_close_use_string_ids_idempotently() {
        let dir = project();
        call(&dir, "lead", "task_add", json!({"title": "ship"}));
        let listed = call(&dir, "worker", "tasks", json!({"action": "list"}));
        assert!(text(&listed).contains("\"id\":\"D-1\""));
        let first = call(
            &dir,
            "lead",
            "task_bulk",
            json!({"ids": ["D-1"], "evidence": "owner decision"}),
        );
        let second = call(
            &dir,
            "lead",
            "task_bulk",
            json!({"ids": ["D-1"], "evidence": "owner decision"}),
        );
        assert_eq!(first["isError"], false);
        assert_eq!(second["isError"], false);
        assert!(text(&second).contains("cancelled"));
    }

    #[test]
    fn compact_handover_schema_allows_implicit_claim_selection() {
        let definition = tools(Surface::Compact)
            .into_iter()
            .find(|tool| tool["name"] == "handover")
            .unwrap();
        assert_eq!(definition["inputSchema"]["required"], json!(["to"]));
    }

    #[test]
    fn finish_without_id_reports_the_claim_ids_it_releases() {
        let dir = project();
        call(&dir, "a", "start_work", json!({"paths": ["src"]}));
        let finished = call(&dir, "a", "finish_work", json!({}));
        let answer: Value = serde_json::from_str(text(&finished)).unwrap();
        assert_eq!(answer["released"], 1);
        assert_eq!(answer["released_ids"], json!([1]));
    }

    #[test]
    fn finish_without_claims_reports_zero() {
        let dir = project();
        let finished = compact_call(&dir, "worker", "finish_work", json!({}));
        assert_eq!(finished["isError"], false, "{finished}");
        assert_eq!(finished["structuredContent"]["released"], 0);
        assert_eq!(finished["structuredContent"]["released_ids"], json!([]));
    }

    #[test]
    fn ambiguous_finish_refuses_before_submitting_the_task() {
        let dir = project();
        call(&dir, "lead", "task_add", json!({"title": "ship"}));
        call(&dir, "worker", "start_work", json!({"paths": ["src"], "task": "D-1"}));
        call(&dir, "worker", "start_work", json!({"paths": ["docs"]}));
        for arguments in [json!({"task": "D-1", "evidence": "abc123:src/lib.rs"}), json!({"id": 1, "all": true, "task": "D-1", "evidence": "abc123:src/lib.rs"})] {
            let refused = compact_call(&dir, "worker", "finish_work", arguments);
            assert_eq!(refused["isError"], true, "{refused}");
            let tasks = call(&dir, "worker", "task_list", json!({}));
            let listed = &tasks["structuredContent"]["tasks"];
            assert!(
                listed.as_array().unwrap().iter().any(|task| {
                    task["id"] == "D-1" && task["status"] == "claimed"
                }),
                "{tasks}"
            );
            let status = compact_call(&dir, "worker", "status", json!({}));
            assert_eq!(status["structuredContent"]["claims"].as_array().unwrap().len(), 2);
        }
        let refused = compact_call(&dir, "worker", "finish_work", json!({}));
        assert!(text(&refused).contains('1') && text(&refused).contains('2'));
        assert!(text(&refused).contains("id") && text(&refused).contains("all: true"));
        let finished = compact_call(&dir, "worker", "finish_work", json!({"all": true}));
        assert_eq!(finished["isError"], false, "{finished}");
        assert_eq!(finished["structuredContent"]["released"], 2);
        assert_eq!(finished["structuredContent"]["released_ids"], json!([1, 2]));
    }

    #[test]
    fn local_handover_requires_a_claim_id_when_multiple_are_owned() {
        let dir = project();
        call(&dir, "receiver", "msg_inbox", json!({}));
        call(&dir, "worker", "start_work", json!({"paths": ["src"]}));
        call(&dir, "worker", "start_work", json!({"paths": ["docs"]}));
        let refused = compact_call(&dir, "worker", "handover", json!({"to": "receiver"}));
        assert_eq!(refused["isError"], true, "{refused}");
        assert!(text(&refused).contains('1') && text(&refused).contains('2'));
        let status = compact_call(&dir, "worker", "status", json!({}));
        assert_eq!(status["structuredContent"]["claims"].as_array().unwrap().len(), 2);
        let released = compact_call(&dir, "worker", "handover", json!({"to": "receiver", "id": 1}));
        assert_eq!(released["structuredContent"]["released"], 1, "{released}");
    }

    #[test]
    fn start_work_accepts_local_hold_inputs_without_storing_a_hold() {
        for explicit_until in [false, true] {
            let dir = project();
            let mut arguments = json!({"paths": ["src"], "ttl": 30, "hold_reason": "review in progress"});
            if explicit_until {
                arguments["hold_until"] = json!(lockyard_core::proto::rfc3339(crate::now_ms() + 600_000));
            }
            let started = compact_call(&dir, "worker", "start_work", arguments);
            assert_eq!(started["isError"], false, "{started}");
            let claim = &started["structuredContent"]["claim"];
            assert!(claim["id"].as_i64().unwrap() > 0);
            assert_eq!(claim["paths"], json!(["src"]));
            assert!(claim.get("hold_reason").is_none());
            assert!(claim.get("hold_until").is_none());
            let status = compact_call(&dir, "worker", "status", json!({}));
            assert_eq!(status["isError"], false, "{status}");
            let persisted = &status["structuredContent"]["claims"][0];
            assert_eq!(persisted["id"], claim["id"]);
            assert_eq!(persisted["paths"], claim["paths"]);
            assert!(persisted.get("hold_reason").is_none());
            assert!(persisted.get("hold_until").is_none());
        }
    }

    #[test]
    fn start_work_rejects_hold_until_without_a_reason_before_claiming() {
        let dir = project();
        let refused = compact_call(&dir, "worker", "start_work", json!({"paths": ["src"], "hold_until": "2026-11-11T21:00:00Z"}));
        assert_eq!(refused["isError"], true, "{refused}");
        assert!(text(&refused).contains("hold_until requires hold_reason"));
        let free = call(&dir, "other", "zone_claim", json!({"paths": ["src"]}));
        assert_eq!(free["isError"], false);
    }

    #[test]
    fn finish_with_an_id_reports_the_released_id() {
        let dir = project();
        call(&dir, "a", "zone_claim", json!({"paths": ["src"]}));
        let finished = call(&dir, "a", "finish_work", json!({"id": "Z-1"}));
        let answer: Value = serde_json::from_str(text(&finished)).unwrap();
        assert_eq!(answer["released_ids"], json!([1]));
    }

    #[test]
    fn start_work_ttl_schema_names_minutes() {
        let definition = tools(Surface::Compact)
            .into_iter()
            .find(|tool| tool["name"] == "start_work")
            .unwrap();
        let ttl = &definition["inputSchema"]["properties"]["ttl"];
        let description = ttl["description"].as_str().unwrap();
        assert!(description.contains("minutes"), "{description}");
        assert!(description.contains('1'), "{description}");
        assert!(description.contains("240"), "{description}");
        assert_eq!(ttl["minimum"], json!(1));
        assert_eq!(ttl["maximum"], json!(240));
    }

    #[test]
    fn mcp_ttl_uses_each_tools_contract() {
        tool_registry()
            .validate_fields("zone_queue", &json!({"ttl": 480}))
            .unwrap();

        let dir = project();
        let result = call(
            &dir,
            "a",
            "board_set",
            json!({"key": "schedule", "value": "work", "ttl": 480}),
        );
        assert_eq!(result["isError"], false, "{}", text(&result));
        let entry = &result["structuredContent"];
        assert_eq!(
            entry["expires_at"].as_i64().unwrap() - entry["updated_at"].as_i64().unwrap(),
            480 * 60_000
        );

        let definitions = tools(Surface::Full);
        for (name, min, max) in [
            ("zone_queue", 1, 480),
            ("board_set", 1, 43_200),
            ("msg_send", 30, 1440),
            ("start_work", 1, 240),
            ("zone_renew", 1, 240),
        ] {
            let tool = definitions
                .iter()
                .find(|tool| tool["name"] == name)
                .unwrap();
            let ttl = &tool["inputSchema"]["properties"]["ttl"];
            assert_eq!(ttl["minimum"], min, "{name}");
            assert_eq!(ttl["maximum"], max, "{name}");
            assert!(ttl["description"].as_str().unwrap().contains("minutes"));
            for outside in [min - 1, max + 1] {
                let result = call(&dir, "a", name, json!({"ttl": outside}));
                assert_eq!(result["isError"], true, "{name} accepted {outside}");
                assert_eq!(text(&result), format!("ttl must be {min} to {max} minutes"));
            }
        }
    }

    #[test]
    fn zone_claim_rejects_ttl_aliases_before_claiming() {
        let dir = project();
        for (alias, value) in [("ttl_minutes", 1), ("ttl_seconds", 60), ("duration", 1)] {
            let result = call(
                &dir,
                "worker",
                "zone_claim",
                json!({"paths": ["src"], (alias): value}),
            );
            assert_eq!(result["isError"], true, "zone_claim accepted {alias}");
            let message = text(&result);
            assert!(
                message.contains(alias) && message.contains("use ttl") && message.contains("minutes"),
                "{message}"
            );
        }
        let result = call(&dir, "other", "zone_claim", json!({"paths": ["src"], "ttl": 1}));
        assert_eq!(result["isError"], false, "{}", text(&result));

        for tool in tools(Surface::Full) {
            let Some(ttl) = tool.pointer("/inputSchema/properties/ttl") else {
                continue;
            };
            let name = tool["name"].as_str().unwrap();
            let min = ttl["minimum"].as_i64().unwrap();
            let max = ttl["maximum"].as_i64().unwrap();
            for args in [
                json!({"ttl_seconds": 60}), json!({"ttl": "10m"}),
                json!({"ttl": min - 1}), json!({"ttl": max + 1}),
            ] {
                let error = tool_registry().validate_fields(name, &args).unwrap_err();
                let message = error.to_string();
                assert!(
                    message.contains("minutes")
                        && message.contains(&min.to_string())
                        && message.contains(&max.to_string()),
                    "{name}: {error}"
                );
            }
        }
    }

    #[test]
    fn finish_work_accepts_claim_ids_with_or_without_the_zone_prefix() {
        let dir = project();
        call(&dir, "a", "zone_claim", json!({"paths": ["src"]}));
        let finished = call(&dir, "a", "finish_work", json!({"id": "Z-1"}));
        assert_eq!(finished["isError"], false, "{}", text(&finished));
        call(&dir, "a", "zone_claim", json!({"paths": ["docs"]}));
        let finished = call(&dir, "a", "finish_work", json!({"id": "2"}));
        assert_eq!(finished["isError"], false, "{}", text(&finished));
    }

    #[test]
    fn start_work_rejects_unknown_zone_with_catalog_hint() {
        let dir = project();
        let result = call(&dir, "a", "start_work", json!({"zones": ["not-a-zone"]}));
        assert_eq!(result["isError"], true);
        assert!(text(&result).contains("unknown zone"));
    }

    #[test]
    fn start_work_gives_the_zone_back_when_the_task_it_was_asked_for_is_taken() {
        let dir = project();
        call(&dir, "lead", "task_add", json!({"title": "ship"}));
        call(&dir, "first", "task_claim", json!({"id": "1"}));
        let refused = call(
            &dir,
            "second",
            "start_work",
            json!({"paths": ["src"], "task": "1"}),
        );
        assert_eq!(refused["isError"], true);
        let free = call(&dir, "third", "zone_claim", json!({"paths": ["src"]}));
        assert_eq!(free["isError"], false, "the rolled-back zone is free again");
    }

    #[test]
    fn start_work_failure_preserves_unrelated_and_reused_claims() {
        for (held, requested) in [("docs", "src"), ("src", "src/sub")] {
            let dir = project();
            call(&dir, "lead", "task_add", json!({"title": "ship"}));
            call(&dir, "first", "task_claim", json!({"id": "1"}));
            let original = call(&dir, "second", "zone_claim", json!({"paths": [held]}));
            assert_eq!(original["isError"], false);
            let original: Value = serde_json::from_str(text(&original)).unwrap();
            let refused = call(
                &dir,
                "second",
                "start_work",
                json!({"paths": [requested], "task": "1"}),
            );
            assert_eq!(refused["isError"], true);
            let status = call(&dir, "second", "status", json!({}));
            let status: Value = serde_json::from_str(text(&status)).unwrap();
            assert!(
                status["claims"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|claim| claim["id"] == original["id"]),
                "failed start_work removed the pre-existing {held} claim: {status}"
            );
            if held == "docs" {
                let free = call(&dir, "third", "zone_claim", json!({"paths": [requested]}));
                assert_eq!(
                    free["isError"], false,
                    "only the newly created claim rolls back"
                );
            }
        }
    }

    #[test]
    fn start_work_validates_task_before_acquiring_a_zone() {
        let dir = project();
        let refused = call(
            &dir,
            "worker",
            "start_work",
            json!({"paths": ["src"], "task": []}),
        );
        assert_eq!(refused["isError"], true);
        let free = call(&dir, "other", "zone_claim", json!({"paths": ["src"]}));
        assert_eq!(
            free["isError"], false,
            "invalid arguments must leave no claim behind"
        );
    }

    #[test]
    fn update_with_a_note_peeks_mail_and_does_not_mark_it_read() {
        let dir = project();
        call(&dir, "b", "msg_inbox", json!({}));
        call(&dir, "a", "msg_send", json!({"to": "b", "body": "ping"}));
        let read = call(&dir, "b", "update", json!({"to": "a", "body": "on it"}));
        assert!(text(&read).starts_with(MAIL_WARNING));
        assert!(text(&read).contains("ping"));
        assert!(text(&read).contains("on it"));
        // Sending a note must not consume the inbox; a later plain update still sees it.
        assert!(text(&call(&dir, "b", "msg_unread", json!({}))).contains("\"unread\":1"));
        let marked = call(&dir, "b", "update", json!({}));
        assert!(text(&marked).contains("ping"));
        assert!(text(&call(&dir, "b", "msg_unread", json!({}))).contains("\"unread\":0"));
        let half = call(&dir, "b", "update", json!({"to": "a"}));
        assert_eq!(half["isError"], true);
    }

    #[test]
    fn mail_tools_escape_bidi_controls_in_message_bodies() {
        let dir = project();
        call(&dir, "b", "msg_inbox", json!({}));
        call(
            &dir,
            "a",
            "msg_send",
            json!({"to": "b", "body": "safe\u{202e}hidden"}),
        );
        let inbox = call(&dir, "b", "msg_inbox", json!({}));
        assert!(!text(&inbox).contains('\u{202e}'));
        assert!(text(&inbox).contains("\\u{202e}"));
    }


    #[test]
    fn round4_local_partial_handover_refuses_without_releasing_anything() {
        let dir = project();
        call(&dir, "a", "start_work", json!({"paths":["src", "docs"]}));
        let answer = call(&dir, "a", "handover", json!({"to":"b", "paths":["src"]}));
        assert_eq!(answer["isError"], true, "{answer}");
        assert!(text(&answer).contains("частичная передача только в облаке"));
        let claims = call(&dir, "a", "zone_list", json!({}));
        assert!(text(&claims).contains("src") && text(&claims).contains("docs"));
        assert!(text(&call(&dir, "b", "msg_unread", json!({}))).contains("\"unread\":0"));
    }

    #[test]
    fn handover_in_local_mode_releases_the_zone_and_says_so() {
        let dir = project();
        call(&dir, "b", "msg_inbox", json!({}));
        call(&dir, "a", "start_work", json!({"paths": ["src"]}));
        let handed = call(
            &dir,
            "a",
            "handover",
            json!({"to": "b", "note": "all yours"}),
        );
        assert!(text(&handed).contains("\"mode\":\"released\""));
        assert!(text(&handed).contains("\"released\":1"));
        let taken = call(&dir, "b", "start_work", json!({"paths": ["src"]}));
        assert_eq!(taken["isError"], false);
        assert!(text(&call(&dir, "b", "msg_unread", json!({}))).contains("\"unread\":1"));
    }

    #[test]
    fn finish_work_submits_with_evidence_and_releases() {
        let dir = project();
        call(&dir, "lead", "task_add", json!({"title": "ship"}));
        call(
            &dir,
            "w",
            "start_work",
            json!({"paths": ["src"], "task": "1"}),
        );
        let without = call(&dir, "w", "finish_work", json!({"task": "1"}));
        assert_eq!(without["isError"], true, "evidence is not optional");
        let done = call(
            &dir,
            "w",
            "finish_work",
            json!({"task": "1", "evidence": "abc1234, 9/9 tests"}),
        );
        assert!(text(&done).contains("\"review\""));
        assert!(text(&done).contains("\"released\":1"));
        assert!(text(&call(&dir, "w", "zone_list", json!({}))).starts_with('['));
    }

    #[test]
    fn check_is_the_short_name_for_a_zone_check() {
        let dir = project();
        call(&dir, "a", "zone_claim", json!({"paths": ["src"]}));
        let held = call(&dir, "b", "check", json!({"path": "src/x.rs"}));
        assert_eq!(held["isError"], false);
        let answer: Value = serde_json::from_str(text(&held)).unwrap();
        assert_eq!(answer["free"], false);
        assert_eq!(answer["holder"]["agent"], "a");
        assert!(text(&call(&dir, "b", "check", json!({"path": "docs"}))).contains("free"));
    }

    #[test]
    fn check_identifies_a_path_held_by_the_calling_agent() {
        let dir = project();
        call(&dir, "a", "zone_claim", json!({"paths": ["src"]}));
        let failed_finish = call(&dir, "a", "finish_work", json!({"id": 999}));
        assert_eq!(failed_finish["isError"], false);
        assert_eq!(failed_finish["structuredContent"]["already_gone"], json!([999]));
        let result = call(&dir, "a", "check", json!({"path": "src/file.rs"}));
        assert_eq!(result["isError"], false);
        let answer: Value = serde_json::from_str(text(&result)).unwrap();
        assert_eq!(answer["free"], false);
        assert_eq!(answer["own"], true);
        assert_eq!(answer["holder"], "you");
    }

    #[test]
    fn local_0100_r6_mcp_ownership_requires_full_coverage() {
        let dir = project();
        let claim = call(&dir, "alice", "zone_claim", json!({"paths": ["src/ſ.rs"]}));
        assert_eq!(claim["isError"], false, "{claim}");
        for (path, expected) in [
            ("src", json!({"free": true})),
            ("src/s.rs", json!({"free": false, "own": true, "holder": "you"})),
        ] {
            let reply = call(&dir, "alice", "zone_check", json!({"path": path}));
            assert_eq!(reply["isError"], false, "{reply}");
            assert_eq!(reply["structuredContent"], expected, "{path}");
        }
    }

    #[test]
    fn a_pending_handover_is_an_offer_and_not_the_receivers_claim() {
        let offered: Claim = serde_json::from_value(json!({
            "id": 414,
            "session": "sender",
            "paths": ["src/Auth"],
            "note": "pass"
        }))
        .unwrap();
        let mine: Claim = serde_json::from_value(json!({
            "id": 7,
            "session": "receiver",
            "paths": ["docs"]
        }))
        .unwrap();
        let (claims, offers) = split_handover_offers("receiver", vec![offered, mine]);
        assert_eq!(claims.len(), 1);
        assert_eq!(claims[0].id, 7);
        assert_eq!(offers.len(), 1);
        assert_eq!(offers[0]["id"], 414);
        assert_eq!(offers[0]["from"], "sender");
        assert_eq!(offers[0]["paths"], json!(["src/Auth"]));
    }

    #[test]
    fn equivalent_reclaims_reuse_the_existing_claim() {
        let dir = project();
        let first = call(&dir, "a", "zone_claim", json!({"paths": ["Auth/a.cs"]}));
        let first: Value = serde_json::from_str(text(&first)).unwrap();
        let again = call(&dir, "a", "zone_claim", json!({"paths": ["auth/a.cs"]}));
        let again: Value = serde_json::from_str(text(&again)).unwrap();
        assert_eq!(first["id"], again["id"]);
        let claims = call(&dir, "a", "zone_list", json!({}));
        assert_eq!(
            serde_json::from_str::<Value>(text(&claims))
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn unicode_normalized_reclaims_reuse_the_existing_claim() {
        let dir = project();
        let first = call(
            &dir,
            "a",
            "zone_claim",
            json!({"paths": ["caf\u{e9}/menu"]}),
        );
        let first: Value = serde_json::from_str(text(&first)).unwrap();
        let again = call(
            &dir,
            "a",
            "zone_claim",
            json!({"paths": ["cafe\u{301}/menu"]}),
        );
        let again: Value = serde_json::from_str(text(&again)).unwrap();
        assert_eq!(first["id"], again["id"]);
    }

    #[test]
    fn compact_task_id_errors_name_the_requested_id() {
        let dir = project();
        let result = call(&dir, "a", "task_show", json!({"id": "ZZ-9999"}));
        assert!(text(&result).contains("ZZ-9999"), "{}", text(&result));
    }

    #[test]
    fn unknown_message_target_and_claim_errors_name_the_requested_object() {
        let dir = project();
        let unknown = call(&dir, "a", "msg_send", json!({"to": "ghost", "body": "hi"}));
        assert_eq!(unknown["isError"], true);
        assert!(text(&unknown).contains("ghost"), "{}", text(&unknown));

        call(&dir, "a", "zone_claim", json!({"paths": ["src"]}));
        let missing = call(&dir, "a", "zone_release", json!({"id": 999999}));
        assert_eq!(missing["isError"], true);
        assert!(text(&missing).contains("Z-999999"), "{}", text(&missing));
        let claims = call(&dir, "a", "zone_list", json!({}));
        assert!(text(&claims).contains("\"id\":1"), "{}", text(&claims));
    }

    #[test]
    fn full_zone_release_without_an_id_never_releases_several_claims_silently() {
        let dir = project();
        assert_eq!(
            text(&call(&dir, "a", "zone_release", json!({}))),
            r#"{"released":0}"#
        );
        call(&dir, "a", "zone_claim", json!({"paths": ["src"]}));
        call(&dir, "a", "zone_claim", json!({"paths": ["docs"]}));
        let refused = call(&dir, "a", "zone_release", json!({}));
        assert_eq!(refused["isError"], true);
        assert!(text(&refused).contains("1, 2"), "{}", text(&refused));
        let both = call(&dir, "a", "zone_release", json!({"id": 1, "all": true}));
        assert_eq!(both["isError"], true);
        let claims = call(&dir, "a", "zone_list", json!({}));
        assert!(text(&claims).contains("\"id\":1") && text(&claims).contains("\"id\":2"));
        assert_eq!(
            text(&call(&dir, "a", "zone_release", json!({"id": 1}))),
            r#"{"released":1}"#
        );
        // One claim left: an omitted id means that claim.
        assert_eq!(
            text(&call(&dir, "a", "zone_release", json!({}))),
            r#"{"released":1}"#
        );
        call(&dir, "a", "zone_claim", json!({"paths": ["src"]}));
        call(&dir, "a", "zone_claim", json!({"paths": ["docs"]}));
        assert_eq!(
            text(&call(&dir, "a", "zone_release", json!({"all": true}))),
            r#"{"released":2}"#
        );
    }

    #[test]
    fn contention_error_uses_the_mcp_zone_tool_hint_once() {
        let message = tool_error_message(
            "task_release",
            &json!({"id": "1"}),
            &Error::Contended("Only an active item has a lease.".into()),
        );
        assert!(message.contains("Only an active item has a lease. Next:"));
        assert!(message.contains("the zone_list tool"));
        assert!(!message.contains("lockyard zone list"));
        assert!(!message.contains(".."));
    }

    #[test]
    fn a_full_task_cycle_works_and_the_worker_cannot_accept() {
        let dir = project();
        call(&dir, "lead", "task_add", json!({"title": "ship"}));
        call(&dir, "worker", "task_claim", json!({"id": "1"}));
        call(
            &dir,
            "worker",
            "task_submit",
            json!({"id": "1", "evidence": "tests"}),
        );
        let own = call(&dir, "worker", "task_accept", json!({"id": "1"}));
        assert_eq!(own["isError"], true);
        assert!(text(&own).contains("own work"));
        let self_cancel = call(&dir, "worker", "task_cancel", json!({"id": "1"}));
        assert_eq!(self_cancel["isError"], true);
        assert!(text(&self_cancel).contains("only lead can cancel D-1"));
        let early = call(&dir, "claude", "task_accept", json!({"id": "1"}));
        assert_eq!(early["isError"], true);
        call(
            &dir,
            "codex",
            "task_review",
            json!({"id": "1", "decision": "pass"}),
        );
        let accepted = call(&dir, "claude", "task_accept", json!({"id": "1"}));
        assert!(text(&accepted).contains("\"accepted\""));
        let unknown = call(&dir, "lead", "task_list", json!({"status": "nope"}));
        assert_eq!(unknown["isError"], true);
    }

    #[test]
    fn mcp_workflow_legacy_ids_are_counted_as_mcp_input() {
        let dir = project();
        call(&dir, "lead", "task_add", json!({"title":"metric source"}));
        let metric = "lockyard_compat_conversions_total{kind=legacy_task_id,source=mcp,protocol=2}";
        let before = lockyard_compat::counters().get(metric).copied().unwrap_or(0);
        let response = call(&dir, "worker", "workflow_run", json!({"operation_id":"mcp-source","plan":{"steps":[{"kind":"task_claim","id":1}]}}));
        assert_eq!(response["isError"], false);
        assert!(lockyard_compat::counters().get(metric).copied().unwrap_or(0) > before);
    }


    #[test]
    fn area_list_structured_content_is_an_object() {
        let wrapped = wrap_area_list_structured(json!([{"key":"platform"}]));
        assert!(wrapped.is_object(), "{wrapped}");
        assert!(
            wrapped.as_object().unwrap().contains_key("areas"),
            "{wrapped}"
        );
        assert_eq!(wrapped["areas"][0]["key"], "platform");
        let already = wrap_area_list_structured(json!({"areas":[{"key":"rng"}]}));
        assert!(already.is_object());
        assert_eq!(already["areas"][0]["key"], "rng");
        let scalar = wrap_area_list_structured(json!("unexpected"));
        assert_eq!(scalar, json!({"areas": "unexpected"}));
    }

    #[test]
    fn task_list_structured_content_is_an_object() {
        let wrapped = wrap_task_list_structured(json!([{"id":"D-1"}]));
        assert!(wrapped.is_object(), "{wrapped}");
        assert_eq!(wrapped["tasks"][0]["id"], "D-1");
    }

    #[test]
    fn update_accepts_reply_to_without_to_body_pair() {
        let dir = project();
        call(&dir, "b", "zone_claim", json!({"paths":["docs"]}));
        let sent = call(
            &dir,
            "a",
            "msg_send",
            json!({"to": "b", "body": "ping"}),
        );
        assert_eq!(sent["isError"], false, "{}", text(&sent));
        let id = sent["structuredContent"]["id"].as_i64().unwrap();
        let replied = call(
            &dir,
            "b",
            "update",
            json!({"reply_to": id, "body": "pong"}),
        );
        assert_eq!(replied["isError"], false, "{}", text(&replied));
    }

    #[test]
    fn task_add_rejects_unknown_p0_category_with_allowed_list() {
        let dir = project();
        let refused = call(
            &dir,
            "lead",
            "task_add",
            json!({"title": "money", "priority": "P0", "p0_category": "money", "area": "general"}),
        );
        assert_eq!(refused["isError"], true);
        let message = text(&refused);
        assert!(message.contains("player_money"), "{message}");
        assert!(message.contains("security_breach"), "{message}");
    }

    #[test]
    fn task_add_rejects_p0_without_category_before_creating_a_task() {
        let dir = project();
        let refused = call(&dir, "lead", "task_add",
            json!({"title":"money", "priority":"P0", "area":"general"}));
        assert_eq!(refused["isError"], true);
        let message = text(&refused);
        assert!(message.contains("P0 requires p0_category"), "{message}");
        for category in P0_CATEGORIES {
            assert!(message.contains(category), "{message}");
        }
        let listed = call(&dir, "lead", "task_list", json!({}));
        assert_eq!(listed["structuredContent"]["tasks"], json!([]), "{listed}");
    }

    #[test]
    fn session_label_merge_is_ready_for_cloud_claim_meta() {
        let merged = crate::session_label::merge_session_meta(Some(json!({"custom": true}))).unwrap();
        assert_eq!(merged["custom"], true);
        assert!(merged["pid"].as_u64().is_some());
        assert!(merged.get("parent_pid").is_some());
    }

    #[test]
    fn finish_work_lists_already_gone_claims() {
        let dir = project();
        let started = call(&dir, "a", "start_work", json!({"paths": ["src/one.rs"]}));
        assert_eq!(started["isError"], false, "{}", text(&started));
        let id = started["structuredContent"]["claim"]["id"].as_i64().unwrap();
        let released = call(&dir, "a", "zone_release", json!({"id": id}));
        assert_eq!(released["isError"], false, "{}", text(&released));
        let finished = call(&dir, "a", "finish_work", json!({"id": id}));
        assert_eq!(finished["isError"], false, "{}", text(&finished));
        let content = &finished["structuredContent"];
        assert_eq!(content["already_gone"], json!([id]), "{finished}");
        assert_eq!(content["released"], 0);
    }

    #[test]
    fn task_add_with_only_area_on_auto_area_server_hints_reconnect() {
        let error = validate_task_add_area(
            Surface::Compact,
            Args(&json!({"title":"x","area":"engine"})),
            true,
            true,
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("reconnect MCP"), "{error}");
        assert!(error.contains("--path"), "{error}");
        assert!(
            validate_task_add_area(
                Surface::Compact,
                Args(&json!({"title":"x","area":"engine","paths":["a.rs"]})),
                true,
                true
            )
            .is_ok()
        );
    }

    #[test]
    fn queued_update_explains_delivery_without_inventing_a_deadline() {
        let mut queued = json!({"queued":true,"id":0});
        composite::annotate_queued_delivery(&mut queued);
        let hint = queued["delivery"].as_str().unwrap();
        assert!(hint.contains("retries automatically") && hint.contains("write journal is free"), "{queued}");
        assert!(hint.contains("msg_sent"), "{queued}");
    }
