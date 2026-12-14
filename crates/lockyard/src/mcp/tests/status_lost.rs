// Copyright 2026 The Lockyard Authors. Licensed under the Apache License, Version 2.0.

use super::*;
use lockyard_cloud_client::{Call, ClientError, CloudBackend, Transport};
use lockyard_core::proto::LostClaim;

fn mark(id: i64, at: Option<Stamp>) -> LostClaim {
    LostClaim {
        claim_id: id,
        session: "worker".into(),
        paths: vec![format!("src/{id}")],
        reason: Some("idle".into()),
        lost_at: at,
    }
}

#[test]
fn lost_status_keeps_the_last_two_hours_and_missing_timestamps() {
    let now = 10_000_000;
    let cutoff = now - 120 * 60 * 1000;
    let lost = recent_lost(
        vec![
            mark(1, Some(Stamp::Millis(cutoff - 1))),
            mark(2, Some(Stamp::Text(lockyard_core::proto::rfc3339(cutoff)))),
            mark(3, None),
            mark(4, Some(Stamp::Millis(now))),
        ],
        now,
    );
    assert_eq!(
        lost.iter()
            .map(|mark| mark["claim_id"].as_i64().unwrap())
            .collect::<Vec<_>>(),
        [4, 2, 3]
    );
    assert_eq!(lost[2]["lost_at"], Value::Null);
    assert!(lost.iter().all(|mark| mark.as_object().unwrap().len() == 4));
    assert_eq!(lost[0]["reason"], "idle");
    assert_eq!(lost[0]["paths"], json!(["src/4"]));
}

#[test]
fn lost_status_limits_output_to_the_ten_newest_marks() {
    let now = 10_000_000;
    let lost = recent_lost(
        (0..15)
            .map(|id| mark(id, Some(Stamp::Millis(now - id))))
            .rev()
            .collect(),
        now,
    );
    assert_eq!(lost.len(), 10);
    assert_eq!(
        lost.iter()
            .map(|mark| mark["claim_id"].as_i64().unwrap())
            .collect::<Vec<_>>(),
        (0..10).collect::<Vec<_>>()
    );
}

#[test]
fn compact_local_status_always_has_an_empty_lost_list() {
    let dir = tempfile::tempdir().unwrap();
    lockyard_core::Store::init(dir.path()).unwrap();
    let reply = crate::mcp::handle(
        &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "status", "arguments": {}}}),
        Some("worker"),
        dir.path(),
        Surface::Compact,
    )
    .unwrap();
    assert_eq!(reply["result"]["isError"], false);
    assert_eq!(reply["result"]["structuredContent"]["lost"], json!([]));
}

#[test]
fn series_cli_mcp_reads_match_and_only_show_own_claims() {
    let dir = tempfile::tempdir().unwrap();
    let opened = || crate::Opened {
        root: dir.path().into(),
        backend: Box::new(CloudBackend::new(
            StatusCloud {
                lost: Ok(json!([])),
                unread_unavailable: false,
            },
            "worker",
        )),
    };
    let cli = crate::run_task(
        opened(),
        crate::TaskCommand::Series {
            id: "D-1".into(),
            require_lead: None,
        },
        Some(&"worker".to_string()),
    )
    .unwrap()
    .json;
    for (name, key) in [
        ("status", "series"),
        ("context", "series"),
        ("workflow_series", "id"),
        ("task_series", "id"),
    ] {
        let params = json!({(key):"D-1"});
        tool_registry().validate_fields(name, &params).unwrap();
        let mcp =
            crate::mcp::dispatch::series_read(&opened(), "worker", name, Args(&params)).unwrap();
        assert_eq!(cli, mcp);
        assert_eq!(mcp["sessionClaims"].as_array().unwrap().len(), 1);
        assert_eq!(mcp["sessionClaims"][0]["id"], 11);
        assert_eq!(mcp["canAccept"], false);
        assert_eq!(mcp["leadConfirmed"], false);
    }
}

struct StatusCloud {
    lost: std::result::Result<Value, ClientError>,
    unread_unavailable: bool,
}

impl Transport for StatusCloud {
    fn call(&self, call: &Call) -> std::result::Result<Value, ClientError> {
        assert_eq!(call.method, "GET");
        assert_eq!(call.session, "worker");
        Ok(match call.path.as_str() {
            "/api/v1/registry/items/D-1/series" => {
                json!({"task":"D-1","version":1,"role":"ordinary","mode":"observe","required":[],"passed":[],"commits":[],"reason":"unassigned","canAccept":false})
            }
            "/api/v1/bus/inbox" if self.unread_unavailable => {
                return Err(ClientError::Transport("counter unavailable".into()));
            }
            "/api/v1/bus/inbox" => json!({"messages": [
                {"id": 1, "from_session": "lead", "to": "worker"},
                {"id": 2, "from_session": "lead", "to": "worker"},
                {"id": 3, "from_session": "lead", "to": "worker"}
            ], "skipped": 0}),
            "/api/v1/bus/inbox?all=true&limit=50" => json!({"messages": [], "skipped": 0}),
            "/api/v1/zones/claims?session=worker" => json!({"claims": [
                {"id": 11, "session": "worker", "paths": ["src/own"]},
                {"id": 12, "session": "lead", "paths": ["src/offered"]}
            ]}),
            "/api/v1/zones/lost?session=worker" => return self.lost.clone(),
            "/api/v1/bus/tasks" => json!({"tasks": [{
                "id": "BT-1", "title": "Work", "status": "claimed", "assignee": "worker"
            }]}),
            "/api/v1/registry/items?status=active&limit=200" => json!({"items": [{
                "id": "D-1", "title": "Task", "status": "active",
                "assignment": {"executor": "token:test:worker"}
            }]}),
            "/api/v1/registry/items?status=review&limit=200" => json!({"items": []}),
            other => panic!("unexpected status request: {other}"),
        })
    }
}

#[test]
fn compact_cloud_status_preserves_other_fields_when_lost_is_unavailable() {
    let read_status = |lost| {
        status(
            &mut CloudBackend::new(
                StatusCloud {
                    lost,
                    unread_unavailable: false,
                },
                "worker",
            ),
            Some("worker"),
            10_000_000,
            "",
            "",
        )
        .unwrap()
    };
    let mut expected = read_status(Ok(json!({"lost": []})));
    assert_eq!(expected["lost"], json!([]));
    assert_eq!(expected["unread"], 3);
    assert!(expected.get("unread_unavailable").is_none());
    assert_eq!(expected["claims"][0]["id"], 11);
    assert_eq!(expected["work"][0]["id"], "BT-1");
    assert_eq!(expected["offers"][0]["id"], 12);
    assert_eq!(expected["tasks"][0]["id"], "D-1");
    expected["lost"] = Value::Null;
    for lost in [
        Err(ClientError::Transport("lost endpoint unavailable".into())),
        Ok(json!({"lost": "invalid response"})),
    ] {
        assert_eq!(read_status(lost), expected);
    }
}

#[test]
fn compact_cloud_status_preserves_work_when_optional_unread_is_unavailable() {
    let answer = status(
        &mut CloudBackend::new(
            StatusCloud {
                lost: Ok(json!({"lost": []})),
                unread_unavailable: true,
            },
            "worker",
        ),
        Some("worker"),
        10_000_000,
        "",
        "",
    )
    .unwrap();
    assert!(answer["unread"].is_null());
    assert_eq!(answer["unread_unavailable"], true);
    assert_eq!(answer["claims"][0]["id"], 11);
    assert_eq!(answer["work"][0]["id"], "BT-1");
    assert_eq!(answer["offers"][0]["id"], 12);
    assert_eq!(answer["tasks"][0]["id"], "D-1");
    assert_eq!(answer["lost"], json!([]));
}
