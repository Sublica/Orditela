#![cfg(all(
    feature = "terminal-ipc",
    any(target_os = "macos", target_os = "linux")
))]

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::time::Duration;

use orditela_core::{WakeCondition, YieldReason};
use orditela_sdk::host::{EnvPolicy, SupervisionEventKind, TaskSpec, TaskState, WriteBoundary};
use orditela_sdk::ipc::{LocalShimClient, LocalShimServer, ShimConnectConfig};

fn find_shim_binary() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        let mut cursor = exe.parent();
        for _ in 0..6 {
            let Some(dir) = cursor else { break };
            let candidate = dir.join("orditela-shim");
            if candidate.is_file() {
                return Some(candidate);
            }
            cursor = dir.parent();
        }
    }
    None
}

#[test]
fn persistent_uds_ipc_streams_env_inherited_confined_tasks_and_survives_client_restart() {
    let home = tempfile::tempdir().unwrap();
    let allowed = tempfile::tempdir().unwrap();
    let forbidden = tempfile::tempdir().unwrap();

    // Start in-process UDS JSON-RPC server (same binary protocol as `orditela-shim serve`).
    let mut server = LocalShimServer::start(home.path(), Duration::from_secs(60)).unwrap();

    // Verify 0700 home dir and 0600 socket permissions.
    let home_mode = fs::metadata(server.home()).unwrap().permissions().mode() & 0o777;
    assert_eq!(home_mode, 0o700);
    let sock_mode = fs::metadata(server.home().join("shim.sock"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(sock_mode, 0o600);

    let client1 = LocalShimClient::connect(server.home()).unwrap();
    let info1 = client1.ping().unwrap();
    assert_eq!(info1.generation, 1);

    // 1. Submit a task inheriting real user env + override + OS write confinement.
    let ok_file = allowed.path().join("written.txt");
    let bad_file = forbidden.path().join("escape.txt");
    let script = format!(
        "printf 'IPC_HOME=%s\\nIPC_OVR=%s\\n' \"${{HOME:+present}}\" \"$ORDITELA_IPC_OVR\"; \
         echo ok > \"{}\"; \
         if (echo bad > \"{}\") 2>/dev/null; then exit 9; else echo CONFINED_OK; fi",
        ok_file.display(),
        bad_file.display()
    );
    let mut overrides = BTreeMap::new();
    overrides.insert("ORDITELA_IPC_OVR".to_owned(), "yes-42".to_owned());
    let mut spec = TaskSpec::command("ipc-env-test", "/bin/sh", ["-c", &script]);
    spec.env_policy = EnvPolicy::InheritWithOverrides(overrides);
    spec.write_boundary = WriteBoundary::ConfinedRoot {
        writable_root: allowed.path().to_path_buf(),
        allow_network: true,
        allow_children: true,
    };

    let submitted = client1.submit_task(spec).unwrap();
    let mut collected = String::new();
    let (done_snap, cursor) = client1
        .wait_task(&submitted.task_id, 0, |ev| {
            if let SupervisionEventKind::Stdout { bytes } = &ev.kind {
                collected.push_str(&String::from_utf8_lossy(bytes));
            }
        })
        .unwrap();
    assert_eq!(done_snap.state, TaskState::Completed);
    assert!(cursor > 0);
    assert!(
        collected.contains("IPC_HOME=present"),
        "stdout: {collected}"
    );
    assert!(collected.contains("IPC_OVR=yes-42"), "stdout: {collected}");
    assert!(collected.contains("CONFINED_OK"), "stdout: {collected}");
    assert_eq!(fs::read_to_string(&ok_file).unwrap().trim(), "ok");
    assert!(!bad_file.exists());

    // 2. Submit a multi-step task, read partial cursor, drop client (restart),
    //    reconnect, and verify active run survives & replays gap-free.
    let long_spec = TaskSpec::command(
        "survive-restart",
        "/bin/sh",
        ["-c", "echo step-1; sleep 0.2; echo step-2"],
    );
    let active = client1.submit_task(long_spec).unwrap();
    let page1 = client1.poll_events(Some(&active.task_id), 0, 10).unwrap();
    let saved_cursor = page1.next_cursor;
    drop(client1); // Simulate client restart!

    let client2 = LocalShimClient::connect(server.home()).unwrap();
    let info2 = client2.ping().unwrap();
    assert_eq!(info2.pid, info1.pid);
    assert_eq!(info2.generation, info1.generation);

    let mut replayed_seqs = Vec::new();
    let (final_snap, _) = client2
        .wait_task(&active.task_id, saved_cursor, |ev| {
            assert!(ev.seq > saved_cursor, "duplicate event replayed");
            replayed_seqs.push(ev.seq);
        })
        .unwrap();
    assert_eq!(final_snap.state, TaskState::Completed);
    // Verify full combined stdout across page1 + replay contains both steps.
    let full_page = client2.poll_events(Some(&active.task_id), 0, 256).unwrap();
    let full_out: String = full_page
        .events
        .iter()
        .filter_map(|e| match &e.kind {
            SupervisionEventKind::Stdout { bytes } => {
                Some(String::from_utf8_lossy(bytes).into_owned())
            }
            _ => None,
        })
        .collect();
    assert!(full_out.contains("step-1"), "full_out: {full_out}");
    assert!(full_out.contains("step-2"), "full_out: {full_out}");

    // 3. Yield & resume across client restart.
    let yielded_task = client2
        .submit_task(TaskSpec::command(
            "yield-ipc",
            "/bin/sh",
            ["-c", "sleep 0.5"],
        ))
        .unwrap();
    let y = client2
        .yield_task(
            &yielded_task.task_id,
            YieldReason::Approval,
            WakeCondition::ApprovalGranted,
            b"opaque-cursor-v1".to_vec(),
        )
        .unwrap();
    assert_eq!(y.state, TaskState::Yielded);
    drop(client2);

    let client3 = LocalShimClient::connect(server.home()).unwrap();
    let observed = client3.task_status(&yielded_task.task_id).unwrap();
    assert_eq!(observed.state, TaskState::Yielded);
    assert_eq!(
        observed.yield_checkpoint.unwrap().continuation,
        b"opaque-cursor-v1"
    );
    let resumed = client3
        .resume_task(&yielded_task.task_id, WakeCondition::ApprovalGranted)
        .unwrap();
    assert_eq!(resumed.state, TaskState::Running);

    // 4. Policy evaluation over IPC.
    let graph_json = r#"{
        "version": 1,
        "inputs": {
            "condition": { "type": "text", "max_bytes": 256 },
            "eligible": { "type": { "list": "text" }, "max_bytes": 2048 }
        },
        "nodes": {
            "eligible": { "op": "input", "input": "eligible" },
            "first": { "op": "first", "input": "eligible" }
        },
        "outputs": { "channel": "first" }
    }"#;
    let eval = client3
        .evaluate_graph_policy(graph_json, "normal", &["primary".into(), "backup".into()])
        .unwrap();
    assert_eq!(eval.channel, "primary");
    assert!(!eval.digest.is_empty());

    // Wait for the sleep task or cancel it, then drain cleanly.
    client3.cancel_task(&yielded_task.task_id).unwrap();
    server.shutdown();
}

#[test]
fn detached_shim_auto_starts_reattaches_and_drains_on_idle() {
    let Some(shim_bin) = find_shim_binary() else {
        // When invoked via `cargo test -p orditela-sdk` alone without building
        // `orditela-shim` first, skip the detached binary check; full workspace
        // builds always compile `orditela-shim`.
        return;
    };

    let home = tempfile::tempdir().unwrap();
    let mut cfg = ShimConnectConfig::for_home(home.path());
    cfg.shim_binary = Some(shim_bin.clone());
    cfg.idle_timeout = Duration::from_millis(350);

    // First call auto-starts detached `orditela-shim serve` (generation 1).
    let client_a = LocalShimClient::connect_or_start(cfg.clone()).unwrap();
    let info_a = client_a.ping().unwrap();
    assert_eq!(info_a.generation, 1);
    assert_ne!(info_a.pid, std::process::id());

    // Second call reattaches to the exact same detached daemon PID & generation.
    let client_b = LocalShimClient::connect_or_start(cfg.clone()).unwrap();
    let info_b = client_b.ping().unwrap();
    assert_eq!(info_b.pid, info_a.pid);
    assert_eq!(info_b.generation, info_a.generation);

    // Submit a quick command and verify completion.
    let snap = client_b
        .submit_task(TaskSpec::command(
            "detached-echo",
            "/bin/echo",
            ["hello-shim"],
        ))
        .unwrap();
    let mut out = String::new();
    let (done, _) = client_b
        .wait_task(&snap.task_id, 0, |ev| {
            if let SupervisionEventKind::Stdout { bytes } = &ev.kind {
                out.push_str(&String::from_utf8_lossy(bytes));
            }
        })
        .unwrap();
    assert_eq!(done.state, TaskState::Completed);
    assert_eq!(out.trim(), "hello-shim");

    // Let idle timeout elapse and verify graceful drain.
    drop(client_a);
    drop(client_b);
    std::thread::sleep(Duration::from_millis(650));
    assert!(
        LocalShimClient::connect(home.path()).is_err(),
        "detached shim should have gracefully drained after idle timeout"
    );

    // Reconnecting auto-starts generation 2 cleanly while preserving ledger history!
    let client_c = LocalShimClient::connect_or_start(cfg).unwrap();
    let info_c = client_c.ping().unwrap();
    assert_eq!(info_c.generation, 2);
    let historical = client_c.task_status(&snap.task_id).unwrap();
    assert_eq!(historical.state, TaskState::Completed);

    // Explicit drain stops the daemon cleanly.
    let drain = client_c.drain(false).unwrap();
    assert!(drain.draining);
    std::thread::sleep(Duration::from_millis(150));
    assert!(LocalShimClient::connect(home.path()).is_err());
}

#[test]
fn terminal_task_with_over_256_events_drains_completely_without_truncation() {
    use orditela_sdk::host::{LocalKernel, rights};

    let home = tempfile::tempdir().unwrap();
    let mut server = LocalShimServer::start(home.path(), Duration::from_secs(60)).unwrap();
    let client = LocalShimClient::connect(server.home()).unwrap();

    // Populate a terminal task with >300 persisted supervision events directly
    // in the shared WAL ledger (>1 page of 256 events).
    let expected_events = 320usize;
    let task_id = {
        let mut kernel = LocalKernel::open(server.home()).unwrap();
        let cap = kernel.mint_root_cap(rights::ALL, None);
        let snap = kernel
            .admit_task(
                &cap,
                TaskSpec::command("many-events", "/usr/bin/true", Vec::<String>::new()),
            )
            .unwrap();
        for ordinal in 1..=(expected_events as i64) {
            kernel.reserve_effect(&cap, &snap.task_id, ordinal).unwrap();
        }
        let stopped = kernel.cancel_task(&cap, &snap.task_id).unwrap();
        assert_eq!(stopped.state, TaskState::Stopped);
        snap.task_id
    };

    // Bounded poll page 1 (256 events) must report `done: false` because
    // trailing events remain past `next_cursor`.
    let page1 = client.poll_events(Some(&task_id), 0, 256).unwrap();
    assert_eq!(page1.events.len(), 256);
    assert!(
        !page1.done,
        "poll_events must not report done while next_cursor < last_seq"
    );
    let page2 = client
        .poll_events(Some(&task_id), page1.next_cursor, 256)
        .unwrap();
    assert!(page2.done, "final drained page must report done: true");
    assert_eq!(page1.events.len() + page2.events.len(), expected_events + 2);

    // Streaming `wait_task` (`task.stream`) must drain every event across
    // multiple 256-event pages up to `snap.last_seq` with zero truncation.
    let mut streamed_seqs = Vec::new();
    let (done_snap, final_cursor) = client
        .wait_task(&task_id, 0, |ev| {
            streamed_seqs.push(ev.seq);
        })
        .unwrap();
    assert_eq!(done_snap.state, TaskState::Stopped);
    assert_eq!(streamed_seqs.len(), expected_events + 2);
    assert_eq!(final_cursor, done_snap.last_seq);
    assert!(
        streamed_seqs.windows(2).all(|w| w[0] < w[1]),
        "streamed event sequence numbers must be strictly monotonic"
    );

    server.shutdown();
}

#[test]
fn policy_presets_native_graph_and_strict_task_spec_decoder() {
    use orditela_sdk::host::{EnvPolicy, WriteBoundary, decode_task_spec_value};
    use serde_json::json;

    // 1. Strict task spec decoder accepts camelCase, snake_case, and flat presets (O-05).
    let flat = decode_task_spec_value(json!({
        "domain": "build",
        "program": "cargo",
        "args": ["test"],
        "env": { "RUST_LOG": "info" },
        "writableRoot": "/work",
        "network": false
    }))
    .unwrap();
    assert_eq!(
        flat.env_policy,
        EnvPolicy::InheritWithOverrides([("RUST_LOG".into(), "info".into())].into())
    );
    assert_eq!(
        flat.write_boundary,
        WriteBoundary::ConfinedRoot {
            writable_root: "/work".into(),
            allow_network: false,
            allow_children: true,
        }
    );

    let camel = decode_task_spec_value(json!({
        "domain": "build",
        "program": "cargo",
        "envPolicy": { "mode": "inherit_with_overrides", "vars": { "A": "1" } },
        "writeBoundary": {
            "mode": "confined_root",
            "writableRoot": "/work",
            "allowNetwork": false
        }
    }))
    .unwrap();
    assert_eq!(
        camel.write_boundary,
        WriteBoundary::ConfinedRoot {
            writable_root: "/work".into(),
            allow_network: false,
            allow_children: true,
        }
    );

    let decode = |boundary: serde_json::Value| {
        decode_task_spec_value(json!({"domain":"build","program":"cargo","writeBoundary":boundary}))
    };
    assert_eq!(
        decode(json!({"mode":"overlay_slot","workspaceRoot":"/repo"}))
            .unwrap()
            .write_boundary,
        WriteBoundary::OverlaySlot {
            workspace_root: "/repo".into()
        }
    );
    assert_eq!(
        decode(json!({"mode":"unrestricted"}))
            .unwrap()
            .write_boundary,
        WriteBoundary::Unrestricted
    );
    assert!(
        decode(json!({"mode":"overlay_slot","workspaceRoot":"/repo","allowNetwork":false}))
            .is_err()
    );
    assert!(decode(json!({"mode":"overlay_slot"})).is_err());

    // Misspelled security keys MUST be rejected, never downgraded to Unrestricted.
    assert!(
        decode_task_spec_value(json!({
            "domain": "build",
            "program": "cargo",
            "writeBoundry": { "mode": "confined_root", "writable_root": "/work" }
        }))
        .is_err()
    );
    assert!(
        decode_task_spec_value(json!({
            "domain": "build",
            "program": "cargo",
            "writeBoundary": {
                "mode": "confined_root",
                "writableRoot": "/work",
                "allowNetwrok": false
            }
        }))
        .is_err()
    );
    assert!(
        decode_task_spec_value(json!({
            "domain": "build",
            "program": "cargo",
            "network": false
        }))
        .is_err()
    );

    // 2. Named policy preset + native JSON graph object over IPC (O-03).
    let home = tempfile::tempdir().unwrap();
    let mut server = LocalShimServer::start(home.path(), Duration::from_secs(30)).unwrap();
    let client = LocalShimClient::connect(server.home()).unwrap();

    let preset = client
        .evaluate_policy("first_eligible", &["primary".into(), "backup".into()])
        .unwrap();
    assert_eq!(preset.channel, "primary");

    let graph_obj = json!({
        "version": 1,
        "inputs": {
            "condition": { "type": "text", "max_bytes": 256 },
            "eligible": { "type": { "list": "text" }, "max_bytes": 2048 }
        },
        "nodes": {
            "eligible": { "op": "input", "input": "eligible" },
            "first": { "op": "first", "input": "eligible" }
        },
        "outputs": { "channel": "first" }
    });
    let native = client
        .evaluate_graph_value(&graph_obj, "normal", &["alpha".into(), "beta".into()])
        .unwrap();
    assert_eq!(native.channel, "alpha");

    server.shutdown();
}
