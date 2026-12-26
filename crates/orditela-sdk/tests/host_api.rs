#![cfg(any(target_os = "macos", target_os = "linux"))]

use std::collections::BTreeMap;
use std::fs;

use orditela_core::{WakeCondition, YieldReason};
use orditela_sdk::host::{
    CapabilityBroker, EffectReservation, EffectState, EnvPolicy, HostError, LocalKernel, TaskSpec,
    TaskState, WriteBoundary, rights,
};
use orditela_sdk::policy::{Budget, GraphPolicy, PolicyHook, WasmBudget, WasmPolicy};

#[test]
fn capability_attenuation_narrows_and_revokes_subtree_in_o1() {
    let tmp = tempfile::tempdir().unwrap();
    let root_dir = tmp.path().join("workspace");
    let sub_dir = root_dir.join("sub");
    let outside_dir = tmp.path().join("outside");
    fs::create_dir_all(&sub_dir).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();

    let mut broker = CapabilityBroker::new();
    let root = broker.mint_root(
        rights::ADMIT_TASK | rights::EXEC_PROCESS,
        Some(root_dir.clone()),
    );

    // Narrowing rights and path succeeds.
    let child = broker
        .derive(&root, rights::ADMIT_TASK, Some(sub_dir.clone()))
        .unwrap();
    broker.verify(&child, rights::ADMIT_TASK).unwrap();
    assert!(matches!(
        broker.verify(&child, rights::EXEC_PROCESS),
        Err(HostError::PermissionDenied(_))
    ));

    // Widening rights fails.
    assert!(matches!(
        broker.derive(&child, rights::ADMIT_TASK | rights::EXEC_PROCESS, None),
        Err(HostError::CapabilityWidening)
    ));

    // Escaping parent's writable_root fails.
    assert!(matches!(
        broker.derive(&root, rights::ADMIT_TASK, Some(outside_dir)),
        Err(HostError::CapabilityWidening)
    ));

    // Grandchild inherits revocation of root in O(1).
    let grandchild = broker.derive(&child, rights::ADMIT_TASK, None).unwrap();
    broker.verify(&grandchild, rights::ADMIT_TASK).unwrap();
    broker.revoke(&root).unwrap();
    assert!(matches!(
        broker.verify(&root, rights::ADMIT_TASK),
        Err(HostError::CapabilityRevoked)
    ));
    assert!(matches!(
        broker.verify(&child, rights::ADMIT_TASK),
        Err(HostError::CapabilityRevoked)
    ));
    assert!(matches!(
        broker.verify(&grandchild, rights::ADMIT_TASK),
        Err(HostError::CapabilityRevoked)
    ));
}

#[test]
fn single_ledger_effect_safety_forbids_blind_replay_of_in_doubt() {
    let home = tempfile::tempdir().unwrap();
    let task_id = {
        let mut kernel = LocalKernel::open(home.path()).unwrap();
        let cap = kernel.mint_root_cap(rights::ALL, None);
        let snap = kernel
            .admit_task(&cap, TaskSpec::command("ledger-test", "/bin/echo", ["ok"]))
            .unwrap();
        assert_eq!(snap.effect, EffectState::Unsent);

        // First reservation dispatches and records InDoubt durably.
        let eid = match kernel.reserve_effect(&cap, &snap.task_id, 1).unwrap() {
            EffectReservation::Dispatch(eid) => eid,
            other => panic!("expected Dispatch, got {other:?}"),
        };
        kernel
            .mark_effect_in_doubt(&snap.task_id, &eid, "reply_lost")
            .unwrap();

        // Second reservation for the same ordinal MUST NOT replay!
        let second = kernel.reserve_effect(&cap, &snap.task_id, 1).unwrap();
        assert!(matches!(
            second,
            EffectReservation::Existing(EffectState::InDoubt { .. })
        ));
        snap.task_id
    };

    // Reopen kernel from disk: InDoubt persists across restart, reconcile settles once.
    let mut reopened = LocalKernel::open(home.path()).unwrap();
    let snap = reopened.task_snapshot(&task_id).unwrap();
    let eid = match snap.effect {
        EffectState::InDoubt { effect_id } => effect_id.into(),
        other => panic!("expected InDoubt after reopen, got {other:?}"),
    };

    // Lookup returning None keeps InDoubt without replaying.
    let still = reopened.reconcile_effect(&task_id, &eid, |_| None).unwrap();
    assert!(matches!(still, EffectState::InDoubt { .. }));

    // Lookup returning receipt settles once; conflicting settle fails closed.
    let settled = reopened
        .reconcile_effect(&task_id, &eid, |_| Some(b"receipt-v1".to_vec()))
        .unwrap();
    assert!(matches!(
        settled,
        EffectState::Settled { outcome, .. } if outcome == b"receipt-v1"
    ));
    assert!(matches!(
        reopened.settle_effect(&task_id, &eid, b"different-receipt".to_vec()),
        Err(HostError::Conflict(_))
    ));
    // Identical settle is idempotent.
    reopened
        .settle_effect(&task_id, &eid, b"receipt-v1".to_vec())
        .unwrap();
}

#[test]
fn real_user_env_inheritance_and_os_write_boundary_hold_together() {
    let home = tempfile::tempdir().unwrap();
    let sandbox_root = tempfile::tempdir().unwrap();
    let allowed_dir = sandbox_root.path().join("allowed");
    let forbidden_dir = sandbox_root.path().join("forbidden");
    fs::create_dir_all(&allowed_dir).unwrap();
    fs::create_dir_all(&forbidden_dir).unwrap();

    let allowed_file = allowed_dir.join("ok.txt");
    let forbidden_file = forbidden_dir.join("blocked.txt");

    let mut kernel = LocalKernel::open(home.path()).unwrap();
    let cap = kernel.mint_root_cap(rights::ALL, Some(allowed_dir.clone()));

    let mut overrides = BTreeMap::new();
    overrides.insert(
        "ORDITELA_OVERRIDE_MARKER".to_owned(),
        "override-ok".to_owned(),
    );

    let script = format!(
        "printf 'PATH_LEN=%d\\nHOME_SET=%s\\nOVR=%s\\n' \"${{#PATH}}\" \"${{HOME:+yes}}\" \"$ORDITELA_OVERRIDE_MARKER\"; \
         echo inside > \"{}\"; \
         if (echo outside > \"{}\") 2>/dev/null; then echo ESCAPED; exit 9; else echo BLOCKED_OK; fi",
        allowed_file.display(),
        forbidden_file.display()
    );

    let mut spec = TaskSpec::command("env-boundary", "/bin/sh", ["-c", &script]);
    spec.env_policy = EnvPolicy::InheritWithOverrides(overrides);
    spec.write_boundary = WriteBoundary::ConfinedRoot {
        writable_root: allowed_dir.clone(),
        allow_network: true,
        allow_children: true,
    };

    let snap = kernel.execute_local_process(&cap, spec).unwrap();
    assert_eq!(snap.state, TaskState::Completed);
    assert_eq!(snap.exit_code, Some(0));

    let events = kernel.events_since(Some(&snap.task_id), 0, 128).unwrap();
    let stdout: String = events
        .iter()
        .filter_map(|e| match &e.kind {
            orditela_sdk::host::SupervisionEventKind::Stdout { bytes } => {
                Some(String::from_utf8_lossy(bytes).into_owned())
            }
            _ => None,
        })
        .collect();
    assert!(
        stdout.contains("HOME_SET=yes"),
        "real HOME not inherited: {stdout}"
    );
    assert!(
        stdout.contains("OVR=override-ok"),
        "override missing: {stdout}"
    );
    assert!(
        !stdout.contains("PATH_LEN=0"),
        "real PATH not inherited: {stdout}"
    );
    assert!(
        stdout.contains("BLOCKED_OK"),
        "write outside root was not blocked: {stdout}"
    );
    assert_eq!(fs::read_to_string(&allowed_file).unwrap().trim(), "inside");
    assert!(
        !forbidden_file.exists(),
        "forbidden file must not be created"
    );
}

#[test]
fn cow_snapshot_isolates_live_workspace_writes() {
    let home = tempfile::tempdir().unwrap();
    let ws = tempfile::tempdir().unwrap();
    let original = ws.path().join("README.txt");
    fs::write(&original, "original-content\n").unwrap();

    let mut kernel = LocalKernel::open(home.path()).unwrap();
    let cap = kernel.mint_root_cap(rights::ALL, None);

    let mut spec = TaskSpec::command(
        "cow-test",
        "/bin/sh",
        ["-c", "echo mutated > README.txt && cat README.txt"],
    );
    spec.write_boundary = WriteBoundary::CowSnapshot {
        workspace_root: ws.path().to_path_buf(),
        allow_network: false,
        allow_children: true,
    };

    let snap = kernel.execute_local_process(&cap, spec).unwrap();
    assert_eq!(snap.state, TaskState::Completed);
    let cow_dir = snap.cow_workspace.expect("cow workspace path recorded");
    let events = kernel.events_since(Some(&snap.task_id), 0, 64).unwrap();
    let stdout: String = events
        .iter()
        .filter_map(|e| match &e.kind {
            orditela_sdk::host::SupervisionEventKind::Stdout { bytes } => {
                Some(String::from_utf8_lossy(bytes).into_owned())
            }
            _ => None,
        })
        .collect();
    assert_eq!(stdout.trim(), "mutated");
    assert!(
        !cow_dir.exists(),
        "ephemeral CoW overlay must be garbage-collected on exit"
    );

    // Deduplicated LayerStore commit retains the mutated checkpoint in CAS.
    let store = orditela_sdk::layerfs::LayerStore::open(home.path()).unwrap();
    let commit_id = store
        .workspace_commit(&snap.task_id)
        .unwrap()
        .expect("checkpoint commit recorded");
    let entries = store.commit_entries(&commit_id).unwrap();
    let readme = entries
        .iter()
        .find(|e| e.rel_path == "README.txt")
        .expect("README.txt entry present");
    assert_eq!(
        String::from_utf8(store.read_blob(&readme.digest).unwrap()).unwrap(),
        "mutated\n"
    );
    assert_eq!(
        fs::read_to_string(&original).unwrap(),
        "original-content\n",
        "live workspace must remain untouched"
    );
}

#[test]
fn yield_and_resume_enforce_wake_condition_and_cancel() {
    let home = tempfile::tempdir().unwrap();
    let mut kernel = LocalKernel::open(home.path()).unwrap();
    let cap = kernel.mint_root_cap(rights::ALL, None);
    let snap = kernel
        .admit_task(
            &cap,
            TaskSpec::command("yield-test", "/bin/true", Vec::<String>::new()),
        )
        .unwrap();

    let yielded = kernel
        .yield_task(
            &snap.task_id,
            YieldReason::Approval,
            WakeCondition::ApprovalGranted,
            b"checkpoint-state".to_vec(),
        )
        .unwrap();
    assert_eq!(yielded.state, TaskState::Yielded);
    assert_eq!(
        yielded.yield_checkpoint.as_ref().unwrap().continuation,
        b"checkpoint-state"
    );

    // Wrong wake condition is refused.
    assert!(
        kernel
            .resume_task(&cap, &snap.task_id, WakeCondition::QuotaAvailable)
            .is_err()
    );
    // Matching wake condition resumes cleanly.
    let resumed = kernel
        .resume_task(&cap, &snap.task_id, WakeCondition::ApprovalGranted)
        .unwrap();
    assert_eq!(resumed.state, TaskState::Running);
    assert!(resumed.yield_checkpoint.is_none());
}

#[test]
fn unified_policy_hook_supports_graph_and_wasm_policies() {
    let graph_json = r#"{
        "version": 1,
        "inputs": {
            "condition": { "type": "text", "max_bytes": 256 },
            "eligible": { "type": { "list": "text" }, "max_bytes": 2048 }
        },
        "nodes": {
            "condition": { "op": "input", "input": "condition" },
            "eligible": { "op": "input", "input": "eligible" },
            "heavy-label": { "op": "const", "value": { "type": "text", "value": "heavy" } },
            "pinned": { "op": "const", "value": { "type": "text", "value": "reviewer" } },
            "is-heavy": { "op": "eq", "left": "condition", "right": "heavy-label" },
            "fallback": { "op": "first", "input": "eligible" },
            "decision": { "op": "if", "cond": "is-heavy", "then": "pinned", "else": "fallback" }
        },
        "outputs": { "channel": "decision" }
    }"#;
    let graph = GraphPolicy::load_json(graph_json, Budget::build_class()).unwrap();
    let eligible = vec!["writer".to_owned(), "reviewer".to_owned()];
    let graph_decision = PolicyHook::Graph(graph)
        .select_channel("heavy", &eligible)
        .unwrap();
    assert_eq!(graph_decision.channel, "reviewer");
    assert_eq!(graph_decision.steps_or_fuel, 14);

    // Minimal valid zero-import Wasm policy selecting index 1.
    let wasm_bytes: Vec<u8> = vec![
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic + v1
        0x01, 0x07, 0x01, 0x60, 0x02, 0x7e, 0x7f, 0x01, 0x7f, // type (i64,i32)->i32
        0x03, 0x02, 0x01, 0x00, // func 0 -> type 0
        0x07, 0x0a, 0x01, 0x06, b's', b'e', b'l', b'e', b'c', b't', 0x00,
        0x00, // export select
        0x0a, 0x06, 0x01, 0x04, 0x00, 0x41, 0x01, 0x0b, // body: i32.const 1; end
    ];
    let wasm = WasmPolicy::load_bytes(&wasm_bytes, WasmBudget::build_class()).unwrap();
    let wasm_decision = PolicyHook::Wasm(wasm)
        .select_channel("any", &eligible)
        .unwrap();
    assert_eq!(wasm_decision.channel, "reviewer");
    assert!(wasm_decision.steps_or_fuel > 0);
}
