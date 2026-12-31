#![cfg(any(target_os = "macos", target_os = "linux"))]

use std::fs;
#[cfg(feature = "terminal-ipc")]
use std::path::PathBuf;
use std::process::Command;
#[cfg(feature = "terminal-ipc")]
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
#[cfg(feature = "terminal-ipc")]
use std::time::Instant;

use orditela_sdk::evolution::{EvolutionIsolation, EvolutionRequest, GateCommandSpec, GateKind};
use orditela_sdk::host::{LocalKernel, rights};
#[cfg(feature = "terminal-ipc")]
use orditela_sdk::host::{SupervisionEventKind, TaskSpec, TaskState};
#[cfg(feature = "terminal-ipc")]
use orditela_sdk::ipc::{LocalShimClient, LocalShimServer};
use orditela_sdk::layerfs::*;

#[cfg(feature = "terminal-ipc")]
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

#[cfg(feature = "terminal-ipc")]
#[test]
fn unlinking_home_causes_shim_to_self_exit_within_two_seconds() {
    // 1. In-process `LocalShimServer` self-exits when its home dir is unlinked
    //    even with a 5-minute idle timeout.
    let parent = tempfile::tempdir().unwrap();
    let home = parent.path().join("ephemeral-home");
    let mut server = LocalShimServer::start(&home, Duration::from_secs(300)).unwrap();
    let client = LocalShimClient::connect(server.home()).unwrap();
    assert_eq!(client.ping().unwrap().generation, 1);

    let start = Instant::now();
    fs::remove_dir_all(&home).unwrap();
    // Wait until the socket listener detects the unlinked home and stops.
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if LocalShimClient::connect(&home).is_err() {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    // `shutdown()` joins the listener thread cleanly; if `__accept` were stuck,
    // this would hang forever.
    server.shutdown();
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "in-process server took too long to exit after home unlink: {:?}",
        start.elapsed()
    );

    // 2. Real `orditela-shim serve` subprocess self-exits within < 2s after `--home`
    //    is deleted with zero hung threads.
    let Some(shim_bin) = find_shim_binary() else {
        return;
    };
    let bin_home = parent.path().join("bin-ephemeral-home");
    let mut child = Command::new(&shim_bin)
        .args([
            "serve",
            "--home",
            bin_home.to_str().unwrap(),
            "--idle-timeout-ms",
            "300000",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    // Wait until daemon is listening.
    let ready_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if LocalShimClient::connect(&bin_home).is_ok() {
            break;
        }
        assert!(
            Instant::now() < ready_deadline,
            "orditela-shim serve did not become ready"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    // Delete `--home` while the shim is running and confirm clean self-exit < 2s.
    let unlink_at = Instant::now();
    fs::remove_dir_all(&bin_home).unwrap();
    let exit_status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if unlink_at.elapsed() >= Duration::from_secs(2) {
            if let Err(e) = child.kill()
                && e.kind() != std::io::ErrorKind::InvalidInput
            {
                eprintln!("test termination failed: {}", e.kind());
            }
            if child.wait().is_err() {
                eprintln!("test child reap failed");
            }
            panic!("orditela-shim serve failed to self-exit within 2s after --home deletion");
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    assert!(
        exit_status.success(),
        "orditela-shim exited abnormally: {exit_status}"
    );
    assert!(unlink_at.elapsed() < Duration::from_secs(2));
}

#[test]
fn evolution_reuses_cache_without_touching_live_workspace() {
    let home = tempfile::tempdir().unwrap();
    let src = tempfile::tempdir().unwrap();
    fs::create_dir(src.path().join("target")).unwrap();
    fs::create_dir(src.path().join("node_modules")).unwrap();
    let mut kernel = LocalKernel::open(home.path()).unwrap();
    let cap = kernel.mint_root_cap(rights::ALL, None);
    let gate_script = "test ! -d target && test ! -d node_modules && test -n \"$CARGO_TARGET_DIR\" && echo warm > \"$CARGO_TARGET_DIR/warm.marker\"";
    let mut req1 = EvolutionRequest::new(
        src.path(),
        "nightly",
        vec![GateCommandSpec::new(
            "check-warm-cache-1",
            GateKind::Build,
            "/bin/sh",
            ["-c", gate_script],
        )],
    );
    req1.evolution_id = Some("evo-cache-run-1".to_owned());
    assert_eq!(req1.isolation, EvolutionIsolation::OverlaySlot);
    let r1 = kernel.evaluate_evolution(&cap, req1).unwrap();
    assert!(r1.gates[0].passed, "{:?}", r1.gates[0]);

    let mut req2 = EvolutionRequest::new(
        src.path(),
        "nightly",
        vec![GateCommandSpec::new(
            "check-warm-cache-2",
            GateKind::Build,
            "/bin/sh",
            [
                "-c",
                "test \"$(cat \"$CARGO_TARGET_DIR/warm.marker\")\" = \"warm\"",
            ],
        )],
    );
    req2.evolution_id = Some("evo-cache-run-2".to_owned());

    let r2 = kernel.evaluate_evolution(&cap, req2).unwrap();
    assert!(
        r2.gates[0].passed,
        "second evolution run must observe the shared warm build cache: {:?}",
        r2.gates[0]
    );
    assert_eq!(r1.isolated_workspace, r2.isolated_workspace);
    let mut check = EvolutionRequest::new(
        src.path(),
        "nightly",
        vec![GateCommandSpec::new(
            "read",
            GateKind::Test,
            "/bin/sh",
            ["-c", "test -d target && test -n \"$HOME\""],
        )],
    );
    check.isolation = EvolutionIsolation::InPlace;
    assert!(kernel.evaluate_evolution(&cap, check).unwrap().gates[0].passed);
}

#[cfg(target_os = "macos")]
#[test]
fn darwin_host_memory_and_idle_governor_spawn_zero_subprocesses() {
    use std::os::unix::fs::PermissionsExt as _;

    use orditela_sandbox::{
        Adapter, Domain, HostMemoryPressure, HostMemoryProbe, HostMemoryStatus, Isolation, Refusal,
        ResourceLimits, Seatbelt,
    };
    use orditela_shell::{CapManifest, MemoryGovernor, MemoryGovernorHandle, Session};

    // 1. Verify `Seatbelt::host_memory_status()` invokes 0 `darwin-guard` subprocesses
    //    even across 50 consecutive samples, and `Seatbelt::enforces()` caches `--probe`.
    let tmp = tempfile::tempdir().unwrap();
    let counter_file = tmp.path().join("guard_calls.log");
    let fake_guard = tmp.path().join("fake-darwin-guard.sh");
    fs::write(
        &fake_guard,
        format!(
            "#!/bin/sh\necho \"$*\" >> \"{}\"\nif [ \"$1\" = \"--probe\" ]; then\n  printf 'rusage=ok\\nprocess_tree=ok\\nhost_memory=ok\\n'\n  exit 0\nfi\nexit 99\n",
            counter_file.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_guard, fs::Permissions::from_mode(0o755)).unwrap();

    let adapter = Seatbelt::at("/usr/bin/sandbox-exec").with_guard(&fake_guard);
    for _ in 0..50 {
        let status = adapter.host_memory_status().unwrap();
        assert!(status.physical_total_bytes > 0);
    }
    assert!(
        !counter_file.exists(),
        "host_memory_status() must run in-process via sysctlbyname with 0 subprocess spawns"
    );

    // Probe caching: 20 `enforces()` calls invoke `darwin-guard --probe` at most once.
    let spec = Isolation {
        resources: ResourceLimits {
            memory_soft_cap_bytes: Some(32 * 1024 * 1024),
            memory_hard_cap_bytes: Some(64 * 1024 * 1024),
            ..ResourceLimits::NONE
        },
        ..Isolation::default()
    };
    let domain = Domain::read_only();
    for _ in 0..20 {
        assert!(adapter.enforces(spec, &domain).is_ok());
    }
    let guard_invocations = fs::read_to_string(&counter_file)
        .unwrap_or_default()
        .lines()
        .count();
    assert_eq!(
        guard_invocations, 1,
        "Seatbelt::enforces() must cache guard --probe once per binary stamp"
    );

    // 2. Verify idle `MemoryGovernorHandle` performs 0 host-memory probes while parked.
    struct CountingAdapter {
        host_calls: Arc<AtomicUsize>,
    }
    impl Adapter for CountingAdapter {
        fn enforces(&self, _: Isolation, _: &Domain) -> Result<(), Refusal> {
            Ok(())
        }
        fn wrap(&self, _: Isolation, _: &Domain, command: &Command) -> Command {
            Command::new(command.get_program())
        }
    }
    impl HostMemoryProbe for CountingAdapter {
        fn host_memory_status(&self) -> Result<HostMemoryStatus, Refusal> {
            self.host_calls.fetch_add(1, Ordering::SeqCst);
            Ok(HostMemoryStatus {
                physical_total_bytes: 16 * 1024 * 1024 * 1024,
                swap_used_bytes: 0,
                pressure: HostMemoryPressure::Normal,
            })
        }
    }

    let calls = Arc::new(AtomicUsize::new(0));
    let manifest = CapManifest {
        name: "idle-check".to_owned(),
        brokers: Default::default(),
        ceiling: 0,
        handlers: Default::default(),
        floor: Default::default(),
        bindings: Default::default(),
    };
    let session = Session::admit(manifest, 8);
    let gov = MemoryGovernor::new(
        CountingAdapter {
            host_calls: calls.clone(),
        },
        session.shared(),
        Duration::from_millis(10),
    );
    let handle = MemoryGovernorHandle::start(gov);
    std::thread::sleep(Duration::from_millis(250));
    drop(handle);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "idle MemoryGovernorHandle must park on Condvar with 0 host probes"
    );
}

#[cfg(feature = "terminal-ipc")]
#[test]
fn one_megabyte_stdout_stream_uses_batched_compact_log_under_thirty_writes() {
    let home = tempfile::tempdir().unwrap();
    let mut server = LocalShimServer::start(home.path(), Duration::from_secs(60)).unwrap();
    let client = LocalShimClient::connect(server.home()).unwrap();

    // Emit exactly 1 MiB (1,048,576 bytes) of 'A' on stdout.
    let spec = TaskSpec::command(
        "bulk-stdout",
        "/bin/sh",
        [
            "-c",
            "dd if=/dev/zero bs=1024 count=1024 2>/dev/null | tr '\\0' 'A'",
        ],
    );
    let submitted = client.submit_task(spec).unwrap();

    let mut total_bytes = 0usize;
    let mut stdout_events = 0usize;
    let (done, _) = client
        .wait_task(&submitted.task_id, 0, |ev| {
            if let SupervisionEventKind::Stdout { bytes } = &ev.kind {
                stdout_events += 1;
                total_bytes += bytes.len();
                assert!(bytes.iter().all(|&b| b == b'A'));
            }
        })
        .unwrap();
    assert_eq!(done.state, TaskState::Completed);
    assert_eq!(total_bytes, 1024 * 1024);
    assert!(
        stdout_events < 30,
        "1 MiB stdout should coalesce into < 30 batched writes, got {stdout_events}"
    );

    // Verify SQLite `events.kind_json` stores compact pointers instead of 4x JSON int arrays.
    let conn = rusqlite::Connection::open(server.home().join("kernel.sqlite")).unwrap();
    let mut stmt = conn
        .prepare("SELECT kind_json FROM events WHERE task_id=?1")
        .unwrap();
    let rows: Vec<String> = stmt
        .query_map([&submitted.task_id], |r| r.get(0))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let ref_rows: Vec<&String> = rows
        .iter()
        .filter(|j| j.contains("\"stdout_ref\""))
        .collect();
    assert_eq!(ref_rows.len(), stdout_events);
    for row in &ref_rows {
        assert!(
            row.len() < 128,
            "stdout_ref row must be compact pointer JSON, got {} bytes",
            row.len()
        );
        assert!(
            !row.contains("[65,65"),
            "must not store stdout as JSON integer arrays"
        );
    }

    // Verify bounded PolicyCache evaluates repeated graph JSON deterministically.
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
    let first_eval = client
        .evaluate_graph_policy(graph_json, "normal", &["a".into(), "b".into()])
        .unwrap();
    for _ in 0..10 {
        let next_eval = client
            .evaluate_graph_policy(graph_json, "normal", &["a".into(), "b".into()])
            .unwrap();
        assert_eq!(next_eval, first_eval);
    }

    server.shutdown();
}

#[test]
fn shared_blake3_pool_schema_upgrade_and_directory_reuse() {
    let home = tempfile::tempdir().unwrap();
    let src = tempfile::tempdir().unwrap();
    let blobs = tempfile::tempdir().unwrap();
    let bytes = vec![17; STREAM_CHUNK_BYTES * 3 + 5];
    let digest = blake3::hash(&bytes).to_hex().to_string();
    let path = blobs.path().join(&digest[..2]).join(&digest);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, &bytes).unwrap();
    fs::create_dir_all(home.path().join("layers")).unwrap();
    let db = rusqlite::Connection::open(home.path().join("layers/index.sqlite")).unwrap();
    db.execute_batch("CREATE TABLE commit_entries(id TEXT); CREATE TABLE workspaces(id TEXT); PRAGMA user_version=1;").unwrap();
    let mut store = LayerStore::open_with_cas_root(home.path(), blobs.path()).unwrap();
    assert_eq!(
        db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))
            .unwrap(),
        2
    );
    assert_eq!(store.read_blob(&digest).unwrap(), bytes);
    assert_eq!(store.cas_blob_path(&digest), path.canonicalize().unwrap());
    for dir in ["a/sub", "b/sub"] {
        let p = src.path().join(dir);
        fs::create_dir_all(&p).unwrap();
        fs::write(p.join("f"), &bytes).unwrap();
    }
    let commit = store.ingest_base(src.path(), "first").unwrap();
    assert_eq!(
        store.get_commit(&commit.commit_id).unwrap(),
        Some(commit.clone())
    );
    assert_eq!(commit.file_count, 2);
    assert_eq!(store.cas_object_count().unwrap(), 1);
    let root = &commit.root_tree_hash;
    let trees = store.load_tree(root).unwrap();
    assert_eq!(trees[0].hash, trees[1].hash);
    let count = || db.query_row("SELECT COUNT(*) FROM trees", [], |r| r.get::<_, i64>(0));
    assert_eq!(count().unwrap(), 3);
    let f = src.path().join("a/sub/f");
    fs::File::open(&f)
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH + Duration::from_secs(99))
        .unwrap();
    assert_eq!(
        store.ingest_tree_with_base(src.path(), Some(root)).unwrap(),
        *root
    );
    let slot = store
        .acquire_overlay_slot("timestamps", src.path(), 0)
        .unwrap();
    for name in ["a/sub/f", "b/sub/f"] {
        assert_eq!(
            src.path()
                .join(name)
                .metadata()
                .unwrap()
                .modified()
                .unwrap(),
            slot.work_dir()
                .join(name)
                .metadata()
                .unwrap()
                .modified()
                .unwrap()
        );
    }
    drop(slot);
    fs::write(&f, b"changed").unwrap();
    let new = store.ingest_tree_with_base(src.path(), Some(root)).unwrap();
    assert_eq!(count().unwrap(), 6);
    assert_eq!(
        store.flatten_tree_entries(&new).unwrap()["b/sub/f"].hash,
        digest
    );
    assert_eq!(store.cas_object_count().unwrap(), 2);
    let changed = hash_bytes_blake3(b"changed");
    let stats = store.gc_cas_generational(Duration::ZERO, 0).unwrap();
    assert_eq!(stats.removed_blobs, 0);
    assert_eq!(stats.protected_blobs, 2);
    assert_eq!(stats.bytes_before, stats.bytes_after);
    assert_eq!(store.read_blob(&changed).unwrap(), b"changed");
    assert!(store.has_blob(&digest));
    assert_eq!(
        db.query_row("SELECT count(*) FROM shared_objects", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
}

#[test]
fn slots_hold_exclusive_locks_restore_timestamps_and_reuse_paths() {
    use std::os::unix::fs::MetadataExt;
    let home = tempfile::tempdir().unwrap();
    let src = tempfile::tempdir().unwrap();
    let mut db = LayerStore::open(home.path()).unwrap();
    let mut peer = LayerStore::open(home.path()).unwrap();
    let key = workspace_key_for(src.path());
    let orig = src.path().join("lib.rs");
    fs::write(&orig, "original").unwrap();
    fs::File::open(&orig)
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH + Duration::new(1750000000, 123456789))
        .unwrap();
    fs::create_dir_all(src.path().join(".git/objects")).unwrap();
    fs::write(src.path().join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    let mut first = db.acquire_overlay_slot(&key, src.path(), 0).unwrap();
    let dir = first.work_dir().to_owned();
    let file = dir.join("lib.rs");
    assert!(dir.ends_with("slot-0/workspace"));
    assert_eq!(
        fs::metadata(&orig).unwrap().modified().unwrap(),
        fs::metadata(&file).unwrap().modified().unwrap()
    );
    assert!(dir.join(".git/objects/info/alternates").exists());
    let ino = dir.metadata().unwrap().ino();
    let original_inode = file.metadata().unwrap().ino();
    let base = first.base_tree_hash().to_owned();
    let second = peer.acquire_overlay_slot(&key, src.path(), 0).unwrap();
    assert_eq!(second.slot_index(), 1);
    assert_ne!(first.build_cache_dir(), second.build_cache_dir());
    assert!(matches!(
        db.acquire_overlay_slot(&key, src.path(), 0),
        Err(orditela_sdk::host::HostError::Conflict(_))
    ));
    fs::write(dir.join("untracked"), "scratch").unwrap();
    let stats = db.sync_slot_to_tree(&mut first, &base).unwrap();
    assert_eq!((stats.deleted, stats.unchanged), (1, 1));
    assert_eq!(file.metadata().unwrap().ino(), original_inode);
    fs::write(&file, "dirty").unwrap();
    let stats = db.sync_slot_to_tree(&mut first, &base).unwrap();
    assert_eq!(stats.modified, 1);
    assert_eq!(
        file.metadata().unwrap().modified().unwrap(),
        orig.metadata().unwrap().modified().unwrap()
    );
    assert_eq!(fs::read_to_string(&file).unwrap(), "original");
    let env = first.build_env_overrides(false);
    assert_eq!(env["TMPDIR"], env["TMP"]);
    assert_eq!(env["CARGO_PROFILE_TEST_DEBUG"], "line-tables-only");
    assert!(!env.contains_key("RUSTC_WRAPPER"));
    assert_eq!(
        first
            .build_env_overrides(true)
            .contains_key("RUSTC_WRAPPER"),
        detect_sccache_binary().is_some()
    );
    db.release_overlay_slot(first).unwrap();
    let sql = rusqlite::Connection::open(home.path().join("layers/index.sqlite")).unwrap();
    sql.execute(
        "UPDATE overlay_slots SET state='leased',owner_pid=1 WHERE slot_index=0",
        [],
    )
    .unwrap();
    let again = peer.acquire_overlay_slot(&key, src.path(), 0).unwrap();
    assert_eq!(again.work_dir(), dir);
    assert_eq!(again.work_dir().metadata().unwrap().ino(), ino);
}

#[test]
fn dependencies_respect_declared_writes_and_locked_caches_survive() {
    let home = tempfile::tempdir().unwrap();
    let src = tempfile::tempdir().unwrap();
    for dep in ["node_modules", ".dart_tool"] {
        fs::create_dir(src.path().join(dep)).unwrap();
        fs::write(src.path().join(dep).join("keep"), "data").unwrap();
    }
    let mut db = LayerStore::open(home.path()).unwrap();
    let slot = db.acquire_overlay_slot("app", src.path(), 0).unwrap();
    assert_eq!(slot.link_readonly_host_dependencies(&[]).unwrap().len(), 2);
    assert_eq!(
        slot.link_readonly_host_dependencies(&["./package.json".into()])
            .unwrap(),
        [".dart_tool"]
    );
    assert_eq!(
        slot.link_readonly_host_dependencies(&["pubspec.lock".into()])
            .unwrap(),
        ["node_modules"]
    );
    assert!(
        slot.link_readonly_host_dependencies(&[".".into()])
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        fs::read_to_string(src.path().join("node_modules/keep")).unwrap(),
        "data"
    );
    let target = slot.build_cache_dir().join("debug");
    fs::create_dir_all(target.join("deps")).unwrap();
    let artifact = target.join("deps/libtest-123456789abcdef0.rlib");
    fs::write(&artifact, [1; 4096]).unwrap();
    let lock = fs::File::create(target.join(".cargo-lock")).unwrap();
    lock.lock().unwrap();
    assert_eq!(DEFAULT_BUILD_CACHE_BUDGET_BYTES, 6 * 1024 * 1024 * 1024);
    assert_eq!(db.sweep_build_cache(0).unwrap().skipped_locked, 1);
    assert!(artifact.exists());
    lock.unlock().unwrap();
    assert_eq!(
        db.sweep_build_cache(DEFAULT_BUILD_CACHE_BUDGET_BYTES)
            .unwrap()
            .removed_artifacts,
        0
    );
    assert_eq!(db.sweep_build_cache(0).unwrap().removed_artifacts, 1);
    assert!(!artifact.exists());
}

#[test]
fn failed_verification_records_receipt_then_undo_preserves_later_turns() {
    let home = tempfile::tempdir().unwrap();
    let src = tempfile::tempdir().unwrap();
    let mut db = LayerStore::open(home.path()).unwrap();
    let root = src.path();
    let key = workspace_key_for(root);
    let file = root.join("x");
    fs::write(&file, "a\nb\nc\nd\ne\n").unwrap();
    let mut slot = db.acquire_overlay_slot(&key, root, 0).unwrap();
    fs::write(slot.work_dir().join("x"), "turn5\nb\nc\nd\ne\n").unwrap();
    let live = "a\nb\nc\nlive\ne\n";
    fs::write(&file, live).unwrap();
    let merged = "turn5\nb\nc\nlive\ne\n";
    let rejected = db
        .promote_slot_to_live(
            &mut slot,
            root,
            "5",
            Some(|p: &std::path::Path| {
                assert_eq!(fs::read_to_string(p.join("x")).unwrap(), merged);
                Err("gate rejected".to_owned())
            }),
        )
        .unwrap();
    let SlotPromotionOutcome::Conflict {
        receipt_hash,
        receipt,
    } = rejected
    else {
        panic!("expected failed verification")
    };
    assert_eq!(receipt.verify_failure.as_deref(), Some("gate rejected"));
    assert_eq!(
        serde_json::from_slice::<ConflictReceipt>(&db.read_blob(&receipt_hash).unwrap()).unwrap(),
        receipt
    );
    assert_eq!(fs::read_to_string(&file).unwrap(), live);
    assert!(db.list_operations(&key).unwrap().is_empty());
    let mut verified = false;
    let SlotPromotionOutcome::Applied { op_id, .. } = db
        .promote_slot_to_live(
            &mut slot,
            root,
            "5",
            Some(|dir: &std::path::Path| {
                verified = true;
                assert_eq!(fs::read_to_string(dir.join("x")).unwrap(), merged);
                Ok(())
            }),
        )
        .unwrap()
    else {
        panic!("clean promotion failed")
    };
    assert!(verified);
    assert_eq!(fs::read_to_string(&file).unwrap(), merged);
    let before = db.ingest_tree(root).unwrap();
    fs::write(&file, "turn5\nb\nc\nturn6\ne\n").unwrap();
    let six = db.ingest_tree(root).unwrap();
    db.record_operation(&key, "6", &before, &six).unwrap();
    fs::write(root.join("later"), "turn7").unwrap();
    let seven = db.ingest_tree(root).unwrap();
    db.record_operation(&key, "7", &six, &seven).unwrap();
    assert!(matches!(
        db.undo_operation(root, &op_id).unwrap(),
        UndoOutcome::Applied { .. }
    ));
    assert_eq!(fs::read_to_string(&file).unwrap(), "a\nb\nc\nturn6\ne\n");
    assert_eq!(fs::read_to_string(root.join("later")).unwrap(), "turn7");
    assert!(
        db.get_operation(&op_id)
            .unwrap()
            .unwrap()
            .undone_at_ms
            .is_some()
    );
    assert!(db.undo_operation(root, &op_id).is_err());
}

#[test]
fn conflicting_turns_and_binary_edits_leave_live_files_untouched() {
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let mut db = LayerStore::open(home.path()).unwrap();
    let path = root.path().join("x");
    fs::write(&path, "a\nb\nc\n").unwrap();
    let mut slot = db.acquire_overlay_slot("key", root.path(), 0).unwrap();
    fs::write(slot.work_dir().join("x"), "slot\nb\nc\n").unwrap();
    fs::write(&path, "a\nb\nlive\n").unwrap();
    let SlotPromotionOutcome::Conflict {
        receipt_hash,
        receipt,
    } = db
        .promote_slot_to_live(
            &mut slot,
            root.path(),
            "test",
            None::<fn(&std::path::Path) -> Result<(), String>>,
        )
        .unwrap()
    else {
        panic!("insufficient context")
    };
    assert!(db.has_blob(&receipt_hash));
    assert_eq!(receipt.conflicts[0].kind, ConflictKind::OverlappingHunks);
    assert_eq!(fs::read_to_string(&path).unwrap(), "a\nb\nlive\n");
    let key = workspace_key_for(root.path());
    let op = db
        .record_operation(&key, "5", &receipt.base_tree, &receipt.candidate_tree)
        .unwrap();
    fs::write(&path, "other\nb\nc\n").unwrap();
    let UndoOutcome::Conflict { receipt_hash, .. } =
        db.undo_operation(root.path(), &op.op_id).unwrap()
    else {
        panic!("overlapping undo")
    };
    assert!(db.has_blob(&receipt_hash));
    assert_eq!(fs::read_to_string(&path).unwrap(), "other\nb\nc\n");
    fs::write(&path, [0, 1]).unwrap();
    let binary = db.ingest_tree(root.path()).unwrap();
    assert_eq!(
        db.merge_trees_three_way(&receipt.base_tree, &binary, &receipt.candidate_tree)
            .unwrap()
            .conflicts[0]
            .kind,
        ConflictKind::Binary
    );
}

#[test]
fn gc_marks_nested_leases_active_slots_and_branches() {
    let home = tempfile::tempdir().unwrap();
    let src = tempfile::tempdir().unwrap();
    let mut db = LayerStore::open(home.path()).unwrap();
    fs::create_dir(src.path().join("sub")).unwrap();
    let p = src.path().join("sub/f");
    fs::write(&p, "leased").unwrap();
    let tree = db.ingest_tree(src.path()).unwrap();
    let lease = db.acquire_cas_lease(&tree).unwrap();
    fs::write(&p, "branch").unwrap();
    let branch = db.ingest_base(src.path(), "branch").unwrap();
    db.set_branch_head("main", &branch.commit_id).unwrap();
    fs::write(&p, "slot").unwrap();
    let slot = db.acquire_overlay_slot("repo", src.path(), 0).unwrap();
    let loose = db.store_bytes(b"loose").unwrap();
    assert_eq!(
        db.gc_cas_generational(DEFAULT_CAS_KEEP_WINDOW, DEFAULT_CAS_MAX_BYTES)
            .unwrap()
            .removed_blobs,
        0
    );
    let stats = db.gc_cas_generational(DEFAULT_CAS_KEEP_WINDOW, 0).unwrap();
    assert_eq!(stats.protected_blobs, 3);
    assert!(!db.has_blob(&loose));
    db.release_cas_lease(lease).unwrap();
    drop(slot);
    assert_eq!(
        db.gc_cas_generational(Duration::ZERO, u64::MAX)
            .unwrap()
            .removed_blobs,
        2
    );
    assert!(db.has_blob(&hash_bytes_blake3(b"branch")));
}
