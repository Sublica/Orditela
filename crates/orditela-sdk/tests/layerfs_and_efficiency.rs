#![cfg(any(target_os = "macos", target_os = "linux"))]

use std::collections::BTreeSet;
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
use orditela_sdk::layerfs::{GcPolicy, LayerStore};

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
fn layerfs_cow_excludes_heavy_dirs_dedups_commits_branches_rewinds_caches_and_gcs() {
    let home = tempfile::tempdir().unwrap();
    let src = tempfile::tempdir().unwrap();

    // Populate source files + heavy build/cache directories that must be excluded.
    fs::create_dir_all(src.path().join("src")).unwrap();
    fs::create_dir_all(src.path().join("target/debug")).unwrap();
    fs::create_dir_all(src.path().join("node_modules/left-pad")).unwrap();
    fs::create_dir_all(src.path().join(".dart_tool")).unwrap();
    fs::create_dir_all(src.path().join("build")).unwrap();
    fs::create_dir_all(src.path().join(".cache")).unwrap();

    fs::write(
        src.path().join("Cargo.toml"),
        "[package]\nname = \"demo\"\n",
    )
    .unwrap();
    fs::write(
        src.path().join("src/main.rs"),
        "fn main() { println!(\"v1\"); }\n",
    )
    .unwrap();
    fs::write(
        src.path().join("target/debug/huge.bin"),
        vec![7u8; 256 * 1024],
    )
    .unwrap();
    fs::write(
        src.path().join("node_modules/left-pad/index.js"),
        "module.exports = 1;\n",
    )
    .unwrap();
    fs::write(src.path().join(".dart_tool/package_config.json"), "{}\n").unwrap();
    fs::write(src.path().join("build/artifact.o"), b"obj").unwrap();
    fs::write(src.path().join(".cache/tmp.bin"), b"cache").unwrap();

    let mut store = LayerStore::open(home.path()).unwrap();
    let ws1 = store
        .provision_workspace("ws-1", src.path(), Some("main"))
        .unwrap();

    // 1. Excluded build/cache dirs must NOT be cloned into the ephemeral workspace.
    assert!(!ws1.work_dir.join("target").exists());
    assert!(!ws1.work_dir.join("node_modules").exists());
    assert!(!ws1.work_dir.join(".dart_tool").exists());
    assert!(!ws1.work_dir.join("build").exists());
    assert!(!ws1.work_dir.join(".cache").exists());
    assert_eq!(
        fs::read_to_string(ws1.work_dir.join("src/main.rs")).unwrap(),
        "fn main() { println!(\"v1\"); }\n"
    );

    // 2. Shared warm build cache is keyed consistently across workspaces for the same repo.
    let ws2 = store
        .provision_workspace("ws-2", src.path(), Some("secondary"))
        .unwrap();
    assert_eq!(ws1.build_cache_dir, ws2.build_cache_dir);
    assert!(
        ws1.build_cache_dir
            .starts_with(home.path().canonicalize().unwrap().join("build-cache"))
    );

    // 3. Deduplicated checkpoint commit stores ONLY changed files in CAS.
    let base_objects = store.cas_object_count().unwrap();
    assert_eq!(
        base_objects, 2,
        "only Cargo.toml and src/main.rs belong in CAS"
    );

    fs::write(
        ws1.work_dir.join("src/main.rs"),
        "fn main() { println!(\"v2\"); }\n",
    )
    .unwrap();
    let commit2 = store.commit_checkpoint("ws-1", "bump to v2").unwrap();
    assert_eq!(
        commit2.parent_id.as_deref(),
        Some(ws1.base_commit_id.as_str())
    );
    assert_eq!(
        store.cas_object_count().unwrap(),
        base_objects + 1,
        "unchanged Cargo.toml must be deduplicated, adding only 1 new CAS blob"
    );

    // 4. Branching from commit2 materializes a fresh workspace with v2.
    let branched = store
        .branch_workspace("ws-feature", "feature-x", &commit2.commit_id)
        .unwrap();
    assert_eq!(
        store.branch_head("feature-x").unwrap().as_deref(),
        Some(commit2.commit_id.as_str())
    );
    assert_eq!(
        fs::read_to_string(branched.work_dir.join("src/main.rs")).unwrap(),
        "fn main() { println!(\"v2\"); }\n"
    );

    // 5. Rewind ws-1 back to base commit removes stray files and restores v1 byte-for-byte.
    fs::write(ws1.work_dir.join("stray.txt"), "remove-me\n").unwrap();
    fs::write(
        ws1.work_dir.join("src/main.rs"),
        "fn main() { println!(\"v3\"); }\n",
    )
    .unwrap();
    store.rewind_workspace("ws-1", &ws1.base_commit_id).unwrap();
    assert!(!ws1.work_dir.join("stray.txt").exists());
    assert_eq!(
        fs::read_to_string(ws1.work_dir.join("src/main.rs")).unwrap(),
        "fn main() { println!(\"v1\"); }\n"
    );

    // 6. Auto-GC removes ephemeral overlay dirs while retaining deduplicated CAS history.
    store
        .finish_workspace("ws-1", true, GcPolicy::immediate())
        .unwrap();
    store
        .finish_workspace("ws-2", true, GcPolicy::immediate())
        .unwrap();
    store
        .finish_workspace("ws-feature", true, GcPolicy::immediate())
        .unwrap();
    assert!(!ws1.overlay_root.exists());
    assert!(!ws2.overlay_root.exists());
    assert!(!branched.overlay_root.exists());
    assert_eq!(store.cas_object_count().unwrap(), 3);

    // 7. Boot sweep removes stale orphan `cow/*` directories.
    let stale_dir = home.path().join("cow").join("orphan-stale-99");
    fs::create_dir_all(&stale_dir).unwrap();
    fs::write(stale_dir.join("junk.txt"), "stale").unwrap();
    let swept = store.sweep_stale_workspaces(&BTreeSet::new()).unwrap();
    assert!(swept >= 1);
    assert!(!stale_dir.exists());

    // 8. Evolution pipeline shares warm CARGO_TARGET_DIR across runs and GCs `cow/<evo_id>`.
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
    req1.isolation = EvolutionIsolation::CowSnapshot {
        allow_network: false,
        allow_children: true,
    };
    let r1 = kernel.evaluate_evolution(&cap, req1).unwrap();
    assert!(r1.gates[0].passed, "{:?}", r1.gates[0]);
    assert!(
        !home.path().join("cow").join("evo-cache-run-1").exists(),
        "evolution CoW overlay must be GC'd on exit"
    );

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
    req2.isolation = EvolutionIsolation::CowSnapshot {
        allow_network: false,
        allow_children: true,
    };
    let r2 = kernel.evaluate_evolution(&cap, req2).unwrap();
    assert!(
        r2.gates[0].passed,
        "second evolution run must observe the shared warm build cache: {:?}",
        r2.gates[0]
    );
    assert!(!home.path().join("cow").join("evo-cache-run-2").exists());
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
