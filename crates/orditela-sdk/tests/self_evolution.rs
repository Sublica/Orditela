#![cfg(test)]
#![cfg(all(
    feature = "terminal-ipc",
    any(target_os = "macos", target_os = "linux")
))]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use orditela_sdk::evolution::{
    BranchTier, EvolutionIsolation, EvolutionPromoteRequest, EvolutionRequest, EvolutionVerdict,
    GateCommandSpec, GateKind, HumanApprovalToken, PathViolationReason, PromotionStatus,
};
use orditela_sdk::host::{EnvPolicy, LocalKernel, SupervisionEventKind, TaskState, rights};
use orditela_sdk::ipc::{LocalShimClient, LocalShimServer, ShimConnectConfig};

fn run_git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("git command should spawn");
    assert!(
        output.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

fn init_temp_git_repo(root: &Path) -> PathBuf {
    let repo = root.join("repo");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("crates/orditela-sandbox/src")).unwrap();
    fs::write(repo.join("src/feature.txt"), "v1\n").unwrap();
    fs::write(
        repo.join("crates/orditela-sandbox/src/lib.rs"),
        "// kernel\n",
    )
    .unwrap();

    run_git(&repo, &["init", "-b", "main"]);
    run_git(&repo, &["config", "user.name", "Test Maintainer"]);
    run_git(&repo, &["config", "user.email", "maintainer@example.test"]);
    run_git(&repo, &["config", "commit.gpgsign", "false"]);
    run_git(&repo, &["config", "core.hooksPath", "/dev/null"]);
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "Initial baseline"]);
    repo
}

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
fn frozen_kernel_path_modification_is_hard_rejected_even_when_unlisted() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let repo = init_temp_git_repo(tmp.path());

    // Mutate a frozen microkernel sandbox file inside the git working tree.
    fs::write(
        repo.join("crates/orditela-sandbox/src/lib.rs"),
        "// attempted autonomous edit\n",
    )
    .unwrap();
    let head_before = run_git(&repo, &["rev-parse", "HEAD"]);

    let mut kernel = LocalKernel::open(home.path()).unwrap();
    let cap = kernel.mint_root_cap(rights::ALL, None);

    // Even if the caller only lists a harmless file, git discovery catches the
    // frozen sandbox edit and hard-rejects before running any gate.
    let mut req = EvolutionRequest::new(
        &repo,
        "nightly",
        vec![GateCommandSpec::new(
            "should-not-run",
            GateKind::Test,
            "/bin/sh",
            ["-c", "echo RAN > marker.txt"],
        )],
    );
    req.changed_paths = Some(vec!["src/feature.txt".to_owned()]);

    let receipt = kernel
        .promote_evolution(&cap, None, EvolutionPromoteRequest::new(req))
        .unwrap();

    assert_eq!(receipt.status, PromotionStatus::KernelBoundaryFrozen);
    assert!(receipt.verify_digest());
    assert!(
        receipt.gates.is_empty(),
        "frozen path must fail before gates"
    );
    assert!(receipt.commit_oid.is_none());
    assert_eq!(run_git(&repo, &["rev-parse", "HEAD"]), head_before);
    match &receipt.verdict {
        EvolutionVerdict::KernelBoundaryFrozen { violations } => {
            assert!(
                violations
                    .iter()
                    .any(|v| v.path == "crates/orditela-sandbox/src/lib.rs"
                        && v.reason == PathViolationReason::FrozenKernelPath)
            );
        }
        other => panic!("expected KernelBoundaryFrozen, got {other:?}"),
    }

    // Structured supervision events must reflect the boundary check failure.
    let events = kernel
        .events_since(Some(&receipt.evolution_id), 0, 64)
        .unwrap();
    assert!(events.iter().any(|e| matches!(
        e.kind,
        SupervisionEventKind::EvolutionStarted {
            branch_tier: BranchTier::Development,
            ..
        }
    )));
    assert!(events.iter().any(|e| matches!(
        e.kind,
        SupervisionEventKind::EvolutionBoundaryChecked {
            frozen_ok: false,
            violations_count: 1,
            ..
        }
    )));
    assert!(events.iter().any(|e| matches!(
        e.kind,
        SupervisionEventKind::EvolutionVerdictReached {
            status: PromotionStatus::KernelBoundaryFrozen,
            ..
        }
    )));

    // Path traversal passed explicitly is also hard-rejected.
    let mut traversal_req = EvolutionRequest::new(
        &repo,
        "nightly",
        vec![GateCommandSpec::new(
            "noop",
            GateKind::Test,
            "/usr/bin/true",
            Vec::<String>::new(),
        )],
    );
    traversal_req.changed_paths = Some(vec!["../outside.rs".to_owned()]);
    let traversal_receipt = kernel.evaluate_evolution(&cap, traversal_req).unwrap();
    assert_eq!(
        traversal_receipt.status,
        PromotionStatus::KernelBoundaryFrozen
    );
    assert!(matches!(
        traversal_receipt.verdict,
        EvolutionVerdict::KernelBoundaryFrozen { ref violations }
            if violations.iter().any(|v| v.reason == PathViolationReason::PathTraversal)
    ));
}

#[test]
fn failing_deterministic_gate_rejects_nightly_without_mutating_live_repo() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let repo = init_temp_git_repo(tmp.path());

    fs::write(repo.join("src/feature.txt"), "v2-candidate\n").unwrap();
    let head_before = run_git(&repo, &["rev-parse", "HEAD"]);

    let mut kernel = LocalKernel::open(home.path()).unwrap();
    let cap = kernel.mint_root_cap(rights::ALL, None);

    let req = EvolutionRequest::new(
        &repo,
        "nightly",
        vec![
            GateCommandSpec::new(
                "build-check",
                GateKind::Build,
                "/bin/sh",
                ["-c", "echo build-ok && echo temp > cow_only_scratch.txt"],
            ),
            GateCommandSpec::new(
                "privacy-static",
                GateKind::PrivacyStatic,
                "/bin/sh",
                ["-c", "echo privacy-violation >&2; exit 42"],
            ),
        ],
    );

    let receipt = kernel
        .promote_evolution(&cap, None, EvolutionPromoteRequest::new(req))
        .unwrap();

    assert_eq!(receipt.status, PromotionStatus::GatesFailed);
    assert!(receipt.verify_digest());
    assert!(receipt.commit_oid.is_none());
    assert_eq!(receipt.gates.len(), 2);
    assert!(receipt.gates[0].passed);
    assert_eq!(receipt.gates[0].exit_code, Some(0));
    assert!(!receipt.gates[0].stdout_sha256.is_empty());
    assert!(!receipt.gates[1].passed);
    assert_eq!(receipt.gates[1].exit_code, Some(42));
    assert!(!receipt.gates[1].stderr_sha256.is_empty());
    assert!(matches!(
        receipt.verdict,
        EvolutionVerdict::GatesFailed { ref failed_gates } if failed_gates == &["privacy-static"]
    ));

    // CowSnapshot isolated scratch writes and live repo remains on main with no commit.
    assert!(
        !repo.join("cow_only_scratch.txt").exists(),
        "live workspace must not be mutated by isolated CowSnapshot gates"
    );
    assert_eq!(
        run_git(&repo, &["rev-parse", "--abbrev-ref", "HEAD"]),
        "main"
    );
    assert_eq!(run_git(&repo, &["rev-parse", "HEAD"]), head_before);
}

#[test]
fn passing_gates_auto_promote_nightly_in_cow_snapshot_with_real_env_and_shim_drain() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let forbidden = tempfile::tempdir().unwrap();
    let repo = init_temp_git_repo(tmp.path());

    fs::write(repo.join("src/feature.txt"), "v2-nightly-promoted\n").unwrap();
    let main_head_before = run_git(&repo, &["rev-parse", "main"]);

    let mut server = LocalShimServer::start(home.path(), Duration::from_secs(60)).unwrap();
    let client = LocalShimClient::connect(server.home()).unwrap();

    let forbidden_file = forbidden.path().join("escaped.txt");
    let env_and_confinement_script = format!(
        "test -n \"$PATH\" && test -n \"$HOME\" && \
         grep -q 'v2-nightly-promoted' src/feature.txt && \
         echo gate-scratch > cow_scratch.tmp && \
         if (echo escape > \"{}\") 2>/dev/null; then exit 9; else echo CONFINED_AND_ENV_OK; fi",
        forbidden_file.display()
    );

    let mut req = EvolutionRequest::new(
        &repo,
        "nightly",
        vec![
            GateCommandSpec::new(
                "build-and-test",
                GateKind::Test,
                "/bin/sh",
                ["-c", &env_and_confinement_script],
            ),
            GateCommandSpec::new(
                "attribution-hygiene",
                GateKind::AttributionHygiene,
                "/bin/sh",
                ["-c", "echo attribution-clean"],
            ),
            GateCommandSpec::new(
                "privacy-static",
                GateKind::PrivacyStatic,
                "/bin/sh",
                ["-c", "echo privacy-clean"],
            ),
        ],
    );
    req.env_policy = EnvPolicy::Inherit;
    req.isolation = EvolutionIsolation::CowSnapshot {
        allow_network: false,
        allow_children: true,
    };

    let mut promote = EvolutionPromoteRequest::new(req);
    promote.commit_message = Some("Nightly autonomous evolution test".to_owned());
    promote.trigger_shim_drain = true;

    let receipt = client.promote_evolution(promote).unwrap();
    assert_eq!(receipt.status, PromotionStatus::AutoPromotedDevelopment);
    assert_eq!(receipt.branch, "nightly");
    assert_eq!(receipt.branch_tier, BranchTier::Development);
    assert!(receipt.verify_digest());
    assert!(receipt.drain_requested);
    assert_eq!(receipt.gates.len(), 3);
    assert!(
        receipt
            .gates
            .iter()
            .all(|g| g.passed && g.exit_code == Some(0))
    );

    let commit_oid = receipt
        .commit_oid
        .clone()
        .expect("nightly promotion must record commit OID");
    assert_eq!(
        run_git(&repo, &["rev-parse", "--abbrev-ref", "HEAD"]),
        "nightly"
    );
    assert_eq!(run_git(&repo, &["rev-parse", "nightly"]), commit_oid);
    assert_eq!(
        run_git(&repo, &["rev-parse", "main"]),
        main_head_before,
        "protected main ref must stay untouched during nightly auto-promotion"
    );
    assert!(
        !repo.join("cow_scratch.tmp").exists(),
        "CowSnapshot scratch file must never leak into live workspace"
    );
    assert!(
        !forbidden_file.exists(),
        "OS write boundary must block writes outside CowSnapshot"
    );

    // Inspect durable WAL supervision events recorded for this evolution run.
    let kernel = LocalKernel::open(home.path()).unwrap();
    let events = kernel
        .events_since(Some(&receipt.evolution_id), 0, 128)
        .unwrap();
    assert!(events.iter().any(|e| matches!(
        e.kind,
        SupervisionEventKind::EvolutionWorkspacePrepared {
            ref boundary_mode,
            ..
        } if boundary_mode == "cow_snapshot"
    )));
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(
                e.kind,
                SupervisionEventKind::EvolutionGateFinished { passed: true, .. }
            ))
            .count(),
        3
    );
    assert!(events.iter().any(|e| matches!(
        e.kind,
        SupervisionEventKind::EvolutionReloadScheduled { draining: true, .. }
    )));

    // Wait briefly and verify graceful shim drain completed automatically.
    std::thread::sleep(Duration::from_millis(200));
    assert!(
        LocalShimClient::connect(home.path()).is_err(),
        "shim should gracefully drain after promote with trigger_shim_drain=true"
    );
    server.shutdown();
}

#[test]
fn protected_release_and_main_block_until_verified_human_approval_capability_is_supplied() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let repo = init_temp_git_repo(tmp.path());

    fs::write(repo.join("src/feature.txt"), "v2-release-candidate\n").unwrap();
    let main_before = run_git(&repo, &["rev-parse", "main"]);

    let mut kernel = LocalKernel::open(home.path()).unwrap();
    let worker_cap = kernel.mint_root_cap(
        rights::ADMIT_TASK | rights::EXEC_PROCESS | rights::EVOLVE_CANDIDATE,
        None,
    );
    let approver_cap = kernel.mint_root_cap(rights::APPROVE_RELEASE, None);

    let gates = vec![GateCommandSpec::new(
        "unit-tests",
        GateKind::Test,
        "/bin/sh",
        ["-c", "grep -q 'v2-release-candidate' src/feature.txt"],
    )];

    // 1. Even with all gates passing, `main` MUST return HumanApprovalRequired
    //    and MUST NOT commit.
    let blocked = kernel
        .promote_evolution(
            &worker_cap,
            None,
            EvolutionPromoteRequest::new(EvolutionRequest::new(&repo, "main", gates.clone())),
        )
        .unwrap();
    assert_eq!(blocked.status, PromotionStatus::HumanApprovalRequired);
    assert_eq!(blocked.branch_tier, BranchTier::ProtectedRelease);
    assert!(blocked.verify_digest());
    assert!(blocked.commit_oid.is_none());
    assert_eq!(run_git(&repo, &["rev-parse", "main"]), main_before);
    let snap = kernel.task_snapshot(&blocked.evolution_id).unwrap();
    assert_eq!(snap.state, TaskState::Yielded);

    // 2. Worker capability lacking APPROVE_RELEASE cannot mint approval.
    assert!(
        kernel
            .issue_release_approval(&worker_cap, "bot", "main", &blocked.candidate_sha256)
            .is_err()
    );

    // 3. Forged token is refused and still returns HumanApprovalRequired.
    let mut forged_req = EvolutionRequest::new(&repo, "main", gates.clone());
    forged_req.human_approval = Some(HumanApprovalToken {
        approver: "spoofed".into(),
        branch: "main".into(),
        candidate_sha256: blocked.candidate_sha256.clone(),
        capability_ref: None,
        token_sha256: "0000000000000000".into(),
    });
    let forged_receipt = kernel
        .promote_evolution(&worker_cap, None, EvolutionPromoteRequest::new(forged_req))
        .unwrap();
    assert_eq!(
        forged_receipt.status,
        PromotionStatus::HumanApprovalRequired
    );
    assert!(forged_receipt.commit_oid.is_none());

    // 4. `release` branch also blocks without approval, even when gates pass.
    let release_blocked = kernel
        .evaluate_evolution(
            &worker_cap,
            EvolutionRequest::new(&repo, "release", gates.clone()),
        )
        .unwrap();
    assert_eq!(
        release_blocked.status,
        PromotionStatus::HumanApprovalRequired
    );
    assert_eq!(release_blocked.branch_tier, BranchTier::ProtectedRelease);

    // 5. Mint a real human approval token bound to `(main, candidate_sha256)`
    //    with `approver_cap`, revoke a derived cap to verify O(1) revocation
    //    blocks approval, then approve with the live cap and promote cleanly!
    let derived_approver = kernel
        .derive_cap(&approver_cap, rights::APPROVE_RELEASE, None)
        .unwrap();
    let revoked_token = kernel
        .issue_release_approval(
            &derived_approver,
            "release-manager",
            "main",
            &blocked.candidate_sha256,
        )
        .unwrap();
    kernel.revoke_cap(&derived_approver).unwrap();

    let mut revoked_req = EvolutionRequest::new(&repo, "main", gates.clone());
    revoked_req.human_approval = Some(revoked_token);
    let revoked_receipt = kernel
        .promote_evolution(
            &worker_cap,
            Some(&derived_approver),
            EvolutionPromoteRequest::new(revoked_req),
        )
        .unwrap();
    assert_eq!(
        revoked_receipt.status,
        PromotionStatus::HumanApprovalRequired
    );
    assert!(revoked_receipt.commit_oid.is_none());

    // Now supply live human approval capability + matching token -> ApprovedRelease!
    let valid_token = kernel
        .issue_release_approval(
            &approver_cap,
            "release-manager",
            "main",
            &blocked.candidate_sha256,
        )
        .unwrap();
    let mut approved_req = EvolutionRequest::new(&repo, "main", gates);
    approved_req.human_approval = Some(valid_token);
    let mut promote_approved = EvolutionPromoteRequest::new(approved_req);
    promote_approved.commit_message = Some("Human-approved release promotion".to_owned());

    let approved = kernel
        .promote_evolution(&worker_cap, Some(&approver_cap), promote_approved)
        .unwrap();
    assert_eq!(approved.status, PromotionStatus::ApprovedRelease);
    assert!(approved.verify_digest());
    let new_main = approved
        .commit_oid
        .expect("approved release promotion must commit onto main");
    assert_ne!(new_main, main_before);
    assert_eq!(run_git(&repo, &["rev-parse", "main"]), new_main);
    assert!(matches!(
        approved.verdict,
        EvolutionVerdict::ApprovedRelease { ref approver, .. } if approver == "release-manager"
    ));
}

#[test]
fn detached_orditela_shim_exposes_evolution_evaluate_and_promote_over_ipc() {
    let Some(shim_bin) = find_shim_binary() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let repo = init_temp_git_repo(tmp.path());
    fs::write(repo.join("src/feature.txt"), "v2-via-detached-shim\n").unwrap();

    let mut cfg = ShimConnectConfig::for_home(home.path());
    cfg.shim_binary = Some(shim_bin);
    cfg.idle_timeout = Duration::from_secs(30);

    let client = LocalShimClient::connect_or_start(cfg).unwrap();
    let gates = vec![GateCommandSpec::new(
        "check-file",
        GateKind::Test,
        "/bin/sh",
        ["-c", "grep -q 'v2-via-detached-shim' src/feature.txt"],
    )];

    // `evolution.evaluate` on `main` blocks with HumanApprovalRequired.
    let eval_main = client
        .evaluate_evolution(EvolutionRequest::new(&repo, "main", gates.clone()))
        .unwrap();
    assert_eq!(eval_main.status, PromotionStatus::HumanApprovalRequired);
    assert!(eval_main.verify_digest());

    // Operator mints approval against `$ORDITELA_HOME/kernel.sqlite` and promotes.
    let token = {
        let mut kernel = LocalKernel::open(home.path()).unwrap();
        kernel
            .issue_operator_release_approval("human-ops", "main", &eval_main.candidate_sha256)
            .unwrap()
    };
    let mut approved_req = EvolutionRequest::new(&repo, "main", gates);
    approved_req.human_approval = Some(token);
    let mut promote = EvolutionPromoteRequest::new(approved_req);
    promote.trigger_shim_drain = true;

    let promoted = client.promote_evolution(promote).unwrap();
    assert_eq!(promoted.status, PromotionStatus::ApprovedRelease);
    assert!(promoted.commit_oid.is_some());
    assert!(promoted.drain_requested);
    assert!(promoted.verify_digest());

    std::thread::sleep(Duration::from_millis(200));
    assert!(LocalShimClient::connect(home.path()).is_err());
}
