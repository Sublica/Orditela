use orditela_evolution::{
    ApprovalAuthority, BranchPolicy, BranchTier, EvolutionDecisionInput, EvolutionPolicy,
    EvolutionVerdict, FrozenPathPolicy, GateCheckRecord, GateCommandSpec, GateKind,
    PathViolationReason, PromotionStatus, evaluate_evolution_decision,
};

fn passing_gate(name: &str, kind: GateKind) -> GateCheckRecord {
    let spec = GateCommandSpec::new(name, kind, "/usr/bin/true", Vec::<String>::new());
    GateCheckRecord::from_output(&spec, Some(0), b"ok\n", b"", 12, None)
}

fn failing_gate(name: &str, kind: GateKind, code: i32) -> GateCheckRecord {
    let spec = GateCommandSpec::new(name, kind, "/usr/bin/false", Vec::<String>::new());
    GateCheckRecord::from_output(
        &spec,
        Some(code),
        b"",
        b"check failed\n",
        8,
        Some("check failed".to_owned()),
    )
}

#[test]
fn frozen_kernel_paths_and_traversals_are_hard_rejected() {
    let policy = EvolutionPolicy::default();
    let authority = ApprovalAuthority::new(b"test-host-key".to_vec()).unwrap();

    // Direct frozen microkernel path
    let direct = evaluate_evolution_decision(
        &policy,
        EvolutionDecisionInput {
            evolution_id: "evo-frozen-1".into(),
            branch: "nightly".into(),
            candidate_sha256: "abc123".into(),
            changed_paths: vec![
                "docs/capabilities.md".into(),
                "crates/orditela-sandbox/src/lib.rs".into(),
            ],
            gates: vec![passing_gate("unit-tests", GateKind::Test)],
            isolated_workspace: None,
            human_approval: None,
            timestamp_ms: 1000,
        },
        |token, b, c| authority.verify(token, b, c),
    )
    .unwrap();
    assert_eq!(direct.status, PromotionStatus::KernelBoundaryFrozen);
    assert!(direct.verify_digest());
    assert!(direct.gates.is_empty());
    match direct.verdict {
        EvolutionVerdict::KernelBoundaryFrozen { violations } => {
            assert_eq!(violations.len(), 1);
            assert_eq!(violations[0].reason, PathViolationReason::FrozenKernelPath);
            assert_eq!(
                violations[0].matched_prefix.as_deref(),
                Some("crates/orditela-sandbox/")
            );
        }
        other => panic!("expected KernelBoundaryFrozen, got {other:?}"),
    }

    // Dot-prefix, duplicate-slash, backslash, traversal, and absolute path bypasses
    let fp = FrozenPathPolicy::default();
    assert_eq!(
        fp.check_path("./crates/./orditela-sdk//src/host.rs")
            .unwrap_err()
            .reason,
        PathViolationReason::FrozenKernelPath
    );
    assert_eq!(
        fp.check_path(r"crates\orditela-core\src\lib.rs")
            .unwrap_err()
            .reason,
        PathViolationReason::FrozenKernelPath
    );
    assert_eq!(
        fp.check_path("docs/../crates/orditela-broker/src/lib.rs")
            .unwrap_err()
            .reason,
        PathViolationReason::PathTraversal
    );
    assert_eq!(
        fp.check_path("/etc/passwd").unwrap_err().reason,
        PathViolationReason::AbsolutePath
    );
    // Similar non-frozen sibling prefix must NOT falsely match
    assert_eq!(
        fp.check_path("crates/orditela-sandbox-notes/README.md")
            .unwrap(),
        "crates/orditela-sandbox-notes/README.md"
    );
}

#[test]
fn branch_tier_classifies_dev_and_protected_fail_closed() {
    let policy = BranchPolicy::default();
    assert_eq!(policy.classify("nightly"), BranchTier::Development);
    assert_eq!(
        policy.classify("refs/heads/nightly"),
        BranchTier::Development
    );
    assert_eq!(
        policy.classify("feat/self-evolution"),
        BranchTier::Development
    );

    for protected in [
        "main",
        "master",
        "release",
        "release/v1.0",
        "production",
        "refs/heads/main",
        "hotfix/urgent",
        "feat/",
        "../escape",
        "-c",
        "",
    ] {
        assert_eq!(
            policy.classify(protected),
            BranchTier::ProtectedRelease,
            "branch '{protected}' must fail closed as ProtectedRelease"
        );
    }
}

#[test]
fn development_branch_requires_all_gates_zero_then_auto_promotes() {
    let policy = EvolutionPolicy::default();
    let authority = ApprovalAuthority::new(b"test-host-key".to_vec()).unwrap();

    // Failing gate blocks nightly
    let failed = evaluate_evolution_decision(
        &policy,
        EvolutionDecisionInput {
            evolution_id: "evo-fail".into(),
            branch: "nightly".into(),
            candidate_sha256: "deadbeef".into(),
            changed_paths: vec!["examples/demo.rs".into()],
            gates: vec![
                passing_gate("cargo-test", GateKind::Test),
                failing_gate("attribution-hygiene", GateKind::AttributionHygiene, 2),
            ],
            isolated_workspace: Some("/tmp/slot-0/workspace".into()),
            human_approval: None,
            timestamp_ms: 2000,
        },
        |token, b, c| authority.verify(token, b, c),
    )
    .unwrap();
    assert_eq!(failed.status, PromotionStatus::GatesFailed);
    assert!(failed.verify_digest());
    assert!(matches!(
        failed.verdict,
        EvolutionVerdict::GatesFailed { ref failed_gates } if failed_gates == &["attribution-hygiene"]
    ));

    // All gates passing promotes nightly and emits verifiable receipt
    let mut promoted = evaluate_evolution_decision(
        &policy,
        EvolutionDecisionInput {
            evolution_id: "evo-ok".into(),
            branch: "nightly".into(),
            candidate_sha256: "cafebabe".into(),
            changed_paths: vec!["examples/demo.rs".into()],
            gates: vec![
                passing_gate("cargo-test", GateKind::Test),
                passing_gate("attribution-hygiene", GateKind::AttributionHygiene),
                passing_gate("privacy-static", GateKind::PrivacyStatic),
            ],
            isolated_workspace: Some("/tmp/slot-0/workspace".into()),
            human_approval: None,
            timestamp_ms: 3000,
        },
        |token, b, c| authority.verify(token, b, c),
    )
    .unwrap();
    assert_eq!(promoted.status, PromotionStatus::AutoPromotedDevelopment);
    assert!(promoted.verdict.is_promotable());
    assert!(promoted.verify_digest());

    // Tampering with receipt invalidates digest verification
    promoted.candidate_sha256 = "tampered".into();
    assert!(!promoted.verify_digest());
}

#[test]
fn protected_branch_always_requires_verified_human_approval_even_when_gates_pass() {
    let policy = EvolutionPolicy::default();
    let authority = ApprovalAuthority::new(b"host-secret-key".to_vec()).unwrap();

    // Missing approval -> HumanApprovalRequired
    let blocked = evaluate_evolution_decision(
        &policy,
        EvolutionDecisionInput {
            evolution_id: "evo-main-1".into(),
            branch: "main".into(),
            candidate_sha256: "sha-v1".into(),
            changed_paths: vec!["docs/capabilities.md".into()],
            gates: vec![passing_gate("cargo-test", GateKind::Test)],
            isolated_workspace: None,
            human_approval: None,
            timestamp_ms: 4000,
        },
        |token, b, c| authority.verify(token, b, c),
    )
    .unwrap();
    assert_eq!(blocked.status, PromotionStatus::HumanApprovalRequired);
    assert!(!blocked.verdict.is_promotable());
    assert!(blocked.verify_digest());

    // Wrong candidate digest token -> still HumanApprovalRequired
    let wrong_digest_token = authority
        .issue("maintainer", "main", "sha-other", None)
        .unwrap();
    let rejected_mismatch = evaluate_evolution_decision(
        &policy,
        EvolutionDecisionInput {
            evolution_id: "evo-main-2".into(),
            branch: "main".into(),
            candidate_sha256: "sha-v1".into(),
            changed_paths: vec!["docs/capabilities.md".into()],
            gates: vec![passing_gate("cargo-test", GateKind::Test)],
            isolated_workspace: None,
            human_approval: Some(wrong_digest_token),
            timestamp_ms: 4001,
        },
        |token, b, c| authority.verify(token, b, c),
    )
    .unwrap();
    assert_eq!(
        rejected_mismatch.status,
        PromotionStatus::HumanApprovalRequired
    );

    // Exact bound human approval -> ApprovedRelease
    let valid_token = authority
        .issue("maintainer", "main", "sha-v1", Some("cap:1:1".into()))
        .unwrap();
    let approved = evaluate_evolution_decision(
        &policy,
        EvolutionDecisionInput {
            evolution_id: "evo-main-3".into(),
            branch: "main".into(),
            candidate_sha256: "sha-v1".into(),
            changed_paths: vec!["docs/capabilities.md".into()],
            gates: vec![passing_gate("cargo-test", GateKind::Test)],
            isolated_workspace: None,
            human_approval: Some(valid_token),
            timestamp_ms: 4002,
        },
        |token, b, c| authority.verify(token, b, c),
    )
    .unwrap();
    assert_eq!(approved.status, PromotionStatus::ApprovedRelease);
    assert!(approved.verdict.is_promotable());
    assert!(approved.verify_digest());
    assert!(matches!(
        approved.verdict,
        EvolutionVerdict::ApprovedRelease { ref approver, .. } if approver == "maintainer"
    ));
}

#[test]
fn rule_only_preserves_default_gate_policy() {
    assert!(orditela_evolution::EvolutionPolicy::default().require_non_empty_gates);
    assert!(!orditela_evolution::EvolutionPolicy::rule_only().require_non_empty_gates);
}
