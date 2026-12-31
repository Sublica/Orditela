//! Host-neutral Three-Tier Self-Evolution Guard execution engine for
//! `orditela-sdk`.
//!
//! Re-exports all deterministic guard primitives from [`orditela_evolution`]
//! and pairs them with isolated workspace execution
//! ([`WriteBoundary::CowSnapshot`] / [`WriteBoundary::ConfinedRoot`]),
//! real toolchain environment inheritance ([`EnvPolicy::Inherit`]), structured
//! [`SupervisionEvent`] milestones persisted in [`LocalKernel`], and safe git
//! branch promotion.

pub use orditela_evolution::{
    ApprovalAuthority, ApprovalRejection, BranchPolicy, BranchTier, DEFAULT_DEV_EXACT_REFS,
    DEFAULT_DEV_PREFIXES, DEFAULT_FROZEN_KERNEL_PREFIXES, EvolutionDecisionInput, EvolutionPolicy,
    EvolutionReceipt, EvolutionVerdict, FrozenPathPolicy, FrozenPathViolation, GateCheckRecord,
    GateCommandSpec, GateError, GateKind, HumanApprovalToken, PathViolationReason, PromotionStatus,
    RECEIPT_VERSION, evaluate_evolution_decision, sha256_hex,
};

/// Resolve a named deterministic gate preset into concrete [`GateCommandSpec`]s.
pub fn named_evolution_gates(name: &str) -> Option<Vec<GateCommandSpec>> {
    match name {
        "rust-locked" => Some(vec![GateCommandSpec::new(
            "tests",
            GateKind::Test,
            "cargo",
            ["test", "--locked"],
        )]),
        "rust-check" => Some(vec![GateCommandSpec::new(
            "check",
            GateKind::Build,
            "cargo",
            ["check", "--workspace"],
        )]),
        "rust-fmt" => Some(vec![GateCommandSpec::new(
            "fmt",
            GateKind::Custom,
            "cargo",
            ["fmt", "--all", "--", "--check"],
        )]),
        _ => None,
    }
}

#[cfg(any(target_os = "macos", target_os = "linux", windows))]
mod runner {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs::{self, File};
    use std::io::Read as _;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::time::Instant;

    use orditela_core::{WakeCondition, YieldReason};
    use serde::{Deserialize, Serialize};
    use sha2::{Digest, Sha256};
    use uuid::Uuid;

    use crate::evolution::{
        BranchPolicy, EvolutionDecisionInput, EvolutionPolicy, EvolutionReceipt, EvolutionVerdict,
        FrozenPathPolicy, GateCheckRecord, GateCommandSpec, HumanApprovalToken, PromotionStatus,
        evaluate_evolution_decision,
    };
    use crate::host::{
        CapId, EnvPolicy, HostError, LocalKernel, SupervisionEvent, SupervisionEventKind, TaskSpec,
        TaskState, WriteBoundary, canonicalize_clean, canonicalize_clean_or_self,
        hide_console_window, now_unix_ms, rights, spawn_supervised_process_with_extra_roots,
    };
    use crate::layerfs::{GcPolicy, LayerStore, STREAM_CHUNK_BYTES, is_excluded_dir_name};

    fn default_true() -> bool {
        true
    }

    /// Isolated workspace boundary required for every autonomous evolution
    /// evaluation. Unrestricted in-place execution is intentionally
    /// unrepresentable.
    #[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
    #[serde(tag = "mode", rename_all = "snake_case")]
    pub enum EvolutionIsolation {
        /// Clone `workspace_root` into an isolated copy-on-write snapshot under
        /// `$ORDITELA_HOME/cow/<evolution_id>/workspace` and OS-confine all
        /// gate writes to that snapshot root.
        CowSnapshot {
            #[serde(default)]
            allow_network: bool,
            #[serde(default = "default_true")]
            allow_children: bool,
        },
        /// OS-confine all gate writes to an explicit `writable_root` that must
        /// contain `workspace_root`.
        ConfinedRoot {
            writable_root: PathBuf,
            #[serde(default)]
            allow_network: bool,
            #[serde(default = "default_true")]
            allow_children: bool,
        },
    }

    impl Default for EvolutionIsolation {
        fn default() -> Self {
            Self::CowSnapshot {
                allow_network: false,
                allow_children: true,
            }
        }
    }

    /// Request to evaluate a candidate workspace against the Three-Tier
    /// Self-Evolution Guard without mutating the live repository.
    #[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
    pub struct EvolutionRequest {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub evolution_id: Option<String>,
        pub workspace_root: PathBuf,
        pub target_branch: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub changed_paths: Option<Vec<String>>,
        #[serde(default)]
        pub policy: EvolutionPolicy,
        #[serde(default)]
        pub isolation: EvolutionIsolation,
        #[serde(default)]
        pub env_policy: EnvPolicy,
        #[serde(default)]
        pub gates: Vec<GateCommandSpec>,
        #[serde(default = "default_true")]
        pub fail_fast: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub human_approval: Option<HumanApprovalToken>,
    }

    impl EvolutionRequest {
        /// Construct a standard isolated `CowSnapshot` + `EnvPolicy::Inherit`
        /// evaluation request for `workspace_root` targeting `target_branch`.
        pub fn new(
            workspace_root: impl Into<PathBuf>,
            target_branch: impl Into<String>,
            gates: Vec<GateCommandSpec>,
        ) -> Self {
            Self {
                evolution_id: None,
                workspace_root: workspace_root.into(),
                target_branch: target_branch.into(),
                changed_paths: None,
                policy: EvolutionPolicy::default(),
                isolation: EvolutionIsolation::default(),
                env_policy: EnvPolicy::Inherit,
                gates,
                fail_fast: true,
                human_approval: None,
            }
        }
    }

    /// Request to evaluate and — only when permitted by the Three-Tier Guard —
    /// promote a candidate onto `target_branch` and optionally schedule a
    /// graceful `orditela-shim` drain/reload.
    #[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
    pub struct EvolutionPromoteRequest {
        pub request: EvolutionRequest,
        #[serde(default = "default_true")]
        pub commit_changes: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub commit_message: Option<String>,
        #[serde(default)]
        pub trigger_shim_drain: bool,
    }

    impl EvolutionPromoteRequest {
        pub fn new(request: EvolutionRequest) -> Self {
            Self {
                request,
                commit_changes: true,
                commit_message: None,
                trigger_shim_drain: false,
            }
        }
    }

    pub(crate) trait KernelSink {
        fn with_kernel<R>(
            &mut self,
            f: impl FnOnce(&mut LocalKernel) -> Result<R, HostError>,
        ) -> Result<R, HostError>;
        fn notify_seq(&mut self, seq: u64);
    }

    struct DirectKernelSink<'a>(&'a mut LocalKernel);

    impl KernelSink for DirectKernelSink<'_> {
        fn with_kernel<R>(
            &mut self,
            f: impl FnOnce(&mut LocalKernel) -> Result<R, HostError>,
        ) -> Result<R, HostError> {
            f(self.0)
        }

        fn notify_seq(&mut self, _seq: u64) {}
    }

    impl LocalKernel {
        /// Evaluate a candidate workspace through the Three-Tier Self-Evolution
        /// Guard inside an isolated `CowSnapshot` or `ConfinedRoot` workspace.
        pub fn evaluate_evolution(
            &mut self,
            cap: &CapId,
            request: EvolutionRequest,
        ) -> Result<EvolutionReceipt, HostError> {
            self.evaluate_evolution_with_approval_cap(cap, None, request)
        }

        /// Evaluate a candidate workspace with an optional live
        /// [`rights::APPROVE_RELEASE`] capability backing `human_approval`.
        pub fn evaluate_evolution_with_approval_cap(
            &mut self,
            cap: &CapId,
            approval_cap: Option<&CapId>,
            request: EvolutionRequest,
        ) -> Result<EvolutionReceipt, HostError> {
            self.verify_cap(
                cap,
                rights::EVOLVE_CANDIDATE | rights::ADMIT_TASK | rights::EXEC_PROCESS,
            )?;
            check_cap_evolution_root(cap, &request.workspace_root)?;
            let home = self.home().to_path_buf();
            let mut sink = DirectKernelSink(self);
            run_evolution_pipeline(
                &mut sink,
                &home,
                EvolutionPromoteRequest {
                    request,
                    commit_changes: false,
                    commit_message: None,
                    trigger_shim_drain: false,
                },
                false,
                approval_cap,
                None,
            )
        }

        /// Evaluate and — only when every deterministic gate exits `0` and the
        /// branch-tier policy permits it — promote the candidate onto
        /// `target_branch` cleanly.
        pub fn promote_evolution(
            &mut self,
            cap: &CapId,
            approval_cap: Option<&CapId>,
            promote: EvolutionPromoteRequest,
        ) -> Result<EvolutionReceipt, HostError> {
            self.verify_cap(
                cap,
                rights::EVOLVE_CANDIDATE | rights::ADMIT_TASK | rights::EXEC_PROCESS,
            )?;
            check_cap_evolution_root(cap, &promote.request.workspace_root)?;
            let home = self.home().to_path_buf();
            let mut sink = DirectKernelSink(self);
            run_evolution_pipeline(&mut sink, &home, promote, true, approval_cap, None)
        }
    }

    fn check_cap_evolution_root(cap: &CapId, workspace_root: &Path) -> Result<(), HostError> {
        let Some(cap_root) = cap.writable_root() else {
            return Ok(());
        };
        let target = canonicalize_clean_or_self(workspace_root);
        if !target.starts_with(cap_root) {
            return Err(HostError::PermissionDenied(
                "evolution workspace_root escapes capability boundary",
            ));
        }
        Ok(())
    }

    struct PreparedWorkspace {
        /// OS-confined writable root passed to `WriteBoundary::ConfinedRoot`.
        confined_root: PathBuf,
        /// Directory where gate commands run (contains the repo files).
        work_dir: PathBuf,
        /// Optional temporary directory inside `confined_root` for `CowSnapshot`.
        tmp_dir: Option<PathBuf>,
        /// Optional Cargo target directory inside `confined_root` for `CowSnapshot`.
        target_dir: Option<PathBuf>,
        allow_network: bool,
        allow_children: bool,
        boundary_mode: &'static str,
        cow_workspace: Option<PathBuf>,
    }

    fn emit_event(
        sink: &mut impl KernelSink,
        task_id: &str,
        kind: SupervisionEventKind,
    ) -> Result<SupervisionEvent, HostError> {
        let ev = sink.with_kernel(|k| k.append_event(task_id, kind))?;
        sink.notify_seq(ev.seq);
        Ok(ev)
    }

    pub(crate) fn run_evolution_pipeline(
        sink: &mut impl KernelSink,
        home: &Path,
        promote: EvolutionPromoteRequest,
        allow_mutation: bool,
        approval_cap: Option<&CapId>,
        caller_env: Option<&[(String, String)]>,
    ) -> Result<EvolutionReceipt, HostError> {
        let req = promote.request;
        let normalized_branch = BranchPolicy::normalize_branch(&req.target_branch)
            .map_err(|e| HostError::InvalidInput(e.to_string()))?;
        let branch_tier = req.policy.branches.classify(&normalized_branch);

        let workspace_root = canonicalize_clean(&req.workspace_root).map_err(|e| {
            HostError::InvalidInput(format!(
                "workspace_root '{}' is not accessible: {e}",
                req.workspace_root.display()
            ))
        })?;
        if !workspace_root.is_dir() {
            return Err(HostError::InvalidInput(format!(
                "workspace_root '{}' must be a directory",
                workspace_root.display()
            )));
        }

        let evolution_id = req
            .evolution_id
            .clone()
            .filter(|id| !id.trim().is_empty())
            .unwrap_or_else(|| format!("evo-{}", Uuid::new_v4()));

        // Admit a durable ledger task for this evolution run so host UIs can
        // stream or query structured SupervisionEvents by `evolution_id`.
        let mut ledger_spec = TaskSpec::command(
            "evolution",
            if allow_mutation {
                "evolution.promote"
            } else {
                "evolution.evaluate"
            },
            [normalized_branch.as_str()],
        );
        ledger_spec.task_id = Some(evolution_id.clone());
        ledger_spec.cwd = Some(workspace_root.clone());
        ledger_spec.env_policy = req.env_policy.clone();
        sink.with_kernel(|k| {
            k.admit_task_unchecked(ledger_spec)?;
            k.update_task_runtime(&evolution_id, TaskState::Running, None, None, None)
        })?;

        // Discover candidate changed paths (merging git status with explicit paths
        // so unlisted edits to frozen kernel files can never be smuggled).
        let raw_changed_paths =
            discover_changed_paths(&workspace_root, req.changed_paths.as_deref())?;

        emit_event(
            sink,
            &evolution_id,
            SupervisionEventKind::EvolutionStarted {
                evolution_id: evolution_id.clone(),
                branch: normalized_branch.clone(),
                branch_tier,
                changed_paths_count: raw_changed_paths.len(),
            },
        )?;

        // Tier 1: Frozen Kernel Path Invariant (fail-fast before cloning or running gates).
        let normalized_paths = match req.policy.frozen_paths.check_all(&raw_changed_paths) {
            Ok(clean) => {
                emit_event(
                    sink,
                    &evolution_id,
                    SupervisionEventKind::EvolutionBoundaryChecked {
                        evolution_id: evolution_id.clone(),
                        frozen_ok: true,
                        violations_count: 0,
                    },
                )?;
                clean
            }
            Err(violations) => {
                emit_event(
                    sink,
                    &evolution_id,
                    SupervisionEventKind::EvolutionBoundaryChecked {
                        evolution_id: evolution_id.clone(),
                        frozen_ok: false,
                        violations_count: violations.len(),
                    },
                )?;
                let candidate_sha256 = compute_candidate_sha256(&workspace_root, &[])
                    .unwrap_or_else(|_| crate::evolution::sha256_hex(evolution_id.as_bytes()));
                let receipt = evaluate_evolution_decision(
                    &req.policy,
                    EvolutionDecisionInput {
                        evolution_id: evolution_id.clone(),
                        branch: normalized_branch.clone(),
                        candidate_sha256: candidate_sha256.clone(),
                        changed_paths: raw_changed_paths,
                        gates: Vec::new(),
                        isolated_workspace: None,
                        human_approval: None,
                        timestamp_ms: now_unix_ms(),
                    },
                    |_, _, _| Err(crate::evolution::ApprovalRejection::InvalidSignature),
                )
                .map_err(|e| HostError::InvalidInput(e.to_string()))?;

                emit_event(
                    sink,
                    &evolution_id,
                    SupervisionEventKind::EvolutionVerdictReached {
                        evolution_id: evolution_id.clone(),
                        status: receipt.status,
                        candidate_sha256: receipt.candidate_sha256.clone(),
                        commit_oid: None,
                        reload_recommended: false,
                    },
                )?;
                sink.with_kernel(|k| {
                    k.update_task_runtime(&evolution_id, TaskState::Failed, None, Some(1), None)
                })?;
                emit_event(
                    sink,
                    &evolution_id,
                    SupervisionEventKind::Exited {
                        code: Some(1),
                        state: TaskState::Failed,
                    },
                )?;
                return Ok(receipt);
            }
        };

        // Compute deterministic candidate SHA-256 and prepare isolated workspace
        // WITHOUT holding any kernel mutex.
        let candidate_sha256 = compute_candidate_sha256(&workspace_root, &normalized_paths)?;
        let prepared =
            prepare_isolated_workspace(home, &evolution_id, &workspace_root, &req.isolation)?;
        let isolated_ws_str = prepared.work_dir.to_string_lossy().into_owned();

        sink.with_kernel(|k| {
            k.update_task_runtime(
                &evolution_id,
                TaskState::Running,
                None,
                None,
                prepared.cow_workspace.as_deref(),
            )
        })?;
        emit_event(
            sink,
            &evolution_id,
            SupervisionEventKind::EvolutionWorkspacePrepared {
                evolution_id: evolution_id.clone(),
                boundary_mode: prepared.boundary_mode.to_owned(),
                candidate_sha256: candidate_sha256.clone(),
            },
        )?;

        // Tier 2: Run every deterministic gate command inside the isolated
        // workspace inheriting the real toolchain environment.
        let gate_total = req.gates.len();
        let mut records = Vec::with_capacity(gate_total);
        for (idx, gate_spec) in req.gates.iter().enumerate() {
            emit_event(
                sink,
                &evolution_id,
                SupervisionEventKind::EvolutionGateStarted {
                    evolution_id: evolution_id.clone(),
                    gate_name: gate_spec.name.clone(),
                    gate_index: idx,
                    gate_total,
                },
            )?;

            let record = execute_single_gate(
                home,
                &evolution_id,
                idx,
                gate_spec,
                &prepared,
                &req.env_policy,
                caller_env,
            )?;

            emit_event(
                sink,
                &evolution_id,
                SupervisionEventKind::EvolutionGateFinished {
                    evolution_id: evolution_id.clone(),
                    gate_name: record.name.clone(),
                    passed: record.passed,
                    exit_code: record.exit_code,
                    stdout_sha256: record.stdout_sha256.clone(),
                    stderr_sha256: record.stderr_sha256.clone(),
                    duration_ms: record.duration_ms,
                },
            )?;

            let passed = record.passed;
            records.push(record);
            if !passed && req.fail_fast {
                break;
            }
        }

        // Tier 3: Branch-Tier Promotion Decision (verified inside LocalKernel).
        let mut receipt = sink.with_kernel(|k| {
            evaluate_evolution_decision(
                &req.policy,
                EvolutionDecisionInput {
                    evolution_id: evolution_id.clone(),
                    branch: normalized_branch.clone(),
                    candidate_sha256: candidate_sha256.clone(),
                    changed_paths: normalized_paths.clone(),
                    gates: records,
                    isolated_workspace: Some(isolated_ws_str),
                    human_approval: req.human_approval.clone(),
                    timestamp_ms: now_unix_ms(),
                },
                |token, branch, digest| {
                    k.verify_release_approval(token, branch, digest, approval_cap)
                },
            )
            .map_err(|e| HostError::InvalidInput(e.to_string()))
        })?;

        // Promotion commit (ONLY when allow_mutation && verdict.is_promotable()).
        if allow_mutation && promote.commit_changes && receipt.verdict.is_promotable() {
            let msg = promote.commit_message.clone().unwrap_or_else(|| {
                format!(
                    "Autonomous evolution {} on {} ({})",
                    evolution_id,
                    normalized_branch,
                    &receipt.candidate_sha256[..receipt.candidate_sha256.len().min(12)]
                )
            });
            let commit_oid = commit_candidate_on_branch(
                &workspace_root,
                &normalized_branch,
                &normalized_paths,
                &msg,
            )?;
            receipt = receipt.with_promotion_outcome(commit_oid, false);
        }

        // Persist terminal or approval-yielded state + emit verdict milestone.
        let reload_recommended = matches!(
            receipt.verdict,
            EvolutionVerdict::AutoPromotedDevelopment {
                reload_recommended: true,
                ..
            } | EvolutionVerdict::ApprovedRelease {
                reload_recommended: true,
                ..
            }
        );

        emit_event(
            sink,
            &evolution_id,
            SupervisionEventKind::EvolutionVerdictReached {
                evolution_id: evolution_id.clone(),
                status: receipt.status,
                candidate_sha256: receipt.candidate_sha256.clone(),
                commit_oid: receipt.commit_oid.clone(),
                reload_recommended,
            },
        )?;

        match receipt.status {
            PromotionStatus::AutoPromotedDevelopment | PromotionStatus::ApprovedRelease => {
                sink.with_kernel(|k| {
                    k.update_task_runtime(&evolution_id, TaskState::Completed, None, Some(0), None)
                })?;
                emit_event(
                    sink,
                    &evolution_id,
                    SupervisionEventKind::Exited {
                        code: Some(0),
                        state: TaskState::Completed,
                    },
                )?;
            }
            PromotionStatus::HumanApprovalRequired => {
                let continuation = receipt.candidate_sha256.as_bytes().to_vec();
                let ev_seq = sink.with_kernel(|k| {
                    let snap = k.yield_task(
                        &evolution_id,
                        YieldReason::Approval,
                        WakeCondition::ApprovalGranted,
                        continuation,
                    )?;
                    Ok(snap.last_seq)
                })?;
                sink.notify_seq(ev_seq);
            }
            PromotionStatus::KernelBoundaryFrozen | PromotionStatus::GatesFailed => {
                sink.with_kernel(|k| {
                    k.update_task_runtime(&evolution_id, TaskState::Failed, None, Some(1), None)
                })?;
                emit_event(
                    sink,
                    &evolution_id,
                    SupervisionEventKind::Exited {
                        code: Some(1),
                        state: TaskState::Failed,
                    },
                )?;
            }
        }

        // Automatically commit final checkpoint and GC the ephemeral CoW
        // overlay workspace on exit (retaining deduplicated CAS commits and
        // preserving the shared warm build cache).
        if prepared.cow_workspace.is_some()
            && let Ok(mut store) = LayerStore::open(home)
        {
            let succeeded = !matches!(
                receipt.status,
                PromotionStatus::GatesFailed | PromotionStatus::KernelBoundaryFrozen
            );
            if store
                .finish_workspace(&evolution_id, succeeded, GcPolicy::default())
                .is_err()
            {
                eprintln!("orditela: finish_workspace failed");
            }
        }

        Ok(receipt)
    }

    fn prepare_isolated_workspace(
        home: &Path,
        evolution_id: &str,
        workspace_root: &Path,
        isolation: &EvolutionIsolation,
    ) -> Result<PreparedWorkspace, HostError> {
        match isolation {
            EvolutionIsolation::CowSnapshot {
                allow_network,
                allow_children,
            } => {
                let mut store = LayerStore::open(home)?;
                let branch = format!("evolution/{evolution_id}");
                let overlay =
                    store.provision_workspace(evolution_id, workspace_root, Some(&branch))?;
                Ok(PreparedWorkspace {
                    confined_root: overlay.overlay_root,
                    work_dir: overlay.work_dir.clone(),
                    tmp_dir: Some(overlay.tmp_dir),
                    target_dir: Some(overlay.build_cache_dir),
                    allow_network: *allow_network,
                    allow_children: *allow_children,
                    boundary_mode: "cow_snapshot",
                    cow_workspace: Some(overlay.work_dir),
                })
            }
            EvolutionIsolation::ConfinedRoot {
                writable_root,
                allow_network,
                allow_children,
            } => {
                let canon_root = canonicalize_clean(writable_root).map_err(|e| {
                    HostError::InvalidInput(format!(
                        "confined writable_root '{}' is not accessible: {e}",
                        writable_root.display()
                    ))
                })?;
                if !canon_root.is_dir() {
                    return Err(HostError::InvalidInput(format!(
                        "confined writable_root '{}' must be a directory",
                        canon_root.display()
                    )));
                }
                if !workspace_root.starts_with(&canon_root) {
                    return Err(HostError::PermissionDenied(
                        "workspace_root escapes declared ConfinedRoot writable_root",
                    ));
                }
                Ok(PreparedWorkspace {
                    confined_root: canon_root,
                    work_dir: workspace_root.to_path_buf(),
                    tmp_dir: None,
                    target_dir: None,
                    allow_network: *allow_network,
                    allow_children: *allow_children,
                    boundary_mode: "confined_root",
                    cow_workspace: None,
                })
            }
        }
    }

    fn execute_single_gate(
        home: &Path,
        evolution_id: &str,
        gate_index: usize,
        gate_spec: &GateCommandSpec,
        prepared: &PreparedWorkspace,
        env_policy: &EnvPolicy,
        caller_env: Option<&[(String, String)]>,
    ) -> Result<GateCheckRecord, HostError> {
        if gate_spec.name.trim().is_empty() || gate_spec.program.trim().is_empty() {
            return Err(HostError::InvalidInput(
                "gate name and program must not be empty".into(),
            ));
        }
        let cwd = match &gate_spec.relative_cwd {
            Some(rel) => {
                let norm = FrozenPathPolicy::normalize_relative_path(rel).map_err(|reason| {
                    HostError::InvalidInput(format!(
                        "gate '{}' has invalid relative_cwd '{rel}': {reason:?}",
                        gate_spec.name
                    ))
                })?;
                prepared.work_dir.join(norm)
            }
            None => prepared.work_dir.clone(),
        };

        let resolved_env = match (env_policy, &prepared.tmp_dir, &prepared.target_dir) {
            (EnvPolicy::Inherit, Some(tmp), Some(target)) => {
                let mut overrides = BTreeMap::new();
                let tmp_str = tmp.to_string_lossy().into_owned();
                overrides.insert("TMPDIR".to_owned(), tmp_str.clone());
                overrides.insert("TEMP".to_owned(), tmp_str.clone());
                overrides.insert("TMP".to_owned(), tmp_str);
                overrides.insert(
                    "CARGO_TARGET_DIR".to_owned(),
                    target.to_string_lossy().into_owned(),
                );
                EnvPolicy::InheritWithOverrides(overrides)
            }
            (EnvPolicy::InheritWithOverrides(existing), Some(tmp), Some(target)) => {
                let mut merged = existing.clone();
                let tmp_str = tmp.to_string_lossy().into_owned();
                merged
                    .entry("TMPDIR".to_owned())
                    .or_insert_with(|| tmp_str.clone());
                merged
                    .entry("TEMP".to_owned())
                    .or_insert_with(|| tmp_str.clone());
                merged.entry("TMP".to_owned()).or_insert(tmp_str);
                merged
                    .entry("CARGO_TARGET_DIR".to_owned())
                    .or_insert_with(|| target.to_string_lossy().into_owned());
                EnvPolicy::InheritWithOverrides(merged)
            }
            (other, _, _) => other.clone(),
        };

        let mut spec = TaskSpec::command(
            "evolution-gate",
            &gate_spec.program,
            gate_spec.args.iter().cloned(),
        );
        spec.cwd = Some(cwd);
        spec.env_policy = resolved_env;
        spec.write_boundary = WriteBoundary::ConfinedRoot {
            writable_root: prepared.confined_root.clone(),
            allow_network: prepared.allow_network,
            allow_children: prepared.allow_children,
        };

        let extra_roots: Vec<PathBuf> = prepared.target_dir.iter().cloned().collect();
        let start = Instant::now();
        let gate_task_id = format!("{evolution_id}-gate-{gate_index}");
        match spawn_supervised_process_with_extra_roots(
            home,
            &gate_task_id,
            &spec,
            caller_env,
            &extra_roots,
        ) {
            Ok(spawned) => {
                let (stdout, stderr, code) = spawned.wait_and_collect()?;
                let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                let summary = if code == Some(0) {
                    None
                } else {
                    Some(bounded_diagnostic(&stdout, &stderr))
                };
                Ok(GateCheckRecord::from_output(
                    gate_spec,
                    code,
                    &stdout,
                    &stderr,
                    duration_ms,
                    summary,
                ))
            }
            Err(err) => {
                let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                let msg = err.to_string();
                let summary = Some(msg.clone());
                Ok(GateCheckRecord::from_output(
                    gate_spec,
                    None,
                    b"",
                    msg.as_bytes(),
                    duration_ms,
                    summary,
                ))
            }
        }
    }

    fn bounded_diagnostic(stdout: &[u8], stderr: &[u8]) -> String {
        let source = if !stderr.is_empty() { stderr } else { stdout };
        let text = String::from_utf8_lossy(source);
        let trimmed = text.trim();
        const MAX_CHARS: usize = 240;
        if trimmed.chars().count() <= MAX_CHARS {
            trimmed.to_owned()
        } else {
            let prefix: String = trimmed.chars().take(MAX_CHARS).collect();
            format!("{prefix}...")
        }
    }

    fn git_command(dir: &Path) -> Command {
        let mut cmd = Command::new("git");
        hide_console_window(&mut cmd);
        cmd.arg("-C").arg(dir);
        cmd
    }

    fn is_git_work_tree(dir: &Path) -> bool {
        git_command(dir)
            .args(["rev-parse", "--is-inside-work-tree"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .is_ok_and(|o| {
                o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "true"
            })
    }

    /// Collect candidate changed relative paths from git status (if inside a
    /// git work tree) unioned with any caller-supplied `explicit_paths`.
    pub fn discover_changed_paths(
        workspace_root: &Path,
        explicit_paths: Option<&[String]>,
    ) -> Result<Vec<String>, HostError> {
        let mut paths = BTreeSet::new();
        if let Some(explicit) = explicit_paths {
            for p in explicit {
                paths.insert(p.clone());
            }
        }
        if is_git_work_tree(workspace_root) {
            let output = git_command(workspace_root)
                .args(["status", "--porcelain=v1", "-z", "-uall"])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output()?;
            if !output.status.success() {
                return Err(HostError::InvalidState(format!(
                    "git status failed: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                )));
            }
            let mut entries = output.stdout.split(|&b| b == 0).peekable();
            while let Some(entry) = entries.next() {
                if entry.len() < 4 {
                    continue;
                }
                let status_x = entry[0] as char;
                let status_y = entry[1] as char;
                let path = String::from_utf8_lossy(&entry[3..]).into_owned();
                if !path.is_empty() {
                    paths.insert(path);
                }
                if (matches!(status_x, 'R' | 'C') || matches!(status_y, 'R' | 'C'))
                    && let Some(orig) = entries.next()
                {
                    let orig_path = String::from_utf8_lossy(orig).into_owned();
                    if !orig_path.is_empty() {
                        paths.insert(orig_path);
                    }
                }
            }
        }
        Ok(paths.into_iter().collect())
    }

    /// Compute a deterministic SHA-256 over the candidate workspace state (git
    /// `HEAD` / tree OID plus every changed path's exact content or deletion).
    pub fn compute_candidate_sha256(
        workspace_root: &Path,
        normalized_paths: &[String],
    ) -> Result<String, HostError> {
        let mut hasher = Sha256::new();
        hasher.update(b"orditela-candidate-v1\0");

        let in_git = is_git_work_tree(workspace_root);
        if in_git {
            let head = git_stdout_optional(workspace_root, &["rev-parse", "--verify", "HEAD"])
                .unwrap_or_else(|| "unborn".to_owned());
            let tree =
                git_stdout_optional(workspace_root, &["rev-parse", "--verify", "HEAD^{tree}"])
                    .unwrap_or_else(|| "no-tree".to_owned());
            hasher.update(b"git\0");
            hasher.update(head.as_bytes());
            hasher.update(b"\0");
            hasher.update(tree.as_bytes());
            hasher.update(b"\0");
        } else {
            hasher.update(b"fs\0");
        }

        let mut sorted: Vec<String> = normalized_paths.to_vec();
        sorted.sort();
        sorted.dedup();

        if sorted.is_empty() && !in_git {
            collect_relative_files(workspace_root, workspace_root, &mut sorted)?;
            sorted.sort();
        }

        hasher.update((sorted.len() as u64).to_le_bytes());
        for rel in &sorted {
            hasher.update((rel.len() as u64).to_le_bytes());
            hasher.update(rel.as_bytes());
            hasher.update(b"\0");
            let full = workspace_root.join(rel);
            match fs::symlink_metadata(&full) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    hasher.update(b"L");
                    let target = fs::read_link(&full)?;
                    let bytes = target.to_string_lossy();
                    hasher.update((bytes.len() as u64).to_le_bytes());
                    hasher.update(bytes.as_bytes());
                }
                Ok(meta) if meta.is_file() => {
                    hasher.update(b"F");
                    hasher.update(meta.len().to_le_bytes());
                    let mut file = File::open(&full)?;
                    let mut buf = [0u8; STREAM_CHUNK_BYTES];
                    loop {
                        let n = file.read(&mut buf)?;
                        if n == 0 {
                            break;
                        }
                        hasher.update(&buf[..n]);
                    }
                }
                Ok(_) => {
                    hasher.update(b"D");
                }
                Err(_) => {
                    hasher.update(b"X");
                }
            }
            hasher.update(b"\0");
        }
        Ok(format!("{:x}", hasher.finalize()))
    }

    fn collect_relative_files(
        root: &Path,
        current: &Path,
        out: &mut Vec<String>,
    ) -> Result<(), HostError> {
        let mut entries: Vec<_> = fs::read_dir(current)?.collect::<Result<_, _>>()?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let name = entry.file_name();
            if name == ".git" || name.to_str().is_some_and(is_excluded_dir_name) {
                continue;
            }
            let path = entry.path();
            if entry.file_type()?.is_dir() {
                collect_relative_files(root, &path, out)?;
            } else if let Ok(rel) = path.strip_prefix(root) {
                out.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
        Ok(())
    }

    fn git_stdout_optional(dir: &Path, args: &[&str]) -> Option<String> {
        let output = git_command(dir)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        output
            .status
            .success()
            .then(|| String::from_utf8_lossy(&output.stdout).trim().to_owned())
    }

    fn run_git_checked(dir: &Path, args: &[&str]) -> Result<String, HostError> {
        let output = git_command(dir)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()?;
        if !output.status.success() {
            return Err(HostError::InvalidState(format!(
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
    }

    fn commit_candidate_on_branch(
        workspace_root: &Path,
        branch: &str,
        normalized_paths: &[String],
        commit_message: &str,
    ) -> Result<Option<String>, HostError> {
        if !is_git_work_tree(workspace_root) {
            return Ok(None);
        }
        // Switch or create target branch preserving working tree edits.
        let current_branch =
            git_stdout_optional(workspace_root, &["symbolic-ref", "--short", "HEAD"]);
        if current_branch.as_deref() != Some(branch) {
            run_git_checked(workspace_root, &["checkout", "-B", branch])?;
        }

        if !normalized_paths.is_empty() {
            let mut add_args = vec!["add", "-A", "--"];
            add_args.extend(normalized_paths.iter().map(String::as_str));
            run_git_checked(workspace_root, &add_args)?;
        }

        // Only commit if something is staged; otherwise return current HEAD OID.
        let staged_clean = git_command(workspace_root)
            .args(["diff", "--cached", "--quiet"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?
            .success();
        if !staged_clean {
            run_git_checked(workspace_root, &["commit", "-m", commit_message])?;
        }
        let oid = run_git_checked(workspace_root, &["rev-parse", "HEAD"])?;
        Ok(Some(oid))
    }
}

#[cfg(any(target_os = "macos", target_os = "linux", windows))]
pub use runner::{
    EvolutionIsolation, EvolutionPromoteRequest, EvolutionRequest, compute_candidate_sha256,
    discover_changed_paths,
};

#[cfg(all(
    feature = "terminal-ipc",
    any(target_os = "macos", target_os = "linux")
))]
pub(crate) use runner::{KernelSink, run_evolution_pipeline};
