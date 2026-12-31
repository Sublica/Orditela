//! Three-Tier Autonomous Self-Evolution Guard.
//!
//! Enforces three deterministic invariants before any autonomous candidate
//! change may be promoted:
//! 1. **Frozen Kernel Path Invariant**: deterministically inspects candidate
//!    changed relative paths and hard-rejects (`EvolutionVerdict::KernelBoundaryFrozen`)
//!    any modification touching microkernel security/isolation authorities or
//!    containing path-traversal / non-relative path shapes.
//! 2. **Deterministic Gate Evidence**: requires every configured deterministic
//!    gate (build/test, attribution hygiene, privacy/static checks) to exit `0`, recording exit codes and stdout/stderr
//!    SHA-256 digests alongside the candidate tree/commit SHA-256.
//! 3. **Branch-Tier Promotion Policy**:
//!    - Development branches (`nightly`, `feat/*`, or configured dev refs) emit
//!      a verifiable [`EvolutionReceipt`] with status
//!      [`PromotionStatus::AutoPromotedDevelopment`] once all deterministic
//!      gates exit `0`.
//!    - Protected release branches (`release`, `main`, `master`, `production`,
//!      or any non-dev ref) always return
//!      [`EvolutionVerdict::HumanApprovalRequired`] unless accompanied by a
//!      verified [`HumanApprovalToken`] bound to the exact branch and
//!      `candidate_sha256`.

use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Current canonical receipt schema version.
pub const RECEIPT_VERSION: u32 = 1;

/// Default frozen relative path prefixes protecting microkernel sandbox,
/// capability broker, single-ledger effect safety, and self-evolution guard
/// authorities from autonomous self-modification.
pub const DEFAULT_FROZEN_KERNEL_PREFIXES: &[&str] = &[
    "crates/orditela-core/",
    "crates/orditela-sandbox/",
    "crates/orditela-broker/",
    "crates/orditela-sdk/src/host.rs",
    "crates/orditela-sdk/src/capability.rs",
    "crates/orditela-evolution/src/gate.rs",
];

/// Default exact branch names classified as development branches.
pub const DEFAULT_DEV_EXACT_REFS: &[&str] = &["nightly"];

/// Default branch prefixes classified as development branches.
pub const DEFAULT_DEV_PREFIXES: &[&str] = &["feat/"];

/// Protected branch names that are never eligible for autonomous promotion
/// regardless of custom development prefix rules.
const ALWAYS_PROTECTED_EXACT: &[&str] = &["main", "master", "release", "production"];
const ALWAYS_PROTECTED_PREFIXES: &[&str] = &["release/"];

/// Lowercase hex SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Errors produced when validating evolution guard inputs or authorities.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GateError {
    EmptyEvolutionId,
    InvalidBranch(String),
    EmptyCandidateDigest,
    InvalidApprover,
    EmptyApprovalSecret,
}

impl fmt::Display for GateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyEvolutionId => f.write_str("evolution_id must not be empty"),
            Self::InvalidBranch(branch) => write!(f, "invalid branch reference '{branch}'"),
            Self::EmptyCandidateDigest => f.write_str("candidate_sha256 must not be empty"),
            Self::InvalidApprover => f.write_str("human approver identifier must not be empty"),
            Self::EmptyApprovalSecret => f.write_str("approval authority secret must not be empty"),
        }
    }
}

impl std::error::Error for GateError {}

/// Specific reason a candidate changed path was rejected by [`FrozenPathPolicy`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathViolationReason {
    EmptyPath,
    InvalidCharacters,
    AbsolutePath,
    PathTraversal,
    FrozenKernelPath,
}

/// One deterministic violation of the Frozen Kernel Path Invariant.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FrozenPathViolation {
    pub path: String,
    pub reason: PathViolationReason,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_prefix: Option<String>,
}

/// Configurable policy defining microkernel paths frozen against autonomous
/// self-modification.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FrozenPathPolicy {
    pub frozen_prefixes: Vec<String>,
}

impl Default for FrozenPathPolicy {
    fn default() -> Self {
        Self::default_microkernel()
    }
}

impl FrozenPathPolicy {
    /// Default microkernel boundary covering sandbox, capability broker,
    /// single-ledger effect safety, core invariants, and this gate module.
    pub fn default_microkernel() -> Self {
        Self {
            frozen_prefixes: DEFAULT_FROZEN_KERNEL_PREFIXES
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
        }
    }

    /// Construct a policy from explicit relative path prefixes.
    pub fn new(prefixes: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            frozen_prefixes: prefixes.into_iter().map(Into::into).collect(),
        }
    }

    /// Return a copy of this policy with additional frozen prefixes appended.
    pub fn with_extra_prefixes(
        mut self,
        extra: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.frozen_prefixes
            .extend(extra.into_iter().map(Into::into));
        self
    }

    /// Deterministically validate and normalize a candidate relative path.
    /// Rejects empty strings, control/NUL bytes, absolute paths, Windows drive
    /// paths, and any `..` traversal segment.
    pub fn normalize_relative_path(raw: &str) -> Result<String, PathViolationReason> {
        if raw.trim().is_empty() {
            return Err(PathViolationReason::EmptyPath);
        }
        if raw.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f) {
            return Err(PathViolationReason::InvalidCharacters);
        }
        let unified = raw.replace('\\', "/");
        if unified.starts_with('/') {
            return Err(PathViolationReason::AbsolutePath);
        }
        let bytes = unified.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return Err(PathViolationReason::AbsolutePath);
        }

        let mut segments = Vec::new();
        for segment in unified.split('/') {
            if segment.is_empty() || segment == "." {
                continue;
            }
            if segment == ".." {
                return Err(PathViolationReason::PathTraversal);
            }
            segments.push(segment);
        }
        if segments.is_empty() {
            return Err(PathViolationReason::EmptyPath);
        }
        Ok(segments.join("/"))
    }

    fn normalize_prefix(prefix: &str) -> Option<String> {
        let trimmed = prefix.trim().trim_end_matches(['/', '\\']);
        Self::normalize_relative_path(trimmed).ok()
    }

    /// Inspect a single candidate changed relative path.
    pub fn check_path(&self, raw: &str) -> Result<String, FrozenPathViolation> {
        let normalized = match Self::normalize_relative_path(raw) {
            Ok(path) => path,
            Err(reason) => {
                return Err(FrozenPathViolation {
                    path: raw.to_owned(),
                    reason,
                    matched_prefix: None,
                });
            }
        };

        for prefix in &self.frozen_prefixes {
            let Some(norm_prefix) = Self::normalize_prefix(prefix) else {
                continue;
            };
            if normalized == norm_prefix
                || normalized
                    .strip_prefix(&norm_prefix)
                    .is_some_and(|rest| rest.starts_with('/'))
            {
                return Err(FrozenPathViolation {
                    path: normalized,
                    reason: PathViolationReason::FrozenKernelPath,
                    matched_prefix: Some(prefix.clone()),
                });
            }
        }
        Ok(normalized)
    }

    /// Inspect every candidate changed path, returning either all normalized
    /// safe relative paths or every detected violation.
    pub fn check_all(&self, paths: &[String]) -> Result<Vec<String>, Vec<FrozenPathViolation>> {
        let mut normalized = Vec::with_capacity(paths.len());
        let mut violations = Vec::new();
        for raw in paths {
            match self.check_path(raw) {
                Ok(clean) => normalized.push(clean),
                Err(v) => violations.push(v),
            }
        }
        if violations.is_empty() {
            Ok(normalized)
        } else {
            Err(violations)
        }
    }
}

/// Branch protection tier governing autonomous promotion vs human approval.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BranchTier {
    /// Development branches (`nightly`, `feat/*`, or configured dev refs) may
    /// auto-promote once every deterministic gate passes and no frozen kernel
    /// path is modified.
    Development,
    /// Protected release branches (`release`, `main`, `master`, `production`,
    /// or any non-dev ref) strictly require explicit human approval even when
    /// every deterministic gate passes.
    ProtectedRelease,
}

/// Configurable branch-tier classifier (fail-closed: any non-dev ref is
/// classified as [`BranchTier::ProtectedRelease`]).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BranchPolicy {
    pub dev_exact_refs: Vec<String>,
    pub dev_prefixes: Vec<String>,
}

impl Default for BranchPolicy {
    fn default() -> Self {
        Self::default_policy()
    }
}

impl BranchPolicy {
    /// Default `A3` branch policy: `nightly` and `feat/*` are development
    /// branches; everything else is a protected release branch.
    pub fn default_policy() -> Self {
        Self {
            dev_exact_refs: DEFAULT_DEV_EXACT_REFS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            dev_prefixes: DEFAULT_DEV_PREFIXES
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
        }
    }

    /// Normalize and validate a branch ref name, stripping optional
    /// `refs/heads/` and rejecting whitespace, control characters, traversal,
    /// and git flag-injection shapes.
    pub fn normalize_branch(raw: &str) -> Result<String, GateError> {
        let trimmed = raw.trim();
        let stripped = trimmed.strip_prefix("refs/heads/").unwrap_or(trimmed);
        if stripped.is_empty()
            || stripped.starts_with('-')
            || stripped.starts_with('/')
            || stripped.ends_with('/')
            || stripped.ends_with('.')
            || stripped.ends_with(".lock")
            || stripped.contains("..")
            || stripped.contains("//")
            || stripped.contains("@{")
            || stripped.bytes().any(|b| {
                b <= 0x20
                    || b == 0x7f
                    || matches!(b, b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\')
            })
        {
            return Err(GateError::InvalidBranch(raw.to_owned()));
        }
        Ok(stripped.to_owned())
    }

    /// Classify `branch` fail-closed.
    pub fn classify(&self, branch: &str) -> BranchTier {
        let Ok(normalized) = Self::normalize_branch(branch) else {
            return BranchTier::ProtectedRelease;
        };
        if ALWAYS_PROTECTED_EXACT.contains(&normalized.as_str())
            || ALWAYS_PROTECTED_PREFIXES
                .iter()
                .any(|prefix| normalized.starts_with(prefix))
        {
            return BranchTier::ProtectedRelease;
        }
        if self
            .dev_exact_refs
            .iter()
            .any(|exact| Self::normalize_branch(exact).ok().as_deref() == Some(normalized.as_str()))
        {
            return BranchTier::Development;
        }
        for prefix in &self.dev_prefixes {
            let cleaned = prefix.trim();
            if cleaned.is_empty() {
                continue;
            }
            if let Some(rest) = normalized.strip_prefix(cleaned)
                && !rest.is_empty()
            {
                return BranchTier::Development;
            }
        }
        BranchTier::ProtectedRelease
    }
}

/// Classification of one deterministic gate check in the pipeline.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateKind {
    Build,
    Test,
    AttributionHygiene,
    PrivacyStatic,
    #[default]
    Custom,
}

/// Specification of one deterministic command in the self-evolution gate
/// pipeline.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GateCommandSpec {
    pub name: String,
    #[serde(default)]
    pub kind: GateKind,
    pub program: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relative_cwd: Option<String>,
}

impl GateCommandSpec {
    pub fn new(
        name: impl Into<String>,
        kind: GateKind,
        program: impl Into<String>,
        args: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            name: name.into(),
            kind,
            program: program.into(),
            args: args.into_iter().map(Into::into).collect(),
            relative_cwd: None,
        }
    }
}

/// Verifiable record of one deterministic gate command execution.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GateCheckRecord {
    pub name: String,
    pub kind: GateKind,
    pub program: String,
    pub args: Vec<String>,
    pub exit_code: Option<i32>,
    pub passed: bool,
    pub stdout_sha256: String,
    pub stderr_sha256: String,
    pub stdout_bytes: usize,
    pub stderr_bytes: usize,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
}

impl GateCheckRecord {
    /// Construct a deterministic gate check record from raw process outputs.
    pub fn from_output(
        spec: &GateCommandSpec,
        exit_code: Option<i32>,
        stdout: &[u8],
        stderr: &[u8],
        duration_ms: u64,
        summary: Option<String>,
    ) -> Self {
        Self {
            name: spec.name.clone(),
            kind: spec.kind,
            program: spec.program.clone(),
            args: spec.args.clone(),
            exit_code,
            passed: exit_code == Some(0),
            stdout_sha256: sha256_hex(stdout),
            stderr_sha256: sha256_hex(stderr),
            stdout_bytes: stdout.len(),
            stderr_bytes: stderr.len(),
            duration_ms,
            summary,
        }
    }
}

/// Explicit human approval capability/token bound to an exact `(branch,
/// candidate_sha256)` pair for protected release promotion.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HumanApprovalToken {
    pub approver: String,
    pub branch: String,
    pub candidate_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability_ref: Option<String>,
    pub token_sha256: String,
}

/// Why a supplied [`HumanApprovalToken`] was rejected.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ApprovalRejection {
    MissingApprover,
    BranchMismatch { expected: String, actual: String },
    CandidateDigestMismatch { expected: String, actual: String },
    InvalidSignature,
    Revoked,
}

impl fmt::Display for ApprovalRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingApprover => f.write_str("approval token has empty approver"),
            Self::BranchMismatch { expected, actual } => {
                write!(
                    f,
                    "approval token branch '{actual}' does not match target '{expected}'"
                )
            }
            Self::CandidateDigestMismatch { expected, actual } => {
                write!(
                    f,
                    "approval token candidate digest '{actual}' does not match '{expected}'"
                )
            }
            Self::InvalidSignature => f.write_str("approval token signature is invalid"),
            Self::Revoked => f.write_str("approval token or backing capability has been revoked"),
        }
    }
}

/// Host-owned authority that mints and verifies [`HumanApprovalToken`] values
/// bound to an exact `(approver, branch, candidate_sha256, capability_ref)`.
#[derive(Clone)]
pub struct ApprovalAuthority {
    secret: Vec<u8>,
}

impl fmt::Debug for ApprovalAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApprovalAuthority")
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl ApprovalAuthority {
    /// Construct an authority from a non-empty host-private key.
    pub fn new(secret: Vec<u8>) -> Result<Self, GateError> {
        if secret.is_empty() {
            return Err(GateError::EmptyApprovalSecret);
        }
        Ok(Self { secret })
    }

    fn compute_mac(
        &self,
        approver: &str,
        branch: &str,
        candidate_sha256: &str,
        capability_ref: Option<&str>,
    ) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"orditela-evolution-approval-v1\0");
        hasher.update((self.secret.len() as u64).to_le_bytes());
        hasher.update(&self.secret);
        hasher.update(b"\0");
        hasher.update((approver.len() as u64).to_le_bytes());
        hasher.update(approver.as_bytes());
        hasher.update(b"\0");
        hasher.update((branch.len() as u64).to_le_bytes());
        hasher.update(branch.as_bytes());
        hasher.update(b"\0");
        hasher.update((candidate_sha256.len() as u64).to_le_bytes());
        hasher.update(candidate_sha256.as_bytes());
        hasher.update(b"\0");
        let cap_str = capability_ref.unwrap_or("");
        hasher.update((cap_str.len() as u64).to_le_bytes());
        hasher.update(cap_str.as_bytes());
        format!("{:x}", hasher.finalize())
    }

    /// Mint a human approval token bound to `(approver, branch, candidate_sha256)`.
    pub fn issue(
        &self,
        approver: impl Into<String>,
        branch: &str,
        candidate_sha256: impl Into<String>,
        capability_ref: Option<String>,
    ) -> Result<HumanApprovalToken, GateError> {
        let approver = approver.into();
        if approver.trim().is_empty() {
            return Err(GateError::InvalidApprover);
        }
        let normalized_branch = BranchPolicy::normalize_branch(branch)?;
        let candidate_sha256 = candidate_sha256.into();
        if candidate_sha256.trim().is_empty() {
            return Err(GateError::EmptyCandidateDigest);
        }
        let token_sha256 = self.compute_mac(
            &approver,
            &normalized_branch,
            &candidate_sha256,
            capability_ref.as_deref(),
        );
        Ok(HumanApprovalToken {
            approver,
            branch: normalized_branch,
            candidate_sha256,
            capability_ref,
            token_sha256,
        })
    }

    /// Verify that `token` was issued by this authority for exact
    /// `(expected_branch, expected_candidate_sha256)`.
    pub fn verify(
        &self,
        token: &HumanApprovalToken,
        expected_branch: &str,
        expected_candidate_sha256: &str,
    ) -> Result<(), ApprovalRejection> {
        if token.approver.trim().is_empty() {
            return Err(ApprovalRejection::MissingApprover);
        }
        let expected_norm = BranchPolicy::normalize_branch(expected_branch)
            .unwrap_or_else(|_| expected_branch.to_owned());
        let actual_norm =
            BranchPolicy::normalize_branch(&token.branch).unwrap_or_else(|_| token.branch.clone());
        if actual_norm != expected_norm {
            return Err(ApprovalRejection::BranchMismatch {
                expected: expected_norm,
                actual: actual_norm,
            });
        }
        if !constant_time_eq(
            token.candidate_sha256.as_bytes(),
            expected_candidate_sha256.as_bytes(),
        ) {
            return Err(ApprovalRejection::CandidateDigestMismatch {
                expected: expected_candidate_sha256.to_owned(),
                actual: token.candidate_sha256.clone(),
            });
        }
        let expected_mac = self.compute_mac(
            &token.approver,
            &expected_norm,
            expected_candidate_sha256,
            token.capability_ref.as_deref(),
        );
        if !constant_time_eq(token.token_sha256.as_bytes(), expected_mac.as_bytes()) {
            return Err(ApprovalRejection::InvalidSignature);
        }
        Ok(())
    }
}

/// Complete configuration for the Three-Tier Self-Evolution Guard.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EvolutionPolicy {
    #[serde(default)]
    pub frozen_paths: FrozenPathPolicy,
    #[serde(default)]
    pub branches: BranchPolicy,
    /// When `true` (default), at least one deterministic gate check must have
    /// been executed and exited `0` before promotion is allowed.
    #[serde(default = "default_true")]
    pub require_non_empty_gates: bool,
}

fn default_true() -> bool {
    true
}

impl EvolutionPolicy {
    /// Evaluate path and branch rules without requiring process evidence.
    pub fn rule_only() -> Self {
        Self {
            require_non_empty_gates: false,
            ..Self::default()
        }
    }
}

impl Default for EvolutionPolicy {
    fn default() -> Self {
        Self {
            frozen_paths: FrozenPathPolicy::default(),
            branches: BranchPolicy::default(),
            require_non_empty_gates: true,
        }
    }
}

/// Compact summary status recorded on every [`EvolutionReceipt`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromotionStatus {
    KernelBoundaryFrozen,
    GatesFailed,
    HumanApprovalRequired,
    AutoPromotedDevelopment,
    ApprovedRelease,
}

impl PromotionStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::KernelBoundaryFrozen => "kernel_boundary_frozen",
            Self::GatesFailed => "gates_failed",
            Self::HumanApprovalRequired => "human_approval_required",
            Self::AutoPromotedDevelopment => "auto_promoted_development",
            Self::ApprovedRelease => "approved_release",
        }
    }

    pub fn is_promotable(self) -> bool {
        matches!(self, Self::AutoPromotedDevelopment | Self::ApprovedRelease)
    }
}

/// Detailed verdict produced by the Three-Tier Self-Evolution Guard.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum EvolutionVerdict {
    /// Autonomous modification touched a frozen microkernel authority path or
    /// supplied an invalid/traversal path. Hard-rejected unconditionally.
    KernelBoundaryFrozen {
        violations: Vec<FrozenPathViolation>,
    },
    /// At least one deterministic gate failed (or no gates were executed).
    GatesFailed { failed_gates: Vec<String> },
    /// Every deterministic gate passed on a protected release branch, but a
    /// verified human approval capability/token is required before promotion.
    HumanApprovalRequired {
        branch: String,
        candidate_sha256: String,
        reason: String,
    },
    /// Every deterministic gate passed on a development branch (`nightly`,
    /// `feat/*`, or configured dev ref) with zero frozen kernel modifications.
    AutoPromotedDevelopment {
        branch: String,
        candidate_sha256: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        commit_oid: Option<String>,
        reload_recommended: bool,
    },
    /// Every deterministic gate passed on a protected release branch AND a
    /// verified human approval capability/token bound to `(branch,
    /// candidate_sha256)` was supplied.
    ApprovedRelease {
        branch: String,
        candidate_sha256: String,
        approver: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        commit_oid: Option<String>,
        reload_recommended: bool,
    },
}

impl EvolutionVerdict {
    pub fn status(&self) -> PromotionStatus {
        match self {
            Self::KernelBoundaryFrozen { .. } => PromotionStatus::KernelBoundaryFrozen,
            Self::GatesFailed { .. } => PromotionStatus::GatesFailed,
            Self::HumanApprovalRequired { .. } => PromotionStatus::HumanApprovalRequired,
            Self::AutoPromotedDevelopment { .. } => PromotionStatus::AutoPromotedDevelopment,
            Self::ApprovedRelease { .. } => PromotionStatus::ApprovedRelease,
        }
    }

    pub fn is_promotable(&self) -> bool {
        self.status().is_promotable()
    }
}

/// Verifiable, tamper-evident receipt emitted by an evolution evaluation or
/// promotion pass.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EvolutionReceipt {
    pub receipt_version: u32,
    pub evolution_id: String,
    pub branch: String,
    pub branch_tier: BranchTier,
    pub candidate_sha256: String,
    pub changed_paths: Vec<String>,
    pub status: PromotionStatus,
    pub verdict: EvolutionVerdict,
    pub gates: Vec<GateCheckRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolated_workspace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_oid: Option<String>,
    pub drain_requested: bool,
    pub timestamp_ms: u64,
    pub receipt_sha256: String,
}

impl EvolutionReceipt {
    /// Compute the deterministic canonical SHA-256 over every receipt field
    /// except `receipt_sha256` itself.
    pub fn compute_digest(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"orditela-evolution-receipt-v1\0");
        hasher.update(self.receipt_version.to_le_bytes());
        feed_str(&mut hasher, &self.evolution_id);
        feed_str(&mut hasher, &self.branch);
        feed_str(
            &mut hasher,
            match self.branch_tier {
                BranchTier::Development => "development",
                BranchTier::ProtectedRelease => "protected_release",
            },
        );
        feed_str(&mut hasher, &self.candidate_sha256);
        hasher.update((self.changed_paths.len() as u64).to_le_bytes());
        for path in &self.changed_paths {
            feed_str(&mut hasher, path);
        }
        feed_str(&mut hasher, self.status.as_str());
        match &self.verdict {
            EvolutionVerdict::KernelBoundaryFrozen { violations } => {
                feed_str(&mut hasher, "kernel_boundary_frozen");
                hasher.update((violations.len() as u64).to_le_bytes());
                for v in violations {
                    feed_str(&mut hasher, &v.path);
                    feed_str(&mut hasher, &format!("{:?}", v.reason));
                    feed_str(&mut hasher, v.matched_prefix.as_deref().unwrap_or(""));
                }
            }
            EvolutionVerdict::GatesFailed { failed_gates } => {
                feed_str(&mut hasher, "gates_failed");
                hasher.update((failed_gates.len() as u64).to_le_bytes());
                for g in failed_gates {
                    feed_str(&mut hasher, g);
                }
            }
            EvolutionVerdict::HumanApprovalRequired {
                branch,
                candidate_sha256,
                reason,
            } => {
                feed_str(&mut hasher, "human_approval_required");
                feed_str(&mut hasher, branch);
                feed_str(&mut hasher, candidate_sha256);
                feed_str(&mut hasher, reason);
            }
            EvolutionVerdict::AutoPromotedDevelopment {
                branch,
                candidate_sha256,
                commit_oid,
                reload_recommended,
            } => {
                feed_str(&mut hasher, "auto_promoted_development");
                feed_str(&mut hasher, branch);
                feed_str(&mut hasher, candidate_sha256);
                feed_str(&mut hasher, commit_oid.as_deref().unwrap_or(""));
                hasher.update([u8::from(*reload_recommended)]);
            }
            EvolutionVerdict::ApprovedRelease {
                branch,
                candidate_sha256,
                approver,
                commit_oid,
                reload_recommended,
            } => {
                feed_str(&mut hasher, "approved_release");
                feed_str(&mut hasher, branch);
                feed_str(&mut hasher, candidate_sha256);
                feed_str(&mut hasher, approver);
                feed_str(&mut hasher, commit_oid.as_deref().unwrap_or(""));
                hasher.update([u8::from(*reload_recommended)]);
            }
        }
        hasher.update((self.gates.len() as u64).to_le_bytes());
        for gate in &self.gates {
            feed_str(&mut hasher, &gate.name);
            feed_str(&mut hasher, &format!("{:?}", gate.kind));
            feed_str(&mut hasher, &gate.program);
            hasher.update((gate.args.len() as u64).to_le_bytes());
            for arg in &gate.args {
                feed_str(&mut hasher, arg);
            }
            match gate.exit_code {
                Some(code) => {
                    hasher.update([1u8]);
                    hasher.update(code.to_le_bytes());
                }
                None => hasher.update([0u8]),
            }
            hasher.update([u8::from(gate.passed)]);
            feed_str(&mut hasher, &gate.stdout_sha256);
            feed_str(&mut hasher, &gate.stderr_sha256);
            hasher.update((gate.stdout_bytes as u64).to_le_bytes());
            hasher.update((gate.stderr_bytes as u64).to_le_bytes());
            hasher.update(gate.duration_ms.to_le_bytes());
        }
        feed_str(
            &mut hasher,
            self.isolated_workspace.as_deref().unwrap_or(""),
        );
        feed_str(&mut hasher, self.commit_oid.as_deref().unwrap_or(""));
        hasher.update([u8::from(self.drain_requested)]);
        hasher.update(self.timestamp_ms.to_le_bytes());
        format!("{:x}", hasher.finalize())
    }

    /// Recompute and seal `receipt_sha256`.
    pub fn seal(&mut self) {
        self.receipt_sha256 = self.compute_digest();
    }

    /// Return `true` iff `receipt_sha256` matches the canonical digest of this
    /// receipt.
    pub fn verify_digest(&self) -> bool {
        let expected = self.compute_digest();
        constant_time_eq(self.receipt_sha256.as_bytes(), expected.as_bytes())
    }

    /// Attach a promotion commit OID and drain/reload outcome, re-sealing the
    /// receipt digest.
    pub fn with_promotion_outcome(
        mut self,
        commit_oid: Option<String>,
        drain_requested: bool,
    ) -> Self {
        self.commit_oid = commit_oid.clone();
        self.drain_requested = drain_requested;
        match &mut self.verdict {
            EvolutionVerdict::AutoPromotedDevelopment {
                commit_oid: verdict_oid,
                ..
            }
            | EvolutionVerdict::ApprovedRelease {
                commit_oid: verdict_oid,
                ..
            } => {
                *verdict_oid = commit_oid;
            }
            _ => {}
        }
        self.seal();
        self
    }
}

fn feed_str(hasher: &mut Sha256, value: &str) {
    hasher.update((value.len() as u64).to_le_bytes());
    hasher.update(value.as_bytes());
    hasher.update(b"\0");
}

/// Pure input bundle for [`evaluate_evolution_decision`].
#[derive(Clone, Debug)]
pub struct EvolutionDecisionInput {
    pub evolution_id: String,
    pub branch: String,
    pub candidate_sha256: String,
    pub changed_paths: Vec<String>,
    pub gates: Vec<GateCheckRecord>,
    pub isolated_workspace: Option<String>,
    pub human_approval: Option<HumanApprovalToken>,
    pub timestamp_ms: u64,
}

/// Pure deterministic Three-Tier Self-Evolution evaluator.
///
/// Hosts supply gate records or choose rule-only evaluation. No process or
/// repository access is required. Provide
/// a closure `verify_approval` (backed by [`ApprovalAuthority`] and any host
/// capability/revocation store) to authenticate human approvals for protected
/// branches.
pub fn evaluate_evolution_decision(
    policy: &EvolutionPolicy,
    input: EvolutionDecisionInput,
    verify_approval: impl FnOnce(&HumanApprovalToken, &str, &str) -> Result<(), ApprovalRejection>,
) -> Result<EvolutionReceipt, GateError> {
    if input.evolution_id.trim().is_empty() {
        return Err(GateError::EmptyEvolutionId);
    }
    let branch = BranchPolicy::normalize_branch(&input.branch)?;
    if input.candidate_sha256.trim().is_empty() {
        return Err(GateError::EmptyCandidateDigest);
    }
    let branch_tier = policy.branches.classify(&branch);

    // Tier 1: Frozen Kernel Path Invariant (hard-reject unconditionally).
    let changed_paths = match policy.frozen_paths.check_all(&input.changed_paths) {
        Ok(normalized) => normalized,
        Err(violations) => {
            let verdict = EvolutionVerdict::KernelBoundaryFrozen { violations };
            let mut receipt = EvolutionReceipt {
                receipt_version: RECEIPT_VERSION,
                evolution_id: input.evolution_id,
                branch,
                branch_tier,
                candidate_sha256: input.candidate_sha256,
                changed_paths: input.changed_paths,
                status: verdict.status(),
                verdict,
                gates: Vec::new(),
                isolated_workspace: input.isolated_workspace,
                commit_oid: None,
                drain_requested: false,
                timestamp_ms: input.timestamp_ms,
                receipt_sha256: String::new(),
            };
            receipt.seal();
            return Ok(receipt);
        }
    };

    // Tier 2: Deterministic Gate Evidence (every gate must exit 0).
    let mut failed_gates: Vec<String> = input
        .gates
        .iter()
        .filter(|g| !g.passed || g.exit_code != Some(0))
        .map(|g| g.name.clone())
        .collect();
    if policy.require_non_empty_gates && input.gates.is_empty() {
        failed_gates.push("no_deterministic_gates_configured".to_owned());
    }
    if !failed_gates.is_empty() {
        let verdict = EvolutionVerdict::GatesFailed { failed_gates };
        let mut receipt = EvolutionReceipt {
            receipt_version: RECEIPT_VERSION,
            evolution_id: input.evolution_id,
            branch,
            branch_tier,
            candidate_sha256: input.candidate_sha256,
            changed_paths,
            status: verdict.status(),
            verdict,
            gates: input.gates,
            isolated_workspace: input.isolated_workspace,
            commit_oid: None,
            drain_requested: false,
            timestamp_ms: input.timestamp_ms,
            receipt_sha256: String::new(),
        };
        receipt.seal();
        return Ok(receipt);
    }

    // Tier 3: Branch-Tier Promotion Policy.
    let verdict = match branch_tier {
        BranchTier::Development => EvolutionVerdict::AutoPromotedDevelopment {
            branch: branch.clone(),
            candidate_sha256: input.candidate_sha256.clone(),
            commit_oid: None,
            reload_recommended: true,
        },
        BranchTier::ProtectedRelease => match input.human_approval {
            Some(token) => match verify_approval(&token, &branch, &input.candidate_sha256) {
                Ok(()) => EvolutionVerdict::ApprovedRelease {
                    branch: branch.clone(),
                    candidate_sha256: input.candidate_sha256.clone(),
                    approver: token.approver,
                    commit_oid: None,
                    reload_recommended: true,
                },
                Err(rejection) => EvolutionVerdict::HumanApprovalRequired {
                    branch: branch.clone(),
                    candidate_sha256: input.candidate_sha256.clone(),
                    reason: format!(
                        "protected release branch requires valid human approval: {rejection}"
                    ),
                },
            },
            None => EvolutionVerdict::HumanApprovalRequired {
                branch: branch.clone(),
                candidate_sha256: input.candidate_sha256.clone(),
                reason: format!(
                    "protected release branch '{branch}' requires explicit verified human approval"
                ),
            },
        },
    };

    let mut receipt = EvolutionReceipt {
        receipt_version: RECEIPT_VERSION,
        evolution_id: input.evolution_id,
        branch,
        branch_tier,
        candidate_sha256: input.candidate_sha256,
        changed_paths,
        status: verdict.status(),
        verdict,
        gates: input.gates,
        isolated_workspace: input.isolated_workspace,
        commit_oid: None,
        drain_requested: false,
        timestamp_ms: input.timestamp_ms,
        receipt_sha256: String::new(),
    };
    receipt.seal();
    Ok(receipt)
}
