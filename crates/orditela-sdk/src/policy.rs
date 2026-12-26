//! Bounded deterministic policy & self-iteration hooks for `orditela-sdk`.
//!
//! Exposes both eBPF-style static DAG policies (`GraphPolicy` via
//! `orditela-policy-ir` + `orditela-policy-eval`) and fuel-metered,
//! zero-import WebAssembly policies (`WasmPolicy` via `wasmi`), alongside
//! the evidence-based channel evolution primitives in `orditela-evolution`.

use std::fmt;

pub use orditela_evolution::{
    ApprovalAuthority, ApprovalRejection, BranchPolicy, BranchTier, Case, DEFAULT_DEV_EXACT_REFS,
    DEFAULT_DEV_PREFIXES, DEFAULT_FROZEN_KERNEL_PREFIXES, EvolutionDecisionInput, EvolutionPolicy,
    EvolutionReceipt, EvolutionVerdict, FrozenPathPolicy, FrozenPathViolation, GateCheckRecord,
    GateCommandSpec, GateError, GateKind, Grant, GraphPolicy, GraphPolicyError, Head,
    HumanApprovalToken, Metrics, Observation, Outcome, PathViolationReason, Policy,
    PromotionStatus, Proposal, Proposer, RECEIPT_VERSION, Report, Run, Trial, WasmBudget,
    WasmDecision, WasmPolicy, WasmPolicyError, approve, evaluate, evaluate_evolution_decision,
    hash_condition, sha256_hex,
};
pub use orditela_policy_eval::{
    AdmissionError, AdmittedGraph, Budget, Decision, Diagnostic, EvaluationError, Snapshot,
    Verifier,
};
pub use orditela_policy_ir::{Graph, Value};

/// Built-in deterministic routing graph presets so callers do not need to
/// double-serialize policy IR JSON for common selection strategies.
pub fn named_graph_preset_json(name: &str) -> Option<&'static str> {
    match name {
        "first_eligible" => Some(
            r#"{"version":1,"inputs":{"condition":{"type":"text","max_bytes":256},"eligible":{"type":{"list":"text"},"max_bytes":2048}},"nodes":{"eligible":{"op":"input","input":"eligible"},"first":{"op":"first","input":"eligible"}},"outputs":{"channel":"first"}}"#,
        ),
        _ => None,
    }
}

/// Unified deterministic decision returned by either a `GraphPolicy` or
/// `WasmPolicy` hook.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PolicyDecision {
    pub channel: String,
    pub digest: String,
    pub steps_or_fuel: u64,
}

/// Why a [`PolicyHook`] evaluation failed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PolicyHookError {
    Graph(GraphPolicyError),
    Wasm(WasmPolicyError),
}

impl fmt::Display for PolicyHookError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Graph(err) => write!(f, "{err}"),
            Self::Wasm(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for PolicyHookError {}

impl From<GraphPolicyError> for PolicyHookError {
    fn from(value: GraphPolicyError) -> Self {
        Self::Graph(value)
    }
}

impl From<WasmPolicyError> for PolicyHookError {
    fn from(value: WasmPolicyError) -> Self {
        Self::Wasm(value)
    }
}

/// Host-admitted bounded policy hook: either a statically verified policy
/// graph (`GraphPolicy`) or a fuel-metered zero-import WebAssembly module
/// (`WasmPolicy`). Neither variant can inspect host state or grant authority.
#[derive(Clone, Debug)]
pub enum PolicyHook {
    Graph(GraphPolicy),
    Wasm(WasmPolicy),
}

impl PolicyHook {
    /// Deterministically select one already-eligible channel.
    pub fn select_channel(
        &self,
        condition: &str,
        eligible: &[String],
    ) -> Result<PolicyDecision, PolicyHookError> {
        match self {
            Self::Graph(policy) => {
                let (channel, decision) = policy.select_with_decision(condition, eligible)?;
                Ok(PolicyDecision {
                    channel,
                    digest: decision.digest().to_owned(),
                    steps_or_fuel: decision.steps(),
                })
            }
            Self::Wasm(policy) => {
                let (channel, decision) =
                    policy.select_channel(hash_condition(condition), eligible)?;
                Ok(PolicyDecision {
                    channel,
                    digest: decision.digest,
                    steps_or_fuel: decision.fuel_consumed,
                })
            }
        }
    }
}
