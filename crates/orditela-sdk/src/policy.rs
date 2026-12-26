//! Bounded deterministic policy & self-iteration hooks for `orditela-sdk`.
//!
//! Exposes both eBPF-style static DAG policies (`GraphPolicy` via
//! `orditela-policy-ir` + `orditela-policy-eval`) and fuel-metered,
//! zero-import WebAssembly policies (`WasmPolicy` via `wasmi`), alongside
//! the evidence-based channel evolution primitives in `orditela-evolution`.

use std::fmt;

pub use orditela_evolution::{
    Case, Grant, GraphPolicy, GraphPolicyError, Head, Metrics, Observation, Outcome, Policy,
    Proposal, Proposer, Report, Run, Trial, WasmBudget, WasmDecision, WasmPolicy, WasmPolicyError,
    approve, evaluate, hash_condition,
};
pub use orditela_policy_eval::{
    AdmissionError, AdmittedGraph, Budget, Decision, Diagnostic, EvaluationError, Snapshot,
    Verifier,
};
pub use orditela_policy_ir::{Graph, Value};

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
