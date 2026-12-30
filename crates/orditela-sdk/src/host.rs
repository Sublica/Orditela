//! Host-neutral in-process Rust library API for embedding Orditela.
//!
//! Provides:
//! - Opaque capability attenuation (`CapId`, `CapabilityBroker`) with O(1)
//!   generational revocation and narrowing-only delegation;
//! - Single-ledger SQLite WAL persistence (`LocalKernel`) enforcing effect
//!   safety (`Unsent` / `InDoubt` / `Settled`, zero blind replay of `InDoubt`);
//! - Real user environment inheritance by default (`EnvPolicy::Inherit` /
//!   `InheritWithOverrides`) paired with OS filesystem write-boundary guards
//!   (`WriteBoundary::ConfinedRoot` / `CowSnapshot`) and optional memory caps;
//! - Durable `yield` / `resume` checkpoints and bounded-cursor supervision
//!   events.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use orditela_core::{
    Authority, ContinuationToken, EffectId, Fence, Rights, Supervision, WakeCondition, YieldReason,
};
use orditela_evolution::{
    ApprovalAuthority, ApprovalRejection, BranchTier, HumanApprovalToken, PromotionStatus,
};
use orditela_sandbox::{Domain, Isolation, ResourceLimits};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::layerfs::{GcPolicy, LayerStore, is_excluded_dir_name};

/// Rights bits used by the host-neutral [`CapabilityBroker`].
pub mod rights {
    use orditela_core::Rights;

    /// Permission to admit and start tasks/frames.
    pub const ADMIT_TASK: Rights = Rights(1 << 0);
    /// Permission to execute local child processes.
    pub const EXEC_PROCESS: Rights = Rights(1 << 1);
    /// Permission to reserve and settle external effects.
    pub const DISPATCH_EFFECT: Rights = Rights(1 << 2);
    /// Permission to yield, resume, or cancel tasks.
    pub const CONTROL_TASK: Rights = Rights(1 << 3);
    /// Permission to evaluate or register policy hooks.
    pub const EVALUATE_POLICY: Rights = Rights(1 << 4);
    /// Permission to run isolated autonomous self-evolution evaluations/promotions.
    pub const EVOLVE_CANDIDATE: Rights = Rights(1 << 5);
    /// Explicit human release-approval authority for protected branches.
    pub const APPROVE_RELEASE: Rights = Rights(1 << 6);
    /// All host rights combined.
    pub const ALL: Rights = Rights::ALL;
}

/// Errors returned by [`CapabilityBroker`] and [`LocalKernel`].
#[derive(Debug)]
pub enum HostError {
    CapabilityRevoked,
    CapabilityWidening,
    PermissionDenied(&'static str),
    DefenseRejected { code: String, detail: String },
    InvalidInput(String),
    NotFound(String),
    Conflict(String),
    InvalidState(String),
    SandboxRefused(String),
    Io(io::Error),
    Storage(String),
}

impl fmt::Display for HostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CapabilityRevoked => f.write_str("capability has been revoked or is unknown"),
            Self::CapabilityWidening => {
                f.write_str("derived capability cannot widen parent rights")
            }
            Self::PermissionDenied(why) => write!(f, "permission denied: {why}"),
            Self::DefenseRejected { code, detail } => {
                write!(f, "defense rejected execution ({code}): {detail}")
            }
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            Self::NotFound(msg) => write!(f, "not found: {msg}"),
            Self::Conflict(msg) => write!(f, "conflict: {msg}"),
            Self::InvalidState(msg) => write!(f, "invalid state: {msg}"),
            Self::SandboxRefused(msg) => write!(f, "sandbox placement refused: {msg}"),
            Self::Io(err) => write!(f, "i/o error: {err}"),
            Self::Storage(msg) => write!(f, "storage error: {msg}"),
        }
    }
}

impl std::error::Error for HostError {}

impl From<io::Error> for HostError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<rusqlite::Error> for HostError {
    fn from(value: rusqlite::Error) -> Self {
        Self::Storage(value.to_string())
    }
}

/// Opaque capability handle minted by [`CapabilityBroker`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CapId {
    slot: u64,
    generation: u64,
    rights_bits: u64,
    writable_root: Option<PathBuf>,
}

impl CapId {
    pub fn slot(&self) -> u64 {
        self.slot
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn rights(&self) -> Rights {
        Rights(self.rights_bits)
    }

    pub fn writable_root(&self) -> Option<&Path> {
        self.writable_root.as_deref()
    }
}

/// Single-dispatch permit minted by [`CapabilityBroker::issue`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HostPermit {
    pub cap_slot: u64,
    pub cap_generation: u64,
    pub task_id: String,
    pub fence: Fence,
}

#[derive(Clone, Debug)]
struct SlotRecord {
    generation: u64,
    rights: Rights,
    writable_root: Option<PathBuf>,
    parent: Option<(u64, u64)>,
}

/// Generational capability authority implementing narrowing-only delegation
/// and O(1) subtree revocation via ancestor generation verification.
#[derive(Clone, Debug, Default)]
pub struct CapabilityBroker {
    next_slot: u64,
    slots: BTreeMap<u64, SlotRecord>,
}

impl CapabilityBroker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Mint a fresh root capability with `rights` and optional `writable_root`.
    pub fn mint_root(&mut self, rights: Rights, writable_root: Option<PathBuf>) -> CapId {
        self.next_slot = self.next_slot.saturating_add(1);
        let slot = self.next_slot;
        let generation = 1;
        let canonical_root = writable_root.map(|p| canonicalize_clean_or_self(&p));
        self.slots.insert(
            slot,
            SlotRecord {
                generation,
                rights,
                writable_root: canonical_root.clone(),
                parent: None,
            },
        );
        CapId {
            slot,
            generation,
            rights_bits: rights.0,
            writable_root: canonical_root,
        }
    }

    /// Derive a narrower capability from `parent`. Widening rights or escaping
    /// the parent's `writable_root` is refused.
    pub fn derive(
        &mut self,
        parent: &CapId,
        rights: Rights,
        writable_root: Option<PathBuf>,
    ) -> Result<CapId, HostError> {
        self.verify_live(parent)?;
        if !parent.rights().covers(rights) {
            return Err(HostError::CapabilityWidening);
        }
        let parent_root = self
            .slots
            .get(&parent.slot)
            .and_then(|rec| rec.writable_root.clone());
        let resolved_root = match (parent_root, writable_root) {
            (Some(p_root), Some(child_root)) => {
                let c_canon = canonicalize_clean_or_self(&child_root);
                if !c_canon.starts_with(&p_root) {
                    return Err(HostError::CapabilityWidening);
                }
                Some(c_canon)
            }
            (Some(p_root), None) => Some(p_root),
            (None, Some(child_root)) => Some(canonicalize_clean_or_self(&child_root)),
            (None, None) => None,
        };
        self.next_slot = self.next_slot.saturating_add(1);
        let slot = self.next_slot;
        let generation = 1;
        self.slots.insert(
            slot,
            SlotRecord {
                generation,
                rights,
                writable_root: resolved_root.clone(),
                parent: Some((parent.slot, parent.generation)),
            },
        );
        Ok(CapId {
            slot,
            generation,
            rights_bits: rights.0,
            writable_root: resolved_root,
        })
    }

    /// Revoke `cap` and every capability derived from it in O(1) by advancing
    /// its slot generation.
    pub fn revoke(&mut self, cap: &CapId) -> Result<(), HostError> {
        let Some(record) = self.slots.get_mut(&cap.slot) else {
            return Err(HostError::CapabilityRevoked);
        };
        if record.generation != cap.generation {
            return Err(HostError::CapabilityRevoked);
        }
        record.generation = record.generation.saturating_add(1);
        Ok(())
    }

    /// Verify `cap` is still live (including its entire ancestor chain) and
    /// holds all bits in `required`.
    pub fn verify(&self, cap: &CapId, required: Rights) -> Result<(), HostError> {
        self.verify_live(cap)?;
        if !cap.rights().covers(required) {
            return Err(HostError::PermissionDenied(
                "capability lacks required rights",
            ));
        }
        Ok(())
    }

    fn verify_live(&self, cap: &CapId) -> Result<(), HostError> {
        let mut cursor = Some((cap.slot, cap.generation));
        let mut depth = 0usize;
        while let Some((slot, expected_gen)) = cursor {
            depth += 1;
            if depth > 1024 {
                return Err(HostError::CapabilityRevoked);
            }
            let Some(record) = self.slots.get(&slot) else {
                return Err(HostError::CapabilityRevoked);
            };
            if record.generation != expected_gen {
                return Err(HostError::CapabilityRevoked);
            }
            if slot == cap.slot && record.rights.0 != cap.rights_bits {
                return Err(HostError::CapabilityRevoked);
            }
            cursor = record.parent;
        }
        Ok(())
    }
}

impl Authority for CapabilityBroker {
    type Cap = CapId;
    type Permit = HostPermit;
    type Run = String;
    type Error = HostError;

    fn derive(&mut self, parent: &Self::Cap, rights: Rights) -> Result<Self::Cap, Self::Error> {
        CapabilityBroker::derive(self, parent, rights, None)
    }

    fn revoke(&mut self, cap: &Self::Cap) -> Result<(), Self::Error> {
        CapabilityBroker::revoke(self, cap)
    }

    fn issue(
        &mut self,
        cap: &Self::Cap,
        run: &Self::Run,
        fence: Fence,
    ) -> Result<Self::Permit, Self::Error> {
        self.verify(cap, rights::DISPATCH_EFFECT)?;
        Ok(HostPermit {
            cap_slot: cap.slot,
            cap_generation: cap.generation,
            task_id: run.clone(),
            fence,
        })
    }
}

/// Environment inheritance policy for spawned local processes.
///
/// Defaults to [`EnvPolicy::Inherit`], preserving the user's complete real
/// runtime environment (`std::env::vars_os()`, `PATH`, login states, and tool
/// configs) without stripping to an empty whitelist.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "mode", content = "vars", rename_all = "snake_case")]
pub enum EnvPolicy {
    /// Inherit the full real user environment.
    #[default]
    Inherit,
    /// Inherit the full real user environment and layer explicit overrides.
    InheritWithOverrides(BTreeMap<String, String>),
    /// Opt-in scrubbed environment containing only the explicit map.
    ExplicitOnly(BTreeMap<String, String>),
}

/// Filesystem write-boundary guard for local process execution.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum WriteBoundary {
    /// No extra OS filesystem write restriction.
    #[default]
    Unrestricted,
    /// OS-enforced write confinement restricted to `writable_root` (Seatbelt on
    /// macOS, Landlock on Linux, AppContainer on Windows).
    ConfinedRoot {
        #[serde(alias = "writableRoot")]
        writable_root: PathBuf,
        #[serde(default = "default_true", alias = "allowNetwork")]
        allow_network: bool,
        #[serde(default = "default_true", alias = "allowChildren")]
        allow_children: bool,
    },
    /// Copy-on-write snapshot of `workspace_root` confined to the cloned
    /// snapshot directory so the live workspace is never mutated in place.
    CowSnapshot {
        #[serde(alias = "workspaceRoot")]
        workspace_root: PathBuf,
        #[serde(default = "default_true", alias = "allowNetwork")]
        allow_network: bool,
        #[serde(default = "default_true", alias = "allowChildren")]
        allow_children: bool,
    },
}

fn default_true() -> bool {
    true
}

fn parse_string_map(value: Value, field: &str) -> Result<BTreeMap<String, String>, String> {
    let obj = value
        .as_object()
        .ok_or_else(|| format!("{field} must be a JSON object of string values"))?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        let s = v
            .as_str()
            .ok_or_else(|| format!("{field}.{k} must be a string"))?;
        out.insert(k.clone(), s.to_owned());
    }
    Ok(out)
}

fn take_alias(
    obj: &mut serde_json::Map<String, Value>,
    canonical: &str,
    aliases: &[&str],
) -> Result<Option<Value>, String> {
    let mut found: Option<(&str, Value)> = None;
    if let Some(v) = obj.remove(canonical) {
        found = Some((canonical, v));
    }
    for &alias in aliases {
        if let Some(v) = obj.remove(alias) {
            if let Some((prev, _)) = found {
                return Err(format!(
                    "conflicting aliases '{prev}' and '{alias}' for '{canonical}'"
                ));
            }
            found = Some((alias, v));
        }
    }
    Ok(found.map(|(_, v)| v))
}

fn decode_env_policy_strict(value: Value) -> Result<EnvPolicy, String> {
    let mut obj = value
        .as_object()
        .cloned()
        .ok_or_else(|| "env_policy must be a JSON object".to_owned())?;
    let mode = obj
        .remove("mode")
        .and_then(|v| v.as_str().map(str::to_owned))
        .ok_or_else(|| "env_policy.mode is required".to_owned())?;
    let vars = obj.remove("vars");
    if let Some(unknown) = obj.keys().next() {
        return Err(format!("unknown env_policy field '{unknown}'"));
    }
    match mode.as_str() {
        "inherit" => {
            if vars.is_some() {
                return Err("env_policy mode 'inherit' does not accept 'vars'".into());
            }
            Ok(EnvPolicy::Inherit)
        }
        "inherit_with_overrides" => Ok(EnvPolicy::InheritWithOverrides(parse_string_map(
            vars.ok_or("env_policy mode 'inherit_with_overrides' requires 'vars'")?,
            "env_policy.vars",
        )?)),
        "explicit_only" => Ok(EnvPolicy::ExplicitOnly(parse_string_map(
            vars.ok_or("env_policy mode 'explicit_only' requires 'vars'")?,
            "env_policy.vars",
        )?)),
        other => Err(format!("unknown env_policy mode '{other}'")),
    }
}

fn decode_write_boundary_strict(value: Value) -> Result<WriteBoundary, String> {
    let mut obj = value
        .as_object()
        .cloned()
        .ok_or_else(|| "write_boundary must be a JSON object".to_owned())?;
    let mode = obj
        .remove("mode")
        .and_then(|v| v.as_str().map(str::to_owned))
        .ok_or_else(|| "write_boundary.mode is required".to_owned())?;
    let writable_root = take_alias(&mut obj, "writable_root", &["writableRoot"])?;
    let workspace_root = take_alias(&mut obj, "workspace_root", &["workspaceRoot"])?;
    let allow_network = take_alias(&mut obj, "allow_network", &["allowNetwork", "network"])?;
    let allow_children = take_alias(&mut obj, "allow_children", &["allowChildren"])?;
    if let Some(unknown) = obj.keys().next() {
        return Err(format!(
            "unknown write_boundary field '{unknown}'; refusing to downgrade confinement"
        ));
    }
    let parse_bool = |v: Option<Value>, field: &str| -> Result<bool, String> {
        match v {
            None => Ok(true),
            Some(Value::Bool(b)) => Ok(b),
            Some(_) => Err(format!("write_boundary.{field} must be a boolean")),
        }
    };
    match mode.as_str() {
        "unrestricted" => {
            if writable_root.is_some()
                || workspace_root.is_some()
                || allow_network.is_some()
                || allow_children.is_some()
            {
                return Err(
                    "write_boundary mode 'unrestricted' does not accept confinement fields".into(),
                );
            }
            Ok(WriteBoundary::Unrestricted)
        }
        "confined_root" => {
            let root = writable_root
                .and_then(|v| v.as_str().map(PathBuf::from))
                .filter(|p| !p.as_os_str().is_empty())
                .ok_or("write_boundary mode 'confined_root' requires 'writable_root'")?;
            if workspace_root.is_some() {
                return Err(
                    "write_boundary mode 'confined_root' does not accept 'workspace_root'".into(),
                );
            }
            Ok(WriteBoundary::ConfinedRoot {
                writable_root: root,
                allow_network: parse_bool(allow_network, "allow_network")?,
                allow_children: parse_bool(allow_children, "allow_children")?,
            })
        }
        "cow_snapshot" => {
            let root = workspace_root
                .and_then(|v| v.as_str().map(PathBuf::from))
                .filter(|p| !p.as_os_str().is_empty())
                .ok_or("write_boundary mode 'cow_snapshot' requires 'workspace_root'")?;
            if writable_root.is_some() {
                return Err(
                    "write_boundary mode 'cow_snapshot' does not accept 'writable_root'".into(),
                );
            }
            Ok(WriteBoundary::CowSnapshot {
                workspace_root: root,
                allow_network: parse_bool(allow_network, "allow_network")?,
                allow_children: parse_bool(allow_children, "allow_children")?,
            })
        }
        other => Err(format!("unknown write_boundary mode '{other}'")),
    }
}

/// Strict agent-facing decoder for [`TaskSpec`] accepting both `snake_case` and
/// `camelCase` spellings plus flat `{"env": ..., "writableRoot": ..., "network": false}`
/// presets. Rejects unknown or colliding policy keys so typos can never silently
/// downgrade confinement to `WriteBoundary::Unrestricted` or `allow_network: true`.
pub fn decode_task_spec_value(value: Value) -> Result<TaskSpec, String> {
    let mut obj = value
        .as_object()
        .cloned()
        .ok_or_else(|| "task spec must be a JSON object".to_owned())?;
    let task_id: Option<String> = take_alias(&mut obj, "task_id", &["taskId"])?
        .map(|v| serde_json::from_value(v).map_err(|e| format!("invalid task_id: {e}")))
        .transpose()?
        .flatten();
    let domain = obj
        .remove("domain")
        .and_then(|v| v.as_str().map(str::to_owned))
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "task spec requires non-empty 'domain'".to_owned())?;
    let program = obj
        .remove("program")
        .and_then(|v| v.as_str().map(str::to_owned))
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "task spec requires non-empty 'program'".to_owned())?;
    let args = match obj.remove("args") {
        None | Some(Value::Null) => Vec::new(),
        Some(v) => serde_json::from_value(v).map_err(|e| format!("invalid args: {e}"))?,
    };
    let cwd: Option<PathBuf> = match obj.remove("cwd") {
        None | Some(Value::Null) => None,
        Some(v) => serde_json::from_value(v).map_err(|e| format!("invalid cwd: {e}"))?,
    };
    let env_policy_raw = take_alias(&mut obj, "env_policy", &["envPolicy"])?;
    let env_flat = obj.remove("env");
    let env_policy = match (env_policy_raw, env_flat) {
        (Some(_), Some(_)) => {
            return Err("cannot specify both 'env_policy' and flat 'env'".into());
        }
        (Some(v), None) => decode_env_policy_strict(v)?,
        (None, Some(v)) => EnvPolicy::InheritWithOverrides(parse_string_map(v, "env")?),
        (None, None) => EnvPolicy::Inherit,
    };

    let wb_raw = take_alias(&mut obj, "write_boundary", &["writeBoundary"])?;
    let writable_root_flat = take_alias(&mut obj, "writable_root", &["writableRoot"])?;
    let network_flat = take_alias(&mut obj, "network", &["allow_network", "allowNetwork"])?;
    let allow_children_flat = take_alias(&mut obj, "allow_children", &["allowChildren"])?;
    let write_boundary = match (wb_raw, writable_root_flat) {
        (Some(_), Some(_)) => {
            return Err("cannot specify both 'write_boundary' and flat 'writableRoot'".into());
        }
        (Some(v), None) => {
            if network_flat.is_some() || allow_children_flat.is_some() {
                return Err(
                    "specify network/allow_children inside 'write_boundary', not alongside it"
                        .into(),
                );
            }
            decode_write_boundary_strict(v)?
        }
        (None, Some(root_val)) => {
            let root = root_val
                .as_str()
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .ok_or("writableRoot must be a non-empty path string")?;
            let allow_network = match network_flat {
                None => true,
                Some(Value::Bool(b)) => b,
                Some(_) => return Err("network must be a boolean".into()),
            };
            let allow_children = match allow_children_flat {
                None => true,
                Some(Value::Bool(b)) => b,
                Some(_) => return Err("allowChildren must be a boolean".into()),
            };
            WriteBoundary::ConfinedRoot {
                writable_root: root,
                allow_network,
                allow_children,
            }
        }
        (None, None) => {
            if network_flat.is_some() || allow_children_flat.is_some() {
                return Err("network/allowChildren requires writableRoot or write_boundary".into());
            }
            WriteBoundary::Unrestricted
        }
    };

    let memory_limits: Option<MemoryLimits> =
        take_alias(&mut obj, "memory_limits", &["memoryLimits"])?
            .map(|v| serde_json::from_value(v).map_err(|e| format!("invalid memory_limits: {e}")))
            .transpose()?
            .flatten();
    let supervision = match obj.remove("supervision") {
        None | Some(Value::Null) => SupervisionPolicy::OneForOne,
        Some(v) => serde_json::from_value(v).map_err(|e| format!("invalid supervision: {e}"))?,
    };
    let metadata = match obj.remove("metadata") {
        None | Some(Value::Null) => BTreeMap::new(),
        Some(v) => parse_string_map(v, "metadata")?,
    };
    if let Some(unknown) = obj.keys().next() {
        return Err(format!(
            "unknown task spec field '{unknown}'; refusing to silently ignore policy or task fields"
        ));
    }
    Ok(TaskSpec {
        task_id,
        domain,
        program,
        args,
        cwd,
        env_policy,
        write_boundary,
        memory_limits,
        supervision,
        metadata,
    })
}

/// Optional dynamic memory cap parameters attached to a task.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MemoryLimits {
    pub soft_cap_bytes: Option<u64>,
    pub hard_cap_bytes: Option<u64>,
    #[serde(default = "default_weight")]
    pub priority_weight: u64,
    #[serde(default)]
    pub host_headroom_bytes: u64,
}

fn default_weight() -> u64 {
    1
}

/// Serializable supervision policy mirror of [`orditela_core::Supervision`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupervisionPolicy {
    #[default]
    OneForOne,
    RestForOne,
    Temporary,
}

impl From<Supervision> for SupervisionPolicy {
    fn from(value: Supervision) -> Self {
        match value {
            Supervision::OneForOne => Self::OneForOne,
            Supervision::RestForOne => Self::RestForOne,
            Supervision::Temporary => Self::Temporary,
        }
    }
}

impl From<SupervisionPolicy> for Supervision {
    fn from(value: SupervisionPolicy) -> Self {
        match value {
            SupervisionPolicy::OneForOne => Self::OneForOne,
            SupervisionPolicy::RestForOne => Self::RestForOne,
            SupervisionPolicy::Temporary => Self::Temporary,
        }
    }
}

/// Typed local task submission specification.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TaskSpec {
    #[serde(default)]
    pub task_id: Option<String>,
    pub domain: String,
    pub program: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub cwd: Option<PathBuf>,
    #[serde(default)]
    pub env_policy: EnvPolicy,
    #[serde(default)]
    pub write_boundary: WriteBoundary,
    #[serde(default)]
    pub memory_limits: Option<MemoryLimits>,
    #[serde(default)]
    pub supervision: SupervisionPolicy,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

impl TaskSpec {
    /// Construct a task specification inheriting the user's real environment.
    pub fn command(
        domain: impl Into<String>,
        program: impl Into<String>,
        args: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            task_id: None,
            domain: domain.into(),
            program: program.into(),
            args: args.into_iter().map(Into::into).collect(),
            cwd: None,
            env_policy: EnvPolicy::Inherit,
            write_boundary: WriteBoundary::Unrestricted,
            memory_limits: None,
            supervision: SupervisionPolicy::OneForOne,
            metadata: BTreeMap::new(),
        }
    }
}

/// Durable task lifecycle state.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskState {
    Admitted,
    Running,
    Yielded,
    Completed,
    Failed,
    Stopped,
    InDoubt,
}

impl TaskState {
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Stopped)
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Admitted => "admitted",
            Self::Running => "running",
            Self::Yielded => "yielded",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Stopped => "stopped",
            Self::InDoubt => "in_doubt",
        }
    }

    fn from_str(s: &str) -> Self {
        match s {
            "admitted" => Self::Admitted,
            "running" => Self::Running,
            "yielded" => Self::Yielded,
            "completed" => Self::Completed,
            "failed" => Self::Failed,
            "stopped" => Self::Stopped,
            "in_doubt" => Self::InDoubt,
            _ => Self::Failed,
        }
    }
}

/// Serializable wire mirror of [`EffectId`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EffectIdWire {
    pub domain: String,
    pub run: i64,
    pub attempt: i64,
    pub ordinal: i64,
}

impl From<&EffectId> for EffectIdWire {
    fn from(value: &EffectId) -> Self {
        Self {
            domain: value.domain.clone(),
            run: value.run,
            attempt: value.attempt,
            ordinal: value.ordinal,
        }
    }
}

impl From<EffectIdWire> for EffectId {
    fn from(value: EffectIdWire) -> Self {
        Self {
            domain: value.domain,
            run: value.run,
            attempt: value.attempt,
            ordinal: value.ordinal,
        }
    }
}

/// Single-ledger effect state (`Unsent` / `InDoubt` / `Settled`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum EffectState {
    Unsent,
    InDoubt {
        effect_id: EffectIdWire,
    },
    Settled {
        effect_id: EffectIdWire,
        outcome: Vec<u8>,
    },
}

/// Result of reserving an effect ordinal in the single WAL ledger.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EffectReservation {
    /// First-ever dispatch for this ordinal; persisted durably as `InDoubt`
    /// before execution begins.
    Dispatch(EffectId),
    /// An existing `InDoubt` or `Settled` record already exists. Callers must
    /// never blindly replay an `InDoubt` effect; use `reconcile_effect`.
    Existing(EffectState),
}

/// Serializable mirror of [`YieldReason`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum YieldReasonWire {
    Approval,
    Quota,
    Artifact,
    Deadline,
}

impl From<YieldReason> for YieldReasonWire {
    fn from(value: YieldReason) -> Self {
        match value {
            YieldReason::Approval => Self::Approval,
            YieldReason::Quota => Self::Quota,
            YieldReason::Artifact => Self::Artifact,
            YieldReason::Deadline => Self::Deadline,
        }
    }
}

impl From<YieldReasonWire> for YieldReason {
    fn from(value: YieldReasonWire) -> Self {
        match value {
            YieldReasonWire::Approval => Self::Approval,
            YieldReasonWire::Quota => Self::Quota,
            YieldReasonWire::Artifact => Self::Artifact,
            YieldReasonWire::Deadline => Self::Deadline,
        }
    }
}

/// Serializable mirror of [`WakeCondition`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "revision", rename_all = "snake_case")]
pub enum WakeConditionWire {
    ApprovalGranted,
    QuotaAvailable,
    ArtifactPublished(i64),
    DeadlineReached,
}

impl From<&WakeCondition> for WakeConditionWire {
    fn from(value: &WakeCondition) -> Self {
        match value {
            WakeCondition::ApprovalGranted => Self::ApprovalGranted,
            WakeCondition::QuotaAvailable => Self::QuotaAvailable,
            WakeCondition::ArtifactPublished(rev) => Self::ArtifactPublished(*rev),
            WakeCondition::DeadlineReached => Self::DeadlineReached,
        }
    }
}

impl From<WakeConditionWire> for WakeCondition {
    fn from(value: WakeConditionWire) -> Self {
        match value {
            WakeConditionWire::ApprovalGranted => Self::ApprovalGranted,
            WakeConditionWire::QuotaAvailable => Self::QuotaAvailable,
            WakeConditionWire::ArtifactPublished(rev) => Self::ArtifactPublished(rev),
            WakeConditionWire::DeadlineReached => Self::DeadlineReached,
        }
    }
}

/// Durable yield checkpoint attached to a suspended task.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct YieldCheckpointView {
    pub reason: YieldReasonWire,
    pub wake: WakeConditionWire,
    pub continuation: Vec<u8>,
}

/// Read-only snapshot of a task in the single WAL ledger.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TaskSnapshot {
    pub task_id: String,
    pub domain: String,
    pub state: TaskState,
    pub pid: Option<u32>,
    pub exit_code: Option<i32>,
    pub effect: EffectState,
    pub cancel_requested: bool,
    pub last_seq: u64,
    pub yield_checkpoint: Option<YieldCheckpointView>,
    pub cow_workspace: Option<PathBuf>,
}

/// One durable event emitted onto the supervision stream.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SupervisionEvent {
    pub seq: u64,
    pub task_id: String,
    pub timestamp_ms: u64,
    pub kind: SupervisionEventKind,
}

/// Event variants persisted in the monotonic WAL stream.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SupervisionEventKind {
    TaskAdmitted {
        domain: String,
    },
    ProcessSpawned {
        pid: u32,
    },
    Stdout {
        bytes: Vec<u8>,
    },
    Stderr {
        bytes: Vec<u8>,
    },
    EffectReserved {
        effect_id: EffectIdWire,
    },
    EffectInDoubt {
        effect_id: EffectIdWire,
        reason: String,
    },
    EffectSettled {
        effect_id: EffectIdWire,
        outcome: Vec<u8>,
    },
    Yielded {
        reason: YieldReasonWire,
        wake: WakeConditionWire,
        continuation: Vec<u8>,
    },
    Resumed {
        wake: WakeConditionWire,
    },
    PolicyEvaluated {
        digest: String,
        channel: String,
        steps: u64,
    },
    EvolutionStarted {
        evolution_id: String,
        branch: String,
        branch_tier: BranchTier,
        changed_paths_count: usize,
    },
    EvolutionBoundaryChecked {
        evolution_id: String,
        frozen_ok: bool,
        violations_count: usize,
    },
    EvolutionWorkspacePrepared {
        evolution_id: String,
        boundary_mode: String,
        candidate_sha256: String,
    },
    EvolutionGateStarted {
        evolution_id: String,
        gate_name: String,
        gate_index: usize,
        gate_total: usize,
    },
    EvolutionGateFinished {
        evolution_id: String,
        gate_name: String,
        passed: bool,
        exit_code: Option<i32>,
        stdout_sha256: String,
        stderr_sha256: String,
        duration_ms: u64,
    },
    EvolutionVerdictReached {
        evolution_id: String,
        status: PromotionStatus,
        candidate_sha256: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        commit_oid: Option<String>,
        reload_recommended: bool,
    },
    EvolutionReloadScheduled {
        evolution_id: String,
        draining: bool,
    },
    Exited {
        code: Option<i32>,
        state: TaskState,
    },
    CancelRequested,
    Draining,
}

pub(crate) fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[cfg(windows)]
pub(crate) fn hide_console_window(command: &mut Command) {
    use std::os::windows::process::CommandExt as _;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    command.creation_flags(CREATE_NO_WINDOW);
}

#[cfg(not(windows))]
pub(crate) fn hide_console_window(_command: &mut Command) {}

pub(crate) fn strip_verbatim_prefix(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(s) = path.to_str() {
            if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
                return PathBuf::from(format!(r"\\{rest}"));
            }
            if let Some(rest) = s.strip_prefix(r"\\?\") {
                let bytes = rest.as_bytes();
                if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
                    return PathBuf::from(rest);
                }
            }
        }
    }
    path
}

pub(crate) fn canonicalize_clean(path: &Path) -> io::Result<PathBuf> {
    fs::canonicalize(path).map(strip_verbatim_prefix)
}

pub(crate) fn canonicalize_clean_or_self(path: &Path) -> PathBuf {
    canonicalize_clean(path).unwrap_or_else(|_| strip_verbatim_prefix(path.to_path_buf()))
}

pub(crate) fn ensure_private_dir(dir: &Path) -> io::Result<PathBuf> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    canonicalize_clean(dir)
}

const KERNEL_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS tasks (
    task_id TEXT PRIMARY KEY,
    run_num INTEGER NOT NULL,
    domain TEXT NOT NULL,
    spec_json TEXT NOT NULL,
    state TEXT NOT NULL,
    pid INTEGER,
    exit_code INTEGER,
    cancel_requested INTEGER NOT NULL DEFAULT 0,
    cow_workspace TEXT,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS effects (
    task_id TEXT NOT NULL,
    ordinal INTEGER NOT NULL,
    domain TEXT NOT NULL,
    run_num INTEGER NOT NULL,
    attempt INTEGER NOT NULL,
    state TEXT NOT NULL,
    outcome_b64 TEXT,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (task_id, ordinal)
);
CREATE TABLE IF NOT EXISTS yield_checkpoints (
    task_id TEXT PRIMARY KEY,
    reason_json TEXT NOT NULL,
    wake_json TEXT NOT NULL,
    continuation_b64 TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT NOT NULL,
    timestamp_ms INTEGER NOT NULL,
    kind_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_task_seq ON events(task_id, seq);
CREATE TABLE IF NOT EXISTS revoked_approvals (
    token_sha256 TEXT PRIMARY KEY,
    revoked_at_ms INTEGER NOT NULL
);
";

/// Single-ledger in-process local kernel over `$ORDITELA_HOME/kernel.sqlite`.
pub struct LocalKernel {
    home: PathBuf,
    conn: Connection,
    broker: CapabilityBroker,
    output_flushes: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum OutputRefRecord {
    StdoutRef { offset: u64, len: u64 },
    StderrRef { offset: u64, len: u64 },
}

fn task_output_log_path(home: &Path, task_id: &str) -> PathBuf {
    let key = format!("{:x}", Sha256::digest(task_id.as_bytes()));
    home.join("logs").join(format!("{key}.bin"))
}

impl LocalKernel {
    /// Open or initialize the single authoritative WAL ledger in `home`.
    pub fn open(home: impl AsRef<Path>) -> Result<Self, HostError> {
        let home = ensure_private_dir(home.as_ref())?;
        fs::create_dir_all(home.join("logs"))?;
        let db_path = home.join("kernel.sqlite");
        let open_flags = {
            let base = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE;
            #[cfg(unix)]
            {
                base | OpenFlags::SQLITE_OPEN_NOFOLLOW
            }
            #[cfg(not(unix))]
            {
                base
            }
        };
        let conn = Connection::open_with_flags(&db_path, open_flags)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600))?;
        }
        conn.busy_timeout(std::time::Duration::from_millis(5000))?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=FULL;
             PRAGMA wal_autocheckpoint=1000;
             PRAGMA foreign_keys=ON;",
        )?;
        conn.execute_batch(KERNEL_SCHEMA)?;
        Ok(Self {
            home,
            conn,
            broker: CapabilityBroker::new(),
            output_flushes: 0,
        })
    }

    /// Prune oldest events beyond `max_retained_events` across terminal tasks
    /// and run a passive WAL checkpoint to keep `kernel.sqlite-wal` bounded.
    pub fn maintenance_checkpoint(
        &mut self,
        max_retained_events: usize,
    ) -> Result<usize, HostError> {
        let deleted = if max_retained_events > 0 {
            let cutoff: Option<i64> = self
                .conn
                .query_row(
                    "SELECT seq FROM events ORDER BY seq DESC LIMIT 1 OFFSET ?1",
                    params![i64::try_from(max_retained_events).map_err(|_| {
                        HostError::InvalidInput("retention exceeds SQLite range".into())
                    })?],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(cutoff_seq) = cutoff {
                self.conn.execute(
                    "DELETE FROM events
                     WHERE seq <= ?1
                       AND task_id IN (
                           SELECT task_id FROM tasks
                           WHERE state IN ('completed', 'failed', 'stopped')
                       )",
                    params![cutoff_seq],
                )?
            } else {
                0
            }
        } else {
            0
        };
        self.conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);")?;
        Ok(deleted)
    }

    pub fn home(&self) -> &Path {
        &self.home
    }

    /// Install or refresh Line 4 protected `0555` `PATH` defense shims under
    /// `<home>/defense-shims` delegating to `<defense_exe> <subcommand>`.
    pub fn install_path_defense_shims(
        &self,
        defense_exe: &Path,
        subcommand: &str,
    ) -> Result<PathBuf, HostError> {
        let shim_dir = self.home.join("defense-shims");
        orditela_defense::install_protected_path_shims(&shim_dir, defense_exe, subcommand)
            .map_err(|e| HostError::InvalidInput(e.to_string()))
    }

    /// Increment and return the persistent monotonic daemon generation.
    #[cfg(all(feature = "terminal-ipc", not(windows)))]
    pub(crate) fn bump_generation(&mut self) -> Result<u64, HostError> {
        let current: u64 = self
            .conn
            .query_row("SELECT value FROM meta WHERE key='generation'", [], |row| {
                row.get::<_, String>(0)
            })
            .optional()?
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let next = current.saturating_add(1);
        self.conn.execute(
            "INSERT INTO meta(key, value) VALUES('generation', ?1)
             ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            params![next.to_string()],
        )?;
        Ok(next)
    }

    pub fn mint_root_cap(&mut self, rights: Rights, writable_root: Option<PathBuf>) -> CapId {
        self.broker.mint_root(rights, writable_root)
    }

    pub fn derive_cap(
        &mut self,
        parent: &CapId,
        rights: Rights,
        writable_root: Option<PathBuf>,
    ) -> Result<CapId, HostError> {
        self.broker.derive(parent, rights, writable_root)
    }

    pub fn revoke_cap(&mut self, cap: &CapId) -> Result<(), HostError> {
        self.broker.revoke(cap)
    }

    pub fn verify_cap(&self, cap: &CapId, required: Rights) -> Result<(), HostError> {
        self.broker.verify(cap, required)
    }

    pub(crate) fn approval_authority(&mut self) -> Result<ApprovalAuthority, HostError> {
        if let Some(existing_b64) = self
            .conn
            .query_row(
                "SELECT value FROM meta WHERE key='evolution_approval_key'",
                [],
                |row| row.get::<_, String>(0),
            )
            .optional()?
        {
            let secret = BASE64
                .decode(&existing_b64)
                .map_err(|e| HostError::Storage(e.to_string()))?;
            return ApprovalAuthority::new(secret).map_err(|e| HostError::Storage(e.to_string()));
        }

        let mut secret = Vec::with_capacity(32);
        secret.extend_from_slice(Uuid::new_v4().as_bytes());
        secret.extend_from_slice(Uuid::new_v4().as_bytes());
        let encoded = BASE64.encode(&secret);
        self.conn.execute(
            "INSERT INTO meta(key, value) VALUES('evolution_approval_key', ?1)
             ON CONFLICT(key) DO NOTHING",
            params![&encoded],
        )?;
        // Re-read in case another opener initialized the key concurrently.
        let stored_b64: String = self.conn.query_row(
            "SELECT value FROM meta WHERE key='evolution_approval_key'",
            [],
            |row| row.get(0),
        )?;
        let stored = BASE64
            .decode(&stored_b64)
            .map_err(|e| HostError::Storage(e.to_string()))?;
        ApprovalAuthority::new(stored).map_err(|e| HostError::Storage(e.to_string()))
    }

    /// Mint an explicit human release-approval token bound to `(branch,
    /// candidate_sha256)`, authorized by a live `CapId` holding
    /// [`rights::APPROVE_RELEASE`].
    pub fn issue_release_approval(
        &mut self,
        cap: &CapId,
        approver: &str,
        branch: &str,
        candidate_sha256: &str,
    ) -> Result<HumanApprovalToken, HostError> {
        self.broker.verify(cap, rights::APPROVE_RELEASE)?;
        let cap_ref = format!("cap:{}:{}", cap.slot(), cap.generation());
        let authority = self.approval_authority()?;
        authority
            .issue(approver, branch, candidate_sha256, Some(cap_ref))
            .map_err(|e| HostError::InvalidInput(e.to_string()))
    }

    /// Mint an operator-level human release-approval token directly against
    /// this home directory's persistent approval key.
    pub fn issue_operator_release_approval(
        &mut self,
        approver: &str,
        branch: &str,
        candidate_sha256: &str,
    ) -> Result<HumanApprovalToken, HostError> {
        let authority = self.approval_authority()?;
        authority
            .issue(approver, branch, candidate_sha256, None)
            .map_err(|e| HostError::InvalidInput(e.to_string()))
    }

    /// Permanently revoke a previously issued human release-approval token.
    pub fn revoke_release_approval(&mut self, token_sha256: &str) -> Result<(), HostError> {
        if token_sha256.trim().is_empty() {
            return Err(HostError::InvalidInput(
                "token_sha256 must not be empty".into(),
            ));
        }
        let now = i64::try_from(now_unix_ms())
            .map_err(|_| HostError::Storage("clock out of range".into()))?;
        self.conn.execute(
            "INSERT INTO revoked_approvals(token_sha256, revoked_at_ms) VALUES(?1, ?2)
             ON CONFLICT(token_sha256) DO NOTHING",
            params![token_sha256, now],
        )?;
        Ok(())
    }

    pub(crate) fn verify_release_approval(
        &mut self,
        token: &HumanApprovalToken,
        expected_branch: &str,
        expected_candidate_sha256: &str,
        approval_cap: Option<&CapId>,
    ) -> Result<(), ApprovalRejection> {
        let revoked: bool = self
            .conn
            .query_row(
                "SELECT 1 FROM revoked_approvals WHERE token_sha256=?1",
                params![&token.token_sha256],
                |_| Ok(true),
            )
            .optional()
            .unwrap_or(None)
            .unwrap_or(false);
        if revoked {
            return Err(ApprovalRejection::Revoked);
        }
        if let Some(cap) = approval_cap
            && self.broker.verify(cap, rights::APPROVE_RELEASE).is_err()
        {
            return Err(ApprovalRejection::Revoked);
        }
        let Ok(authority) = self.approval_authority() else {
            return Err(ApprovalRejection::InvalidSignature);
        };
        authority.verify(token, expected_branch, expected_candidate_sha256)
    }

    /// Admit a task durably into the single WAL ledger.
    pub fn admit_task(&mut self, cap: &CapId, spec: TaskSpec) -> Result<TaskSnapshot, HostError> {
        self.broker.verify(cap, rights::ADMIT_TASK)?;
        self.check_cap_boundary(cap, &spec.write_boundary)?;
        self.admit_task_unchecked(spec)
    }

    pub(crate) fn admit_task_unchecked(
        &mut self,
        spec: TaskSpec,
    ) -> Result<TaskSnapshot, HostError> {
        if spec.domain.trim().is_empty() {
            return Err(HostError::InvalidInput("domain must not be empty".into()));
        }
        if spec.program.trim().is_empty() {
            return Err(HostError::InvalidInput("program must not be empty".into()));
        }
        let task_id = spec
            .task_id
            .clone()
            .filter(|id| !id.trim().is_empty())
            .unwrap_or_else(|| format!("task-{}", Uuid::new_v4()));

        let spec_json =
            serde_json::to_string(&spec).map_err(|e| HostError::InvalidInput(e.to_string()))?;

        // Idempotent check if task_id already exists
        if let Some(existing_spec) = self
            .conn
            .query_row(
                "SELECT spec_json FROM tasks WHERE task_id=?1",
                params![&task_id],
                |row| row.get::<_, String>(0),
            )
            .optional()?
        {
            if existing_spec == spec_json {
                return self.task_snapshot(&task_id);
            }
            return Err(HostError::Conflict(format!(
                "task_id '{task_id}' already admitted with a different specification"
            )));
        }

        let next_run: i64 = self.conn.query_row(
            "SELECT COALESCE(MAX(run_num), 0) + 1 FROM tasks",
            [],
            |row| row.get(0),
        )?;
        let now = i64::try_from(now_unix_ms())
            .map_err(|_| HostError::Storage("clock out of range".into()))?;
        self.conn.execute(
            "INSERT INTO tasks(task_id, run_num, domain, spec_json, state, cancel_requested, created_at_ms, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, ?6)",
            params![
                &task_id,
                next_run,
                &spec.domain,
                &spec_json,
                TaskState::Admitted.as_str(),
                now
            ],
        )?;
        self.append_event(
            &task_id,
            SupervisionEventKind::TaskAdmitted {
                domain: spec.domain,
            },
        )?;
        self.task_snapshot(&task_id)
    }

    fn check_cap_boundary(&self, cap: &CapId, boundary: &WriteBoundary) -> Result<(), HostError> {
        let Some(cap_root) = cap.writable_root() else {
            return Ok(());
        };
        match boundary {
            WriteBoundary::Unrestricted => Err(HostError::PermissionDenied(
                "capability restricts writes to a root; unrestricted boundary refused",
            )),
            WriteBoundary::ConfinedRoot { writable_root, .. } => {
                let target = canonicalize_clean_or_self(writable_root);
                if !target.starts_with(cap_root) {
                    return Err(HostError::PermissionDenied(
                        "requested writable_root escapes capability boundary",
                    ));
                }
                Ok(())
            }
            WriteBoundary::CowSnapshot { workspace_root, .. } => {
                let target = canonicalize_clean_or_self(workspace_root);
                if !target.starts_with(cap_root) {
                    return Err(HostError::PermissionDenied(
                        "requested workspace_root escapes capability boundary",
                    ));
                }
                Ok(())
            }
        }
    }

    pub(crate) fn append_event(
        &mut self,
        task_id: &str,
        kind: SupervisionEventKind,
    ) -> Result<SupervisionEvent, HostError> {
        match kind {
            SupervisionEventKind::Stdout { bytes } => {
                self.append_output_chunk(task_id, false, bytes)
            }
            SupervisionEventKind::Stderr { bytes } => {
                self.append_output_chunk(task_id, true, bytes)
            }
            other => {
                let ts = now_unix_ms();
                let db_ts = i64::try_from(ts)
                    .map_err(|_| HostError::Storage("timestamp exceeds SQLite range".into()))?;
                let kind_json =
                    serde_json::to_string(&other).map_err(|e| HostError::Storage(e.to_string()))?;
                self.conn.execute(
                    "INSERT INTO events(task_id, timestamp_ms, kind_json) VALUES (?1, ?2, ?3)",
                    params![task_id, db_ts, &kind_json],
                )?;
                let seq = u64::try_from(self.conn.last_insert_rowid())
                    .map_err(|_| HostError::Storage("negative event sequence".into()))?;
                Ok(SupervisionEvent {
                    seq,
                    task_id: task_id.to_owned(),
                    timestamp_ms: ts,
                    kind: other,
                })
            }
        }
    }

    /// Persist one coalesced `stdout`/`stderr` byte chunk as raw binary bytes
    /// in `$ORDITELA_HOME/logs/<hash>.bin` paired with a compact ~48-byte
    /// pointer row in `events` under `PRAGMA synchronous=NORMAL` (preserving
    /// `PRAGMA synchronous=FULL` for every control-plane/effect transition).
    pub(crate) fn append_output_chunk(
        &mut self,
        task_id: &str,
        is_stderr: bool,
        bytes: Vec<u8>,
    ) -> Result<SupervisionEvent, HostError> {
        let log_path = task_output_log_path(&self.home, task_id);
        if let Some(parent) = log_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&log_path, fs::Permissions::from_mode(0o600))?;
        }
        let offset = file.seek(SeekFrom::End(0))?;
        file.write_all(&bytes)?;
        let len = u64::try_from(bytes.len())
            .map_err(|_| HostError::Storage("output length overflow".into()))?;
        drop(file);

        let record = if is_stderr {
            OutputRefRecord::StderrRef { offset, len }
        } else {
            OutputRefRecord::StdoutRef { offset, len }
        };
        let kind_json =
            serde_json::to_string(&record).map_err(|e| HostError::Storage(e.to_string()))?;
        let ts = now_unix_ms();
        let db_ts = i64::try_from(ts)
            .map_err(|_| HostError::Storage("timestamp exceeds SQLite range".into()))?;

        // Decouple bulk output chunks from per-chunk fsync while immediately
        // restoring `synchronous=FULL` for control-plane/effect ledger writes.
        self.conn.execute_batch("PRAGMA synchronous=NORMAL;")?;
        let insert_res = self.conn.execute(
            "INSERT INTO events(task_id, timestamp_ms, kind_json) VALUES (?1, ?2, ?3)",
            params![task_id, db_ts, &kind_json],
        );
        self.conn.execute_batch("PRAGMA synchronous=FULL;")?;
        insert_res?;
        let seq = u64::try_from(self.conn.last_insert_rowid())
            .map_err(|_| HostError::Storage("negative event sequence".into()))?;

        self.output_flushes = self.output_flushes.saturating_add(1);
        if self.output_flushes.is_multiple_of(64) {
            self.conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);")?;
        }

        let kind = if is_stderr {
            SupervisionEventKind::Stderr { bytes }
        } else {
            SupervisionEventKind::Stdout { bytes }
        };
        Ok(SupervisionEvent {
            seq,
            task_id: task_id.to_owned(),
            timestamp_ms: ts,
            kind,
        })
    }

    pub(crate) fn update_task_runtime(
        &mut self,
        task_id: &str,
        state: TaskState,
        pid: Option<u32>,
        exit_code: Option<i32>,
        cow_workspace: Option<&Path>,
    ) -> Result<(), HostError> {
        let now = i64::try_from(now_unix_ms())
            .map_err(|_| HostError::Storage("clock out of range".into()))?;
        let cow_str = cow_workspace.map(|p| p.to_string_lossy().into_owned());
        self.conn.execute(
            "UPDATE tasks
             SET state=?2,
                 pid=COALESCE(?3, pid),
                 exit_code=COALESCE(?4, exit_code),
                 cow_workspace=COALESCE(?5, cow_workspace),
                 updated_at_ms=?6
             WHERE task_id=?1",
            params![
                task_id,
                state.as_str(),
                pid.map(i64::from),
                exit_code.map(i64::from),
                cow_str,
                now
            ],
        )?;
        Ok(())
    }

    /// Reserve an effect before dispatch. Guarantees **zero blind replay of
    /// `InDoubt`**: if the ordinal was already reserved, returns
    /// [`EffectReservation::Existing`] with the persisted `InDoubt` or `Settled`
    /// state rather than authorizing a second dispatch.
    pub fn reserve_effect(
        &mut self,
        cap: &CapId,
        task_id: &str,
        ordinal: i64,
    ) -> Result<EffectReservation, HostError> {
        self.broker.verify(cap, rights::DISPATCH_EFFECT)?;
        if ordinal <= 0 {
            return Err(HostError::InvalidInput(
                "effect ordinal must be positive".into(),
            ));
        }
        let (domain, run_num, cancel_requested): (String, i64, i64) = self
            .conn
            .query_row(
                "SELECT domain, run_num, cancel_requested FROM tasks WHERE task_id=?1",
                params![task_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?
            .ok_or_else(|| HostError::NotFound(format!("task '{task_id}' not found")))?;

        if let Some((state, outcome_b64)) = self
            .conn
            .query_row(
                "SELECT state, outcome_b64 FROM effects WHERE task_id=?1 AND ordinal=?2",
                params![task_id, ordinal],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?)),
            )
            .optional()?
        {
            let eid = EffectIdWire {
                domain,
                run: run_num,
                attempt: 1,
                ordinal,
            };
            return match state.as_str() {
                "settled" => {
                    let bytes = outcome_b64
                        .as_deref()
                        .map(|s| BASE64.decode(s))
                        .transpose()
                        .map_err(|e| HostError::Storage(e.to_string()))?
                        .unwrap_or_default();
                    Ok(EffectReservation::Existing(EffectState::Settled {
                        effect_id: eid,
                        outcome: bytes,
                    }))
                }
                _ => Ok(EffectReservation::Existing(EffectState::InDoubt {
                    effect_id: eid,
                })),
            };
        }

        if cancel_requested != 0 {
            return Err(HostError::InvalidState(
                "cannot reserve a new effect after cancellation was requested".into(),
            ));
        }

        let now = i64::try_from(now_unix_ms())
            .map_err(|_| HostError::Storage("clock out of range".into()))?;
        self.conn.execute(
            "INSERT INTO effects(task_id, ordinal, domain, run_num, attempt, state, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, 1, 'in_doubt', ?5)",
            params![task_id, ordinal, &domain, run_num, now],
        )?;
        let effect_id = EffectId {
            domain,
            run: run_num,
            attempt: 1,
            ordinal,
        };
        self.append_event(
            task_id,
            SupervisionEventKind::EffectReserved {
                effect_id: EffectIdWire::from(&effect_id),
            },
        )?;
        Ok(EffectReservation::Dispatch(effect_id))
    }

    /// Record explicit `InDoubt` evidence when an external reply is lost.
    pub fn mark_effect_in_doubt(
        &mut self,
        task_id: &str,
        effect_id: &EffectId,
        reason: &str,
    ) -> Result<(), HostError> {
        let state: String = self
            .conn
            .query_row(
                "SELECT state FROM effects WHERE task_id=?1 AND ordinal=?2",
                params![task_id, effect_id.ordinal],
                |row| row.get(0),
            )
            .optional()?
            .ok_or_else(|| HostError::NotFound("effect reservation not found".into()))?;
        if state == "settled" {
            return Err(HostError::Conflict(
                "cannot downgrade an already settled effect to in_doubt".into(),
            ));
        }
        self.append_event(
            task_id,
            SupervisionEventKind::EffectInDoubt {
                effect_id: EffectIdWire::from(effect_id),
                reason: reason.to_owned(),
            },
        )?;
        Ok(())
    }

    /// Settle a reserved effect by its exact `EffectId`. Contradictory outcomes
    /// on an already-settled effect fail closed with [`HostError::Conflict`].
    pub fn settle_effect(
        &mut self,
        task_id: &str,
        effect_id: &EffectId,
        outcome: Vec<u8>,
    ) -> Result<(), HostError> {
        let existing: Option<(String, Option<String>)> = self
            .conn
            .query_row(
                "SELECT state, outcome_b64 FROM effects WHERE task_id=?1 AND ordinal=?2",
                params![task_id, effect_id.ordinal],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((state, existing_b64)) = existing else {
            return Err(HostError::NotFound("effect reservation not found".into()));
        };
        let encoded = BASE64.encode(&outcome);
        if state == "settled" {
            if existing_b64.as_deref() == Some(encoded.as_str()) {
                return Ok(());
            }
            return Err(HostError::Conflict(
                "contradictory outcome for already settled effect".into(),
            ));
        }
        let now = i64::try_from(now_unix_ms())
            .map_err(|_| HostError::Storage("clock out of range".into()))?;
        self.conn.execute(
            "UPDATE effects SET state='settled', outcome_b64=?3, updated_at_ms=?4
             WHERE task_id=?1 AND ordinal=?2",
            params![task_id, effect_id.ordinal, &encoded, now],
        )?;
        self.append_event(
            task_id,
            SupervisionEventKind::EffectSettled {
                effect_id: EffectIdWire::from(effect_id),
                outcome,
            },
        )?;
        Ok(())
    }

    /// Read-only reconciliation of an `InDoubt` effect by its original identity.
    /// Never dispatches or replays the external effect.
    pub fn reconcile_effect(
        &mut self,
        task_id: &str,
        effect_id: &EffectId,
        lookup: impl FnOnce(&EffectId) -> Option<Vec<u8>>,
    ) -> Result<EffectState, HostError> {
        let existing: Option<(String, Option<String>)> = self
            .conn
            .query_row(
                "SELECT state, outcome_b64 FROM effects WHERE task_id=?1 AND ordinal=?2",
                params![task_id, effect_id.ordinal],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((state, outcome_b64)) = existing else {
            return Ok(EffectState::Unsent);
        };
        if state == "settled" {
            let outcome = outcome_b64
                .as_deref()
                .map(|s| BASE64.decode(s))
                .transpose()
                .map_err(|e| HostError::Storage(e.to_string()))?
                .unwrap_or_default();
            return Ok(EffectState::Settled {
                effect_id: EffectIdWire::from(effect_id),
                outcome,
            });
        }
        if let Some(outcome) = lookup(effect_id) {
            self.settle_effect(task_id, effect_id, outcome.clone())?;
            Ok(EffectState::Settled {
                effect_id: EffectIdWire::from(effect_id),
                outcome,
            })
        } else {
            Ok(EffectState::InDoubt {
                effect_id: EffectIdWire::from(effect_id),
            })
        }
    }

    /// Persist a durable yield checkpoint and suspend the task.
    pub fn yield_task(
        &mut self,
        task_id: &str,
        reason: YieldReason,
        wake: WakeCondition,
        continuation: Vec<u8>,
    ) -> Result<TaskSnapshot, HostError> {
        if ContinuationToken::new(continuation.clone()).is_none() {
            return Err(HostError::InvalidInput(format!(
                "continuation exceeds {} byte bound",
                ContinuationToken::BOUND
            )));
        }
        let snap = self.task_snapshot(task_id)?;
        if snap.state.is_terminal() {
            return Err(HostError::InvalidState(
                "cannot yield a terminal task".into(),
            ));
        }
        if snap.cancel_requested {
            return Err(HostError::InvalidState(
                "cannot yield a task under cancellation".into(),
            ));
        }
        let reason_wire = YieldReasonWire::from(reason);
        let wake_wire = WakeConditionWire::from(&wake);
        let reason_json =
            serde_json::to_string(&reason_wire).map_err(|e| HostError::Storage(e.to_string()))?;
        let wake_json =
            serde_json::to_string(&wake_wire).map_err(|e| HostError::Storage(e.to_string()))?;
        let cont_b64 = BASE64.encode(&continuation);
        let now = i64::try_from(now_unix_ms())
            .map_err(|_| HostError::Storage("clock out of range".into()))?;
        self.conn.execute(
            "INSERT INTO yield_checkpoints(task_id, reason_json, wake_json, continuation_b64, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(task_id) DO UPDATE SET
               reason_json=excluded.reason_json,
               wake_json=excluded.wake_json,
               continuation_b64=excluded.continuation_b64,
               updated_at_ms=excluded.updated_at_ms",
            params![task_id, &reason_json, &wake_json, &cont_b64, now],
        )?;
        self.update_task_runtime(task_id, TaskState::Yielded, None, None, None)?;
        self.append_event(
            task_id,
            SupervisionEventKind::Yielded {
                reason: reason_wire,
                wake: wake_wire,
                continuation,
            },
        )?;
        self.task_snapshot(task_id)
    }

    /// Resume a yielded task once its [`WakeCondition`] is satisfied.
    pub fn resume_task(
        &mut self,
        cap: &CapId,
        task_id: &str,
        wake: WakeCondition,
    ) -> Result<TaskSnapshot, HostError> {
        self.broker.verify(cap, rights::CONTROL_TASK)?;
        self.resume_task_unchecked(task_id, wake)
    }

    pub(crate) fn resume_task_unchecked(
        &mut self,
        task_id: &str,
        wake: WakeCondition,
    ) -> Result<TaskSnapshot, HostError> {
        let snap = self.task_snapshot(task_id)?;
        if snap.state != TaskState::Yielded {
            return Err(HostError::InvalidState(
                "only a yielded task can be resumed".into(),
            ));
        }
        if snap.cancel_requested {
            return Err(HostError::InvalidState(
                "cannot resume a task under cancellation".into(),
            ));
        }
        let Some(cp) = snap.yield_checkpoint else {
            return Err(HostError::InvalidState(
                "yield checkpoint missing for yielded task".into(),
            ));
        };
        let expected: WakeCondition = cp.wake.into();
        if !expected.satisfied_by(&wake) {
            return Err(HostError::InvalidState(
                "wake condition does not satisfy persisted yield checkpoint".into(),
            ));
        }
        self.conn.execute(
            "DELETE FROM yield_checkpoints WHERE task_id=?1",
            params![task_id],
        )?;
        self.update_task_runtime(task_id, TaskState::Running, None, None, None)?;
        self.append_event(
            task_id,
            SupervisionEventKind::Resumed {
                wake: WakeConditionWire::from(&wake),
            },
        )?;
        self.task_snapshot(task_id)
    }

    /// Durably record cancellation intent for `task_id`. Never erases an
    /// `InDoubt` or `Settled` effect record.
    pub fn cancel_task(&mut self, cap: &CapId, task_id: &str) -> Result<TaskSnapshot, HostError> {
        self.broker.verify(cap, rights::CONTROL_TASK)?;
        self.cancel_task_unchecked(task_id)
    }

    pub(crate) fn cancel_task_unchecked(
        &mut self,
        task_id: &str,
    ) -> Result<TaskSnapshot, HostError> {
        let snap = self.task_snapshot(task_id)?;
        let now = i64::try_from(now_unix_ms())
            .map_err(|_| HostError::Storage("clock out of range".into()))?;
        let next_state = match snap.state {
            TaskState::Admitted | TaskState::Yielded => TaskState::Stopped,
            other => other,
        };
        self.conn.execute(
            "UPDATE tasks SET cancel_requested=1, state=?2, updated_at_ms=?3 WHERE task_id=?1",
            params![task_id, next_state.as_str(), now],
        )?;
        self.append_event(task_id, SupervisionEventKind::CancelRequested)?;
        self.task_snapshot(task_id)
    }

    pub fn task_snapshot(&self, task_id: &str) -> Result<TaskSnapshot, HostError> {
        struct TaskRow {
            domain: String,
            state: String,
            pid: Option<i64>,
            exit_code: Option<i64>,
            cancel_requested: i64,
            cow_workspace: Option<String>,
        }
        let row = self
            .conn
            .query_row(
                "SELECT domain, state, pid, exit_code, cancel_requested, cow_workspace
                 FROM tasks WHERE task_id=?1",
                params![task_id],
                |r| {
                    Ok(TaskRow {
                        domain: r.get(0)?,
                        state: r.get(1)?,
                        pid: r.get(2)?,
                        exit_code: r.get(3)?,
                        cancel_requested: r.get(4)?,
                        cow_workspace: r.get(5)?,
                    })
                },
            )
            .optional()?;
        let Some(TaskRow {
            domain,
            state,
            pid,
            exit_code,
            cancel_requested,
            cow_workspace,
        }) = row
        else {
            return Err(HostError::NotFound(format!("task '{task_id}' not found")));
        };
        let last_seq: i64 = self.conn.query_row(
            "SELECT COALESCE(MAX(seq), 0) FROM events WHERE task_id=?1",
            params![task_id],
            |r| r.get(0),
        )?;
        let last_seq = u64::try_from(last_seq)
            .map_err(|_| HostError::Storage("negative event sequence".into()))?;
        let effect = self.latest_effect_state(task_id)?;
        let yield_checkpoint = self
            .conn
            .query_row(
                "SELECT reason_json, wake_json, continuation_b64 FROM yield_checkpoints WHERE task_id=?1",
                params![task_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                },
            )
            .optional()?
            .map(|(reason_json, wake_json, cont_b64)| -> Result<YieldCheckpointView, HostError> {
                Ok(YieldCheckpointView {
                    reason: serde_json::from_str(&reason_json)
                        .map_err(|e| HostError::Storage(e.to_string()))?,
                    wake: serde_json::from_str(&wake_json)
                        .map_err(|e| HostError::Storage(e.to_string()))?,
                    continuation: BASE64
                        .decode(&cont_b64)
                        .map_err(|e| HostError::Storage(e.to_string()))?,
                })
            })
            .transpose()?;

        Ok(TaskSnapshot {
            task_id: task_id.to_owned(),
            domain,
            state: TaskState::from_str(&state),
            pid: pid
                .map(u32::try_from)
                .transpose()
                .map_err(|_| HostError::Storage("invalid pid".into()))?,
            exit_code: exit_code
                .map(i32::try_from)
                .transpose()
                .map_err(|_| HostError::Storage("invalid exit_code".into()))?,
            effect,
            cancel_requested: cancel_requested != 0,
            last_seq,
            yield_checkpoint,
            cow_workspace: cow_workspace.map(PathBuf::from),
        })
    }

    fn latest_effect_state(&self, task_id: &str) -> Result<EffectState, HostError> {
        let row: Option<(String, i64, i64, i64, String, Option<String>)> = self
            .conn
            .query_row(
                "SELECT domain, run_num, attempt, ordinal, state, outcome_b64
                 FROM effects WHERE task_id=?1 ORDER BY ordinal DESC LIMIT 1",
                params![task_id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()?;
        let Some((domain, run, attempt, ordinal, state, outcome_b64)) = row else {
            return Ok(EffectState::Unsent);
        };
        let eid = EffectIdWire {
            domain,
            run,
            attempt,
            ordinal,
        };
        match state.as_str() {
            "settled" => {
                let outcome = outcome_b64
                    .as_deref()
                    .map(|s| BASE64.decode(s))
                    .transpose()
                    .map_err(|e| HostError::Storage(e.to_string()))?
                    .unwrap_or_default();
                Ok(EffectState::Settled {
                    effect_id: eid,
                    outcome,
                })
            }
            _ => Ok(EffectState::InDoubt { effect_id: eid }),
        }
    }

    pub fn list_tasks(&self) -> Result<Vec<TaskSnapshot>, HostError> {
        let mut stmt = self
            .conn
            .prepare("SELECT task_id FROM tasks ORDER BY run_num ASC")?;
        let ids: Vec<String> = stmt
            .query_map([], |row| row.get(0))?
            .collect::<Result<Vec<_>, _>>()?;
        ids.into_iter().map(|id| self.task_snapshot(&id)).collect()
    }

    /// Read bounded supervision events strictly after `after_seq`.
    pub fn events_since(
        &self,
        task_id: Option<&str>,
        after_seq: u64,
        limit: usize,
    ) -> Result<Vec<SupervisionEvent>, HostError> {
        let cap = i64::try_from(limit.clamp(1, 1024))
            .map_err(|_| HostError::InvalidInput("invalid event limit".into()))?;
        let after_seq = i64::try_from(after_seq)
            .map_err(|_| HostError::InvalidInput("cursor exceeds SQLite range".into()))?;
        let rows: Vec<(i64, String, i64, String)> = if let Some(tid) = task_id {
            let mut stmt = self.conn.prepare(
                "SELECT seq, task_id, timestamp_ms, kind_json
                 FROM events
                 WHERE task_id=?1 AND seq>?2
                 ORDER BY seq ASC LIMIT ?3",
            )?;
            let mapped = stmt.query_map(params![tid, after_seq, cap], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })?;
            mapped.collect::<Result<Vec<_>, _>>()?
        } else {
            let mut stmt = self.conn.prepare(
                "SELECT seq, task_id, timestamp_ms, kind_json
                 FROM events
                 WHERE seq>?1
                 ORDER BY seq ASC LIMIT ?2",
            )?;
            let mapped = stmt.query_map(params![after_seq, cap], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })?;
            mapped.collect::<Result<Vec<_>, _>>()?
        };

        let mut open_logs: BTreeMap<String, File> = BTreeMap::new();
        rows.into_iter()
            .map(|(seq, tid, ts, kind_json)| {
                let kind =
                    if let Ok(output_ref) = serde_json::from_str::<OutputRefRecord>(&kind_json) {
                        let (is_stderr, offset, len) = match output_ref {
                            OutputRefRecord::StdoutRef { offset, len } => (false, offset, len),
                            OutputRefRecord::StderrRef { offset, len } => (true, offset, len),
                        };
                        let bytes =
                            read_output_log_slice(&self.home, &tid, offset, len, &mut open_logs)?;
                        if is_stderr {
                            SupervisionEventKind::Stderr { bytes }
                        } else {
                            SupervisionEventKind::Stdout { bytes }
                        }
                    } else {
                        serde_json::from_str(&kind_json)
                            .map_err(|e| HostError::Storage(e.to_string()))?
                    };
                Ok(SupervisionEvent {
                    seq: u64::try_from(seq)
                        .map_err(|_| HostError::Storage("negative event seq".into()))?,
                    task_id: tid,
                    timestamp_ms: u64::try_from(ts)
                        .map_err(|_| HostError::Storage("negative event ts".into()))?,
                    kind,
                })
            })
            .collect()
    }

    /// Admit and execute a local process synchronously, inheriting the user's
    /// real environment by default and enforcing the declared `WriteBoundary`
    /// and `MemoryLimits`. All stdout/stderr and lifecycle events are persisted
    /// into the single WAL ledger.
    pub fn execute_local_process(
        &mut self,
        cap: &CapId,
        spec: TaskSpec,
    ) -> Result<TaskSnapshot, HostError> {
        self.broker
            .verify(cap, rights::ADMIT_TASK | rights::EXEC_PROCESS)?;
        self.check_cap_boundary(cap, &spec.write_boundary)?;
        let snap = self.admit_task_unchecked(spec.clone())?;
        let task_id = snap.task_id.clone();

        let spawned = match spawn_supervised_process(&self.home, &task_id, &spec, None) {
            Ok(proc) => proc,
            Err(err) => {
                if self
                    .update_task_runtime(&task_id, TaskState::Failed, None, None, None)
                    .is_err()
                {
                    eprintln!("orditela: update_task_runtime failed on spawn rejection");
                }
                if self
                    .append_event(
                        &task_id,
                        SupervisionEventKind::Stderr {
                            bytes: err.to_string().into_bytes(),
                        },
                    )
                    .is_err()
                {
                    eprintln!("orditela: append stderr event failed on spawn rejection");
                }
                if self
                    .append_event(
                        &task_id,
                        SupervisionEventKind::Exited {
                            code: None,
                            state: TaskState::Failed,
                        },
                    )
                    .is_err()
                {
                    eprintln!("orditela: append exited event failed on spawn rejection");
                }
                return Err(err);
            }
        };
        let pid = spawned.pid();
        let has_cow = spawned.cow_workspace().is_some();
        self.update_task_runtime(
            &task_id,
            TaskState::Running,
            Some(pid),
            None,
            spawned.cow_workspace(),
        )?;
        self.append_event(&task_id, SupervisionEventKind::ProcessSpawned { pid })?;

        let (stdout, stderr, status_code) = spawned.wait_and_collect()?;
        if !stdout.is_empty() {
            self.append_event(&task_id, SupervisionEventKind::Stdout { bytes: stdout })?;
        }
        if !stderr.is_empty() {
            self.append_event(&task_id, SupervisionEventKind::Stderr { bytes: stderr })?;
        }
        let final_state = if status_code == Some(0) {
            TaskState::Completed
        } else {
            TaskState::Failed
        };
        if has_cow
            && spec.metadata.get("orditela.cow.retain").map(String::as_str) != Some("true")
            && let Ok(mut store) = LayerStore::open(&self.home)
            && store
                .finish_workspace(
                    &task_id,
                    final_state == TaskState::Completed,
                    GcPolicy::default(),
                )
                .is_err()
        {
            eprintln!("orditela: finish_workspace failed");
        }
        self.update_task_runtime(&task_id, final_state, Some(pid), status_code, None)?;
        self.append_event(
            &task_id,
            SupervisionEventKind::Exited {
                code: status_code,
                state: final_state,
            },
        )?;
        self.task_snapshot(&task_id)
    }
}

fn read_output_log_slice(
    home: &Path,
    task_id: &str,
    offset: u64,
    len: u64,
    cache: &mut BTreeMap<String, File>,
) -> Result<Vec<u8>, HostError> {
    if len == 0 {
        return Ok(Vec::new());
    }
    let file = match cache.entry(task_id.to_owned()) {
        std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
        std::collections::btree_map::Entry::Vacant(entry) => {
            entry.insert(File::open(task_output_log_path(home, task_id))?)
        }
    };
    file.seek(SeekFrom::Start(offset))?;
    let mut buf = vec![
        0u8;
        usize::try_from(len)
            .map_err(|_| HostError::Storage("invalid output length".into()))?
    ];
    file.read_exact(&mut buf)?;
    Ok(buf)
}

/// Handle to a running local child process (either unconfined or OS-confined).
pub(crate) enum SpawnedProcess {
    Direct {
        child: Child,
        cow_workspace: Option<PathBuf>,
    },
    Confined {
        confined: orditela_sandbox::Confined,
        cow_workspace: Option<PathBuf>,
    },
}

impl SpawnedProcess {
    pub(crate) fn pid(&self) -> u32 {
        match self {
            Self::Direct { child, .. } => child.id(),
            Self::Confined { confined, .. } => confined.id(),
        }
    }

    pub(crate) fn cow_workspace(&self) -> Option<&Path> {
        match self {
            Self::Direct { cow_workspace, .. } | Self::Confined { cow_workspace, .. } => {
                cow_workspace.as_deref()
            }
        }
    }

    pub(crate) fn take_stdout(&mut self) -> Option<std::process::ChildStdout> {
        match self {
            Self::Direct { child, .. } => child.stdout.take(),
            Self::Confined { confined, .. } => confined.take_stdout(),
        }
    }

    pub(crate) fn take_stderr(&mut self) -> Option<std::process::ChildStderr> {
        match self {
            Self::Direct { child, .. } => child.stderr.take(),
            Self::Confined { confined, .. } => confined.take_stderr(),
        }
    }

    pub(crate) fn wait_exit_code(&mut self) -> io::Result<Option<i32>> {
        match self {
            Self::Direct { child, .. } => Ok(child.wait()?.code()),
            Self::Confined { confined, .. } => Ok(confined.wait()?.code()),
        }
    }

    #[cfg(all(feature = "terminal-ipc", not(windows)))]
    pub(crate) fn try_wait_exit_code(&mut self) -> io::Result<Option<Option<i32>>> {
        match self {
            Self::Direct { child, .. } => Ok(child.try_wait()?.map(|s| s.code())),
            Self::Confined { confined, .. } => Ok(confined.try_wait()?.map(|s| s.code())),
        }
    }

    #[cfg(all(feature = "terminal-ipc", not(windows)))]
    pub(crate) fn kill_tree(&mut self) {
        match self {
            Self::Direct { child, .. } => {
                if child.kill().is_err() {
                    eprintln!("orditela: kill failed");
                }
            }
            Self::Confined { confined, .. } => {
                if confined.kill().is_err() {
                    eprintln!("orditela: kill failed");
                }
            }
        }
    }

    pub(crate) fn wait_and_collect(mut self) -> io::Result<(Vec<u8>, Vec<u8>, Option<i32>)> {
        let out_handle = self.take_stdout().map(|mut pipe| {
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                if pipe.read_to_end(&mut buf).is_err() {
                    eprintln!("orditela: read_to_end failed");
                }
                buf
            })
        });
        let err_handle = self.take_stderr().map(|mut pipe| {
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                if pipe.read_to_end(&mut buf).is_err() {
                    eprintln!("orditela: read_to_end failed");
                }
                buf
            })
        });
        let code = self.wait_exit_code()?;
        let stdout = out_handle.and_then(|h| h.join().ok()).unwrap_or_default();
        let stderr = err_handle.and_then(|h| h.join().ok()).unwrap_or_default();
        Ok((stdout, stderr, code))
    }
}

/// Clone `src` into `dst` using native OS copy-on-write reflinks per file
/// (`clonefile(2)` on macOS APFS, `FICLONE` on Linux), excluding heavy
/// ephemeral build/cache directories (`target/`, `node_modules/`, etc.).
#[allow(dead_code)]
pub(crate) fn clone_cow_tree(src: &Path, dst: &Path) -> io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name();
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            if name.to_str().is_some_and(is_excluded_dir_name) {
                continue;
            }
            clone_cow_tree(&entry.path(), &dst.join(&name))?;
        } else if file_type.is_symlink() {
            let link_target = fs::read_link(entry.path())?;
            let link_dst = dst.join(&name);
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(link_target, link_dst)?;
            }
            #[cfg(windows)]
            {
                let src_path = entry.path();
                let resolved = if link_target.is_absolute() {
                    link_target.clone()
                } else {
                    src_path.parent().unwrap_or(src).join(&link_target)
                };
                let is_dir = resolved.is_dir();
                let sym_res = if is_dir {
                    std::os::windows::fs::symlink_dir(&link_target, &link_dst)
                } else {
                    std::os::windows::fs::symlink_file(&link_target, &link_dst)
                };
                if let Err(err) = sym_res {
                    if err.raw_os_error() == Some(1314) {
                        if is_dir {
                            if !link_dst.starts_with(&resolved) {
                                clone_cow_tree(&resolved, &link_dst)?;
                            } else {
                                return Err(err);
                            }
                        } else if resolved.is_file() {
                            if fs::hard_link(&resolved, &link_dst).is_err() {
                                fs::copy(&resolved, &link_dst)?;
                            }
                        } else {
                            return Err(err);
                        }
                    } else {
                        return Err(err);
                    }
                }
            }
            #[cfg(not(any(unix, windows)))]
            {
                let _ = (link_target, link_dst);
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "symlinks are not supported on this platform",
                ));
            }
        } else {
            let target = dst.join(&name);
            if orditela_sandbox::clone_file(&entry.path(), &target).is_err() {
                fs::copy(entry.path(), &target)?;
            }
        }
    }
    Ok(())
}

/// Spawn a local process honoring `spec.env_policy` (inheriting the full real
/// user environment by default), `spec.write_boundary`, and `spec.memory_limits`.
pub(crate) fn spawn_supervised_process(
    home: &Path,
    task_id: &str,
    spec: &TaskSpec,
    caller_env: Option<&[(String, String)]>,
) -> Result<SpawnedProcess, HostError> {
    spawn_supervised_process_with_extra_roots(home, task_id, spec, caller_env, &[])
}

pub(crate) fn spawn_supervised_process_with_extra_roots(
    home: &Path,
    task_id: &str,
    spec: &TaskSpec,
    caller_env: Option<&[(String, String)]>,
    extra_writable_roots: &[PathBuf],
) -> Result<SpawnedProcess, HostError> {
    // Mandatory binary-immutable runtime execution defense gate:
    // High-risk rules ALWAYS run unconditionally and cannot be disabled by
    // features, metadata, `enabled: false`, or `allowed_overrides`.
    let require_trash = spec
        .metadata
        .get("orditela.defense.require_trash")
        .is_some_and(|v| v == "true");
    let spawn_policy = orditela_defense::CommandDefensePolicy {
        enabled: require_trash,
        require_trash_for_deletes: require_trash,
        ..orditela_defense::CommandDefensePolicy::default()
    };
    let defense_verdict =
        orditela_defense::evaluate_process_spawn(&spawn_policy, &spec.program, &spec.args);
    if defense_verdict.is_blocked() {
        return Err(HostError::DefenseRejected {
            code: defense_verdict
                .quarantine_error_code()
                .unwrap_or_else(|| "defense_rejected".to_owned()),
            detail: defense_verdict
                .summary_message()
                .unwrap_or_else(|| "blocked by Orditela runtime defense".to_owned()),
        });
    }

    let active_shim_dir: Option<PathBuf> = spec
        .metadata
        .get("orditela.defense.shim_dir")
        .map(PathBuf::from)
        .or_else(|| {
            let candidate = home.join("defense-shims");
            candidate.is_dir().then_some(candidate)
        });

    let mut all_extra_roots: Vec<PathBuf> = extra_writable_roots.to_vec();
    let mut cow_build_cache: Option<PathBuf> = None;
    let (cow_workspace, confined_target): (Option<PathBuf>, Option<(PathBuf, bool, bool)>) =
        match &spec.write_boundary {
            WriteBoundary::Unrestricted => (None, None),
            WriteBoundary::ConfinedRoot {
                writable_root,
                allow_network,
                allow_children,
            } => (
                None,
                Some((writable_root.clone(), *allow_network, *allow_children)),
            ),
            WriteBoundary::CowSnapshot {
                workspace_root,
                allow_network,
                allow_children,
            } => {
                let mut store = LayerStore::open(home)?;
                let branch = format!("task/{task_id}");
                let overlay = store.provision_workspace(task_id, workspace_root, Some(&branch))?;
                all_extra_roots.push(overlay.build_cache_dir.clone());
                cow_build_cache = Some(overlay.build_cache_dir);
                (
                    Some(overlay.work_dir),
                    Some((overlay.overlay_root, *allow_network, *allow_children)),
                )
            }
        };

    let mut command = Command::new(&spec.program);
    hide_console_window(&mut command);
    command.args(&spec.args);

    if let Some(cwd) = &spec.cwd {
        command.current_dir(cwd);
    } else if let Some(cow) = &cow_workspace {
        command.current_dir(cow);
    }

    let caller_path_override = caller_env.and_then(|vars| {
        vars.iter()
            .rfind(|(k, _)| k == "PATH")
            .map(|(_, v)| v.as_str())
    });

    let (scrub_env, mut domain_env) = match &spec.env_policy {
        EnvPolicy::Inherit => {
            // Preserve the caller's full real user environment (including any
            // variables forwarded across IPC from the submitting client).
            if let Some(vars) = caller_env {
                for (k, v) in vars {
                    command.env(k, v);
                }
            }
            let mut env_overrides = BTreeMap::new();
            if let Some(cache_dir) = &cow_build_cache {
                let val = cache_dir.to_string_lossy().into_owned();
                command.env("CARGO_TARGET_DIR", &val);
                env_overrides.insert("CARGO_TARGET_DIR".to_owned(), val);
            }
            (false, env_overrides)
        }
        EnvPolicy::InheritWithOverrides(overrides) => {
            if let Some(vars) = caller_env {
                for (k, v) in vars {
                    command.env(k, v);
                }
            }
            let mut merged = overrides.clone();
            if let Some(cache_dir) = &cow_build_cache {
                merged
                    .entry("CARGO_TARGET_DIR".to_owned())
                    .or_insert_with(|| cache_dir.to_string_lossy().into_owned());
            }
            for (k, v) in &merged {
                command.env(k, v);
            }
            (false, merged)
        }
        EnvPolicy::ExplicitOnly(vars) => {
            command.env_clear();
            for (k, v) in vars {
                command.env(k, v);
            }
            (true, vars.clone())
        }
    };

    if let Some(shim_dir) = &active_shim_dir {
        let base_path_os = domain_env
            .get("PATH")
            .map(std::ffi::OsString::from)
            .or_else(|| caller_path_override.map(std::ffi::OsString::from))
            .or_else(|| std::env::var_os("PATH"));
        let shimmed_path =
            orditela_defense::prepend_shim_dir_to_path(shim_dir, base_path_os.as_deref())
                .to_string_lossy()
                .into_owned();
        let shim_dir_str = shim_dir.to_string_lossy().into_owned();
        command.env("PATH", &shimmed_path);
        command.env(
            orditela_defense::ORDITELA_DEFENSE_SHIM_DIR_ENV,
            &shim_dir_str,
        );
        domain_env.insert("PATH".to_owned(), shimmed_path);
        domain_env.insert(
            orditela_defense::ORDITELA_DEFENSE_SHIM_DIR_ENV.to_owned(),
            shim_dir_str,
        );
    }

    let resources = spec
        .memory_limits
        .map(|lim| ResourceLimits {
            memory_soft_cap_bytes: lim.soft_cap_bytes,
            memory_hard_cap_bytes: lim.hard_cap_bytes,
            ..ResourceLimits::NONE
        })
        .unwrap_or(ResourceLimits::NONE);

    if let Some((writable_root, allow_network, allow_children)) = confined_target {
        let adapter =
            orditela_sandbox::platform().map_err(|e| HostError::SandboxRefused(e.to_string()))?;
        let mut domain = Domain::writable(&writable_root, domain_env)
            .map_err(|e| HostError::SandboxRefused(e.to_string()))?;
        for extra in &all_extra_roots {
            domain = domain
                .with_extra_writable_root(extra)
                .map_err(|e| HostError::SandboxRefused(e.to_string()))?;
        }
        let isolation = Isolation {
            fs_scoped: true,
            net_deny: !allow_network,
            no_children: !allow_children,
            scrub_env,
            resources,
        };
        let confined = orditela_sandbox::place(&adapter, isolation, &domain, &command)
            .map_err(|e| HostError::SandboxRefused(e.to_string()))?;
        Ok(SpawnedProcess::Confined {
            confined,
            cow_workspace,
        })
    } else if resources.requires_enforcement() {
        let adapter =
            orditela_sandbox::platform().map_err(|e| HostError::SandboxRefused(e.to_string()))?;
        let isolation = Isolation {
            fs_scoped: false,
            net_deny: false,
            no_children: false,
            scrub_env,
            resources,
        };
        let domain = if domain_env.is_empty() {
            Domain::read_only()
        } else {
            // Memory-governed unconfined execution still applies explicit env overrides
            // via `command.get_envs()`.
            Domain::read_only()
        };
        let confined = orditela_sandbox::place(&adapter, isolation, &domain, &command)
            .map_err(|e| HostError::SandboxRefused(e.to_string()))?;
        Ok(SpawnedProcess::Confined {
            confined,
            cow_workspace,
        })
    } else {
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let child = command.spawn()?;
        Ok(SpawnedProcess::Direct {
            child,
            cow_workspace,
        })
    }
}

#[cfg(test)]
mod event_range_tests {
    use super::*;

    #[test]
    fn invalid_event_timestamps_and_cursors_are_explicit() {
        let home = tempfile::tempdir().unwrap();
        let kernel = LocalKernel::open(home.path()).unwrap();
        let json = serde_json::to_string(&SupervisionEventKind::ProcessSpawned { pid: 1 }).unwrap();
        kernel
            .conn
            .execute(
                "INSERT INTO events(task_id,timestamp_ms,kind_json) VALUES ('test', -1, ?1)",
                [json],
            )
            .unwrap();
        assert!(matches!(
            kernel.events_since(None, 0, 10),
            Err(HostError::Storage(_))
        ));
        assert!(matches!(
            kernel.events_since(Some("test"), u64::MAX, 10),
            Err(HostError::InvalidInput(_))
        ));
    }
}
