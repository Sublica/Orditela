//! Slim `core-runner` execution engine integrating `Virtual-Agent`, `LayerFS`
//! reusable slots, mandatory full real user environment inheritance
//! (`EnvPolicy::Inherit`), and 4-layer binary-immutable `orditela-defense`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use a4aa::hooks::runtime::Decision as AheDecision;
use a4aa_dialects as _;
use ahe::HookEvent;
use ahe::eval::{State as AheState, run_program as run_ahe_program};
use ahe::model::{Expr as AheExpr, Handler as AheHandler, Program as AheProgram, Step as AheStep};
use orditela_defense::{
    CommandDefensePolicy, DefenseContext, DefenseError, DefenseVerdict,
    ORDITELA_DEFENSE_SHIM_DIR_ENV, evaluate_json, evaluate_permission,
    install_protected_path_shims, prepend_shim_dir_to_path,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use virtual_agent::serve::{ResolvedCandidate, Selector, resolve_virtual_chain_at};

use crate::host::{HostError, ensure_private_dir};
use crate::layerfs::{
    BuildCacheSweepStats, CasGcStats, LayerStore, OverlaySlotLease, SlotPromotionOutcome,
    SlotSyncStats, UndoOutcome, workspace_key_for,
};

/// Errors produced by [`CoreRunner`] and `Virtual-Agent` seal/resolution checks.
#[derive(Debug, Error)]
pub enum RunnerError {
    #[error("defense rejected execution ({code}): {detail}")]
    DefenseRejected { code: String, detail: String },
    #[error("virtual-agent seal verification failed ({code}): {detail}")]
    SealFailed { code: &'static str, detail: String },
    #[error("virtual-agent resolution failed: {0}")]
    ResolutionFailed(String),
    #[error("host storage/workspace error: {0}")]
    Host(#[from] HostError),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("defense shim error: {0}")]
    Defense(#[from] DefenseError),
}

fn fnv1a_64_hex(bytes: &[u8]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2235;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{h:016x}")
}

/// Integrity state of a `Virtual-Agent` custody directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SealHealthState {
    Verified,
    Mismatch,
    Unsealed,
    NotInitialized,
    Corrupt,
}

/// Verified seal metadata for a `Virtual-Agent` store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VirtualAgentSealHealth {
    pub state: SealHealthState,
    pub hash: String,
    pub op: Option<String>,
    pub ts_ms: Option<u64>,
}

/// Read-only summary of a `Virtual-Agent` binding chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VirtualBindingSummary {
    pub name: String,
    pub primary_profile: String,
    pub fallbacks: Vec<String>,
}

/// Read-only summary of a `Virtual-Agent` profile entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VirtualProfileSummary {
    pub id: String,
    pub agent: String,
    pub model: Option<String>,
    pub effort: Option<String>,
}

/// Read-only custody summary for status and diagnostic inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VirtualAgentCustodySummary {
    pub va_home: PathBuf,
    pub seal_state: SealHealthState,
    pub seal_hash: Option<String>,
    pub last_op: Option<String>,
    pub sealed_at_ms: Option<u64>,
    pub agent_count: usize,
    pub profile_count: usize,
    pub binding_count: usize,
    pub bindings: Vec<VirtualBindingSummary>,
    pub profiles: Vec<VirtualProfileSummary>,
}

/// Attested `Virtual-Agent` custody receipt captured at session admission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VirtualCustodyReceipt {
    pub selector: String,
    pub profile: String,
    pub spec_hash: String,
    pub registry_hash: String,
    pub va_version: String,
}

/// Verify `Virtual-Agent`'s `registry.seal.json`, `registry.sealed.json`, and
/// `baseline.json` before executing an Agent session. Fails closed on missing,
/// unsealed, corrupt, or tampered registries.
pub fn verify_virtual_agent_seal(va_home: &Path) -> Result<VirtualAgentSealHealth, RunnerError> {
    let reg_path = va_home.join("registry.json");
    let seal_path = va_home.join("registry.seal.json");
    let sealed_copy_path = va_home.join("registry.sealed.json");
    let baseline_path = va_home.join("baseline.json");

    if std::fs::symlink_metadata(&reg_path)
        .map(|m| m.file_type().is_symlink() || !m.is_file())
        .unwrap_or(true)
    {
        return Err(RunnerError::SealFailed {
            code: "virtual_agent_store_missing",
            detail: "Virtual-Agent registry.json is absent or unsafe.".into(),
        });
    }
    if std::fs::symlink_metadata(&seal_path)
        .map(|m| m.file_type().is_symlink() || !m.is_file())
        .unwrap_or(true)
    {
        return Err(RunnerError::SealFailed {
            code: "virtual_agent_seal_missing",
            detail: "Virtual-Agent registry.seal.json is absent; refusing unsealed execution."
                .into(),
        });
    }

    let seal_raw = std::fs::read_to_string(&seal_path).map_err(|e| RunnerError::SealFailed {
        code: "virtual_agent_seal_corrupt",
        detail: format!("Could not read registry.seal.json: {e}"),
    })?;
    let meta: Value = serde_json::from_str(&seal_raw).map_err(|e| RunnerError::SealFailed {
        code: "virtual_agent_seal_corrupt",
        detail: format!("registry.seal.json is malformed JSON: {e}"),
    })?;
    let sealed_hash = meta
        .get("hash")
        .and_then(Value::as_str)
        .filter(|h| h.len() == 16 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| RunnerError::SealFailed {
            code: "virtual_agent_seal_corrupt",
            detail: "registry.seal.json carries an invalid FNV-1a hash.".into(),
        })?;

    let live_bytes = std::fs::read(&reg_path).map_err(|e| RunnerError::SealFailed {
        code: "virtual_agent_store_error",
        detail: format!("Could not read registry.json: {e}"),
    })?;
    let sealed_copy_ok = std::fs::read(&sealed_copy_path)
        .map(|copy| fnv1a_64_hex(&copy) == sealed_hash)
        .unwrap_or(false);
    let baseline_ok = match meta.get("baseline_hash") {
        None => true,
        Some(Value::Null) => !baseline_path.exists(),
        Some(Value::String(want)) => std::fs::read(&baseline_path)
            .map(|b| &fnv1a_64_hex(&b) == want)
            .unwrap_or(false),
        Some(_) => false,
    };

    if !sealed_copy_ok || fnv1a_64_hex(&live_bytes) != sealed_hash || !baseline_ok {
        if let Ok(Some(store)) = virtual_agent::Store::open_if_present(va_home)
            && let Err(err) = store.load()
        {
            eprintln!("orditela: virtual-agent seal rollback warning: {err}");
        }
        return Err(RunnerError::SealFailed {
            code: "virtual_agent_seal_mismatch",
            detail: "Virtual-Agent registry seal mismatch detected; refusing execution.".into(),
        });
    }

    Ok(VirtualAgentSealHealth {
        state: SealHealthState::Verified,
        hash: sealed_hash.to_owned(),
        op: meta.get("op").and_then(Value::as_str).map(str::to_owned),
        ts_ms: meta.get("ts_ms").and_then(Value::as_u64),
    })
}

/// Purely read-only inspection of a `Virtual-Agent` custody home.
#[must_use]
pub fn inspect_virtual_agent_custody(va_home: &Path) -> VirtualAgentCustodySummary {
    let reg_path = va_home.join("registry.json");
    let seal_path = va_home.join("registry.seal.json");
    let sealed_copy_path = va_home.join("registry.sealed.json");
    let baseline_path = va_home.join("baseline.json");

    if !reg_path.is_file() {
        return VirtualAgentCustodySummary {
            va_home: va_home.to_path_buf(),
            seal_state: SealHealthState::NotInitialized,
            seal_hash: None,
            last_op: None,
            sealed_at_ms: None,
            agent_count: 0,
            profile_count: 0,
            binding_count: 0,
            bindings: Vec::new(),
            profiles: Vec::new(),
        };
    }

    let (mut seal_state, mut seal_hash, mut last_op, mut sealed_at_ms) = if !seal_path.is_file() {
        (SealHealthState::Unsealed, None, None, None)
    } else {
        match std::fs::read_to_string(&seal_path)
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        {
            None => (SealHealthState::Corrupt, None, None, None),
            Some(meta) => {
                let hash = meta
                    .get("hash")
                    .and_then(Value::as_str)
                    .filter(|h| h.len() == 16 && h.bytes().all(|b| b.is_ascii_hexdigit()))
                    .map(str::to_owned);
                let op = meta.get("op").and_then(Value::as_str).map(str::to_owned);
                let ts = meta.get("ts_ms").and_then(Value::as_u64);
                match &hash {
                    None => (SealHealthState::Corrupt, None, op, ts),
                    Some(want) => {
                        let live_ok = std::fs::read(&reg_path)
                            .map(|b| &fnv1a_64_hex(&b) == want)
                            .unwrap_or(false);
                        let copy_ok = std::fs::read(&sealed_copy_path)
                            .map(|b| &fnv1a_64_hex(&b) == want)
                            .unwrap_or(false);
                        let baseline_ok = match meta.get("baseline_hash") {
                            None => true,
                            Some(Value::Null) => !baseline_path.exists(),
                            Some(Value::String(bh)) => std::fs::read(&baseline_path)
                                .map(|b| &fnv1a_64_hex(&b) == bh)
                                .unwrap_or(false),
                            Some(_) => false,
                        };
                        let st = if live_ok && copy_ok && baseline_ok {
                            SealHealthState::Verified
                        } else {
                            SealHealthState::Mismatch
                        };
                        (st, hash, op, ts)
                    }
                }
            }
        }
    };

    let Some(doc) = std::fs::read_to_string(&reg_path)
        .ok()
        .and_then(|raw| serde_json::from_str::<awp::RegistryDocument>(&raw).ok())
    else {
        seal_state = SealHealthState::Corrupt;
        seal_hash = None;
        last_op = None;
        sealed_at_ms = None;
        return VirtualAgentCustodySummary {
            va_home: va_home.to_path_buf(),
            seal_state,
            seal_hash,
            last_op,
            sealed_at_ms,
            agent_count: 0,
            profile_count: 0,
            binding_count: 0,
            bindings: Vec::new(),
            profiles: Vec::new(),
        };
    };

    let bindings = doc
        .bindings
        .iter()
        .map(|(name, binding)| VirtualBindingSummary {
            name: name.clone(),
            primary_profile: binding.profile().to_owned(),
            fallbacks: binding
                .fallbacks()
                .iter()
                .map(|f| f.profile().to_owned())
                .collect(),
        })
        .collect();
    let profiles = doc
        .profiles
        .iter()
        .map(|(id, patch)| VirtualProfileSummary {
            id: id.clone(),
            agent: patch.agent.clone().unwrap_or_default(),
            model: patch.model.clone(),
            effort: patch.effort.clone(),
        })
        .collect();

    VirtualAgentCustodySummary {
        va_home: va_home.to_path_buf(),
        seal_state,
        seal_hash,
        last_op,
        sealed_at_ms,
        agent_count: doc.agents.len(),
        profile_count: doc.profiles.len(),
        binding_count: doc.bindings.len(),
        bindings,
        profiles,
    }
}

/// Apply **full real user environment inheritance** (`EnvPolicy::Inherit`) onto an
/// `a4aa::AgentSpec`, preserving every real user environment variable (`PATH`,
/// model providers, API configs, toolchains, proxy/TLS settings), removing ONLY
/// explicitly listed host-internal secret variable names (`stripped_keys`), and
/// layering `overrides` plus optional Line 4 protected `0555` `PATH` defense shims.
pub fn apply_real_user_env_inheritance(
    spec: &mut a4aa::AgentSpec,
    stripped_keys: &[String],
    overrides: &BTreeMap<String, String>,
    shim_dir: Option<&Path>,
) {
    let is_stripped = |key: &str| -> bool {
        stripped_keys
            .iter()
            .any(|forbidden| key.eq_ignore_ascii_case(forbidden))
    };

    let mut clean_set = match &spec.command.env {
        a4aa::EnvPolicy::Sanitized { set, .. } | a4aa::EnvPolicy::InheritAll { set } => set.clone(),
    };
    clean_set.retain(|k, v| {
        if is_stripped(k) {
            return false;
        }
        if let a4aa::EnvValue::Source(a4aa::EnvSource::HostEnv { host_env }) = v {
            if is_stripped(host_env) {
                return false;
            }
            if std::env::var_os(host_env).is_none_or(|val| val.is_empty()) {
                return false;
            }
        }
        true
    });
    for (k, v) in overrides {
        if !is_stripped(k) {
            clean_set.insert(k.clone(), a4aa::EnvValue::Literal(v.clone()));
        }
    }
    if let Some(shims) = shim_dir {
        let shimmed_path = prepend_shim_dir_to_path(shims, std::env::var_os("PATH").as_deref());
        clean_set.insert(
            "PATH".to_owned(),
            a4aa::EnvValue::Literal(shimmed_path.to_string_lossy().into_owned()),
        );
        clean_set.insert(
            ORDITELA_DEFENSE_SHIM_DIR_ENV.to_owned(),
            a4aa::EnvValue::Literal(shims.to_string_lossy().into_owned()),
        );
    }

    if stripped_keys.is_empty() {
        spec.command.env = a4aa::EnvPolicy::InheritAll { set: clean_set };
    } else {
        // Inherit ALL real user environment keys from `std::env::vars_os()` EXCEPT
        // the caller's explicit internal device secrets — never a minimal whitelist.
        let mut inherit_all_except_stripped = BTreeSet::new();
        for (k, _) in std::env::vars_os() {
            if let Some(ks) = k.to_str()
                && !is_stripped(ks)
            {
                inherit_all_except_stripped.insert(ks.to_owned());
            }
        }
        spec.command.env = a4aa::EnvPolicy::Sanitized {
            inherit: inherit_all_except_stripped.into_iter().collect(),
            set: clean_set,
        };
    }
}

/// Build an in-process `AHE` (`Hook-Engine`) `PreToolUse` guard program enforcing
/// stage-level anti-escalation boundaries (`!allow_git_push`, `readonly`,
/// `block_outbound_publish`).
#[must_use]
pub fn build_stage_ahe_program(
    name: &str,
    allow_git_push: bool,
    readonly: bool,
    block_outbound_publish: bool,
) -> AheProgram {
    let mut steps = Vec::new();
    if !allow_git_push {
        steps.push(AheStep::When {
            cond: AheExpr::Matches {
                re: r"(?i)\bgit\b[^\n;&|]*\b(push|remote\s+(add|set-url))\b".to_owned(),
                on: Box::new(AheExpr::Payload {
                    path: "command_text".to_owned(),
                }),
            },
            then: vec![AheStep::Block {
                reason: "Stage policy forbids git push or remote URL mutation.".into(),
            }],
        });
    }
    if readonly {
        steps.push(AheStep::When {
            cond: AheExpr::Matches {
                re: r"(?i)\bgit\b[^\n;&|]*\b(commit|checkout|reset|clean|apply|am|merge|rebase|cherry-pick)\b"
                    .to_owned(),
                on: Box::new(AheExpr::Payload {
                    path: "command_text".to_owned(),
                }),
            },
            then: vec![AheStep::Block {
                reason: "Read-only stage policy forbids repository mutation.".into(),
            }],
        });
    }
    if block_outbound_publish {
        steps.push(AheStep::When {
            cond: AheExpr::Matches {
                re: r"(?i)\b(gh\s+(pr|release)|curl\b[^\n]*(-X|--request)\s*(POST|PUT|PATCH|DELETE))\b"
                    .to_owned(),
                on: Box::new(AheExpr::Payload {
                    path: "command_text".to_owned(),
                }),
            },
            then: vec![AheStep::Block {
                reason: "Stage hook policy forbids outbound publication requests.".into(),
            }],
        });
    }
    AheProgram {
        name: name.to_owned(),
        handlers: if steps.is_empty() {
            Vec::new()
        } else {
            vec![AheHandler {
                on: HookEvent::PreToolUse,
                matcher: None,
                steps,
            }]
        },
    }
}

/// Evaluate an `AHE` `PreToolUse` program against a pending tool call.
#[must_use]
pub fn evaluate_ahe_pre_tool_use(
    program: &AheProgram,
    tool_name: &str,
    command_text: &str,
    raw_input: Option<&Value>,
) -> Option<String> {
    if program.handlers.is_empty() {
        return None;
    }
    let payload = json!({
        "tool_name": tool_name,
        "command_text": command_text,
        "raw_input": raw_input,
    });
    let compiled = program.compile();
    let mut state = AheState::default();
    let rsp = run_ahe_program(&compiled, HookEvent::PreToolUse, &payload, &mut state);
    if rsp.decision == AheDecision::Block {
        Some(
            rsp.reasons
                .into_iter()
                .next()
                .unwrap_or_else(|| "Blocked by AHE stage hook program.".to_owned()),
        )
    } else {
        None
    }
}

/// Layer 2 + Layer 3 runtime `a4aa::PermissionHandler` wrapper enforcing
/// binary-immutable [`orditela_defense::evaluate_permission`] and [`AheProgram`]
/// before delegating to any downstream host permission handler.
pub struct DefensePermissionGate {
    policy: CommandDefensePolicy,
    ahe_program: Option<Arc<AheProgram>>,
    last_rejection: Arc<Mutex<Option<DefenseVerdict>>>,
    downstream: Option<Arc<dyn a4aa::PermissionHandler>>,
}

impl DefensePermissionGate {
    pub fn new(
        policy: CommandDefensePolicy,
        ahe_program: Option<Arc<AheProgram>>,
        downstream: Option<Arc<dyn a4aa::PermissionHandler>>,
    ) -> Self {
        Self {
            policy,
            ahe_program,
            last_rejection: Arc::new(Mutex::new(None)),
            downstream,
        }
    }

    pub fn rejection_slot(&self) -> Arc<Mutex<Option<DefenseVerdict>>> {
        self.last_rejection.clone()
    }
}

#[async_trait::async_trait]
impl a4aa::PermissionHandler for DefensePermissionGate {
    async fn decide(&self, prompt: a4aa::PermissionPrompt) -> a4aa::PermissionDecision {
        let raw_input = prompt
            .raw
            .pointer("/toolCall/rawInput")
            .or_else(|| prompt.raw.pointer("/toolCall/args"))
            .or_else(|| prompt.raw.get("rawInput"))
            .or_else(|| prompt.raw.get("raw_input"))
            .or_else(|| prompt.raw.get("tool_input"))
            .or_else(|| prompt.raw.get("input"))
            .or_else(|| prompt.raw.get("arguments"));
        let mut combined_title = prompt.title.clone();
        for text in &prompt.content_texts {
            combined_title.push('\n');
            combined_title.push_str(text);
        }

        let mut verdict = evaluate_permission(&self.policy, &combined_title, raw_input);
        let hook_verdict = orditela_defense::evaluate_hook_payload(&self.policy, &prompt.raw, None);
        for v in hook_verdict.high_risk {
            if !verdict.high_risk.contains(&v) {
                verdict.high_risk.push(v);
            }
        }
        for l in hook_verdict.low_risk {
            if !verdict.low_risk.contains(&l) {
                verdict.low_risk.push(l);
            }
        }
        if verdict.is_blocked() {
            let mut guard = self
                .last_rejection
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard = Some(verdict);
            return a4aa::PermissionDecision::Cancelled;
        }

        if let Some(program) = &self.ahe_program {
            let tool_name = prompt
                .raw
                .pointer("/toolCall/name")
                .and_then(Value::as_str)
                .unwrap_or(&prompt.title);
            let mut cmd_text = combined_title;
            if let Some(raw) = raw_input {
                cmd_text.push('\n');
                cmd_text.push_str(&raw.to_string());
            }
            if evaluate_ahe_pre_tool_use(program, tool_name, &cmd_text, raw_input).is_some() {
                return a4aa::PermissionDecision::Cancelled;
            }
        }

        match &self.downstream {
            Some(handler) => handler.decide(prompt).await,
            None => a4aa::PermissionDecision::Cancelled,
        }
    }
}

/// Options controlling how [`CoreRunner`] prepares a `Virtual-Agent` candidate.
#[derive(Clone, Default)]
pub struct RunnerLaunchOptions {
    pub stripped_env_keys: Vec<String>,
    pub env_overrides: BTreeMap<String, String>,
    pub build_cache_dir: Option<PathBuf>,
    pub ahe_program: Option<Arc<AheProgram>>,
    pub downstream_permission: Option<Arc<dyn a4aa::PermissionHandler>>,
}

/// Unified `core-runner` facade combining `Virtual-Agent`, `LayerFS` workspaces,
/// mandatory real user environment inheritance, and 4-layer `orditela-defense`.
pub struct CoreRunner {
    orditela_home: PathBuf,
    va_home: PathBuf,
    defense_policy: CommandDefensePolicy,
    cooldowns: Arc<Mutex<awp::CooldownBook>>,
    shim_dir: Option<PathBuf>,
}

impl CoreRunner {
    /// Open a `CoreRunner` rooted at `orditela_home` and `va_home`.
    pub fn open(
        orditela_home: impl AsRef<Path>,
        va_home: impl Into<PathBuf>,
    ) -> Result<Self, RunnerError> {
        let home = ensure_private_dir(orditela_home.as_ref())?;
        Ok(Self {
            orditela_home: home,
            va_home: va_home.into(),
            defense_policy: CommandDefensePolicy::default(),
            cooldowns: Arc::new(Mutex::new(awp::CooldownBook::new())),
            shim_dir: None,
        })
    }

    pub fn orditela_home(&self) -> &Path {
        &self.orditela_home
    }

    pub fn va_home(&self) -> &Path {
        &self.va_home
    }

    pub fn defense_policy(&self) -> &CommandDefensePolicy {
        &self.defense_policy
    }

    pub fn set_defense_policy(&mut self, policy: CommandDefensePolicy) {
        self.defense_policy = policy;
    }

    pub fn cooldowns(&self) -> &Arc<Mutex<awp::CooldownBook>> {
        &self.cooldowns
    }

    pub fn shim_dir(&self) -> Option<&Path> {
        self.shim_dir.as_deref()
    }

    /// Install Line 4 protected `0555` `PATH` defense shims under
    /// `<orditela_home>/defense-shims` delegating to `<defense_exe> <subcommand>`.
    pub fn install_path_shims(
        &mut self,
        defense_exe: &Path,
        subcommand: &str,
    ) -> Result<PathBuf, RunnerError> {
        let target = self.orditela_home.join("defense-shims");
        let canon = install_protected_path_shims(&target, defense_exe, subcommand)?;
        self.shim_dir = Some(canon.clone());
        Ok(canon)
    }

    /// Line 1 Inbound Gate: inspect an incoming cloud task JSON payload.
    #[must_use]
    pub fn inspect_inbound_json(&self, payload: &Value) -> DefenseVerdict {
        evaluate_json(&self.defense_policy, DefenseContext::InboundCloud, payload)
    }

    /// Line 1 Inbound Gate: inspect an incoming cloud task prompt string.
    #[must_use]
    pub fn inspect_inbound_prompt(&self, prompt: &str) -> DefenseVerdict {
        self.defense_policy.evaluate_inbound(prompt)
    }

    /// Run directly with native OS strings, stripping only explicitly named keys.
    pub fn execute_command(
        &self,
        program: &str,
        args: &[String],
        cwd: &Path,
        options: &RunnerLaunchOptions,
    ) -> Result<std::process::Output, RunnerError> {
        let verdict = orditela_defense::evaluate_process_spawn(&self.defense_policy, program, args);
        if verdict.is_blocked() {
            return Err(RunnerError::DefenseRejected {
                code: verdict
                    .quarantine_error_code()
                    .unwrap_or_else(|| "defense_rejected".into()),
                detail: verdict
                    .summary_message()
                    .unwrap_or_else(|| "blocked by Orditela defense".into()),
            });
        }
        let stripped = |key: &std::ffi::OsStr| {
            options
                .stripped_env_keys
                .iter()
                .any(|s| key.eq_ignore_ascii_case(s))
        };
        let mut cmd = std::process::Command::new(program);
        crate::host::hide_console_window(&mut cmd);
        cmd.current_dir(cwd)
            .args(args)
            .env_clear()
            .envs(std::env::vars_os().filter(|(k, _)| !stripped(k)))
            .envs(
                options
                    .env_overrides
                    .iter()
                    .filter(|(k, _)| !stripped(k.as_ref())),
            );
        if let Some(dir) = &options.build_cache_dir
            && !stripped("CARGO_TARGET_DIR".as_ref())
        {
            cmd.env("CARGO_TARGET_DIR", dir);
        }
        let target = self.orditela_home.join("defense-shims");
        if let Some(shims) = self
            .shim_dir()
            .or_else(|| target.is_dir().then_some(target.as_path()))
        {
            let path = if stripped("PATH".as_ref()) {
                None
            } else {
                options
                    .env_overrides
                    .get("PATH")
                    .map(std::ffi::OsString::from)
                    .or_else(|| std::env::var_os("PATH"))
            };
            cmd.env("PATH", prepend_shim_dir_to_path(shims, path.as_deref()))
                .env(ORDITELA_DEFENSE_SHIM_DIR_ENV, shims);
        }
        Ok(cmd.output()?)
    }
    pub fn execute_in_slot(
        &self,
        slot: &OverlaySlotLease,
        program: &str,
        args: &[String],
        options: &RunnerLaunchOptions,
    ) -> Result<std::process::Output, RunnerError> {
        let mut opts = options.clone();
        opts.build_cache_dir = None;
        opts.env_overrides.extend(slot.build_env_overrides(false));
        self.execute_command(program, args, slot.work_dir(), &opts)
    }
    fn store(&self) -> Result<LayerStore, RunnerError> {
        Ok(LayerStore::open(&self.orditela_home)?)
    }
    pub fn acquire_overlay_slot(
        &self,
        source_root: &Path,
        max_slots: usize,
    ) -> Result<OverlaySlotLease, RunnerError> {
        Ok(self.store()?.acquire_overlay_slot(
            &workspace_key_for(source_root),
            source_root,
            max_slots,
        )?)
    }
    pub fn release_overlay_slot(&self, lease: OverlaySlotLease) -> Result<(), RunnerError> {
        Ok(self.store()?.release_overlay_slot(lease)?)
    }
    pub fn sync_slot_to_tree(
        &self,
        lease: &mut OverlaySlotLease,
        hash: &str,
    ) -> Result<SlotSyncStats, RunnerError> {
        Ok(self.store()?.sync_slot_to_tree(lease, hash)?)
    }
    pub fn promote_slot_to_live<F>(
        &self,
        lease: &mut OverlaySlotLease,
        live_root: &Path,
        turn_id: &str,
        verify_fn: Option<F>,
    ) -> Result<SlotPromotionOutcome, RunnerError>
    where
        F: FnOnce(&Path) -> Result<(), String>,
    {
        Ok(self
            .store()?
            .promote_slot_to_live(lease, live_root, turn_id, verify_fn)?)
    }
    pub fn undo_operation(&self, root: &Path, id: &str) -> Result<UndoOutcome, RunnerError> {
        Ok(self.store()?.undo_operation(root, id)?)
    }
    pub fn sweep_build_cache(&self, budget: u64) -> Result<BuildCacheSweepStats, RunnerError> {
        Ok(self.store()?.sweep_build_cache(budget)?)
    }
    pub fn gc_cas_generational(
        &self,
        keep: std::time::Duration,
        max_bytes: u64,
    ) -> Result<CasGcStats, RunnerError> {
        Ok(self.store()?.gc_cas_generational(keep, max_bytes)?)
    }

    /// Resolve a `Virtual-Agent` binding or profile selector at `now`.
    pub fn resolve_candidates_at(
        &self,
        raw_selector: &str,
        verify_seal: bool,
        now: &awp::jiff::Timestamp,
    ) -> Result<Vec<ResolvedCandidate>, RunnerError> {
        if verify_seal {
            verify_virtual_agent_seal(&self.va_home)?;
        }
        let store = virtual_agent::Store::open_if_present(&self.va_home)
            .map_err(|e| RunnerError::ResolutionFailed(e.to_string()))?
            .ok_or_else(|| RunnerError::SealFailed {
                code: "virtual_agent_store_missing",
                detail: "Virtual-Agent store is not initialized.".into(),
            })?;
        let doc = store
            .load()
            .map_err(|e| RunnerError::ResolutionFailed(e.to_string()))?;

        let trimmed = raw_selector.trim();
        let selector = if let Some(b) = trimmed
            .strip_prefix("virtual-agent:binding/")
            .or_else(|| trimmed.strip_prefix("binding:"))
            .or_else(|| trimmed.strip_prefix("binding/"))
        {
            Selector::Binding(b.trim())
        } else if let Some(p) = trimmed
            .strip_prefix("virtual-agent:profile/")
            .or_else(|| trimmed.strip_prefix("profile:"))
            .or_else(|| trimmed.strip_prefix("profile/"))
        {
            Selector::Profile(p.trim())
        } else if doc.bindings.contains_key(trimmed) {
            Selector::Binding(trimmed)
        } else {
            Selector::Profile(trimmed)
        };

        let book = self
            .cooldowns
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        resolve_virtual_chain_at(&store, selector, None, Some(&book), now, |_, _| None)
            .map_err(|e| RunnerError::ResolutionFailed(e.to_string()))
    }

    /// Prepare a resolved `Virtual-Agent` candidate with full real user
    /// environment inheritance, shared `LayerFS` build cache, Line 4 protected
    /// `0555` `PATH` defense shims, and Line 2/3 [`DefensePermissionGate`].
    pub fn prepare_candidate(
        &self,
        candidate: ResolvedCandidate,
        options: &RunnerLaunchOptions,
    ) -> (
        awp::VirtualAgent,
        VirtualCustodyReceipt,
        Arc<Mutex<Option<DefenseVerdict>>>,
    ) {
        let mut profile = candidate.agent.profile().clone();
        let now = awp::jiff::Zoned::now();
        profile.model = profile.effective_chain(&now).into_iter().next();
        profile.models.clear();
        profile.windows.clear();

        let mut spec = candidate.agent.spec().clone();
        let mut overrides = options.env_overrides.clone();
        if let Some(cache_dir) = &options.build_cache_dir {
            overrides
                .entry("CARGO_TARGET_DIR".to_owned())
                .or_insert_with(|| cache_dir.to_string_lossy().into_owned());
        }
        apply_real_user_env_inheritance(
            &mut spec,
            &options.stripped_env_keys,
            &overrides,
            self.shim_dir.as_deref(),
        );

        let gate = DefensePermissionGate::new(
            self.defense_policy.clone(),
            options.ahe_program.clone(),
            options.downstream_permission.clone(),
        );
        let rejection_slot = gate.rejection_slot();
        let agent = awp::VirtualAgent::new(profile, vec![spec]).permission(Arc::new(gate));
        let receipt = VirtualCustodyReceipt {
            selector: candidate.custody.selector,
            profile: candidate.custody.profile,
            spec_hash: candidate.custody.spec_hash,
            registry_hash: candidate.custody.registry_hash,
            va_version: candidate.custody.va_version.to_owned(),
        };
        (agent, receipt, rejection_slot)
    }
}
