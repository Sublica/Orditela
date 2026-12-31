//! Pure `Apache-2.0` AgentOps runtime integration (`terminal-full` / `agentops`
//! profile) uniting `aor` + `aor-defense` + `aor-runtime` + `aor-store`,
//! `acativa`, `telostate` (`<Origin S0, Working St, Telos S*>` custodian), and
//! `nomosica` (trajectory-corridor rule & probe governor).

use std::path::{Path, PathBuf};

pub use acativa;
pub use aor;
pub use aor_defense;
pub use aor_runtime;
pub use aor_store;
pub use nomosica;
pub use telostate;

use orditela_defense::{DefenseContext, DefenseVerdict, HighRiskViolation};
use serde_json::{Map, Value, json};

use crate::host::{HostError, ensure_private_dir};

/// Host-neutral AgentOps runtime directories rooted under `$ORDITELA_HOME/agentops`.
#[derive(Clone, Debug)]
pub struct AgentOpsLayout {
    root: PathBuf,
    telostate_dir: PathBuf,
    nomosica_db: PathBuf,
    aor_db: PathBuf,
    aor_artifacts_dir: PathBuf,
}

impl AgentOpsLayout {
    /// Ensure private `0700` state directories for `Telostate`, `Nomosica`, and
    /// `AgentOps-Runtime` (`aor.sqlite` + `artifacts/`) under `<orditela_home>/agentops`.
    pub fn open(orditela_home: impl AsRef<Path>) -> Result<Self, HostError> {
        let base = ensure_private_dir(orditela_home.as_ref())?;
        let root = ensure_private_dir(&base.join("agentops"))?;
        let telostate_dir = ensure_private_dir(&root.join("telostate"))?;
        let nomosica_db = root.join("nomosica.sqlite");
        let aor_db = root.join("aor.sqlite");
        let aor_artifacts_dir = ensure_private_dir(&root.join("artifacts"))?;
        Ok(Self {
            root,
            telostate_dir,
            nomosica_db,
            aor_db,
            aor_artifacts_dir,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn telostate_dir(&self) -> &Path {
        &self.telostate_dir
    }

    pub fn nomosica_db_path(&self) -> &Path {
        &self.nomosica_db
    }

    pub fn aor_db_path(&self) -> &Path {
        &self.aor_db
    }

    pub fn aor_artifacts_dir(&self) -> &Path {
        &self.aor_artifacts_dir
    }

    /// Open the durable `Telostate` SQLite + BLAKE3 blob store.
    pub fn open_telostate(&self) -> telostate::Result<telostate::store::Store> {
        telostate::store::Store::open_root(&self.telostate_dir)
    }

    /// Open the durable `Nomosica` trajectory rule & probe store.
    pub fn open_nomosica(&self) -> nomosica::Result<nomosica::store::Store> {
        nomosica::store::Store::open(&self.nomosica_db)
    }

    /// Open the durable `AgentOps-Runtime` SQLite store (`<orditela_home>/agentops/aor.sqlite`).
    pub fn open_aor_store(&self) -> aor::Result<aor_store::SqliteStore> {
        aor_store::SqliteStore::open(&self.aor_db)
    }

    /// Open the full assembled `AgentOps-Runtime` (`aor_runtime::Runtime` with all
    /// registered gates including `aor_defense::DefenseGate`) backed by
    /// `<orditela_home>/agentops/aor.sqlite` and `<orditela_home>/agentops/artifacts`.
    pub fn open_aor_runtime(&self) -> aor::Result<aor_runtime::Runtime> {
        let store = self.open_aor_store()?;
        let artifacts = aor::fs::FsArtifacts::new(self.aor_artifacts_dir.clone());
        Ok(aor_runtime::Runtime::new(
            Box::new(store),
            Box::new(artifacts),
        ))
    }

    /// Bridge an `orditela-defense` [`DefenseVerdict`] into the durable
    /// `AgentOps-Runtime` (`aor_defense::DefenseGate`), persisting a digest-bound
    /// forensic artifact and chained SQLite observation/record without storing raw
    /// secrets or command arguments.
    pub fn record_defense_decision(
        &self,
        kind: aor::EventKind,
        context: DefenseContext,
        tool: Option<&str>,
        verdict: &DefenseVerdict,
        trace_id: Option<&str>,
    ) -> aor::Result<Vec<aor::Finding>> {
        let runtime = self.open_aor_runtime()?;
        record_defense_decision_on(&runtime, kind, context, tool, verdict, trace_id)
    }
}

/// Bridge an `orditela-defense` [`DefenseVerdict`] onto an already-open
/// [`aor_runtime::Runtime`], dispatching a structured `defense` payload through
/// [`aor_defense::DefenseGate`].
pub fn record_defense_decision_on(
    runtime: &aor_runtime::Runtime,
    kind: aor::EventKind,
    context: DefenseContext,
    tool: Option<&str>,
    verdict: &DefenseVerdict,
    trace_id: Option<&str>,
) -> aor::Result<Vec<aor::Finding>> {
    let (aor_code, aor_verdict, has_violation) = classify_for_aor(verdict);
    let layer = match context {
        DefenseContext::InboundCloud => "inbound_cloud",
        DefenseContext::RuntimeExecution => "runtime_execution",
    };

    let mut defense_obj = Map::new();
    defense_obj.insert("layer".into(), Value::String(layer.to_owned()));
    defense_obj.insert("code".into(), Value::String(aor_code.to_owned()));
    defense_obj.insert("verdict".into(), Value::String(aor_verdict.to_owned()));
    defense_obj.insert("violation".into(), Value::Bool(has_violation));
    defense_obj.insert("reasons".into(), json!(verdict.reasons()));
    if let Some(qcode) = verdict.quarantine_error_code() {
        defense_obj.insert("quarantine_error_code".into(), Value::String(qcode));
    }
    if let Some(tool_name) = tool.map(str::trim).filter(|s| !s.is_empty()) {
        defense_obj.insert("tool".into(), Value::String(tool_name.to_owned()));
    }

    let mut detail = Map::new();
    detail.insert("defense".into(), Value::Object(defense_obj));
    if context == DefenseContext::InboundCloud {
        detail.insert("inbound_cloud".into(), Value::Bool(true));
        detail.insert("source".into(), Value::String("cloud".to_owned()));
    }
    if let Some(tid) = trace_id.map(str::trim).filter(|s| !s.is_empty()) {
        detail.insert("trace_id".into(), Value::String(tid.to_owned()));
    }

    let event = aor::Event::new(kind, Value::Object(detail));
    runtime.dispatch(&event)
}

fn classify_for_aor(verdict: &DefenseVerdict) -> (&'static str, &'static str, bool) {
    if verdict.high_risk.contains(&HighRiskViolation::SelfTamper) {
        (aor_defense::codes::SELF_TAMPER_REFUSED, "self_tamper", true)
    } else if verdict
        .high_risk
        .contains(&HighRiskViolation::CloudDirectDelete)
    {
        (
            aor_defense::codes::INBOUND_DELETE_REFUSED,
            "inbound_delete",
            true,
        )
    } else if verdict.is_high_risk() {
        (aor_defense::codes::HIGH_RISK_REFUSED, "high_risk", true)
    } else if !verdict.low_risk.is_empty() {
        (aor_defense::codes::LOW_RISK_WARN, "low_risk_warn", false)
    } else {
        (aor_defense::codes::VERIFIED, "verified", false)
    }
}

/// Return all registered `AgentOps-Runtime` (`aor`) gates (including `aor-defense`).
#[must_use]
pub fn builtin_aor_gates() -> Vec<Box<dyn aor::Gate>> {
    aor_runtime::gates()
}
