//! Bounded, zero-import WebAssembly policy evaluation over `wasmi`.
//!
//! A Wasm policy module is admitted statically before any evaluation:
//! 1. the module must pass WebAssembly validation;
//! 2. it must declare **zero imports** (no filesystem, network, clock,
//!    randomness, or host environment access);
//! 3. it must export a deterministic selector `select(i64, i32) -> i32`.
//!
//! Every evaluation runs in a fresh `wasmi::Store` with an explicit fuel
//! budget and linear-memory ceiling. Eligibility remains host authority:
//! an out-of-range channel index returned by the module is refused rather
//! than clamped.

use std::fmt;
use std::sync::OnceLock;

use sha2::{Digest, Sha256};
use wasmi::{Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder};

fn shared_engine() -> &'static Engine {
    static ENGINE: OnceLock<Engine> = OnceLock::new();
    ENGINE.get_or_init(|| {
        let mut config = Config::default();
        config.consume_fuel(true);
        Engine::new(&config)
    })
}

fn shared_empty_linker() -> &'static Linker<StoreLimits> {
    static LINKER: OnceLock<Linker<StoreLimits>> = OnceLock::new();
    LINKER.get_or_init(|| Linker::<StoreLimits>::new(shared_engine()))
}

/// Exported entrypoint name required on every admitted Wasm policy module.
pub const SELECT_EXPORT: &str = "select";

/// Static resource ceiling applied to one Wasm policy evaluation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WasmBudget {
    /// Maximum `wasmi` fuel units consumable by one evaluation.
    pub fuel_limit: u64,
    /// Maximum linear memory (in bytes) the module may grow to.
    pub max_memory_bytes: usize,
}

impl Default for WasmBudget {
    fn default() -> Self {
        Self::build_class()
    }
}

impl WasmBudget {
    /// Default bounded policy class: 100,000 fuel instructions and 1 MiB RAM.
    pub const fn build_class() -> Self {
        Self {
            fuel_limit: 100_000,
            max_memory_bytes: 1024 * 1024,
        }
    }

    /// Validate that both budget dimensions are strictly positive.
    pub fn validate(self) -> Result<(), WasmPolicyError> {
        if self.fuel_limit == 0 || self.max_memory_bytes == 0 {
            return Err(WasmPolicyError::InvalidBudget);
        }
        Ok(())
    }
}

/// Deterministic decision audit record produced by one Wasm policy evaluation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WasmDecision {
    pub channel: String,
    pub digest: String,
    pub fuel_consumed: u64,
}

/// Why a Wasm policy module was refused at admission or evaluation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WasmPolicyError {
    InvalidBudget,
    InvalidModule(String),
    AmbientImportsForbidden(String),
    MissingSelectExport,
    InvalidSelectSignature,
    EmptyEligibleList,
    InstantiationFailed(String),
    FuelExhausted,
    Trap(String),
    OutOfBoundsSelection { index: i32, eligible_len: usize },
}

impl fmt::Display for WasmPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBudget => f.write_str("wasm policy budget must be non-zero"),
            Self::InvalidModule(msg) => write!(f, "invalid wasm policy module: {msg}"),
            Self::AmbientImportsForbidden(name) => {
                write!(f, "wasm policy module declares forbidden import '{name}'")
            }
            Self::MissingSelectExport => {
                write!(f, "wasm policy module must export '{SELECT_EXPORT}'")
            }
            Self::InvalidSelectSignature => write!(
                f,
                "wasm policy '{SELECT_EXPORT}' export must have signature (i64, i32) -> i32"
            ),
            Self::EmptyEligibleList => f.write_str("eligible channel list must not be empty"),
            Self::InstantiationFailed(msg) => {
                write!(f, "wasm policy instantiation failed: {msg}")
            }
            Self::FuelExhausted => f.write_str("wasm policy exceeded fuel budget"),
            Self::Trap(msg) => write!(f, "wasm policy trapped during evaluation: {msg}"),
            Self::OutOfBoundsSelection {
                index,
                eligible_len,
            } => write!(
                f,
                "wasm policy returned out-of-bounds channel index {index} for {eligible_len} eligible channels"
            ),
        }
    }
}

impl std::error::Error for WasmPolicyError {}

/// An admitted, immutable, zero-import WebAssembly policy module.
#[derive(Clone, Debug)]
pub struct WasmPolicy {
    module: Module,
    budget: WasmBudget,
    fingerprint: String,
}

impl WasmPolicy {
    /// Validate and admit raw WebAssembly binary bytes under `budget`.
    pub fn load_bytes(bytes: &[u8], budget: WasmBudget) -> Result<Self, WasmPolicyError> {
        budget.validate()?;
        let engine = shared_engine();
        let module = Module::new(engine, bytes)
            .map_err(|e| WasmPolicyError::InvalidModule(e.to_string()))?;

        // Enforce zero ambient authority: no host imports are permitted.
        if let Some(import) = module.imports().next() {
            return Err(WasmPolicyError::AmbientImportsForbidden(format!(
                "{}::{}",
                import.module(),
                import.name()
            )));
        }

        // Verify the required deterministic `select(i64, i32) -> i32` export.
        let select_export = module
            .exports()
            .find(|export| export.name() == SELECT_EXPORT)
            .ok_or(WasmPolicyError::MissingSelectExport)?;
        let Some(func_type) = select_export.ty().func() else {
            return Err(WasmPolicyError::InvalidSelectSignature);
        };
        if func_type.params() != [wasmi::ValType::I64, wasmi::ValType::I32]
            || func_type.results() != [wasmi::ValType::I32]
        {
            return Err(WasmPolicyError::InvalidSelectSignature);
        }

        let fingerprint = format!("{:x}", Sha256::digest(bytes));
        Ok(Self {
            module,
            budget,
            fingerprint,
        })
    }

    /// Lowercase SHA-256 fingerprint of the admitted Wasm module bytes.
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Budget bound to this admitted policy.
    pub fn budget(&self) -> WasmBudget {
        self.budget
    }

    /// Deterministically select one channel from `eligible` given `condition_hash`.
    pub fn select_channel(
        &self,
        condition_hash: u64,
        eligible: &[String],
    ) -> Result<(String, WasmDecision), WasmPolicyError> {
        if eligible.is_empty() {
            return Err(WasmPolicyError::EmptyEligibleList);
        }
        let eligible_len =
            i32::try_from(eligible.len()).map_err(|_| WasmPolicyError::OutOfBoundsSelection {
                index: -1,
                eligible_len: eligible.len(),
            })?;

        let limits = StoreLimitsBuilder::new()
            .memory_size(self.budget.max_memory_bytes)
            .build();
        let mut store: Store<StoreLimits> = Store::new(shared_engine(), limits);
        store.limiter(|state| state);
        store
            .set_fuel(self.budget.fuel_limit)
            .map_err(|e| WasmPolicyError::Trap(e.to_string()))?;

        let instance = shared_empty_linker()
            .instantiate_and_start(&mut store, &self.module)
            .map_err(|e| WasmPolicyError::InstantiationFailed(e.to_string()))?;
        let select = instance
            .get_typed_func::<(i64, i32), i32>(&store, SELECT_EXPORT)
            .map_err(|_| WasmPolicyError::InvalidSelectSignature)?;

        let index = match select.call(&mut store, (condition_hash as i64, eligible_len)) {
            Ok(idx) => idx,
            Err(err) => {
                if err
                    .as_trap_code()
                    .is_some_and(|code| code == wasmi::TrapCode::OutOfFuel)
                    || store.get_fuel().unwrap_or(0) == 0
                {
                    return Err(WasmPolicyError::FuelExhausted);
                }
                return Err(WasmPolicyError::Trap(err.to_string()));
            }
        };

        let remaining = store.get_fuel().unwrap_or(0);
        let fuel_consumed = self.budget.fuel_limit.saturating_sub(remaining);

        let Ok(usize_idx) = usize::try_from(index) else {
            return Err(WasmPolicyError::OutOfBoundsSelection {
                index,
                eligible_len: eligible.len(),
            });
        };
        let Some(selected) = eligible.get(usize_idx) else {
            return Err(WasmPolicyError::OutOfBoundsSelection {
                index,
                eligible_len: eligible.len(),
            });
        };

        let mut hasher = Sha256::new();
        hasher.update(self.fingerprint.as_bytes());
        hasher.update(b":");
        hasher.update(condition_hash.to_le_bytes());
        hasher.update(b":");
        hasher.update(eligible_len.to_le_bytes());
        hasher.update(b":");
        hasher.update(selected.as_bytes());
        let digest = format!("{:x}", hasher.finalize());

        Ok((
            selected.clone(),
            WasmDecision {
                channel: selected.clone(),
                digest,
                fuel_consumed,
            },
        ))
    }
}

/// Deterministic 64-bit condition hash derived from UTF-8 condition text.
pub fn hash_condition(condition: &str) -> u64 {
    let digest = Sha256::digest(condition.as_bytes());
    u64::from_le_bytes(digest[..8].try_into().expect("sha256 has at least 8 bytes"))
}
