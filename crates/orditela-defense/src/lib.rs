//! Dedicated binary-immutable inbound and runtime defense engine for Orditela.
//!
//! All pure shell-clause parsing, binary-immutable high-risk command rules,
//! multi-harness hook payload inspection, anti-self-tamper path matching, and
//! harness wire rendering are delegated to the zero-I/O leaf crate
//! [`aor_defense_core`]. This crate layers host-side symlink-ancestor path
//! canonicalization and Line 4 read-only (`0555`) `PATH` binary defense shims.
#![forbid(unsafe_code)]

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub use aor_defense_core::{
    CommandDefensePolicy, DEFENSE_SHIM_DIR_ENV, DefenseContext, DefenseVerdict, HighRiskViolation,
    HookOutcome, HookWireEvent, LowRiskFinding, LowRiskSignal, ORDITELA_DEFENSE_SHIM_DIR_ENV,
    SelfTamperPolicy, TamperTarget, TamperViolation, ToolInvocation, evaluate_argv,
    evaluate_command, evaluate_high_risk, evaluate_hook_with_scope, evaluate_inbound_payload,
    evaluate_inbound_prompt, evaluate_invocation, evaluate_json, evaluate_permission,
    extract_patch_paths, render_hook_event_outcome, shell,
};
use serde_json::Value;
use thiserror::Error;

/// High-risk binaries wrapped in the protected `0555` `PATH` shim directory.
pub const SHIMMED_BINARIES: &[&str] = &[
    "rm",
    "rmdir",
    "shred",
    "unlink",
    "mkfs",
    "wipefs",
    "fdisk",
    "sfdisk",
    "dd",
    "diskutil",
    "nc",
    "ncat",
    "netcat",
    "socat",
    "ngrok",
    "cloudflared",
    "frpc",
    "bore",
    "localtunnel",
    "ssh",
    "security",
    "crontab",
    "launchctl",
];

/// Errors produced by defense shim installation or execution.
#[derive(Debug, Error)]
pub enum DefenseError {
    #[error("defense blocked `{tool}` ({code}): {detail}")]
    Blocked {
        tool: String,
        code: String,
        detail: String,
    },
    #[error("invalid defense configuration: {0}")]
    InvalidInput(String),
    #[error("system binary `{0}` not found in PATH outside defense shim directory")]
    RealBinaryNotFound(String),
    #[error("defense I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Wire response produced for a `PreToolUse` / `BeforeTool` harness hook.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HookWireOutcome {
    pub exit_code: i32,
    pub stdout_json: Value,
    pub stderr_text: Option<String>,
}

impl From<HookOutcome> for HookWireOutcome {
    fn from(outcome: HookOutcome) -> Self {
        Self {
            exit_code: outcome.exit_code,
            stdout_json: outcome.stdout,
            stderr_text: outcome.stderr,
        }
    }
}

/// Host symlink-ancestor path resolver injected into [`SelfTamperPolicy::with_path_resolver`]
/// so symlinks pointing into protected hook/shim/git directories cannot evade lexical checks.
fn resolve_canonical_ancestor(path: &Path) -> Option<PathBuf> {
    let mut suffix = Vec::new();
    let mut cursor = Some(path);
    while let Some(cur) = cursor {
        if let Ok(canon) = fs::canonicalize(cur) {
            let mut out = canon;
            for part in suffix.into_iter().rev() {
                out.push(part);
            }
            return Some(out);
        }
        if let Some(name) = cur.file_name() {
            suffix.push(name.to_os_string());
            cursor = cur.parent();
        } else {
            break;
        }
    }
    None
}

fn host_self_tamper_policy(workspace_root: Option<&Path>) -> SelfTamperPolicy {
    let mut scope = SelfTamperPolicy::from_env().with_path_resolver(resolve_canonical_ancestor);
    if let Some(ws) = workspace_root {
        scope = scope.with_workspace_root(ws.to_path_buf());
    }
    scope
}

/// Layer 2/4 Process Spawn Gate: evaluate an exact `(program, args)` argv vector
/// before spawning a child process, pairing [`aor_defense_core::evaluate_process_spawn`]
/// with host symlink-aware anti-self-tamper inspection on protected shim/hook paths.
#[must_use]
pub fn evaluate_process_spawn(
    policy: &CommandDefensePolicy,
    program: &str,
    args: &[String],
) -> DefenseVerdict {
    let mut verdict = aor_defense_core::evaluate_process_spawn(policy, program, args);
    let scope = host_self_tamper_policy(None);
    let joined = std::iter::once(program)
        .chain(args.iter().map(String::as_str))
        .collect::<Vec<_>>()
        .join(" ");
    if (!scope.check_command(&joined).is_empty()
        || args.iter().any(|arg| scope.check_path(arg).is_some()))
        && !verdict.high_risk.contains(&HighRiskViolation::SelfTamper)
    {
        verdict.high_risk.push(HighRiskViolation::SelfTamper);
        verdict.high_risk.sort();
        verdict.high_risk.dedup();
    }
    verdict
}

/// Layer 3 `PreToolUse` Hook Gate: inspect a normalized or harness-native hook JSON
/// payload with host symlink-ancestor anti-self-tamper resolution via [`aor_defense_core`].
#[must_use]
pub fn evaluate_hook_payload(
    policy: &CommandDefensePolicy,
    payload: &Value,
    workspace_root: Option<&Path>,
) -> DefenseVerdict {
    let effective_ws = workspace_root.map(Path::to_path_buf).or_else(|| {
        payload
            .get("cwd")
            .or_else(|| payload.get("workspaceRoot"))
            .or_else(|| payload.get("workspace_root"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
    });
    let scope = host_self_tamper_policy(effective_ws.as_deref());
    evaluate_hook_with_scope(policy, payload, &scope)
}

/// Render a harness-accurate `PreToolUse` hook response without auto-approving
/// clean tool calls (delegating directly to [`aor_defense_core::render_hook_outcome`]).
#[must_use]
pub fn render_hook_outcome(harness: Option<&str>, block_reason: Option<&str>) -> HookWireOutcome {
    aor_defense_core::render_hook_outcome(harness, block_reason).into()
}

/// Read a `PreToolUse` hook JSON payload from `reader`, evaluate it against
/// binary-immutable defense + `policy`, and produce the harness-specific [`HookWireOutcome`].
pub fn run_hook_check_reader(
    harness: Option<&str>,
    policy: &CommandDefensePolicy,
    workspace_root: Option<&Path>,
    mut reader: impl Read,
) -> HookWireOutcome {
    let mut raw = String::new();
    if let Err(err) = reader.read_to_string(&mut raw) {
        let msg = format!("Blocked by Orditela defense: failed reading hook payload ({err}).");
        return render_hook_outcome(harness, Some(&msg));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return render_hook_outcome(harness, None);
    }
    let payload: Value = match serde_json::from_str(trimmed) {
        Ok(val) => val,
        Err(_) => {
            return render_hook_outcome(
                harness,
                Some("Blocked by Orditela defense: malformed PreToolUse hook JSON payload."),
            );
        }
    };
    let verdict = evaluate_hook_payload(policy, &payload, workspace_root);
    let reason = verdict.summary_message();
    render_hook_outcome(harness, reason.as_deref())
}

/* ---------------- Line 4: Protected 0555 PATH Defense Shims ---------------- */

/// Install read-only (`0555`) wrapper shims for high-risk system binaries in
/// `shim_dir` delegating through `<defense_exe> <subcommand> <tool> -- "$@"`.
///
/// Locks both each wrapper file and `shim_dir` itself to `0555` on Unix so a
/// child CLI process cannot overwrite, unlink, or replace any shim.
pub fn install_protected_path_shims(
    shim_dir: &Path,
    defense_exe: &Path,
    subcommand: &str,
) -> Result<PathBuf, DefenseError> {
    if !defense_exe.is_absolute() {
        return Err(DefenseError::InvalidInput(
            "defense_exe must be an absolute path".into(),
        ));
    }
    let sub = subcommand.trim();
    if sub.is_empty()
        || !sub
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(DefenseError::InvalidInput(
            "invalid shim subcommand token".into(),
        ));
    }

    if let Ok(meta) = fs::symlink_metadata(shim_dir) {
        if meta.file_type().is_symlink() {
            return Err(DefenseError::InvalidInput(
                "shim_dir must not be a symlink".into(),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(shim_dir, fs::Permissions::from_mode(0o700))?;
        }
    } else {
        fs::create_dir_all(shim_dir)?;
    }

    let exe_str = defense_exe.to_string_lossy();
    for &tool in SHIMMED_BINARIES {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let dst = shim_dir.join(tool);
            if let Ok(meta) = fs::symlink_metadata(&dst) {
                if meta.file_type().is_symlink() {
                    return Err(DefenseError::InvalidInput(format!(
                        "refusing symlinked shim target {}",
                        dst.display()
                    )));
                }
                fs::set_permissions(&dst, fs::Permissions::from_mode(0o700))?;
                fs::remove_file(&dst)?;
            }
            let quoted_exe = posix_single_quote(&exe_str);
            let script = format!("#!/bin/sh\nexec {quoted_exe} {sub} '{tool}' -- \"$@\"\n");
            fs::write(&dst, script.as_bytes())?;
            fs::set_permissions(&dst, fs::Permissions::from_mode(0o555))?;
        }
        #[cfg(windows)]
        {
            let dst = shim_dir.join(format!("{tool}.cmd"));
            if dst.exists() {
                fs::remove_file(&dst)?;
            }
            let script = format!("@echo off\r\n\"{exe_str}\" {sub} {tool} -- %*\r\n");
            fs::write(&dst, script.as_bytes())?;
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(shim_dir, fs::Permissions::from_mode(0o555))?;
    }

    fs::canonicalize(shim_dir).map_err(DefenseError::Io)
}

/// Unlock and remove a `0555` protected shim directory created by
/// [`install_protected_path_shims`] during host cleanup.
pub fn cleanup_protected_path_shims(shim_dir: &Path) -> Result<(), DefenseError> {
    let meta = match fs::symlink_metadata(shim_dir) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(DefenseError::Io(e)),
    };
    if meta.file_type().is_symlink() {
        fs::remove_file(shim_dir)?;
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(shim_dir, fs::Permissions::from_mode(0o700))?;
        for entry in fs::read_dir(shim_dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_symlink() {
                fs::set_permissions(entry.path(), fs::Permissions::from_mode(0o700))?;
            }
        }
    }
    fs::remove_dir_all(shim_dir)?;
    Ok(())
}

/// Prepend `shim_dir` ahead of `current_path` without duplicating existing entries.
#[must_use]
pub fn prepend_shim_dir_to_path(shim_dir: &Path, current_path: Option<&OsStr>) -> OsString {
    let mut paths = Vec::new();
    paths.push(shim_dir.to_path_buf());
    if let Some(existing) = current_path {
        for entry in std::env::split_paths(existing) {
            if entry != shim_dir {
                paths.push(entry);
            }
        }
    }
    std::env::join_paths(paths).unwrap_or_else(|_| shim_dir.as_os_str().to_owned())
}

/// Execute a Line 4 `PATH` defense shim interception for `(tool_name, args)`:
/// 1. Validates `(tool_name, args)` against [`evaluate_process_spawn`].
/// 2. If blocked, refuses immediately with [`DefenseError::Blocked`] (zero spawn).
/// 3. If clean, resolves the real system binary in `PATH` skipping `ORDITELA_DEFENSE_SHIM_DIR`
///    and executes it transparently.
pub fn execute_defense_shim(
    policy: &CommandDefensePolicy,
    tool_name: &str,
    args: &[String],
) -> Result<i32, DefenseError> {
    let verdict = evaluate_process_spawn(policy, tool_name, args);
    if verdict.is_blocked() {
        let code = verdict
            .quarantine_error_code()
            .unwrap_or_else(|| "defense_rejected".to_owned());
        let detail = verdict
            .summary_message()
            .unwrap_or_else(|| "blocked by Orditela defense".to_owned());
        return Err(DefenseError::Blocked {
            tool: tool_name.to_owned(),
            code,
            detail,
        });
    }

    let real_bin = resolve_real_binary_skipping_shims(tool_name)?;
    let status = Command::new(&real_bin)
        .args(args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()?;
    Ok(status.code().unwrap_or(1))
}

fn resolve_real_binary_skipping_shims(tool_name: &str) -> Result<PathBuf, DefenseError> {
    if tool_name.is_empty() || tool_name.contains('/') || tool_name.contains('\\') {
        return Err(DefenseError::InvalidInput(format!(
            "shim tool name '{tool_name}' must be a bare executable name"
        )));
    }
    let active_shim_canon = std::env::var_os(ORDITELA_DEFENSE_SHIM_DIR_ENV)
        .map(PathBuf::from)
        .map(|p| fs::canonicalize(&p).unwrap_or(p));
    let current_exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .map(|p| fs::canonicalize(&p).unwrap_or(p));

    if let Some(path_os) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_os) {
            let dir_canon = fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
            if active_shim_canon.as_ref() == Some(&dir_canon) {
                continue;
            }
            if let Some(found) = candidate_executable_in_dir(&dir, tool_name) {
                if current_exe_dir.as_ref() == Some(&dir_canon) && is_self_shim_script(&found) {
                    continue;
                }
                if is_self_shim_script(&found) {
                    continue;
                }
                return Ok(found);
            }
        }
    }
    Err(DefenseError::RealBinaryNotFound(tool_name.to_owned()))
}

fn candidate_executable_in_dir(dir: &Path, tool_name: &str) -> Option<PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let p = dir.join(tool_name);
        let meta = fs::metadata(&p).ok()?;
        if meta.is_file() && (meta.permissions().mode() & 0o111 != 0) {
            return Some(p);
        }
        None
    }
    #[cfg(windows)]
    {
        for ext in ["exe", "cmd", "bat", "com"] {
            let p = dir.join(format!("{tool_name}.{ext}"));
            if p.is_file() {
                return Some(p);
            }
        }
        let bare = dir.join(tool_name);
        bare.is_file().then_some(bare)
    }
}

fn is_self_shim_script(path: &Path) -> bool {
    let Ok(mut file) = fs::File::open(path) else {
        return false;
    };
    let mut head = [0u8; 256];
    let Ok(n) = file.read(&mut head) else {
        return false;
    };
    let text = String::from_utf8_lossy(&head[..n]);
    text.contains("defense-shim")
}

#[cfg(unix)]
fn posix_single_quote(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('\'');
    for ch in raw.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}
