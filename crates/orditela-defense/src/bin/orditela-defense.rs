//! Standalone CLI entrypoint for `orditela-defense`:
//! - `orditela-defense hook-check [--harness <id>] [--workspace-root <dir>]`
//! - `orditela-defense defense-shim <tool> [--] <args...>`
//! - `orditela-defense check [--inbound|--runtime] <text...>`
#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use orditela_defense::{
    CommandDefensePolicy, DefenseContext, DefenseError, execute_defense_shim, run_hook_check_reader,
};

fn write_stdout_line(line: &str) -> io::Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(line.as_bytes())?;
    out.write_all(b"\n")?;
    out.flush()
}

fn write_stderr_line(line: &str) {
    eprintln!("{line}");
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("hook-check" | "defense-hook") => run_hook(&args[1..]),
        Some("defense-shim" | "shim") => run_shim(&args[1..]),
        Some("check") => run_check(&args[1..]),
        _ => {
            write_stderr_line(
                "Usage:\n  orditela-defense hook-check [--harness <id>] [--workspace-root <dir>]\n  orditela-defense defense-shim <tool> [--] <args...>\n  orditela-defense check [--inbound|--runtime] <command...>",
            );
            ExitCode::from(64)
        }
    }
}

fn run_hook(args: &[String]) -> ExitCode {
    let mut harness: Option<String> = None;
    let mut workspace_root: Option<PathBuf> = None;
    let mut idx = 0usize;
    while let Some(arg) = args.get(idx) {
        match arg.as_str() {
            "--harness" => {
                if let Some(val) = args.get(idx + 1) {
                    harness = Some(val.clone());
                    idx += 2;
                    continue;
                }
            }
            "--workspace-root" => {
                if let Some(val) = args.get(idx + 1) {
                    workspace_root = Some(PathBuf::from(val));
                    idx += 2;
                    continue;
                }
            }
            _ => {
                if let Some(val) = arg.strip_prefix("--harness=") {
                    harness = Some(val.to_owned());
                } else if let Some(val) = arg.strip_prefix("--workspace-root=") {
                    workspace_root = Some(PathBuf::from(val));
                }
            }
        }
        idx += 1;
    }

    let policy = CommandDefensePolicy::default();
    let outcome = run_hook_check_reader(
        harness.as_deref(),
        &policy,
        workspace_root.as_deref(),
        io::stdin().lock(),
    );
    if let Some(err_text) = &outcome.stderr_text {
        write_stderr_line(err_text);
    }
    if let Ok(json_line) = serde_json::to_string(&outcome.stdout_json)
        && write_stdout_line(&json_line).is_err()
    {
        return ExitCode::from(2);
    }
    u8::try_from(outcome.exit_code)
        .map(ExitCode::from)
        .unwrap_or_else(|_| ExitCode::from(2))
}

fn run_shim(args: &[String]) -> ExitCode {
    let Some((tool, rest)) = args.split_first() else {
        write_stderr_line("orditela-defense defense-shim requires <tool>");
        return ExitCode::from(64);
    };
    let tool_args = if rest.first().is_some_and(|a| a == "--") {
        &rest[1..]
    } else {
        rest
    };
    let shim_policy = CommandDefensePolicy {
        enabled: false,
        ..CommandDefensePolicy::default()
    };
    match execute_defense_shim(&shim_policy, tool, tool_args) {
        Ok(code) => u8::try_from(code.clamp(0, 255))
            .map(ExitCode::from)
            .unwrap_or(ExitCode::FAILURE),
        Err(DefenseError::Blocked { tool, code, detail }) => {
            write_stderr_line(&format!(
                "[orditela-defense] blocked `{tool}` ({code}): {detail}"
            ));
            ExitCode::from(126)
        }
        Err(other) => {
            write_stderr_line(&format!("[orditela-defense] {other}"));
            ExitCode::from(127)
        }
    }
}

fn run_check(args: &[String]) -> ExitCode {
    let mut ctx = DefenseContext::RuntimeExecution;
    let mut idx = 0usize;
    if let Some(flag) = args.first() {
        match flag.as_str() {
            "--inbound" => {
                ctx = DefenseContext::InboundCloud;
                idx = 1;
            }
            "--runtime" => {
                ctx = DefenseContext::RuntimeExecution;
                idx = 1;
            }
            _ => {}
        }
    }
    let text = args[idx..].join(" ");
    let verdict = CommandDefensePolicy::default().evaluate(ctx, &text);
    if let Ok(out) = serde_json::to_string(&verdict)
        && write_stdout_line(&out).is_err()
    {
        return ExitCode::from(2);
    }
    if verdict.is_blocked() {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    }
}
