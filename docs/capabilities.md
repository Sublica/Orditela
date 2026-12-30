# Capability index

Start with the [README](../README.md). Run `orditela integrity list` to see the local capabilities. For `hash`, `check`, `write`, `verify` and `lookup`, see the [framework guide](framework.md). It also shows how a separate Rust caller in this package reuses `orditela_local::integrity` and how to compose capabilities with `orditela_sdk::capability`.

**Composable** marks a capability wired into the local integrity composition. **Work** marks an `orditela work` path. **Indirect** means a dependency uses only part of the component. The entry column describes each component's own interface, not additional Orditela commands.

These labels describe connections, not live model runs. Keep permissions and receipts with the host. If an outcome is unknown, look up the original action rather than repeating it.

## Agent sessions and context

| Capability | Entry and prerequisites | Connection |
|---|---|---|
| A4AA · native sessions | Use `a4aa::Adapter` with a provider card and `SessionRequest`. The selected CLI must be installed and authorized. | **Work** · native turns on macOS/Linux use the Codex or Claude card. No other card is implied. |
| ACOP · history types | Core session history structures consumed by the adapter layer. | **Indirect** · A4AA uses core types, not a complete history transfer. |
| AHE · event hooks | Hook installation definitions consumed by the adapter layer for supported harnesses. | **Indirect** · A4AA uses installation support, not proof of enforcement. |
| token-usage-detector · usage signals | Token and usage signal extraction within native adapter responses. | **Indirect** · A4AA uses the detector, not an external accounting pipeline. |

## Coordination and integrity

| Capability | Entry and prerequisites | Connection |
|---|---|---|
| Coordination · claims and receipts | Embedded rusqlite SQLite WAL store in the private job state directory. Retain the original store, command ID and attempt identity for lookup. | **Composable** · claim the original command and record its receipt. **Work** · coordinated claims and settlement. A claim alone does not prove completion. |
| Resource conflicts · local dispatch policy | In-process comparison of requested resources with active local work and file lock contention. Stop on refusal. | **Composable** · local resource check. **Work** · coordinated dispatch and separate file publication checks. A pass is not a claim. |
| Deterministic policy graph admission | `orditela_evolution::GraphPolicy` with `orditela-policy-ir`/`orditela-policy-eval`; supply canonical JSON IR and an explicit budget. | **Composable** · deterministic static verifier and bounded evaluator for trusted-host policy decisions. Admission is not permission to execute a channel. |
| Bounded Wasm policy evaluation | `orditela_evolution::WasmPolicy` (re-exported via `orditela_sdk::policy::PolicyHook`); zero host imports, fuel-metered and memory-capped `wasmi` evaluation. | **Composable** · deterministic channel selector with static import rejection and bounds-checked eligibility. |
| Three-tier autonomous self-evolution guard | `orditela_evolution::gate` (re-exported via `orditela_sdk::evolution`) and `orditela-shim` JSON-RPC `evolution.evaluate` / `evolution.promote` over `$ORDITELA_HOME/shim.sock`. | **Composable** · hard-rejects frozen microkernel path edits and traversals, runs deterministic gate pipelines in isolated `CowSnapshot`/`ConfinedRoot` workspaces inheriting `EnvPolicy::Inherit`, auto-promotes verified development branches (`nightly`, `feat/*`), and blocks protected release branches (`main`, `master`, `release`, `production`) until verified human approval is supplied. |
| Embedded host SDK & local shim IPC | `orditela_sdk::host::LocalKernel` (`CapId`, single-ledger `Unsent`/`InDoubt`/`Settled`, `EnvPolicy::Inherit`, `WriteBoundary`) and `orditela_sdk::ipc::LocalShimClient` / `orditela-shim serve` over `$ORDITELA_HOME/shim.sock`. | **Composable** · host-neutral in-process Rust API and persistent local Unix-domain-socket JSON-RPC 2.0 daemon with bounded-cursor replay, `yield`/`resume`, and graceful idle drain. |
| Binary-immutable defense & `0555` `PATH` shims | `orditela-defense` (re-exported as `orditela_sdk::defense`) delegating pure lexical/rule/hook evaluation to `aor-defense-core` and layering host symlink-ancestor resolution plus Line 4 read-only `0555` `PATH` binary shims. | **Composable** · compiled unconditionally into every `orditela-sdk` profile (`--no-default-features`, `core-runner`, `terminal-full`) and `orditela-driver`. |
| `core-runner` & `terminal-full` (`AgentOpsLayout`) profiles | `orditela_sdk::runner::CoreRunner` (`core-runner`) and `orditela_sdk::agentops::AgentOpsLayout` (`terminal-full`: `aor`, `aor-defense`, `aor-runtime`, `aor-store`, `acativa`, `telostate`, `nomosica`). | **Composable** · slim `core-runner` excludes `AgentOps` and IPC crates; `terminal-full` records `orditela-defense` decisions as digest-bound `aor-defense` artifacts and chained SQLite observations. |
