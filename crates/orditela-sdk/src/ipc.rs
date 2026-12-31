//! Local persistent Unix-domain-socket JSON-RPC 2.0 daemon and client
//! connector over `$ORDITELA_HOME`.
//!
//! Enables any local host process to:
//! - auto-start or attach to a persistent `orditela-shim` runtime over
//!   `<home>/shim.sock` (`0700` home directory, `shim.lock` flock, monotonic
//!   `shim.meta.json` generation);
//! - submit supervised local child processes inheriting the caller's full real
//!   user environment by default while enforcing write boundaries and memory caps;
//! - stream or poll bounded-cursor `SupervisionEvent`s without missing or
//!   duplicating events across client disconnects or restarts;
//! - durably `yield` / `resume` tasks across client restarts without killing
//!   active runs;
//! - gracefully drain on explicit request or idle timeout.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use orditela_core::{EffectId, WakeCondition, YieldReason};
use orditela_evolution::GraphPolicy;
use orditela_policy_eval::Budget;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::evolution::{
    EvolutionPromoteRequest, EvolutionReceipt, EvolutionRequest, HumanApprovalToken, KernelSink,
    named_evolution_gates, run_evolution_pipeline,
};
use crate::host::{
    EffectIdWire, EffectState, EnvPolicy, HostError, LocalKernel, SupervisionEvent,
    SupervisionEventKind, TaskSnapshot, TaskSpec, TaskState, WakeConditionWire, YieldReasonWire,
    decode_task_spec_value, ensure_private_dir, now_unix_ms, spawn_supervised_process,
};
use crate::layerfs::{GcPolicy, LayerStore};
use crate::policy::named_graph_preset_json;

/// Environment variable selecting the Orditela local runtime home directory.
pub const ORDITELA_HOME_ENV: &str = "ORDITELA_HOME";
/// Environment variable overriding the `orditela-shim` binary path for auto-start.
pub const ORDITELA_SHIM_BIN_ENV: &str = "ORDITELA_SHIM_BIN";
/// Wire protocol version for JSON-RPC 2.0 over `shim.sock`.
pub const PROTOCOL_VERSION: u32 = 1;

const SOCKET_NAME: &str = "shim.sock";
const LOCK_NAME: &str = "shim.lock";
const META_NAME: &str = "shim.meta.json";
const PIPE_READ_CHUNK: usize = 16 * 1024;
const PIPE_COALESCE_BYTES: usize = 64 * 1024;
const PIPE_FLUSH_WINDOW: Duration = Duration::from_millis(25);
const POLICY_CACHE_CAPACITY: usize = 64;

/// Resolve the default `$ORDITELA_HOME` directory.
/// Honors `$ORDITELA_HOME` first, then `$XDG_RUNTIME_DIR/orditela`, then a
/// user-scoped temp directory. Never touches unrelated application directories.
pub fn default_home() -> PathBuf {
    if let Some(dir) = std::env::var_os(ORDITELA_HOME_ENV)
        && !dir.is_empty()
    {
        return PathBuf::from(dir);
    }
    if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR")
        && !runtime.is_empty()
    {
        return PathBuf::from(runtime).join("orditela");
    }
    let user: String = std::env::var("USER")
        .unwrap_or_else(|_| "user".to_owned())
        .chars()
        .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '_' })
        .collect();
    std::env::temp_dir().join(format!("orditela-home-{user}"))
}

/// Errors returned by [`LocalShimClient`] and [`LocalShimServer`].
#[derive(Debug)]
pub enum IpcError {
    Io(io::Error),
    Host(HostError),
    Busy,
    DaemonUnavailable(String),
    Rpc { code: i32, message: String },
    Protocol(String),
}

impl fmt::Display for IpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "ipc i/o error: {err}"),
            Self::Host(err) => write!(f, "host error: {err}"),
            Self::Busy => f.write_str("another shim daemon already owns this ORDITELA_HOME"),
            Self::DaemonUnavailable(msg) => write!(f, "shim daemon unavailable: {msg}"),
            Self::Rpc { code, message } => write!(f, "rpc error ({code}): {message}"),
            Self::Protocol(msg) => write!(f, "ipc protocol error: {msg}"),
        }
    }
}

impl std::error::Error for IpcError {}

impl From<io::Error> for IpcError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<HostError> for IpcError {
    fn from(value: HostError) -> Self {
        Self::Host(value)
    }
}

/// Configuration for connecting to or auto-starting a local persistent shim.
#[derive(Clone, Debug)]
pub struct ShimConnectConfig {
    pub home: PathBuf,
    pub shim_binary: Option<PathBuf>,
    pub idle_timeout: Duration,
    pub connect_timeout: Duration,
}

impl ShimConnectConfig {
    /// Default connection configuration targeting `home`.
    pub fn for_home(home: impl Into<PathBuf>) -> Self {
        Self {
            home: home.into(),
            shim_binary: None,
            idle_timeout: Duration::from_secs(300),
            connect_timeout: Duration::from_secs(5),
        }
    }
}

/// Metadata reported by `shim.ping` and recorded in `shim.meta.json`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ShimInfo {
    pub pid: u32,
    pub generation: u64,
    pub protocol_version: u32,
    pub home: PathBuf,
    pub active_tasks: usize,
    pub idle_timeout_ms: u64,
}

/// Bounded page of supervision events returned by `task.events`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EventsPage {
    pub events: Vec<SupervisionEvent>,
    pub next_cursor: u64,
    pub done: bool,
}

/// Response from `shim.drain`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DrainStatus {
    pub draining: bool,
    pub active_tasks: usize,
}

/// Response from `policy.evaluate`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PolicyEvalResult {
    pub channel: String,
    pub digest: String,
    pub steps: u64,
    pub peak_memory_bytes: u64,
}

#[derive(Serialize, Deserialize)]
struct MetaRecord {
    pid: u32,
    generation: u64,
    protocol_version: u32,
    started_at_ms: u64,
}

#[derive(Deserialize)]
struct JsonRpcRequest {
    #[allow(dead_code)]
    jsonrpc: String,
    id: Value,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcErrorObj>,
}

#[derive(Serialize, Deserialize)]
struct JsonRpcErrorObj {
    code: i32,
    message: String,
}

struct ActiveRun {
    cancel_flag: Arc<AtomicBool>,
}

/// Bounded LRU cache of admitted [`GraphPolicy`] instances keyed by
/// `SHA-256(graph_json)` so repeated `policy.evaluate` RPCs skip JSON parsing
/// and DAG admission.
#[derive(Default)]
struct PolicyCache {
    order: VecDeque<[u8; 32]>,
    entries: BTreeMap<[u8; 32], Arc<GraphPolicy>>,
}

impl PolicyCache {
    fn get_or_admit(&mut self, graph_json: &str) -> Result<Arc<GraphPolicy>, String> {
        let key: [u8; 32] = Sha256::digest(graph_json.as_bytes()).into();
        if let Some(policy) = self.entries.get(&key).cloned() {
            if let Some(pos) = self.order.iter().position(|k| *k == key) {
                self.order.remove(pos);
            }
            self.order.push_back(key);
            return Ok(policy);
        }
        let admitted = Arc::new(
            GraphPolicy::load_json(graph_json, Budget::build_class()).map_err(|e| e.to_string())?,
        );
        if self.entries.len() >= POLICY_CACHE_CAPACITY
            && let Some(evicted) = self.order.pop_front()
        {
            self.entries.remove(&evicted);
        }
        self.order.push_back(key);
        self.entries.insert(key, admitted.clone());
        Ok(admitted)
    }
}

struct DaemonState {
    home: PathBuf,
    generation: u64,
    idle_timeout_ms: u64,
    kernel: Mutex<LocalKernel>,
    active_runs: Mutex<BTreeMap<String, ActiveRun>>,
    policy_cache: Mutex<PolicyCache>,
    in_flight_rpcs: AtomicUsize,
    draining: AtomicBool,
    shutdown: AtomicBool,
    last_activity_ms: AtomicU64,
    event_cv_mu: Mutex<u64>,
    event_cv: Condvar,
    watchdog_mu: Mutex<()>,
    watchdog_cv: Condvar,
    shutdown_tx: Mutex<Option<OwnedFd>>,
}

impl DaemonState {
    fn touch(&self) {
        self.last_activity_ms.store(now_unix_ms(), Ordering::SeqCst);
    }

    fn notify_event(&self, seq: u64) {
        let mut guard = self
            .event_cv_mu
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let next = (*guard).max(seq).max(guard.saturating_add(1));
        *guard = next;
        self.event_cv.notify_all();
    }

    fn notify_watchdog(&self) {
        let _guard = self
            .watchdog_mu
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.watchdog_cv.notify_all();
    }

    fn signal_shutdown_pipe(&self) {
        if let Some(fd) = self
            .shutdown_tx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            && rustix::io::write(fd, &[1u8]).is_err()
        {
            eprintln!("orditela: rustix::io::write failed");
        }
    }

    fn notify_all_waiters(&self) {
        {
            let mut guard = self
                .event_cv_mu
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard = guard.saturating_add(1);
            self.event_cv.notify_all();
        }
        self.notify_watchdog();
        if self.shutdown.load(Ordering::SeqCst) {
            self.signal_shutdown_pipe();
        }
    }

    fn active_count(&self) -> usize {
        self.active_runs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    fn info(&self) -> ShimInfo {
        ShimInfo {
            pid: std::process::id(),
            generation: self.generation,
            protocol_version: PROTOCOL_VERSION,
            home: self.home.clone(),
            active_tasks: self.active_count(),
            idle_timeout_ms: self.idle_timeout_ms,
        }
    }
}

/// Handle to an in-process local shim server (useful for embedded hosts and
/// integration tests). Dropping requests graceful shutdown and joins the
/// listener thread.
pub struct LocalShimServer {
    home: PathBuf,
    generation: u64,
    state: Arc<DaemonState>,
    listener_thread: Option<JoinHandle<()>>,
}

impl LocalShimServer {
    /// Start a persistent UDS JSON-RPC server in a background thread inside the
    /// current process, bound to `home/shim.sock`.
    pub fn start(home: impl Into<PathBuf>, idle_timeout: Duration) -> Result<Self, IpcError> {
        let home_input = home.into();
        let bound = bind_server(&home_input, idle_timeout)?;
        let home = bound.home.clone();
        let generation = bound.state.generation;
        let state = bound.state.clone();
        let listener_thread = thread::spawn(move || {
            run_accept_loop(bound);
        });
        Ok(Self {
            home,
            generation,
            state,
            listener_thread: Some(listener_thread),
        })
    }

    /// Run the UDS JSON-RPC daemon synchronously until drained or idle timeout.
    /// Invoked by `orditela-shim serve --home DIR [--idle-timeout-ms MS]`.
    pub fn serve_blocking(
        home: impl Into<PathBuf>,
        idle_timeout: Duration,
    ) -> Result<(), IpcError> {
        let home_input = home.into();
        let bound = bind_server(&home_input, idle_timeout)?;
        run_accept_loop(bound);
        Ok(())
    }

    pub fn home(&self) -> &Path {
        &self.home
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Mint a verifiable human release-approval token bound to `(branch,
    /// candidate_sha256)` using this server's persistent `$ORDITELA_HOME`
    /// approval authority.
    pub fn issue_release_approval(
        &self,
        approver: &str,
        branch: &str,
        candidate_sha256: &str,
    ) -> Result<HumanApprovalToken, IpcError> {
        let mut kernel = self
            .state
            .kernel
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(kernel.issue_operator_release_approval(approver, branch, candidate_sha256)?)
    }

    /// Permanently revoke a previously issued human release-approval token.
    pub fn revoke_release_approval(&self, token_sha256: &str) -> Result<(), IpcError> {
        let mut kernel = self
            .state
            .kernel
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(kernel.revoke_release_approval(token_sha256)?)
    }

    pub fn shutdown(&mut self) {
        self.state.draining.store(true, Ordering::SeqCst);
        self.state.shutdown.store(true, Ordering::SeqCst);
        self.state.notify_all_waiters();
        self.state.signal_shutdown_pipe();
        if let Some(handle) = self.listener_thread.take()
            && handle.join().is_err()
        {
            eprintln!("worker thread panicked");
        }
    }
}

impl Drop for LocalShimServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct BoundServer {
    home: PathBuf,
    _lock: File,
    listener: UnixListener,
    bound_sock_identity: Option<(u64, u64)>,
    shutdown_rx: OwnedFd,
    state: Arc<DaemonState>,
}

fn bind_server(home_input: &Path, idle_timeout: Duration) -> Result<BoundServer, IpcError> {
    let home = ensure_private_dir(home_input)?;
    let lock_path = home.join(LOCK_NAME);
    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&lock_path)?;
    lock_file.try_lock().map_err(|err| match err {
        std::fs::TryLockError::WouldBlock => IpcError::Busy,
        std::fs::TryLockError::Error(io_err) => IpcError::Io(io_err),
    })?;

    let mut kernel = LocalKernel::open(&home)?;
    let generation = kernel.bump_generation()?;

    // Sweep stale ephemeral `cow/*` overlays left behind by any prior crash.
    if let Ok(mut layer_store) = LayerStore::open(&home)
        && layer_store
            .sweep_stale_workspaces(&BTreeSet::new())
            .is_err()
    {
        eprintln!("orditela: sweep_stale_workspaces failed");
    }

    let sock_path = home.join(SOCKET_NAME);
    if sock_path.exists()
        && let Err(error) = fs::remove_file(&sock_path)
        && error.kind() != std::io::ErrorKind::NotFound
    {
        eprintln!("cleanup failed: {}", error.kind());
    }
    let listener = UnixListener::bind(&sock_path)?;
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600))?;
    let bound_sock_identity = fs::metadata(&sock_path).ok().map(|m| (m.dev(), m.ino()));
    listener.set_nonblocking(true)?;
    let (shutdown_rx, shutdown_tx) =
        rustix::pipe::pipe().map_err(|e| IpcError::Io(io::Error::from(e)))?;

    let meta = MetaRecord {
        pid: std::process::id(),
        generation,
        protocol_version: PROTOCOL_VERSION,
        started_at_ms: now_unix_ms(),
    };
    let meta_tmp = home.join(format!("{META_NAME}.tmp"));
    let meta_bytes =
        serde_json::to_vec_pretty(&meta).map_err(|e| IpcError::Protocol(e.to_string()))?;
    fs::write(&meta_tmp, meta_bytes)?;
    fs::set_permissions(&meta_tmp, fs::Permissions::from_mode(0o600))?;
    fs::rename(&meta_tmp, home.join(META_NAME))?;

    let state = Arc::new(DaemonState {
        home: home.clone(),
        generation,
        idle_timeout_ms: u64::try_from(idle_timeout.as_millis()).unwrap_or(u64::MAX),
        kernel: Mutex::new(kernel),
        active_runs: Mutex::new(BTreeMap::new()),
        policy_cache: Mutex::new(PolicyCache::default()),
        in_flight_rpcs: AtomicUsize::new(0),
        draining: AtomicBool::new(false),
        shutdown: AtomicBool::new(false),
        last_activity_ms: AtomicU64::new(now_unix_ms()),
        event_cv_mu: Mutex::new(0),
        event_cv: Condvar::new(),
        watchdog_mu: Mutex::new(()),
        watchdog_cv: Condvar::new(),
        shutdown_tx: Mutex::new(Some(shutdown_tx)),
    });

    Ok(BoundServer {
        home,
        _lock: lock_file,
        listener,
        bound_sock_identity,
        shutdown_rx,
        state,
    })
}

fn run_accept_loop(bound: BoundServer) {
    let BoundServer {
        home,
        _lock,
        listener,
        bound_sock_identity,
        shutdown_rx,
        state,
    } = bound;
    let sock_path = home.join(SOCKET_NAME);
    // Event-driven watchdog for graceful idle drain and explicit drain completion
    // (zero periodic spin while active tasks run or when idle timeout is disabled).
    let watchdog_handle = {
        let state = state.clone();
        thread::spawn(move || {
            let mut guard = state
                .watchdog_mu
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            loop {
                if state.shutdown.load(Ordering::SeqCst) {
                    break;
                }
                let active = state.active_count();
                let in_flight = state.in_flight_rpcs.load(Ordering::SeqCst);
                let draining = state.draining.load(Ordering::SeqCst);
                if draining && active == 0 && in_flight == 0 {
                    state.shutdown.store(true, Ordering::SeqCst);
                    drop(guard);
                    state.notify_all_waiters();
                    state.signal_shutdown_pipe();
                    break;
                }
                if active > 0 || in_flight > 0 || state.idle_timeout_ms == 0 {
                    guard = state
                        .watchdog_cv
                        .wait(guard)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    continue;
                }
                let elapsed =
                    now_unix_ms().saturating_sub(state.last_activity_ms.load(Ordering::SeqCst));
                if elapsed >= state.idle_timeout_ms {
                    state.draining.store(true, Ordering::SeqCst);
                    state.shutdown.store(true, Ordering::SeqCst);
                    drop(guard);
                    state.notify_all_waiters();
                    state.signal_shutdown_pipe();
                    break;
                }
                let remaining = Duration::from_millis(state.idle_timeout_ms - elapsed);
                let (next_guard, _) = state
                    .watchdog_cv
                    .wait_timeout(guard, remaining)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard = next_guard;
            }
        })
    };

    // Non-blocking poll on `(listener, shutdown_rx)` with a 500 ms bound so
    // unlinking `--home` / `shim.sock` is detected immediately and can never
    // leave the daemon permanently blocked in `__accept`.
    let poll_timeout = Timespec {
        tv_sec: 0,
        tv_nsec: 500_000_000,
    };
    loop {
        if state.shutdown.load(Ordering::SeqCst) {
            break;
        }
        if let Some(expected_id) = bound_sock_identity {
            let current_id = fs::metadata(&sock_path).ok().map(|m| (m.dev(), m.ino()));
            if current_id != Some(expected_id) {
                state.draining.store(true, Ordering::SeqCst);
                state.shutdown.store(true, Ordering::SeqCst);
                state.notify_all_waiters();
                break;
            }
        }
        let mut fds = [
            PollFd::new(&listener, PollFlags::IN),
            PollFd::new(&shutdown_rx, PollFlags::IN),
        ];
        match poll(&mut fds, Some(&poll_timeout)) {
            Ok(_) => {}
            Err(rustix::io::Errno::INTR) => continue,
            Err(_) => break,
        }
        if state.shutdown.load(Ordering::SeqCst) || fds[1].revents().contains(PollFlags::IN) {
            break;
        }
        if fds[0].revents().contains(PollFlags::IN) {
            loop {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if stream.set_nonblocking(false).is_err() {
                            eprintln!("orditela: set_nonblocking failed");
                        }
                        let state = state.clone();
                        thread::spawn(move || handle_connection(stream, state));
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
        }
    }

    // Ensure watchdog exits cleanly with zero leaked threads.
    state.shutdown.store(true, Ordering::SeqCst);
    state.notify_all_waiters();
    if watchdog_handle.join().is_err() {
        eprintln!("worker thread panicked");
    }

    // Wait briefly for any in-flight RPC response (such as `evolution.promote`
    // or `shim.drain`) to flush to the peer before unlinking the socket and
    // returning from `serve_blocking`.
    {
        let deadline = Instant::now() + Duration::from_millis(500);
        let mut guard = state
            .watchdog_mu
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while state.in_flight_rpcs.load(Ordering::SeqCst) > 0 {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            let (next_guard, timeout) = state
                .watchdog_cv
                .wait_timeout(guard, remaining)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard = next_guard;
            if timeout.timed_out() {
                break;
            }
        }
    }

    if let Some(expected_id) = bound_sock_identity
        && fs::metadata(&sock_path).ok().map(|m| (m.dev(), m.ino())) == Some(expected_id)
        && let Err(error) = fs::remove_file(&sock_path)
        && error.kind() != std::io::ErrorKind::NotFound
    {
        eprintln!("cleanup failed: {}", error.kind());
    }
}

struct InFlightRpcGuard<'a> {
    state: &'a DaemonState,
}

impl<'a> InFlightRpcGuard<'a> {
    fn enter(state: &'a DaemonState) -> Self {
        state.in_flight_rpcs.fetch_add(1, Ordering::SeqCst);
        Self { state }
    }
}

impl Drop for InFlightRpcGuard<'_> {
    fn drop(&mut self) {
        if self.state.in_flight_rpcs.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.state.notify_watchdog();
        }
    }
}

fn write_json_line(stream: &mut UnixStream, value: &impl Serialize) -> io::Result<()> {
    let mut line = serde_json::to_vec(value).map_err(io::Error::other)?;
    line.push(b'\n');
    stream.write_all(&line)?;
    stream.flush()
}

fn send_ok(stream: &mut UnixStream, id: Value, result: Value) -> io::Result<()> {
    write_json_line(
        stream,
        &JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        },
    )
}

fn send_err(
    stream: &mut UnixStream,
    id: Value,
    code: i32,
    message: impl Into<String>,
) -> io::Result<()> {
    write_json_line(
        stream,
        &JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcErrorObj {
                code,
                message: message.into(),
            }),
        },
    )
}

fn handle_connection(stream: UnixStream, state: Arc<DaemonState>) {
    let Ok(mut writer) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                state.touch();
                let req: JsonRpcRequest = match serde_json::from_str(trimmed) {
                    Ok(r) => r,
                    Err(err) => {
                        if send_err(&mut writer, Value::Null, -32700, err.to_string()).is_err() {
                            return;
                        }
                        continue;
                    }
                };
                if req.method == "task.stream" {
                    handle_stream(&mut writer, req.id, req.params, &state);
                    continue;
                }
                {
                    let rpc_guard = InFlightRpcGuard::enter(&state);
                    let write_res = match dispatch_rpc(&req.method, req.params, &state) {
                        Ok(result) => send_ok(&mut writer, req.id, result),
                        Err((code, msg)) => send_err(&mut writer, req.id, code, msg),
                    };
                    if write_res.is_err() {
                        break;
                    }
                    if state.draining.load(Ordering::SeqCst) && state.active_count() == 0 {
                        // Flush is already complete inside `send_ok`/`send_err`.
                        // Half-close write and wait briefly for peer EOF so the
                        // client finishes reading the JSON-RPC response line
                        // before the watchdog tears down the daemon process.
                        if writer.shutdown(std::net::Shutdown::Write).is_err() {
                            eprintln!("orditela: shutdown failed");
                        }
                        if reader
                            .get_ref()
                            .set_read_timeout(Some(Duration::from_millis(50)))
                            .is_err()
                        {
                            eprintln!("orditela: get_ref failed");
                        }
                        let mut drain_buf = [0u8; 64];
                        if reader.read(&mut drain_buf).is_err() {
                            eprintln!("orditela: read failed");
                        }
                        drop(rpc_guard);
                        break;
                    }
                }
            }
            Err(_) => break,
        }
    }
}

fn handle_stream(writer: &mut UnixStream, id: Value, params: Value, state: &Arc<DaemonState>) {
    let Some(task_id) = params.get("task_id").and_then(Value::as_str) else {
        if send_err(writer, id, -32602, "missing task_id").is_err() {
            return;
        }
        return;
    };
    let mut cursor = params.get("after_seq").and_then(Value::as_u64).unwrap_or(0);

    loop {
        // Snapshot the monotonic notification counter BEFORE reading the ledger
        // so no event or completion signal can be missed between query and wait.
        let observed_gen = *state
            .event_cv_mu
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let (events, snap) = {
            let kernel = state
                .kernel
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let events = match kernel.events_since(Some(task_id), cursor, 256) {
                Ok(ev) => ev,
                Err(err) => {
                    if send_err(writer, id, -32000, err.to_string()).is_err() {
                        return;
                    }
                    return;
                }
            };
            let snap = match kernel.task_snapshot(task_id) {
                Ok(s) => s,
                Err(err) => {
                    if send_err(writer, id, -32004, err.to_string()).is_err() {
                        return;
                    }
                    return;
                }
            };
            (events, snap)
        };

        for ev in &events {
            cursor = cursor.max(ev.seq);
            let notif = json!({
                "jsonrpc": "2.0",
                "method": "task.event",
                "params": ev,
            });
            if write_json_line(writer, &notif).is_err() {
                return;
            }
        }

        // Keep draining until every persisted event up to `snap.last_seq` has
        // been delivered, preventing trailing truncation on >256-event tasks.
        if cursor < snap.last_seq || !events.is_empty() {
            continue;
        }

        let still_active = state
            .active_runs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(task_id);
        if (snap.state.is_terminal() || snap.state == TaskState::Yielded) && !still_active {
            if send_ok(
                writer,
                id,
                json!({
                    "task": snap,
                    "next_cursor": cursor,
                }),
            )
            .is_err()
            {
                return;
            }
            return;
        }
        if state.shutdown.load(Ordering::SeqCst) {
            if send_ok(
                writer,
                id,
                json!({
                    "task": snap,
                    "next_cursor": cursor,
                }),
            )
            .is_err()
            {
                return;
            }
            return;
        }

        // Park directly on the Condvar (zero per-stream Tokio runtime overhead,
        // zero CPU / SQLite polling while waiting).
        let mut guard = state
            .event_cv_mu
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while *guard == observed_gen && !state.shutdown.load(Ordering::SeqCst) {
            guard = state
                .event_cv
                .wait(guard)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }
}

fn dispatch_rpc(
    method: &str,
    params: Value,
    state: &Arc<DaemonState>,
) -> Result<Value, (i32, String)> {
    match method {
        "shim.ping" => serde_json::to_value(state.info()).map_err(|e| (-32603, e.to_string())),
        "task.submit" => handle_submit(params, state),
        "task.status" => {
            let task_id = params
                .get("task_id")
                .and_then(Value::as_str)
                .ok_or((-32602, "missing task_id".to_owned()))?;
            let kernel = state
                .kernel
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let snap = kernel
                .task_snapshot(task_id)
                .map_err(|e| (-32004, e.to_string()))?;
            Ok(json!({ "task": snap }))
        }
        "task.list" => {
            let kernel = state
                .kernel
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let tasks = kernel.list_tasks().map_err(|e| (-32000, e.to_string()))?;
            Ok(json!({ "tasks": tasks }))
        }
        "task.events" => {
            let task_id = params.get("task_id").and_then(Value::as_str);
            let after_seq = params.get("after_seq").and_then(Value::as_u64).unwrap_or(0);
            let limit = params.get("limit").and_then(Value::as_u64).unwrap_or(256) as usize;
            let kernel = state
                .kernel
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let events = kernel
                .events_since(task_id, after_seq, limit)
                .map_err(|e| (-32000, e.to_string()))?;
            let next_cursor = events.last().map(|e| e.seq).unwrap_or(after_seq);
            let done = if let Some(tid) = task_id {
                let still_active = state
                    .active_runs
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .contains_key(tid);
                !still_active
                    && kernel.task_snapshot(tid).is_ok_and(|s| {
                        (s.state.is_terminal() || s.state == TaskState::Yielded)
                            && next_cursor >= s.last_seq
                    })
            } else {
                false
            };
            let page = EventsPage {
                events,
                next_cursor,
                done,
            };
            serde_json::to_value(page).map_err(|e| (-32603, e.to_string()))
        }
        "task.yield" => {
            #[derive(Deserialize)]
            struct YieldParams {
                task_id: String,
                reason: YieldReasonWire,
                wake: WakeConditionWire,
                #[serde(default)]
                continuation_b64: String,
            }
            let p: YieldParams =
                serde_json::from_value(params).map_err(|e| (-32602, e.to_string()))?;
            let continuation = if p.continuation_b64.is_empty() {
                Vec::new()
            } else {
                BASE64
                    .decode(&p.continuation_b64)
                    .map_err(|e| (-32602, format!("invalid continuation_b64: {e}")))?
            };
            let mut kernel = state
                .kernel
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let snap = kernel
                .yield_task(&p.task_id, p.reason.into(), p.wake.into(), continuation)
                .map_err(|e| (-32001, e.to_string()))?;
            let seq = snap.last_seq;
            drop(kernel);
            state.notify_event(seq);
            Ok(json!({ "task": snap }))
        }
        "task.resume" => {
            #[derive(Deserialize)]
            struct ResumeParams {
                task_id: String,
                wake: WakeConditionWire,
            }
            let p: ResumeParams =
                serde_json::from_value(params).map_err(|e| (-32602, e.to_string()))?;
            let mut kernel = state
                .kernel
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let snap = kernel
                .resume_task_unchecked(&p.task_id, p.wake.into())
                .map_err(|e| (-32001, e.to_string()))?;
            let seq = snap.last_seq;
            drop(kernel);
            state.notify_event(seq);
            Ok(json!({ "task": snap }))
        }
        "task.cancel" => {
            let task_id = params
                .get("task_id")
                .and_then(Value::as_str)
                .ok_or((-32602, "missing task_id".to_owned()))?;
            if let Some(active) = state
                .active_runs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(task_id)
            {
                active.cancel_flag.store(true, Ordering::SeqCst);
            }
            let mut kernel = state
                .kernel
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let snap = kernel
                .cancel_task_unchecked(task_id)
                .map_err(|e| (-32004, e.to_string()))?;
            let seq = snap.last_seq;
            drop(kernel);
            state.notify_event(seq);
            Ok(json!({ "task": snap }))
        }
        "effect.reconcile" => {
            #[derive(Deserialize)]
            struct ReconcileParams {
                task_id: String,
                effect_id: EffectIdWire,
                #[serde(default)]
                settled_outcome_b64: Option<String>,
            }
            let p: ReconcileParams =
                serde_json::from_value(params).map_err(|e| (-32602, e.to_string()))?;
            let outcome = p
                .settled_outcome_b64
                .as_deref()
                .map(|s| BASE64.decode(s))
                .transpose()
                .map_err(|e| (-32602, format!("invalid settled_outcome_b64: {e}")))?;
            let eid: EffectId = p.effect_id.into();
            let mut kernel = state
                .kernel
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let effect = kernel
                .reconcile_effect(&p.task_id, &eid, |_| outcome)
                .map_err(|e| (-32001, e.to_string()))?;
            Ok(json!({ "effect": effect }))
        }
        "policy.evaluate" => {
            #[derive(Deserialize)]
            struct EvalParams {
                #[serde(default)]
                policy: Option<String>,
                #[serde(default)]
                graph: Option<Value>,
                #[serde(default)]
                graph_json: Option<String>,
                #[serde(default)]
                condition: Option<String>,
                eligible: Vec<String>,
            }
            let p: EvalParams =
                serde_json::from_value(params).map_err(|e| (-32602, e.to_string()))?;
            let count = usize::from(p.policy.is_some())
                + usize::from(p.graph.is_some())
                + usize::from(p.graph_json.is_some());
            if count != 1 {
                return Err((
                    -32602,
                    "policy.evaluate requires exactly one of 'policy', 'graph', or 'graph_json'"
                        .to_owned(),
                ));
            }
            let (resolved_json, default_condition) = if let Some(name) = p.policy.as_deref() {
                let preset = named_graph_preset_json(name)
                    .ok_or_else(|| (-32602, format!("unknown policy preset '{name}'")))?;
                (preset.to_owned(), "normal")
            } else if let Some(graph_val) = p.graph {
                if !graph_val.is_object() {
                    return Err((-32602, "'graph' must be a JSON object".to_owned()));
                }
                let canonical = serde_json::to_string(&graph_val)
                    .map_err(|e| (-32602, format!("invalid graph object: {e}")))?;
                (canonical, "normal")
            } else {
                (p.graph_json.unwrap_or_default(), "")
            };
            let condition = p.condition.unwrap_or_else(|| default_condition.to_owned());
            let policy = state
                .policy_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get_or_admit(&resolved_json)
                .map_err(|e| (-32002, e))?;
            let (channel, decision) = policy
                .select_with_decision(&condition, &p.eligible)
                .map_err(|e| (-32002, e.to_string()))?;
            let result = PolicyEvalResult {
                channel,
                digest: decision.digest().to_owned(),
                steps: decision.steps(),
                peak_memory_bytes: decision.peak_memory_bytes(),
            };
            serde_json::to_value(result).map_err(|e| (-32603, e.to_string()))
        }
        "evolution.evaluate" => handle_evolution(params, state, false),
        "evolution.promote" => handle_evolution(params, state, true),
        "shim.drain" => {
            let force = params
                .get("force")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            state.draining.store(true, Ordering::SeqCst);
            if force {
                let runs = state
                    .active_runs
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                for run in runs.values() {
                    run.cancel_flag.store(true, Ordering::SeqCst);
                }
            }
            let active_tasks = state.active_count();
            state.notify_all_waiters();
            let status = DrainStatus {
                draining: true,
                active_tasks,
            };
            serde_json::to_value(status).map_err(|e| (-32603, e.to_string()))
        }
        _ => Err((-32601, format!("unknown method '{method}'"))),
    }
}

fn handle_evolution(
    params: Value,
    state: &Arc<DaemonState>,
    promote: bool,
) -> Result<Value, (i32, String)> {
    if state.draining.load(Ordering::SeqCst) {
        return Err((
            -32010,
            "shim is draining and not accepting new evolution requests".to_owned(),
        ));
    }

    #[derive(Deserialize)]
    struct EvalRpcParams {
        request: EvolutionRequest,
        #[serde(default)]
        caller_env: Option<Vec<(String, String)>>,
    }

    #[derive(Deserialize)]
    struct PromoteRpcParams {
        promote: EvolutionPromoteRequest,
        #[serde(default)]
        caller_env: Option<Vec<(String, String)>>,
    }

    let (mut promote_req, caller_env) = if let Some(obj) = params.as_object()
        && obj.contains_key("workspace")
        && !obj.contains_key("request")
        && !obj.contains_key("promote")
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct CompactEvolutionParams {
            workspace: PathBuf,
            branch: String,
            checks: String,
            #[serde(default)]
            commit: Option<bool>,
            #[serde(default)]
            commit_message: Option<String>,
            #[serde(default)]
            trigger_shim_drain: bool,
            #[serde(default)]
            caller_env: Option<Vec<(String, String)>>,
        }
        let cp: CompactEvolutionParams =
            serde_json::from_value(params).map_err(|e| (-32602, e.to_string()))?;
        let gates = named_evolution_gates(&cp.checks).ok_or_else(|| {
            (
                -32602,
                format!("unknown evolution checks preset '{}'", cp.checks),
            )
        })?;
        let commit_changes = if promote {
            cp.commit.ok_or_else(|| {
                (
                    -32602,
                    "compact evolution.promote requires explicit boolean 'commit'".to_owned(),
                )
            })?
        } else {
            false
        };
        (
            EvolutionPromoteRequest {
                request: EvolutionRequest::new(cp.workspace, cp.branch, gates),
                commit_changes,
                commit_message: cp.commit_message,
                trigger_shim_drain: cp.trigger_shim_drain,
            },
            cp.caller_env,
        )
    } else if promote {
        let p: PromoteRpcParams =
            serde_json::from_value(params).map_err(|e| (-32602, e.to_string()))?;
        (p.promote, p.caller_env)
    } else {
        let p: EvalRpcParams =
            serde_json::from_value(params).map_err(|e| (-32602, e.to_string()))?;
        (
            EvolutionPromoteRequest {
                request: p.request,
                commit_changes: false,
                commit_message: None,
                trigger_shim_drain: false,
            },
            p.caller_env,
        )
    };

    let evo_id = promote_req
        .request
        .evolution_id
        .clone()
        .filter(|id| !id.trim().is_empty())
        .unwrap_or_else(|| format!("evo-{}", uuid::Uuid::new_v4()));
    promote_req.request.evolution_id = Some(evo_id.clone());

    let cancel_flag = Arc::new(AtomicBool::new(false));
    state
        .active_runs
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(evo_id.clone(), ActiveRun { cancel_flag });

    struct DaemonKernelSink<'a> {
        state: &'a DaemonState,
    }

    impl KernelSink for DaemonKernelSink<'_> {
        fn with_kernel<R>(
            &mut self,
            f: impl FnOnce(&mut LocalKernel) -> Result<R, HostError>,
        ) -> Result<R, HostError> {
            let mut kernel = self
                .state
                .kernel
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            f(&mut kernel)
        }

        fn notify_seq(&mut self, seq: u64) {
            self.state.touch();
            self.state.notify_event(seq);
        }
    }

    let trigger_drain = promote && promote_req.trigger_shim_drain;
    let mut sink = DaemonKernelSink { state };
    let result = run_evolution_pipeline(
        &mut sink,
        &state.home,
        promote_req,
        promote,
        None,
        caller_env.as_deref(),
    );

    let receipt = match result {
        Ok(mut receipt) => {
            if trigger_drain && receipt.verdict.is_promotable() {
                state.draining.store(true, Ordering::SeqCst);
                let mut kernel = state
                    .kernel
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Ok(ev) = kernel.append_event(
                    &evo_id,
                    SupervisionEventKind::EvolutionReloadScheduled {
                        evolution_id: evo_id.clone(),
                        draining: true,
                    },
                ) {
                    drop(kernel);
                    state.notify_event(ev.seq);
                }
                let mut kernel = state
                    .kernel
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Ok(ev) = kernel.append_event(&evo_id, SupervisionEventKind::Draining) {
                    drop(kernel);
                    state.notify_event(ev.seq);
                }
                let commit_oid = receipt.commit_oid.clone();
                receipt = receipt.with_promotion_outcome(commit_oid, true);
            }
            receipt
        }
        Err(err) => {
            state
                .active_runs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&evo_id);
            state.touch();
            state.notify_all_waiters();
            return Err((-32005, err.to_string()));
        }
    };

    state
        .active_runs
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(&evo_id);
    state.touch();
    state.notify_all_waiters();
    Ok(json!({ "receipt": receipt }))
}

fn handle_submit(params: Value, state: &Arc<DaemonState>) -> Result<Value, (i32, String)> {
    if state.draining.load(Ordering::SeqCst) {
        return Err((
            -32010,
            "shim is draining and not accepting new tasks".to_owned(),
        ));
    }
    let (spec, caller_env): (TaskSpec, Option<Vec<(String, String)>>) = match params {
        Value::Object(mut obj) if obj.contains_key("spec") => {
            let spec_val = obj.remove("spec").unwrap_or(Value::Null);
            let caller_env = obj
                .remove("caller_env")
                .map(|v| serde_json::from_value(v).map_err(|e| (-32602, e.to_string())))
                .transpose()?;
            if let Some(unknown) = obj.keys().next() {
                return Err((-32602, format!("unknown task.submit param '{unknown}'")));
            }
            let spec = decode_task_spec_value(spec_val).map_err(|e| (-32602, e))?;
            (spec, caller_env)
        }
        Value::Object(mut obj) => {
            let caller_env = obj
                .remove("caller_env")
                .map(|v| serde_json::from_value(v).map_err(|e| (-32602, e.to_string())))
                .transpose()?;
            let spec = decode_task_spec_value(Value::Object(obj)).map_err(|e| (-32602, e))?;
            (spec, caller_env)
        }
        _ => {
            return Err((
                -32602,
                "task.submit params must be a JSON object".to_owned(),
            ));
        }
    };
    let snap = {
        let mut kernel = state
            .kernel
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        kernel
            .admit_task_unchecked(spec.clone())
            .map_err(|e| (-32001, e.to_string()))?
    };
    let task_id = snap.task_id.clone();

    // If this task_id already finished or is running (idempotent submit), return snapshot.
    if snap.state != TaskState::Admitted {
        return Ok(json!({ "task": snap }));
    }

    let mut spawned = spawn_supervised_process(&state.home, &task_id, &spec, caller_env.as_deref())
        .map_err(|err| {
            let mut kernel = state
                .kernel
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if kernel
                .update_task_runtime(&task_id, TaskState::Failed, None, None, None)
                .is_err()
            {
                eprintln!("orditela: update_task_runtime failed");
            }
            if let Ok(ev) = kernel.append_event(
                &task_id,
                SupervisionEventKind::Stderr {
                    bytes: err.to_string().into_bytes(),
                },
            ) {
                state.notify_event(ev.seq);
            }
            if let Ok(ev) = kernel.append_event(
                &task_id,
                SupervisionEventKind::Exited {
                    code: None,
                    state: TaskState::Failed,
                },
            ) {
                state.notify_event(ev.seq);
            }
            (-32003, err.to_string())
        })?;

    let pid = spawned.pid();
    let cow_ws = spawned.cow_workspace().map(Path::to_path_buf);
    let cancel_flag = Arc::new(AtomicBool::new(false));
    state
        .active_runs
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(
            task_id.clone(),
            ActiveRun {
                cancel_flag: cancel_flag.clone(),
            },
        );

    let running_snap = {
        let mut kernel = state
            .kernel
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        kernel
            .update_task_runtime(
                &task_id,
                TaskState::Running,
                Some(pid),
                None,
                cow_ws.as_deref(),
            )
            .map_err(|e| (-32000, e.to_string()))?;
        let ev = kernel
            .append_event(&task_id, SupervisionEventKind::ProcessSpawned { pid })
            .map_err(|e| (-32000, e.to_string()))?;
        state.notify_event(ev.seq);
        kernel
            .task_snapshot(&task_id)
            .map_err(|e| (-32000, e.to_string()))?
    };

    let stdout_pipe = spawned.take_stdout();
    let stderr_pipe = spawned.take_stderr();
    let bg_state = state.clone();
    let bg_task_id = task_id.clone();
    let has_cow = cow_ws.is_some();
    let retain_cow = spec.metadata.get("orditela.cow.retain").map(String::as_str) == Some("true");

    thread::spawn(move || {
        let out_thread = stdout_pipe
            .map(|pipe| spawn_pipe_pump(pipe, bg_state.clone(), bg_task_id.clone(), false));
        let err_thread = stderr_pipe
            .map(|pipe| spawn_pipe_pump(pipe, bg_state.clone(), bg_task_id.clone(), true));

        let mut cancelled = false;
        let exit_code = loop {
            if cancel_flag.load(Ordering::SeqCst) {
                cancelled = true;
                spawned.kill_tree();
                break spawned.wait_exit_code().ok().flatten();
            }
            match spawned.try_wait_exit_code() {
                Ok(Some(code)) => break code,
                Ok(None) => thread::sleep(Duration::from_millis(15)),
                Err(_) => break None,
            }
        };

        if let Some(h) = out_thread
            && h.join().is_err()
        {
            eprintln!("worker thread panicked");
        }
        if let Some(h) = err_thread
            && h.join().is_err()
        {
            eprintln!("worker thread panicked");
        }

        let final_state = if cancelled {
            TaskState::Stopped
        } else if exit_code == Some(0) {
            TaskState::Completed
        } else {
            TaskState::Failed
        };

        if has_cow
            && !retain_cow
            && let Ok(mut store) = LayerStore::open(&bg_state.home)
            && store
                .finish_workspace(
                    &bg_task_id,
                    final_state == TaskState::Completed,
                    GcPolicy::default(),
                )
                .is_err()
        {
            eprintln!("orditela: finish_workspace failed");
        }

        {
            let mut kernel = bg_state
                .kernel
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // Do not overwrite an explicit Yielded state unless cancelled.
            let current_state = kernel
                .task_snapshot(&bg_task_id)
                .map(|s| s.state)
                .unwrap_or(TaskState::Running);
            let resolved_state = if current_state == TaskState::Yielded && !cancelled {
                TaskState::Yielded
            } else {
                final_state
            };
            if kernel
                .update_task_runtime(&bg_task_id, resolved_state, Some(pid), exit_code, None)
                .is_err()
            {
                eprintln!("orditela: update_task_runtime failed");
            }
            if let Ok(ev) = kernel.append_event(
                &bg_task_id,
                SupervisionEventKind::Exited {
                    code: exit_code,
                    state: resolved_state,
                },
            ) {
                bg_state.notify_event(ev.seq);
            }
        }
        bg_state
            .active_runs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&bg_task_id);
        bg_state.touch();
        bg_state.notify_all_waiters();
    });

    Ok(json!({ "task": running_snap }))
}

fn flush_pipe_batch(state: &DaemonState, task_id: &str, is_stderr: bool, acc: &mut Vec<u8>) {
    if acc.is_empty() {
        return;
    }
    let bytes = std::mem::take(acc);
    let mut kernel = state
        .kernel
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Ok(ev) = kernel.append_output_chunk(task_id, is_stderr, bytes) {
        drop(kernel);
        state.notify_event(ev.seq);
        state.touch();
    }
}

fn spawn_pipe_pump<R: Read + AsFd + Send + 'static>(
    mut pipe: R,
    state: Arc<DaemonState>,
    task_id: String,
    is_stderr: bool,
) -> JoinHandle<()> {
    thread::spawn(move || {
        let mut tmp = [0u8; PIPE_READ_CHUNK];
        let mut acc: Vec<u8> = Vec::with_capacity(PIPE_COALESCE_BYTES);
        let mut flush_deadline: Option<Instant> = None;

        loop {
            if acc.is_empty() {
                // Zero-CPU blocking wait for the first byte of a batch.
                match pipe.read(&mut tmp) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        acc.extend_from_slice(&tmp[..n]);
                        if acc.len() >= PIPE_COALESCE_BYTES {
                            flush_pipe_batch(&state, &task_id, is_stderr, &mut acc);
                            flush_deadline = None;
                        } else {
                            flush_deadline = Some(Instant::now() + PIPE_FLUSH_WINDOW);
                        }
                    }
                }
                continue;
            }

            let remaining = flush_deadline
                .map(|d| d.saturating_duration_since(Instant::now()))
                .unwrap_or(Duration::ZERO);
            if remaining.is_zero() || acc.len() >= PIPE_COALESCE_BYTES {
                flush_pipe_batch(&state, &task_id, is_stderr, &mut acc);
                flush_deadline = None;
                continue;
            }

            let ts = Timespec {
                tv_sec: remaining.as_secs() as _,
                tv_nsec: remaining.subsec_nanos() as _,
            };
            let mut fds = [PollFd::new(&pipe, PollFlags::IN)];
            match poll(&mut fds, Some(&ts)) {
                Ok(0) => {
                    flush_pipe_batch(&state, &task_id, is_stderr, &mut acc);
                    flush_deadline = None;
                }
                Ok(_) => match pipe.read(&mut tmp) {
                    Ok(0) | Err(_) => {
                        flush_pipe_batch(&state, &task_id, is_stderr, &mut acc);
                        break;
                    }
                    Ok(n) => {
                        acc.extend_from_slice(&tmp[..n]);
                        if acc.len() >= PIPE_COALESCE_BYTES {
                            flush_pipe_batch(&state, &task_id, is_stderr, &mut acc);
                            flush_deadline = None;
                        }
                    }
                },
                Err(rustix::io::Errno::INTR) => continue,
                Err(_) => {
                    flush_pipe_batch(&state, &task_id, is_stderr, &mut acc);
                    break;
                }
            }
        }
        flush_pipe_batch(&state, &task_id, is_stderr, &mut acc);
    })
}

/// Client connector for attaching to or auto-starting a local persistent
/// `orditela-shim` daemon over `<home>/shim.sock`.
#[derive(Clone, Debug)]
pub struct LocalShimClient {
    home: PathBuf,
    next_id: Arc<AtomicU64>,
}

impl LocalShimClient {
    /// Attach to an already running shim daemon at `home`. Fails with
    /// [`IpcError::DaemonUnavailable`] if no live shim is listening.
    pub fn connect(home: impl AsRef<Path>) -> Result<Self, IpcError> {
        let home = home.as_ref().to_path_buf();
        let client = Self {
            home,
            next_id: Arc::new(AtomicU64::new(1)),
        };
        let _ = client.ping()?;
        Ok(client)
    }

    /// Attach to a running shim daemon at `config.home`, or auto-start a
    /// detached `orditela-shim serve` daemon if none is listening.
    pub fn connect_or_start(config: ShimConnectConfig) -> Result<Self, IpcError> {
        let home = ensure_private_dir(&config.home)?;
        let client = Self {
            home: home.clone(),
            next_id: Arc::new(AtomicU64::new(1)),
        };
        if client.ping().is_ok() {
            return Ok(client);
        }

        let shim_bin = config
            .shim_binary
            .or_else(discover_shim_binary)
            .ok_or_else(|| {
                IpcError::DaemonUnavailable(
                    "orditela-shim binary not found (set ORDITELA_SHIM_BIN or pass shim_binary)"
                        .to_owned(),
                )
            })?;

        spawn_detached_shim_preserving_env(&shim_bin, &home, config.idle_timeout)?;

        let deadline = Instant::now() + config.connect_timeout;
        let mut last_err = None;
        while Instant::now() < deadline {
            match client.ping() {
                Ok(_) => return Ok(client),
                Err(err) => last_err = Some(err),
            }
            thread::sleep(Duration::from_millis(20));
        }
        Err(IpcError::DaemonUnavailable(format!(
            "timed out waiting for shim at {}: {}",
            home.display(),
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "no response".to_owned())
        )))
    }

    pub fn home(&self) -> &Path {
        &self.home
    }

    fn call(&self, method: &str, params: Value) -> Result<Value, IpcError> {
        let sock = self.home.join(SOCKET_NAME);
        let mut stream = UnixStream::connect(&sock)
            .map_err(|e| IpcError::DaemonUnavailable(format!("{}: {e}", sock.display())))?;
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        write_json_line(&mut stream, &req)?;

        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            return Err(IpcError::Protocol("daemon closed connection".into()));
        }
        let resp: Value =
            serde_json::from_str(line.trim()).map_err(|e| IpcError::Protocol(e.to_string()))?;
        if let Some(err) = resp.get("error").filter(|v| !v.is_null()) {
            let parsed: JsonRpcErrorObj = serde_json::from_value(err.clone())
                .map_err(|e| IpcError::Protocol(e.to_string()))?;
            return Err(IpcError::Rpc {
                code: parsed.code,
                message: parsed.message,
            });
        }
        resp.get("result")
            .cloned()
            .ok_or_else(|| IpcError::Protocol("missing result in json-rpc response".into()))
    }

    /// Ping the shim daemon and return its live identity (`pid`, `generation`).
    pub fn ping(&self) -> Result<ShimInfo, IpcError> {
        let value = self.call("shim.ping", json!({}))?;
        serde_json::from_value(value).map_err(|e| IpcError::Protocol(e.to_string()))
    }

    /// Submit a local task for supervised execution. Automatically captures
    /// the caller's full real environment (`std::env::vars_os()`) whenever
    /// `spec.env_policy` is `Inherit` or `InheritWithOverrides`.
    pub fn submit_task(&self, spec: TaskSpec) -> Result<TaskSnapshot, IpcError> {
        let caller_env = match &spec.env_policy {
            EnvPolicy::Inherit | EnvPolicy::InheritWithOverrides(_) => Some(capture_caller_env()),
            EnvPolicy::ExplicitOnly(_) => None,
        };
        let value = self.call(
            "task.submit",
            json!({
                "spec": spec,
                "caller_env": caller_env,
            }),
        )?;
        serde_json::from_value(value["task"].clone()).map_err(|e| IpcError::Protocol(e.to_string()))
    }

    pub fn task_status(&self, task_id: &str) -> Result<TaskSnapshot, IpcError> {
        let value = self.call("task.status", json!({ "task_id": task_id }))?;
        serde_json::from_value(value["task"].clone()).map_err(|e| IpcError::Protocol(e.to_string()))
    }

    pub fn list_tasks(&self) -> Result<Vec<TaskSnapshot>, IpcError> {
        let value = self.call("task.list", json!({}))?;
        serde_json::from_value(value["tasks"].clone())
            .map_err(|e| IpcError::Protocol(e.to_string()))
    }

    pub fn poll_events(
        &self,
        task_id: Option<&str>,
        after_seq: u64,
        limit: usize,
    ) -> Result<EventsPage, IpcError> {
        let value = self.call(
            "task.events",
            json!({
                "task_id": task_id,
                "after_seq": after_seq,
                "limit": limit,
            }),
        )?;
        serde_json::from_value(value).map_err(|e| IpcError::Protocol(e.to_string()))
    }

    /// Attach to `task_id` at `after_seq`, delivering every missed and live
    /// [`SupervisionEvent`] in monotonic order until the task finishes or yields.
    pub fn wait_task(
        &self,
        task_id: &str,
        after_seq: u64,
        mut on_event: impl FnMut(&SupervisionEvent),
    ) -> Result<(TaskSnapshot, u64), IpcError> {
        let sock = self.home.join(SOCKET_NAME);
        let mut stream = UnixStream::connect(&sock)
            .map_err(|e| IpcError::DaemonUnavailable(format!("{}: {e}", sock.display())))?;
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "task.stream",
            "params": {
                "task_id": task_id,
                "after_seq": after_seq,
            },
        });
        write_json_line(&mut stream, &req)?;

        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        loop {
            line.clear();
            if reader.read_line(&mut line)? == 0 {
                return Err(IpcError::Protocol("stream closed before completion".into()));
            }
            let msg: Value =
                serde_json::from_str(line.trim()).map_err(|e| IpcError::Protocol(e.to_string()))?;
            if msg.get("method").and_then(Value::as_str) == Some("task.event") {
                let event: SupervisionEvent = serde_json::from_value(msg["params"].clone())
                    .map_err(|e| IpcError::Protocol(e.to_string()))?;
                on_event(&event);
                continue;
            }
            if let Some(err) = msg.get("error").filter(|v| !v.is_null()) {
                let parsed: JsonRpcErrorObj = serde_json::from_value(err.clone())
                    .map_err(|e| IpcError::Protocol(e.to_string()))?;
                return Err(IpcError::Rpc {
                    code: parsed.code,
                    message: parsed.message,
                });
            }
            if let Some(result) = msg.get("result") {
                let snap: TaskSnapshot = serde_json::from_value(result["task"].clone())
                    .map_err(|e| IpcError::Protocol(e.to_string()))?;
                let next_cursor = result["next_cursor"].as_u64().unwrap_or(after_seq);
                return Ok((snap, next_cursor));
            }
        }
    }

    pub fn yield_task(
        &self,
        task_id: &str,
        reason: YieldReason,
        wake: WakeCondition,
        continuation: Vec<u8>,
    ) -> Result<TaskSnapshot, IpcError> {
        let value = self.call(
            "task.yield",
            json!({
                "task_id": task_id,
                "reason": YieldReasonWire::from(reason),
                "wake": WakeConditionWire::from(&wake),
                "continuation_b64": BASE64.encode(continuation),
            }),
        )?;
        serde_json::from_value(value["task"].clone()).map_err(|e| IpcError::Protocol(e.to_string()))
    }

    pub fn resume_task(
        &self,
        task_id: &str,
        wake: WakeCondition,
    ) -> Result<TaskSnapshot, IpcError> {
        let value = self.call(
            "task.resume",
            json!({
                "task_id": task_id,
                "wake": WakeConditionWire::from(&wake),
            }),
        )?;
        serde_json::from_value(value["task"].clone()).map_err(|e| IpcError::Protocol(e.to_string()))
    }

    pub fn cancel_task(&self, task_id: &str) -> Result<TaskSnapshot, IpcError> {
        let value = self.call("task.cancel", json!({ "task_id": task_id }))?;
        serde_json::from_value(value["task"].clone()).map_err(|e| IpcError::Protocol(e.to_string()))
    }

    pub fn reconcile_effect(
        &self,
        task_id: &str,
        effect_id: &EffectId,
        settled_outcome: Option<Vec<u8>>,
    ) -> Result<EffectState, IpcError> {
        let value = self.call(
            "effect.reconcile",
            json!({
                "task_id": task_id,
                "effect_id": EffectIdWire::from(effect_id),
                "settled_outcome_b64": settled_outcome.map(|b| BASE64.encode(b)),
            }),
        )?;
        serde_json::from_value(value["effect"].clone())
            .map_err(|e| IpcError::Protocol(e.to_string()))
    }

    pub fn evaluate_graph_policy(
        &self,
        graph_json: &str,
        condition: &str,
        eligible: &[String],
    ) -> Result<PolicyEvalResult, IpcError> {
        let value = self.call(
            "policy.evaluate",
            json!({
                "graph_json": graph_json,
                "condition": condition,
                "eligible": eligible,
            }),
        )?;
        serde_json::from_value(value).map_err(|e| IpcError::Protocol(e.to_string()))
    }

    pub fn evaluate_policy(
        &self,
        policy: &str,
        eligible: &[String],
    ) -> Result<PolicyEvalResult, IpcError> {
        let value = self.call(
            "policy.evaluate",
            json!({
                "policy": policy,
                "eligible": eligible,
            }),
        )?;
        serde_json::from_value(value).map_err(|e| IpcError::Protocol(e.to_string()))
    }

    pub fn evaluate_graph_value(
        &self,
        graph: &Value,
        condition: &str,
        eligible: &[String],
    ) -> Result<PolicyEvalResult, IpcError> {
        let value = self.call(
            "policy.evaluate",
            json!({
                "graph": graph,
                "condition": condition,
                "eligible": eligible,
            }),
        )?;
        serde_json::from_value(value).map_err(|e| IpcError::Protocol(e.to_string()))
    }

    /// Evaluate a candidate workspace through the Three-Tier Self-Evolution
    /// Guard over `shim.sock` (`evolution.evaluate`), automatically inheriting
    /// the caller's real toolchain environment when `env_policy` is `Inherit`
    /// or `InheritWithOverrides`.
    pub fn evaluate_evolution(
        &self,
        request: EvolutionRequest,
    ) -> Result<EvolutionReceipt, IpcError> {
        let caller_env = match &request.env_policy {
            EnvPolicy::Inherit | EnvPolicy::InheritWithOverrides(_) => Some(capture_caller_env()),
            EnvPolicy::ExplicitOnly(_) => None,
        };
        let value = self.call(
            "evolution.evaluate",
            json!({
                "request": request,
                "caller_env": caller_env,
            }),
        )?;
        serde_json::from_value(value["receipt"].clone())
            .map_err(|e| IpcError::Protocol(e.to_string()))
    }

    /// Evaluate and — only when permitted by the Three-Tier Guard — promote a
    /// candidate onto `target_branch` and optionally schedule graceful shim
    /// drain/reload over `shim.sock` (`evolution.promote`).
    pub fn promote_evolution(
        &self,
        promote: EvolutionPromoteRequest,
    ) -> Result<EvolutionReceipt, IpcError> {
        let caller_env = match &promote.request.env_policy {
            EnvPolicy::Inherit | EnvPolicy::InheritWithOverrides(_) => Some(capture_caller_env()),
            EnvPolicy::ExplicitOnly(_) => None,
        };
        let value = self.call(
            "evolution.promote",
            json!({
                "promote": promote,
                "caller_env": caller_env,
            }),
        )?;
        serde_json::from_value(value["receipt"].clone())
            .map_err(|e| IpcError::Protocol(e.to_string()))
    }

    pub fn drain(&self, force: bool) -> Result<DrainStatus, IpcError> {
        let value = self.call("shim.drain", json!({ "force": force }))?;
        serde_json::from_value(value).map_err(|e| IpcError::Protocol(e.to_string()))
    }
}

fn capture_caller_env() -> Vec<(String, String)> {
    std::env::vars_os()
        .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
        .collect()
}

fn discover_shim_binary() -> Option<PathBuf> {
    if let Some(explicit) = std::env::var_os(ORDITELA_SHIM_BIN_ENV)
        && !explicit.is_empty()
    {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        let mut cursor = exe.parent();
        for _ in 0..6 {
            let Some(dir) = cursor else { break };
            let candidate = dir.join("orditela-shim");
            if candidate.is_file() {
                return Some(candidate);
            }
            cursor = dir.parent();
        }
    }
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            let candidate = dir.join("orditela-shim");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn spawn_detached_shim_preserving_env(
    shim_bin: &Path,
    home: &Path,
    idle_timeout: Duration,
) -> io::Result<()> {
    let mut cmd = Command::new(shim_bin);
    cmd.arg("serve")
        .arg("--home")
        .arg(home)
        .arg("--idle-timeout-ms")
        .arg(idle_timeout.as_millis().to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .current_dir(home)
        .process_group(0);
    // Preserve the user's real runtime environment by default (no env_clear()).
    let _child = cmd.spawn()?;
    Ok(())
}
