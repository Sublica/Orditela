//! Host-wide delegated memory-balancing scope. Independent `exec` clients
//! admit their workloads to one detached governor so priority weights compare
//! in the same weighted fair-share and victim-selection domain.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use orditela_core::{FrameId, MemoryControlAction};
use orditela_shim::{MemoryGovernanceContract, endpoint, spawn_detached};

#[cfg(unix)]
use std::os::unix::fs::MetadataExt as _;
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};

const SCOPE_ID: &str = "memory-scope";
const OUTPUT_CHUNK: usize = 8192;

fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    fn nibble(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            _ => None,
        }
    }
    if text == "-" {
        return Some(Vec::new());
    }
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| Some(nibble(pair[0])? * 16 + nibble(pair[1])?))
        .collect()
}

fn hex_text(text: &str) -> String {
    hex_encode(text.as_bytes())
}

fn unhex_text(text: &str) -> Option<String> {
    String::from_utf8(hex_decode(text)?).ok()
}

pub enum ScopeStream {
    #[cfg(unix)]
    Unix(UnixStream),
    #[cfg(windows)]
    File(std::fs::File),
}

impl ScopeStream {
    fn clone_stream(&self) -> std::io::Result<Self> {
        match self {
            #[cfg(unix)]
            Self::Unix(stream) => stream.try_clone().map(Self::Unix),
            #[cfg(windows)]
            Self::File(stream) => stream.try_clone().map(Self::File),
        }
    }

    #[cfg(unix)]
    fn connect(path: &Path) -> std::io::Result<Self> {
        UnixStream::connect(path).map(Self::Unix)
    }

    #[cfg(windows)]
    fn connect(path: &Path) -> std::io::Result<Self> {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map(Self::File)
    }
}

impl Read for ScopeStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            #[cfg(unix)]
            Self::Unix(stream) => stream.read(buf),
            #[cfg(windows)]
            Self::File(stream) => stream.read(buf),
        }
    }
}

impl Write for ScopeStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            #[cfg(unix)]
            Self::Unix(stream) => stream.write(buf),
            #[cfg(windows)]
            Self::File(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            #[cfg(unix)]
            Self::Unix(stream) => stream.flush(),
            #[cfg(windows)]
            Self::File(stream) => stream.flush(),
        }
    }
}

fn write_line(writer: &Arc<Mutex<ScopeStream>>, line: &str) -> std::io::Result<()> {
    let mut stream = writer
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    stream.write_all(line.as_bytes())?;
    stream.write_all(b"\n")?;
    stream.flush()
}

fn create_private_scope_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn scope_dir() -> PathBuf {
    if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR") {
        return PathBuf::from(runtime).join("orditela-memory-scope");
    }
    let user = std::env::var("USER")
        .unwrap_or_else(|_| "user".to_owned())
        .chars()
        .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '_' })
        .collect::<String>();
    std::env::temp_dir().join(format!("orditela-memory-scope-{user}"))
}

fn encode_admission(
    contract: MemoryGovernanceContract,
    cwd: &Path,
    program: &str,
    args: &[String],
    environment: &[(String, String)],
) -> String {
    let mut parts = vec![
        "ADMIT".to_owned(),
        contract.priority_weight.to_string(),
        contract.host_headroom_bytes.to_string(),
        contract.soft_cap_bytes.to_string(),
        contract.hard_cap_bytes.to_string(),
        hex_text(&cwd.to_string_lossy()),
        hex_text(program),
        args.len().to_string(),
    ];
    parts.extend(args.iter().map(|arg| hex_text(arg)));
    parts.push(environment.len().to_string());
    parts.extend(
        environment
            .iter()
            .map(|(key, value)| hex_text(&format!("{key}={value}"))),
    );
    parts.join(" ")
}

struct Admission {
    contract: MemoryGovernanceContract,
    cwd: PathBuf,
    program: String,
    args: Vec<String>,
    environment: Vec<(String, String)>,
}

fn decode_admission(line: &str) -> Option<Admission> {
    let parts: Vec<&str> = line.split(' ').collect();
    if parts.len() < 9 || parts[0] != "ADMIT" {
        return None;
    }
    let argument_count: usize = parts[7].parse().ok()?;
    let environment_at = 8usize.checked_add(argument_count)?;
    if parts.len() <= environment_at {
        return None;
    }
    let environment_count: usize = parts[environment_at].parse().ok()?;
    if parts.len() != environment_at + 1 + environment_count {
        return None;
    }
    let args = parts[8..environment_at]
        .iter()
        .map(|part| unhex_text(part))
        .collect::<Option<Vec<_>>>()?;
    let environment = parts[environment_at + 1..]
        .iter()
        .map(|part| {
            let record = unhex_text(part)?;
            let (key, value) = record.split_once('=')?;
            (!key.is_empty()).then(|| (key.to_owned(), value.to_owned()))
        })
        .collect::<Option<Vec<_>>>()?;
    Some(Admission {
        contract: MemoryGovernanceContract {
            priority_weight: parts[1].parse().ok()?,
            host_headroom_bytes: parts[2].parse().ok()?,
            soft_cap_bytes: parts[3].parse().ok()?,
            hard_cap_bytes: parts[4].parse().ok()?,
        },
        cwd: PathBuf::from(unhex_text(parts[5])?),
        program: unhex_text(parts[6])?,
        args,
        environment,
    })
}

struct ScopeClient {
    writer: Arc<Mutex<ScopeStream>>,
    output_threads: Vec<JoinHandle<()>>,
    host_headroom_bytes: u64,
    priority_weight: u64,
}

struct ScopeState<A> {
    governor: orditela_shell::MemoryGovernor<A>,
    next_frame: FrameId,
    host_headroom_bytes: u64,
    clients: BTreeMap<FrameId, ScopeClient>,
}

fn spawn_output_copy<R>(
    pipe: Option<R>,
    frame: FrameId,
    kind: &'static str,
    writer: Arc<Mutex<ScopeStream>>,
) -> Option<JoinHandle<()>>
where
    R: Read + Send + 'static,
{
    pipe.map(|mut pipe| {
        thread::spawn(move || {
            let mut buffer = [0u8; OUTPUT_CHUNK];
            loop {
                let count = match pipe.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(count) => count,
                    Err(_) => break,
                };
                let line = format!("{kind} {frame} {}", hex_encode(&buffer[..count]));
                // A disconnected client must not turn the pipe into backpressure
                // or SIGPIPE for the detached workload. Keep draining and discard
                // the bytes while preserving the process's execution semantics.
                if write_line(&writer, &line).is_err() {
                    eprintln!("orditela write_line failed");
                }
            }
        })
    })
}

struct ScopeWake {
    mu: Mutex<()>,
    cv: Condvar,
}

impl ScopeWake {
    fn new() -> Self {
        Self {
            mu: Mutex::new(()),
            cv: Condvar::new(),
        }
    }

    fn notify(&self) {
        let _guard = self
            .mu
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.cv.notify_all();
    }
}

#[cfg(unix)]
struct ShutdownSignal {
    tx: Mutex<Option<rustix::fd::OwnedFd>>,
}

#[cfg(unix)]
impl ShutdownSignal {
    fn new(tx: rustix::fd::OwnedFd) -> Self {
        Self {
            tx: Mutex::new(Some(tx)),
        }
    }

    fn trigger(&self) {
        if let Some(fd) = self
            .tx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            && rustix::io::write(fd, &[1u8]).is_err()
        {
            eprintln!("orditela rustix::io::write failed");
        }
    }
}

fn admit_to_scope<A>(
    state: &Arc<Mutex<ScopeState<A>>>,
    wake: &ScopeWake,
    admission: Admission,
    stream: ScopeStream,
) where
    A: orditela_sandbox::Adapter + orditela_sandbox::HostMemoryProbe,
{
    let writer = match stream.clone_stream() {
        Ok(stream) => Arc::new(Mutex::new(stream)),
        Err(_) => return,
    };
    let mut locked = state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let frame = locked.next_frame;
    locked.next_frame = locked.next_frame.saturating_add(1);
    let negotiated_headroom = locked
        .clients
        .values()
        .map(|client| client.host_headroom_bytes)
        .max()
        .unwrap_or(0)
        .max(admission.contract.host_headroom_bytes);
    if negotiated_headroom != locked.host_headroom_bytes {
        locked.host_headroom_bytes = negotiated_headroom;
        locked.governor.set_host_headroom_bytes(negotiated_headroom);
    }
    let mut command = Command::new(&admission.program);
    command.args(&admission.args);
    command.current_dir(&admission.cwd);
    // The daemon itself starts with a clean environment. Each admission
    // carries exactly its client's public process environment so one client
    // cannot contaminate another client's workload through the long-lived
    // balancing scope.
    command.env_clear();
    for (key, value) in &admission.environment {
        command.env(key, value);
    }
    let output = locked.governor.admit_process(
        frame,
        orditela_shell::ProcessMemoryContract {
            priority_weight: admission.contract.priority_weight,
            min_floor_bytes: 0,
            soft_cap_bytes: admission.contract.soft_cap_bytes,
            hard_cap_bytes: admission.contract.hard_cap_bytes,
            reclaim_policy: orditela_core::ReclaimPolicy::YieldThenEvict,
        },
        &command,
    );
    match output {
        Ok(output) => {
            if write_line(&writer, &format!("ADMITTED {frame}")).is_err() {
                if locked.governor.terminate_process_tree(frame).is_err() {
                    eprintln!("orditela terminate_process_tree failed");
                }
                if locked.governor.wait_process(frame).is_err() {
                    eprintln!("orditela wait_process failed");
                }
                locked.governor.retire_process(frame);
                return;
            }
            let mut output_threads = Vec::new();
            if let Some(thread) = spawn_output_copy(output.stdout, frame, "STDOUT", writer.clone())
            {
                output_threads.push(thread);
            }
            if let Some(thread) = spawn_output_copy(output.stderr, frame, "STDERR", writer.clone())
            {
                output_threads.push(thread);
            }
            locked.clients.insert(
                frame,
                ScopeClient {
                    writer,
                    output_threads,
                    host_headroom_bytes: admission.contract.host_headroom_bytes,
                    priority_weight: admission.contract.priority_weight,
                },
            );
            drop(locked);
            wake.notify();
        }
        Err(error) => {
            if write_line(
                &writer,
                &format!("ERROR 0 {}", hex_text(&error.to_string())),
            )
            .is_err()
            {
                eprintln!("orditela write_line failed");
            }
            drop(locked);
            wake.notify();
        }
    }
}

struct PendingAdmission {
    count: Arc<AtomicUsize>,
    wake: Arc<ScopeWake>,
}

impl Drop for PendingAdmission {
    fn drop(&mut self) {
        if self.count.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.wake.notify();
        }
    }
}

fn serve_scope_client<A>(
    stream: ScopeStream,
    state: Arc<Mutex<ScopeState<A>>>,
    wake: Arc<ScopeWake>,
) where
    A: orditela_sandbox::Adapter + orditela_sandbox::HostMemoryProbe,
{
    let Ok(read_stream) = stream.clone_stream() else {
        return;
    };
    let mut reader = BufReader::new(read_stream);
    let mut request = String::new();
    if reader.read_line(&mut request).is_err() {
        return;
    }
    let writer = match stream.clone_stream() {
        Ok(stream) => Arc::new(Mutex::new(stream)),
        Err(_) => return,
    };
    if request.trim_end() == "STATUS" {
        let locked = state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let weight = locked
            .clients
            .values()
            .map(|client| client.priority_weight)
            .sum::<u64>();
        if write_line(
            &writer,
            &format!("STATUS {} {weight}", locked.clients.len()),
        )
        .is_err()
        {
            eprintln!("orditela write_line failed");
        }
        return;
    }
    let Some(admission) = decode_admission(request.trim_end()) else {
        if write_line(
            &writer,
            &format!("ERROR 0 {}", hex_text("malformed admission")),
        )
        .is_err()
        {
            eprintln!("orditela write_line failed");
        }
        return;
    };
    admit_to_scope(&state, &wake, admission, stream);
}

struct PendingExit {
    frame: FrameId,
    code: u8,
    budget: Option<(u64, String)>,
    cleanup_error: Option<String>,
    client: ScopeClient,
}

fn status_code(status: ExitStatus) -> u8 {
    status.code().unwrap_or(1).min(255) as u8
}

fn collect_scope_exits<A>(state: &Arc<Mutex<ScopeState<A>>>)
where
    A: orditela_sandbox::Adapter + orditela_sandbox::HostMemoryProbe,
{
    let exits = {
        let mut locked = state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let actions = match locked.governor.control_cycle() {
            Ok(actions) => actions,
            Err(failure) => failure.into_parts().1,
        };
        let mut terminal: BTreeMap<FrameId, (u64, String)> = BTreeMap::new();
        for action in actions {
            if let MemoryControlAction::EvictTree(receipt) = action {
                terminal.insert(
                    receipt.frame,
                    (receipt.resident_bytes, format!("{:?}", receipt.reason)),
                );
            }
        }
        let frames: Vec<FrameId> = locked.clients.keys().copied().collect();
        for frame in &frames {
            if terminal.contains_key(frame) {
                continue;
            }
            if let Ok(measured) = locked.governor.memory_measurement(*frame)
                && let Some(reason) = measured.exceeded
            {
                terminal.insert(*frame, (measured.resident_bytes, format!("{reason:?}")));
            }
        }

        let mut exits = Vec::new();
        for frame in frames {
            let budget = terminal.get(&frame).cloned();
            let (alive, mut cleanup_error) = match locked.governor.process_alive(frame) {
                Ok(alive) => (alive, None),
                Err(error) => (false, Some(error.to_string())),
            };
            if budget.is_none() && alive {
                continue;
            }
            let terminated = if budget.is_some() {
                locked.governor.terminate_process_tree(frame).is_ok()
            } else {
                true
            };
            let mut code = 1;
            if terminated || !alive {
                match locked.governor.wait_process(frame) {
                    Ok(status) => code = status_code(status),
                    Err(error) => {
                        cleanup_error.get_or_insert(error.to_string());
                    }
                }
            }
            if budget.is_none()
                && let Ok(measured) = locked.governor.memory_measurement(frame)
                && let Some(reason) = measured.exceeded
            {
                terminal.insert(frame, (measured.resident_bytes, format!("{reason:?}")));
            }
            let budget = terminal.get(&frame).cloned().or(budget);
            if budget.is_some() {
                code = 75;
            }
            locked.governor.retire_process(frame);
            if let Some(client) = locked.clients.remove(&frame) {
                exits.push(PendingExit {
                    frame,
                    code,
                    budget,
                    cleanup_error,
                    client,
                });
            }
        }
        let remaining_headroom = locked
            .clients
            .values()
            .map(|client| client.host_headroom_bytes)
            .max()
            .unwrap_or(0);
        if remaining_headroom < locked.host_headroom_bytes {
            locked.host_headroom_bytes = remaining_headroom;
            locked.governor.set_host_headroom_bytes(remaining_headroom);
        }
        exits
    };
    for mut exit in exits {
        for thread in exit.client.output_threads.drain(..) {
            if thread.join().is_err() {
                eprintln!("worker thread panicked");
            }
        }
        if let Some(error) = exit.cleanup_error {
            let report = format!("orditela-shim: memory control finalization failed: {error}\n");
            if write_line(
                &exit.client.writer,
                &format!("STDERR {} {}", exit.frame, hex_text(&report)),
            )
            .is_err()
            {
                eprintln!("orditela write_line failed");
            }
        }
        let (resident, reason) = exit
            .budget
            .map(|(resident, reason)| (resident.to_string(), hex_text(&reason)))
            .unwrap_or_else(|| ("-".to_owned(), "-".to_owned()));
        if write_line(
            &exit.client.writer,
            &format!("EXIT {} {} {resident} {reason}", exit.frame, exit.code),
        )
        .is_err()
        {
            eprintln!("orditela write_line failed");
        }
    }
}

fn control_loop<A>(
    state: Arc<Mutex<ScopeState<A>>>,
    socket: PathBuf,
    shutdown: Arc<AtomicBool>,
    pending_admissions: Arc<AtomicUsize>,
    wake: Arc<ScopeWake>,
    #[cfg(unix)] shutdown_signal: Arc<ShutdownSignal>,
) -> JoinHandle<()>
where
    A: orditela_sandbox::Adapter + orditela_sandbox::HostMemoryProbe + Send + 'static,
{
    thread::spawn(move || {
        loop {
            if shutdown.load(Ordering::SeqCst) {
                break;
            }
            let (has_clients, had_any_admission) = {
                let locked = state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                (!locked.clients.is_empty(), locked.next_frame != 1)
            };
            if !has_clients {
                // The shared scope has no value while idle after workloads have
                // run: retire it once no admission is in flight. Before any
                // workload arrives, park on the Condvar with 0 wakeups/sec.
                if had_any_admission && pending_admissions.load(Ordering::SeqCst) == 0 {
                    shutdown.store(true, Ordering::SeqCst);
                    #[cfg(unix)]
                    shutdown_signal.trigger();
                    #[cfg(not(unix))]
                    if ScopeStream::connect(&socket).is_err() {
                        eprintln!("orditela ScopeStream::connect failed");
                    }
                    break;
                }
                let guard = wake
                    .mu
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let _guard = wake
                    .cv
                    .wait(guard)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                continue;
            }
            collect_scope_exits(&state);
            let guard = wake
                .mu
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let (_guard, _) = wake
                .cv
                .wait_timeout(guard, Duration::from_millis(50))
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        let _ = &socket;
    })
}

pub fn run_memory_scope_daemon(dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    create_private_scope_dir(dir)?;
    let adapter = orditela_sandbox::platform()?;
    let manifest = orditela_shell::CapManifest {
        name: "orditela-shim-memory-scope".to_owned(),
        brokers: Default::default(),
        ceiling: 0,
        handlers: Default::default(),
        floor: Default::default(),
        bindings: Default::default(),
    };
    let session = orditela_shell::Session::admit(manifest, 64);
    let governor =
        orditela_shell::MemoryGovernor::new(adapter, session.shared(), Duration::from_millis(50));
    let state = Arc::new(Mutex::new(ScopeState {
        governor,
        next_frame: 1,
        host_headroom_bytes: 0,
        clients: BTreeMap::new(),
    }));
    let socket = endpoint(dir, SCOPE_ID);
    let shutdown = Arc::new(AtomicBool::new(false));
    let pending_admissions = Arc::new(AtomicUsize::new(0));
    let wake = Arc::new(ScopeWake::new());
    #[cfg(unix)]
    {
        use rustix::event::{PollFd, PollFlags, Timespec, poll};

        // A stale socket is removed by the client startup path only after its
        // connection was refused; never unlink a live endpoint here.
        let listener = UnixListener::bind(&socket)?;
        let bound_identity = std::fs::metadata(&socket).ok().map(|m| (m.dev(), m.ino()));
        listener.set_nonblocking(true)?;
        let (shutdown_rx, shutdown_tx) = rustix::pipe::pipe()?;
        let shutdown_signal = Arc::new(ShutdownSignal::new(shutdown_tx));
        let control_handle = control_loop(
            state.clone(),
            socket.clone(),
            shutdown.clone(),
            pending_admissions.clone(),
            wake.clone(),
            shutdown_signal.clone(),
        );
        let poll_timeout = Timespec {
            tv_sec: 0,
            tv_nsec: 500_000_000,
        };
        loop {
            if shutdown.load(Ordering::SeqCst) {
                break;
            }
            if let Some(expected) = bound_identity {
                let current = std::fs::metadata(&socket).ok().map(|m| (m.dev(), m.ino()));
                if current != Some(expected) {
                    shutdown.store(true, Ordering::SeqCst);
                    wake.notify();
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
            if shutdown.load(Ordering::SeqCst) || fds[1].revents().contains(PollFlags::IN) {
                break;
            }
            if fds[0].revents().contains(PollFlags::IN) {
                loop {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            if stream.set_nonblocking(false).is_err() {
                                eprintln!("orditela set_nonblocking failed");
                            }
                            pending_admissions.fetch_add(1, Ordering::SeqCst);
                            let guard = PendingAdmission {
                                count: pending_admissions.clone(),
                                wake: wake.clone(),
                            };
                            let state = state.clone();
                            let wake = wake.clone();
                            thread::spawn(move || {
                                let _pending = guard;
                                serve_scope_client(ScopeStream::Unix(stream), state, wake);
                            });
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                        // A probe that connects and closes before accept(2) can surface
                        // as ECONNABORTED on Unix. That client failure must not retire
                        // the host-wide balancing scope.
                        Err(_) => break,
                    }
                }
            }
        }
        shutdown.store(true, Ordering::SeqCst);
        wake.notify();
        if control_handle.join().is_err() {
            eprintln!("worker thread panicked");
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        let control_handle = control_loop(
            state.clone(),
            socket.clone(),
            shutdown.clone(),
            pending_admissions.clone(),
            wake.clone(),
        );
        loop {
            if shutdown.load(Ordering::SeqCst) {
                break;
            }
            let stream = crate::pipe::accept(socket.as_os_str())?;
            pending_admissions.fetch_add(1, Ordering::SeqCst);
            let guard = PendingAdmission {
                count: pending_admissions.clone(),
                wake: wake.clone(),
            };
            let state = state.clone();
            let wake = wake.clone();
            thread::spawn(move || {
                let _pending = guard;
                serve_scope_client(ScopeStream::File(stream), state, wake);
            });
        }
        shutdown.store(true, Ordering::SeqCst);
        wake.notify();
        if control_handle.join().is_err() {
            eprintln!("worker thread panicked");
        }
        Ok(())
    }
}

fn connect_scope(dir: &Path) -> std::io::Result<ScopeStream> {
    ScopeStream::connect(&endpoint(dir, SCOPE_ID))
}

fn ensure_scope_daemon(dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    create_private_scope_dir(dir)?;
    if connect_scope(dir).is_ok() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        let socket = endpoint(dir, SCOPE_ID);
        if socket.exists()
            && let Err(error) = std::fs::remove_file(&socket)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            eprintln!("cleanup failed: {}", error.kind());
        }
    }
    let program = std::env::current_exe()?;
    let args = vec![
        "memory-scope".to_owned(),
        "--dir".to_owned(),
        ".".to_owned(),
    ];
    spawn_detached(&program, &args, dir)?;
    let mut last_error = None;
    for _ in 0..200 {
        match connect_scope(dir) {
            Ok(_) => return Ok(()),
            Err(error) => last_error = Some(error),
        }
        thread::sleep(Duration::from_millis(10));
    }
    Err(format!(
        "shared memory scope did not start: {}",
        last_error
            .map(|error| error.to_string())
            .unwrap_or_else(|| "endpoint unavailable".to_owned())
    )
    .into())
}

pub struct ScopeExit {
    pub code: u8,
    pub budget: Option<(u64, String)>,
}

fn resolve_delegated_program(program: &str, cwd: &Path) -> Option<String> {
    let path = Path::new(program);
    if path.is_absolute() {
        return Some(program.to_owned());
    }
    if program.contains('/') || program.contains('\\') {
        let joined = cwd.join(path);
        return joined
            .canonicalize()
            .ok()
            .or(Some(joined))
            .map(|path| path.to_string_lossy().into_owned());
    }
    let search = std::env::var_os("PATH")?;
    for directory in std::env::split_paths(&search) {
        let candidate = directory.join(program);
        if candidate.is_file() {
            return Some(candidate.to_string_lossy().into_owned());
        }
    }
    None
}

pub fn exec_in_shared_scope(
    contract: MemoryGovernanceContract,
    scope: Option<PathBuf>,
    program: &str,
    args: &[String],
) -> Result<ScopeExit, Box<dyn std::error::Error>> {
    let dir = scope.unwrap_or_else(scope_dir);
    ensure_scope_daemon(&dir)?;
    let mut stream = connect_scope(&dir)?;
    let cwd = std::env::current_dir()?;
    let resolved_program = resolve_delegated_program(program, &cwd)
        .ok_or_else(|| format!("delegated program is not resolvable: {program}"))?;
    let environment = std::env::vars().collect::<Vec<_>>();
    stream.write_all(
        encode_admission(contract, &cwd, &resolved_program, args, &environment).as_bytes(),
    )?;
    stream.write_all(b"\n")?;
    stream.flush()?;
    let mut reader = BufReader::new(stream);
    let mut frame = None;
    let mut stdout = std::io::stdout();
    let mut stderr = std::io::stderr();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            return Err("shared memory scope closed the admission stream".into());
        }
        let parts: Vec<&str> = line.trim_end().split(' ').collect();
        match parts.as_slice() {
            ["ADMITTED", value] => {
                frame = Some(value.parse::<FrameId>()?);
            }
            ["ERROR", _, message] => {
                return Err(unhex_text(message)
                    .unwrap_or_else(|| "shared memory scope admission failed".to_owned())
                    .into());
            }
            ["STDOUT", value, payload] if value.parse::<FrameId>().ok() == frame => {
                let bytes = hex_decode(payload).ok_or("malformed scope stdout frame")?;
                stdout.write_all(&bytes)?;
                stdout.flush()?;
            }
            ["STDERR", value, payload] if value.parse::<FrameId>().ok() == frame => {
                let bytes = hex_decode(payload).ok_or("malformed scope stderr frame")?;
                stderr.write_all(&bytes)?;
                stderr.flush()?;
            }
            ["EXIT", value, code, resident, reason] if value.parse::<FrameId>().ok() == frame => {
                let budget = if resident == &"-" {
                    None
                } else {
                    Some((
                        resident.parse::<u64>()?,
                        unhex_text(reason).ok_or("malformed scope eviction reason")?,
                    ))
                };
                return Ok(ScopeExit {
                    code: code.parse::<u8>()?,
                    budget,
                });
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admission_wire_record_round_trips_scalars_and_arguments() {
        let contract = MemoryGovernanceContract {
            priority_weight: 7,
            host_headroom_bytes: 11,
            soft_cap_bytes: 13,
            hard_cap_bytes: 17,
        };
        let encoded = encode_admission(
            contract,
            Path::new("/tmp/work dir"),
            "program",
            &["arg one".to_owned(), "--flag".to_owned()],
            &[("KEY".to_owned(), "value one".to_owned())],
        );
        let decoded = decode_admission(&encoded).unwrap();
        assert_eq!(decoded.contract, contract);
        assert_eq!(decoded.cwd, PathBuf::from("/tmp/work dir"));
        assert_eq!(decoded.program, "program");
        assert_eq!(decoded.args, vec!["arg one", "--flag"]);
        assert_eq!(
            decoded.environment,
            vec![("KEY".to_owned(), "value one".to_owned())]
        );
    }
}
