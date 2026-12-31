//! The relay's Win32 boundary: overlapped named-pipe server instances
//! plus a full-duplex byte-pump between a public client pipe and the
//! host's upstream pipe. All `unsafe` is confined to this module.
//!
//! Each pipe is opened with `FILE_FLAG_OVERLAPPED` so concurrent
//! `ReadFile` and `WriteFile` calls on opposite directions never
//! serialize or deadlock on NT's synchronous `FileObject->Lock`.
#![allow(unsafe_code)]

use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt as _;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

type Handle = *mut core::ffi::c_void;

const INVALID_HANDLE_VALUE: Handle = (-1isize) as Handle;
const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
const PIPE_UNLIMITED_INSTANCES: u32 = 255;
const ERROR_PIPE_CONNECTED: u32 = 535;
const ERROR_IO_PENDING: u32 = 997;

#[repr(C)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    h_event: Handle,
}

impl Overlapped {
    fn with_event(h_event: Handle) -> Self {
        Self {
            internal: 0,
            internal_high: 0,
            offset: 0,
            offset_high: 0,
            h_event,
        }
    }
}

#[link(name = "kernel32")]
// SAFETY: The declarations use the Win32 system ABI, pointer-sized handles and fixed-width DWORD/BOOL fields.
unsafe extern "system" {
    fn CreateNamedPipeW(
        name: *const u16,
        open_mode: u32,
        pipe_mode: u32,
        max_instances: u32,
        out_buffer_size: u32,
        in_buffer_size: u32,
        default_timeout: u32,
        security_attributes: *const core::ffi::c_void,
    ) -> Handle;
    fn ConnectNamedPipe(pipe: Handle, overlapped: *mut Overlapped) -> i32;
    fn CreateEventW(
        security_attributes: *const core::ffi::c_void,
        manual_reset: i32,
        initial_state: i32,
        name: *const u16,
    ) -> Handle;
    fn ResetEvent(event: Handle) -> i32;
    fn ReadFile(
        file: Handle,
        buffer: *mut u8,
        bytes_to_read: u32,
        bytes_read: *mut u32,
        overlapped: *mut Overlapped,
    ) -> i32;
    fn WriteFile(
        file: Handle,
        buffer: *const u8,
        bytes_to_write: u32,
        bytes_written: *mut u32,
        overlapped: *mut Overlapped,
    ) -> i32;
    fn GetOverlappedResult(
        file: Handle,
        overlapped: *mut Overlapped,
        bytes_transferred: *mut u32,
        wait: i32,
    ) -> i32;
    fn CancelIoEx(file: Handle, overlapped: *const Overlapped) -> i32;
    fn CloseHandle(handle: Handle) -> i32;
    fn GetLastError() -> u32;
}

struct OwnedHandle(Handle);

// SAFETY: `OwnedHandle` wraps a `FILE_FLAG_OVERLAPPED` named-pipe handle;
// concurrent reads and writes use distinct per-operation `OVERLAPPED`
// structs and manual-reset events, and `CloseHandle` runs once in `Drop`.
unsafe impl Send for OwnedHandle {}
// SAFETY: Concurrent operations on a shared `FILE_FLAG_OVERLAPPED` pipe handle
// each allocate their own stack-local `Overlapped` and manual-reset event
// handle; no unsynchronized interior mutation of handle state occurs.
unsafe impl Sync for OwnedHandle {}

impl OwnedHandle {
    fn raw(&self) -> Handle {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: `self.0` is a valid, non-null, non-sentinel handle owned
            // uniquely by `self`; `Drop` runs at most once, so it is closed once.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

fn new_event() -> io::Result<OwnedHandle> {
    // SAFETY: Null security attributes, unnamed event (`name = null`), manual
    // reset (`1`), and non-signaled initial state (`0`) are valid per Win32 docs.
    let handle = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(OwnedHandle(handle))
}

fn wide(name: &OsStr) -> Vec<u16> {
    name.encode_wide().chain(Some(0)).collect()
}

/// Create one overlapped instance of `name` and wait until a peer connects.
fn accept(name: &OsStr) -> io::Result<OwnedHandle> {
    // SAFETY: `wide(name)` is a NUL-terminated UTF-16 buffer that outlives this
    // call; null security attributes select default security; mode flags request
    // a duplex overlapped byte pipe.
    let handle = unsafe {
        CreateNamedPipeW(
            wide(name).as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
            0, // PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT
            PIPE_UNLIMITED_INSTANCES,
            8192,
            8192,
            0,
            std::ptr::null(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let pipe = OwnedHandle(handle);
    let event = new_event()?;
    let mut ov = Overlapped::with_event(event.raw());
    // SAFETY: `pipe` is a valid overlapped named-pipe handle; `ov` is a valid,
    // properly aligned, initialized `Overlapped` referencing live `event`, and
    // if `ERROR_IO_PENDING` is returned, `GetOverlappedResult(..., 1)` waits for
    // completion before `ov` or `event` is dropped.
    let connected = unsafe { ConnectNamedPipe(pipe.raw(), &mut ov) };
    if connected == 0 {
        // SAFETY: `GetLastError` reads the calling thread's error slot and has
        // no memory preconditions.
        let err = unsafe { GetLastError() };
        if err == ERROR_IO_PENDING {
            let mut transferred = 0u32;
            // SAFETY: The pipe and the original overlapped state remain live until the wait completes. transferred is writable.
            let ok = unsafe { GetOverlappedResult(pipe.raw(), &mut ov, &mut transferred, 1) };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
        } else if err != ERROR_PIPE_CONNECTED {
            return Err(io::Error::from_raw_os_error(err as i32));
        }
    }
    Ok(pipe)
}

fn read_overlapped(handle: Handle, buf: &mut [u8], event: Handle) -> io::Result<usize> {
    // SAFETY: `event` is a valid manual-reset event owned by the caller for the
    // duration of this call.
    unsafe { ResetEvent(event) };
    let mut ov = Overlapped::with_event(event);
    let mut read = 0u32;
    // SAFETY: buf is exclusively borrowed for the requested length. The buffer, count, event and ov stay live until completion.
    let ok = unsafe {
        ReadFile(
            handle,
            buf.as_mut_ptr(),
            u32::try_from(buf.len()).map_err(|_| io::ErrorKind::InvalidInput)?,
            &mut read,
            &mut ov,
        )
    };
    if ok == 0 {
        // SAFETY: `GetLastError` reads the calling thread's error slot and has
        // no memory preconditions.
        let err = unsafe { GetLastError() };
        if err == ERROR_IO_PENDING {
            // SAFETY: `handle`, `ov`, and `read` match the in-flight `ReadFile`
            // call and remain live while `wait = 1` blocks until completion.
            let done = unsafe { GetOverlappedResult(handle, &mut ov, &mut read, 1) };
            if done == 0 {
                return Err(io::Error::last_os_error());
            }
        } else {
            return Err(io::Error::from_raw_os_error(err as i32));
        }
    }
    Ok(read as usize)
}

fn write_all_overlapped(handle: Handle, mut data: &[u8], event: Handle) -> io::Result<()> {
    while !data.is_empty() {
        // SAFETY: `event` is a valid manual-reset event owned by the caller for the
        // duration of this call.
        unsafe { ResetEvent(event) };
        let mut ov = Overlapped::with_event(event);
        let mut written = 0u32;
        // SAFETY: data is borrowed through completion. The requested length fits within it and the count and ov are distinct writable locals.
        let ok = unsafe {
            WriteFile(
                handle,
                data.as_ptr(),
                u32::try_from(data.len()).map_err(|_| io::ErrorKind::InvalidInput)?,
                &mut written,
                &mut ov,
            )
        };
        if ok == 0 {
            // SAFETY: `GetLastError` reads the calling thread's error slot and has
            // no memory preconditions.
            let err = unsafe { GetLastError() };
            if err == ERROR_IO_PENDING {
                // SAFETY: `handle`, `ov`, and `written` match the in-flight
                // `WriteFile` call and remain live while `wait = 1` blocks.
                let done = unsafe { GetOverlappedResult(handle, &mut ov, &mut written, 1) };
                if done == 0 {
                    return Err(io::Error::last_os_error());
                }
            } else {
                return Err(io::Error::from_raw_os_error(err as i32));
            }
        }
        if written == 0 {
            return Err(io::Error::from(io::ErrorKind::WriteZero));
        }
        data = &data[written as usize..];
    }
    Ok(())
}

fn copy_overlapped(src: &OwnedHandle, dst: &OwnedHandle) {
    let (Ok(read_ev), Ok(write_ev)) = (new_event(), new_event()) else {
        return;
    };
    let mut buf = [0u8; 8192];
    loop {
        match read_overlapped(src.raw(), &mut buf, read_ev.raw()) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if write_all_overlapped(dst.raw(), &buf[..n], write_ev.raw()).is_err() {
                    break;
                }
            }
        }
    }
    // Cancel the peer direction's pending read so both pump threads exit promptly.
    // SAFETY: `dst` holds a live `OwnedHandle` shared via `Arc` across both pump
    // threads; passing null `overlapped` cancels all pending I/O on `dst` safely.
    unsafe {
        CancelIoEx(dst.raw(), std::ptr::null());
    }
}

/// Pump bytes both ways between `left` and `right` until either side closes.
fn pump(left: OwnedHandle, right: OwnedHandle) {
    let left = Arc::new(left);
    let right = Arc::new(right);
    let fwd_left = Arc::clone(&left);
    let fwd_right = Arc::clone(&right);
    let forward = std::thread::spawn(move || copy_overlapped(&fwd_left, &fwd_right));
    copy_overlapped(&right, &left);
    if forward.join().is_err() {
        eprintln!("worker thread panicked");
    }
}

pub fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (Some(public), Some(upstream)) = (args.first(), args.get(1)) else {
        eprintln!("usage: orditela-adp-relay <public-pipe> <upstream-pipe>");
        return ExitCode::from(64);
    };
    let public = PathBuf::from(public);
    let upstream = PathBuf::from(upstream);
    // One client at a time binds: each accepted public connection is
    // paired with a fresh upstream instance the host's AdpServer is
    // waiting to open, then pumped in its own thread.
    loop {
        let client = match accept(public.as_os_str()) {
            Ok(client) => client,
            Err(error) => {
                eprintln!("orditela-adp-relay: public accept failed: {error}");
                return ExitCode::from(70);
            }
        };
        let host = match accept(upstream.as_os_str()) {
            Ok(host) => host,
            Err(error) => {
                eprintln!("orditela-adp-relay: upstream accept failed: {error}");
                return ExitCode::from(70);
            }
        };
        std::thread::spawn(move || pump(client, host));
    }
}
