//! Isolated OS syscall wrappers for `orditela-sandbox`:
//! - in-process Darwin host memory probing via `sysctlbyname` (eliminating 20 Hz
//!   helper subprocess spawning);
//! - native zero-copy file cloning (`clonefile(2)` on macOS, `FICLONE` ioctl on
//!   Linux) so `LayerFS` and `orditela-broker` never shell out to `/bin/cp`.
#![allow(unsafe_code)]

use std::io;
use std::path::Path;

#[cfg(any(target_os = "macos", windows))]
use crate::{HostMemoryPressure, HostMemoryStatus, Refusal};

/// Clone a single regular file from `src` to `dst` using the OS native
/// copy-on-write primitive (`clonefile(2)` on macOS APFS, `FICLONE` ioctl on
/// Linux reflink filesystems). Returns an error (typically
/// `ErrorKind::Unsupported` or `EXDEV`/`ENOTSUP`) when the underlying
/// filesystem does not support CoW reflinks so callers can fall back cleanly.
pub fn clone_file(src: &Path, dst: &Path) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt as _;

        let src_c = CString::new(src.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interior NUL in src path"))?;
        let dst_c = CString::new(dst.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interior NUL in dst path"))?;

        // SAFETY: both pointers are valid NUL-terminated C strings for the
        // duration of the `clonefile` syscall.
        let rc = unsafe { libc::clonefile(src_c.as_ptr(), dst_c.as_ptr(), 0) };
        if rc == 0 {
            return Ok(());
        }
        Err(io::Error::last_os_error())
    }

    #[cfg(target_os = "linux")]
    {
        use std::fs::{File, OpenOptions};
        use std::os::unix::io::AsRawFd as _;

        // Linux `FICLONE` = `_IOW(0x94, 9, int)` = 0x40049409.
        const FICLONE: libc::c_ulong = 0x4004_9409;

        let src_file = File::open(src)?;
        let dst_file = OpenOptions::new().write(true).create_new(true).open(dst)?;
        // SAFETY: both file descriptors are valid open descriptors owned by
        // `src_file` and `dst_file`, and `FICLONE` takes a single `c_int` fd.
        let rc = unsafe { libc::ioctl(dst_file.as_raw_fd(), FICLONE as _, src_file.as_raw_fd()) };
        if rc == 0 {
            if let Ok(meta) = src_file.metadata() {
                let _ = dst_file.set_permissions(meta.permissions());
            }
            return Ok(());
        }
        let err = io::Error::last_os_error();
        drop(dst_file);
        let _ = std::fs::remove_file(dst);
        Err(err)
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (src, dst);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "native CoW clone_file is not supported on this platform",
        ))
    }
}

/// Query macOS host physical memory, swap usage, and VM pressure directly
/// in-process via `sysctlbyname` — zero subprocess spawns.
#[cfg(target_os = "macos")]
pub(crate) fn darwin_host_memory_status() -> Result<HostMemoryStatus, Refusal> {
    use std::mem::MaybeUninit;

    fn sysctl_u32(name: &std::ffi::CStr) -> Option<u32> {
        let mut value = 0u32;
        let mut size = std::mem::size_of::<u32>();
        // SAFETY: `value` and `size` point to writable storage matching the sysctl type.
        let rc = unsafe {
            libc::sysctlbyname(
                name.as_ptr(),
                (&mut value as *mut u32).cast(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        (rc == 0).then_some(value)
    }

    fn sysctl_u64(name: &std::ffi::CStr) -> Option<u64> {
        let mut value = 0u64;
        let mut size = std::mem::size_of::<u64>();
        // SAFETY: `value` and `size` point to writable storage matching the sysctl type.
        let rc = unsafe {
            libc::sysctlbyname(
                name.as_ptr(),
                (&mut value as *mut u64).cast(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        (rc == 0).then_some(value)
    }

    fn swap_used() -> Option<u64> {
        let mut usage = MaybeUninit::<libc::xsw_usage>::zeroed();
        let mut size = std::mem::size_of::<libc::xsw_usage>();
        // SAFETY: `usage` and `size` describe writable storage for `vm.swapusage`.
        let rc = unsafe {
            libc::sysctlbyname(
                c"vm.swapusage".as_ptr(),
                usage.as_mut_ptr().cast(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc != 0 {
            return None;
        }
        // SAFETY: `sysctlbyname` succeeded and initialized `xsw_usage`.
        let usage = unsafe { usage.assume_init() };
        Some(usage.xsu_used)
    }

    let physical_total_bytes = sysctl_u64(c"hw.memsize").ok_or(Refusal::Unavailable)?;
    let swap_used_bytes = swap_used().ok_or(Refusal::Unavailable)?;
    let memorystatus_level = sysctl_u32(c"kern.memorystatus_level");
    let pressure_level = sysctl_u32(c"kern.memorystatus_vm_pressure_level");

    let pressure = if pressure_level.is_some_and(|level| level >= 4)
        || memorystatus_level.is_some_and(|level| level <= 5)
    {
        HostMemoryPressure::Critical
    } else if pressure_level.is_some_and(|level| level >= 2)
        || memorystatus_level.is_some_and(|level| level <= 20)
    {
        HostMemoryPressure::Elevated
    } else {
        HostMemoryPressure::Normal
    };

    Ok(HostMemoryStatus {
        physical_total_bytes,
        swap_used_bytes,
        pressure,
    })
}

/// Query Windows host physical memory, pagefile usage, and memory load directly
/// in-process via Win32 `GlobalMemoryStatusEx` — zero subprocess spawns and
/// zero extra crate dependencies.
#[cfg(windows)]
pub(crate) fn windows_host_memory_status() -> Result<HostMemoryStatus, Refusal> {
    #[repr(C)]
    struct MemoryStatusEx {
        dw_length: u32,
        dw_memory_load: u32,
        ull_total_phys: u64,
        ull_avail_phys: u64,
        ull_total_page_file: u64,
        ull_avail_page_file: u64,
        ull_total_virtual: u64,
        ull_avail_virtual: u64,
        ull_avail_extended_virtual: u64,
    }

    #[link(name = "kernel32")]
    // SAFETY: The declarations use the Win32 system ABI, pointer-sized handles and fixed-width DWORD/BOOL fields.
    unsafe extern "system" {
        fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
    }

    let mut status = MemoryStatusEx {
        dw_length: std::mem::size_of::<MemoryStatusEx>() as u32,
        dw_memory_load: 0,
        ull_total_phys: 0,
        ull_avail_phys: 0,
        ull_total_page_file: 0,
        ull_avail_page_file: 0,
        ull_total_virtual: 0,
        ull_avail_virtual: 0,
        ull_avail_extended_virtual: 0,
    };
    // SAFETY: `status` is valid, writable storage with `dw_length` set to the
    // exact byte size of `MEMORYSTATUSEX`.
    let ok = unsafe { GlobalMemoryStatusEx(&mut status) };
    if ok == 0 || status.ull_total_phys == 0 {
        return Err(Refusal::Unavailable);
    }

    let phys_used = status.ull_total_phys.saturating_sub(status.ull_avail_phys);
    let commit_used = status
        .ull_total_page_file
        .saturating_sub(status.ull_avail_page_file);
    let swap_used_bytes = commit_used.saturating_sub(phys_used);
    let avail_pct = status
        .ull_avail_phys
        .saturating_mul(100)
        .checked_div(status.ull_total_phys)
        .unwrap_or(100);
    let pressure = if status.dw_memory_load >= 95 || avail_pct <= 5 {
        HostMemoryPressure::Critical
    } else if status.dw_memory_load >= 80 || avail_pct <= 20 {
        HostMemoryPressure::Elevated
    } else {
        HostMemoryPressure::Normal
    };

    Ok(HostMemoryStatus {
        physical_total_bytes: status.ull_total_phys,
        swap_used_bytes,
        pressure,
    })
}
