pub mod fs_check;
pub mod locked_mem;

use std::sync::atomic::{AtomicBool, Ordering};

static PANIC_HOOK_INSTALLED: AtomicBool = AtomicBool::new(false);
static SIGINT_RECEIVED: AtomicBool = AtomicBool::new(false);

/// Returns true if `SIGINT` (`Ctrl+C`) was received.
pub fn sigint_received() -> bool {
    SIGINT_RECEIVED.load(Ordering::SeqCst)
}

/// Install a `SIGINT` handler (without `SA_RESTART`) so blocking TTY reads abort cleanly
/// with `EINTR`, allowing callers to `Drop` and zeroize secret buffers before exiting 130.
#[cfg(unix)]
pub fn install_sigint_handler() {
    extern "C" fn handle_sigint(_sig: libc::c_int) {
        SIGINT_RECEIVED.store(true, Ordering::SeqCst);
    }
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = handle_sigint as *const () as usize;
        action.sa_flags = 0; // Explicitly omit SA_RESTART so read() returns EINTR.
        libc::sigemptyset(&mut action.sa_mask);
        let _ = libc::sigaction(libc::SIGINT, &action, std::ptr::null_mut());
    }
}

#[cfg(windows)]
pub fn install_sigint_handler() {
    use windows_sys::Win32::System::Console::{CTRL_C_EVENT, SetConsoleCtrlHandler};
    unsafe extern "system" fn handle_ctrl(ctrl_type: u32) -> i32 {
        if ctrl_type == CTRL_C_EVENT {
            SIGINT_RECEIVED.store(true, Ordering::SeqCst);
            1
        } else {
            0
        }
    }
    unsafe {
        let _ = SetConsoleCtrlHandler(Some(handle_ctrl), 1);
    }
}

#[cfg(not(any(unix, windows)))]
pub fn install_sigint_handler() {}

/// Result of startup process hardening checks.
#[derive(Debug, Clone)]
pub struct HardeningStatus {
    pub core_dumps_disabled: bool,
    pub dumpable_disabled: bool,
    pub mlock_available: bool,
    pub warnings: Vec<String>,
}

/// Apply OS-level process hardening before any secrets are read into memory:
/// 1. Install a secret-safe panic hook (never prints panic payloads).
/// 2. Disable core dumps via `RLIMIT_CORE = 0`.
/// 3. Disable ptrace / process memory inspection where supported.
/// 4. Probe `mlock()` availability.
pub fn harden_process() -> HardeningStatus {
    install_safe_panic_hook();

    let mut warnings = Vec::new();
    let core_dumps_disabled = disable_core_dumps(&mut warnings);
    let dumpable_disabled = disable_dumpable(&mut warnings);
    let mlock_available = locked_mem::probe_mlock(&mut warnings);

    HardeningStatus {
        core_dumps_disabled,
        dumpable_disabled,
        mlock_available,
        warnings,
    }
}

/// Install a panic hook that emits only source location, never the panic payload
/// (which could inadvertently contain a secret string or JSON slice).
pub fn install_safe_panic_hook() {
    if PANIC_HOOK_INSTALLED.swap(true, Ordering::SeqCst) {
        return;
    }
    std::panic::set_hook(Box::new(|info| {
        if let Some(loc) = info.location() {
            eprintln!(
                "op-paper: fatal internal error at {}:{}:{} (payload redacted for secret safety)",
                loc.file(),
                loc.line(),
                loc.column()
            );
        } else {
            eprintln!("op-paper: fatal internal error (payload redacted for secret safety)");
        }
    }));
}

#[cfg(unix)]
fn disable_core_dumps(warnings: &mut Vec<String>) -> bool {
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) };
    if rc == 0 {
        true
    } else {
        warnings.push("Failed to set RLIMIT_CORE=0; OS core dumps may be enabled".to_string());
        false
    }
}

#[cfg(windows)]
fn disable_core_dumps(_warnings: &mut Vec<String>) -> bool {
    use windows_sys::Win32::System::Diagnostics::Debug::{SEM_NOGPFAULTERRORBOX, SetErrorMode};
    unsafe {
        let _ = SetErrorMode(SEM_NOGPFAULTERRORBOX);
    }
    true
}

#[cfg(not(any(unix, windows)))]
fn disable_core_dumps(_warnings: &mut Vec<String>) -> bool {
    false
}

#[cfg(target_os = "linux")]
fn disable_dumpable(warnings: &mut Vec<String>) -> bool {
    let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    if rc == 0 {
        true
    } else {
        warnings.push("Failed to set PR_SET_DUMPABLE=0".to_string());
        false
    }
}

#[cfg(target_os = "macos")]
fn disable_dumpable(warnings: &mut Vec<String>) -> bool {
    // PT_DENY_ATTACH (31) prevents debuggers from attaching on macOS.
    // Skip when running under `cargo test` so test runners/debuggers work normally.
    if cfg!(test) {
        return true;
    }
    const PT_DENY_ATTACH: libc::c_int = 31;
    let rc = unsafe { libc::ptrace(PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) };
    if rc == 0 {
        true
    } else {
        warnings.push("Failed to apply PT_DENY_ATTACH on macOS".to_string());
        false
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn disable_dumpable(_warnings: &mut Vec<String>) -> bool {
    false
}
