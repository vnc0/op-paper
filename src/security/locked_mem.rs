use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use zeroize::Zeroize;

static CURRENT_LOCKED_BYTES: AtomicUsize = AtomicUsize::new(0);
static PEAK_LOCKED_BYTES: AtomicUsize = AtomicUsize::new(0);

#[cfg(any(unix, windows))]
fn page_refcounts() -> &'static Mutex<HashMap<usize, usize>> {
    static MAP: OnceLock<Mutex<HashMap<usize, usize>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

#[cfg(unix)]
fn page_size() -> usize {
    static PS: OnceLock<usize> = OnceLock::new();
    *PS.get_or_init(|| {
        let sz = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if sz > 0 { sz as usize } else { 4096 }
    })
}

#[cfg(windows)]
fn page_size() -> usize {
    static PS: OnceLock<usize> = OnceLock::new();
    *PS.get_or_init(|| {
        use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};
        let mut info: SYSTEM_INFO = unsafe { std::mem::zeroed() };
        unsafe { GetSystemInfo(&mut info) };
        if info.dwPageSize > 0 {
            info.dwPageSize as usize
        } else {
            4096
        }
    })
}

#[cfg(unix)]
fn os_lock_page(page: usize, ps: usize) -> bool {
    let ok = unsafe { libc::mlock(page as *const libc::c_void, ps) == 0 };
    #[cfg(target_os = "linux")]
    if ok {
        unsafe {
            let _ = libc::madvise(page as *mut libc::c_void, ps, libc::MADV_DONTDUMP);
        }
    }
    ok
}

#[cfg(unix)]
fn os_unlock_page(page: usize, ps: usize) {
    unsafe {
        let _ = libc::munlock(page as *const libc::c_void, ps);
    }
}

#[cfg(windows)]
fn os_lock_page(page: usize, ps: usize) -> bool {
    use windows_sys::Win32::System::Memory::VirtualLock;
    unsafe { VirtualLock(page as *const core::ffi::c_void, ps) != 0 }
}

#[cfg(windows)]
fn os_unlock_page(page: usize, ps: usize) {
    use windows_sys::Win32::System::Memory::VirtualUnlock;
    unsafe {
        let _ = VirtualUnlock(page as *const core::ffi::c_void, ps);
    }
}

/// Peak bytes locked via `mlock`/`VirtualLock` during this process's lifetime.
pub fn peak_locked_bytes() -> usize {
    PEAK_LOCKED_BYTES.load(Ordering::Relaxed)
}

fn record_lock(bytes: usize) {
    let current = CURRENT_LOCKED_BYTES.fetch_add(bytes, Ordering::Relaxed) + bytes;
    PEAK_LOCKED_BYTES.fetch_max(current, Ordering::Relaxed);
}

fn record_unlock(bytes: usize) {
    CURRENT_LOCKED_BYTES.fetch_sub(bytes, Ordering::Relaxed);
}

/// Probe whether OS memory locking succeeds on a small buffer.
pub fn probe_mlock(warnings: &mut Vec<String>) -> bool {
    let mut probe = vec![0u8; 64];
    let locked = lock_slice(&probe);
    if locked {
        unlock_slice(&probe);
        probe.zeroize();
        true
    } else {
        probe.zeroize();
        warnings.push(
            "mlock() unavailable (check RLIMIT_MEMLOCK); secrets will still be zeroized on drop"
                .to_string(),
        );
        false
    }
}

/// Secret string wrapper that:
/// - Never leaks its contents via `Debug` or `Display`.
/// - Locks its backing heap page(s) in RAM via page-refcounted `mlock`/`VirtualLock`.
/// - Deterministically zeroizes its backing bytes on `Drop` before decrementing page lock refcounts.
#[derive(Clone, PartialEq, Eq)]
pub struct LockedSecret {
    buf: Vec<u8>,
    locked: bool,
}

impl LockedSecret {
    pub fn new(mut s: String) -> Self {
        let mut buf = Vec::with_capacity(s.len());
        buf.extend_from_slice(s.as_bytes());
        s.zeroize();
        Self::from_owned(buf)
    }

    pub fn from_bytes(mut bytes: Vec<u8>) -> Self {
        let mut buf = Vec::with_capacity(bytes.len());
        buf.extend_from_slice(&bytes);
        bytes.zeroize();
        Self::from_owned(buf)
    }

    fn from_owned(buf: Vec<u8>) -> Self {
        let locked = if !buf.is_empty() {
            let ok = lock_slice(&buf);
            if ok {
                record_lock(buf.len());
            }
            ok
        } else {
            false
        };
        Self { buf, locked }
    }

    pub fn expose(&self) -> &str {
        std::str::from_utf8(&self.buf).unwrap_or("")
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_locked(&self) -> bool {
        self.locked
    }
}

impl Drop for LockedSecret {
    fn drop(&mut self) {
        let len = self.buf.len();
        self.buf.zeroize();
        if self.locked && len > 0 {
            unlock_slice(&self.buf);
            record_unlock(len);
        }
    }
}

impl fmt::Debug for LockedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LockedSecret([REDACTED; {} bytes])", self.buf.len())
    }
}

/// Locked byte buffer for sensitive intermediate data (e.g. rendered PDF output).
pub struct LockedBytes {
    buf: Vec<u8>,
    locked: bool,
}

impl LockedBytes {
    pub fn from_vec(bytes: Vec<u8>) -> Self {
        let locked = if !bytes.is_empty() {
            let ok = lock_slice(&bytes);
            if ok {
                record_lock(bytes.len());
            }
            ok
        } else {
            false
        };
        Self { buf: bytes, locked }
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
}

impl Drop for LockedBytes {
    fn drop(&mut self) {
        let len = self.buf.len();
        self.buf.zeroize();
        if self.locked && len > 0 {
            unlock_slice(&self.buf);
            record_unlock(len);
        }
    }
}

impl fmt::Debug for LockedBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LockedBytes([REDACTED; {} bytes])", self.buf.len())
    }
}

/// Page-refcounted memory lock shared by Unix (`mlock`) and Windows (`VirtualLock`).
/// Prevents dropping one secret from silently unlocking a neighbor sharing the same OS page.
#[cfg(any(unix, windows))]
fn lock_slice(slice: &[u8]) -> bool {
    if slice.is_empty() {
        return false;
    }
    let ps = page_size();
    let start = slice.as_ptr() as usize;
    let end = start + slice.len();
    let first_page = start & !(ps - 1);
    let last_page = (end - 1) & !(ps - 1);

    let Ok(mut map) = page_refcounts().lock() else {
        return false;
    };

    let mut newly_locked = Vec::new();
    let mut page = first_page;
    while page <= last_page {
        let current = map.get(&page).copied().unwrap_or(0);
        if current == 0 {
            if !os_lock_page(page, ps) {
                for p in newly_locked {
                    os_unlock_page(p, ps);
                    if let Some(c) = map.get_mut(&p) {
                        *c = c.saturating_sub(1);
                        if *c == 0 {
                            map.remove(&p);
                        }
                    }
                }
                return false;
            }
            newly_locked.push(page);
        }
        *map.entry(page).or_insert(0) += 1;
        page += ps;
    }
    true
}

#[cfg(any(unix, windows))]
fn unlock_slice(slice: &[u8]) {
    if slice.is_empty() {
        return;
    }
    let ps = page_size();
    let start = slice.as_ptr() as usize;
    let end = start + slice.len();
    let first_page = start & !(ps - 1);
    let last_page = (end - 1) & !(ps - 1);

    let Ok(mut map) = page_refcounts().lock() else {
        return;
    };

    let mut page = first_page;
    while page <= last_page {
        if let Some(count) = map.get_mut(&page) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                os_unlock_page(page, ps);
                map.remove(&page);
            }
        }
        page += ps;
    }
}

#[cfg(not(any(unix, windows)))]
fn lock_slice(_slice: &[u8]) -> bool {
    false
}

#[cfg(not(any(unix, windows)))]
fn unlock_slice(_slice: &[u8]) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(unix, windows))]
    #[test]
    fn page_refcounting_keeps_shared_page_locked_until_all_secrets_drop() {
        let s1 = LockedSecret::new("secret_one_value".to_string());
        let s2 = LockedSecret::new("secret_two_value".to_string());
        assert!(s1.is_locked());
        assert!(s2.is_locked());
        let p2 = (s2.as_bytes().as_ptr() as usize) & !(page_size() - 1);

        drop(s1);
        {
            let map = page_refcounts().lock().unwrap();
            assert!(
                map.get(&p2).copied().unwrap_or(0) >= 1,
                "s2's page must remain locked after dropping s1"
            );
        }
        drop(s2);
    }
}
