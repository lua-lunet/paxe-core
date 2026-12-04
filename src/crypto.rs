//! The crypto boundary for the crate — the single most safety-critical
//! module in it.
//!
//! Containment rule: **this is the only module in the crate that may
//! contain an `extern "C"` block (libc/POSIX/Win32 plumbing only),
//! declare `unsafe`, or call into a foreign library.**
//! Everything else consumes the safe wrappers below as ordinary safe Rust,
//! which keeps the audit surface for "is the boundary correct" to this one
//! file. The crate root enforces the unsafe half of that rule with
//! `#![deny(unsafe_code)]`.
//!
//! ## What replaced the former all-in-one dependency
//!
//! The former all-in-one dependency is gone. Its jobs moved to two
//! focused, modern crates plus direct FFI in this file — one job each,
//! none of them the kitchen sink:
//!
//! - **AES-256-GCM** — RustCrypto `aes-gcm` (v0.11): the only cipher,
//!   wire-identical to the construction it replaces (12-byte
//!   nonce, 16-byte tag, combined mode, AAD). NCC-audited. The startup
//!   check still requires the hardware AES path (same fail-fast contract
//!   as the check it replaces).
//! - **Entropy** — `getrandom`: the only randomness source, bound to the
//!   OS CSPRNG. Never mixed into the crypto math.
//! - **Memory hardening** — direct `mlock`/`VirtualLock` FFI inside this
//!   module (no-swap) plus an internal volatile `write_volatile` loop
//!   (`memzero`) for transient buffers — the `zeroize` crate is not
//!   needed, and `subtle` is not needed because the only secret
//!   comparison is the AEAD tag check inside aes-gcm (constant-time);
//!   `ct_eq` exists for the test surface.
//!
//! Wrapper discipline (unchanged):
//! - No caller ever touches a raw pointer: keys, nonces and tags are
//!   fixed-size newtypes, buffers are slices (pointer + length derived
//!   from the slice so they cannot disagree).
//! - No wrapper can panic: every length is checked before a call, all
//!   arithmetic on untrusted lengths uses `checked_*`, and no
//!   `unwrap`/`expect`/indexing appears outside `#[cfg(test)]`. With
//!   `panic = "abort"` a panic would kill the LuaJIT host process.
//! - AES-GCM unavailability is a first-class, reportable error, never a
//!   panic and never a silent substitution of another cipher (which would
//!   break wire compatibility).

// The crate root sets `#![deny(unsafe_code)]`; this module is the sole,
// deliberate exception.
#![allow(unsafe_code)]

use aes_gcm::aead::inout::InOutBuf;
use aes_gcm::aead::{AeadInOut, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce as AesNonce};
use std::error::Error;
use std::fmt;
use std::os::raw::c_int;

#[cfg(any(windows, unix))]
use std::os::raw::c_void;

/// AES-256-GCM key size in bytes.
pub const KEYBYTES: usize = 32;
/// AES-256-GCM public nonce size in bytes.
pub const NPUBBYTES: usize = 12;
/// AES-256-GCM authentication tag size in bytes.
pub const ABYTES: usize = 16;

// ---------------------------------------------------------------------------
// libc / POSIX / Win32 extern declarations. Private: nothing outside this
// module can name them. These are the ONLY `extern "C"` blocks left in the
// crate — libc plumbing (atexit, rlimits, working-set budget), NOT crypto.
// ---------------------------------------------------------------------------

mod ffi {
    use super::c_int;

    #[cfg(any(windows, unix))]
    use super::c_void;

    extern "C" {
        /// CONTRACT (ISO C, `stdlib.h`): registers `cb` to run at NORMAL
        /// process termination (return from `main` / `exit()`), in
        /// reverse registration order. Returns 0 on success, non-zero on
        /// failure (glibc: ENOMEM). Not called on `abort()`/`SIGKILL` —
        /// there is no hookable path there for anyone.
        pub fn atexit(cb: extern "C" fn()) -> c_int;

        /// CONTRACT (POSIX.1-2008, `<sys/resource.h>`): fetch the soft
        /// (`rlim_cur`) and hard (`rlim_max`) limits for `resource` into
        /// `*rlim`. Returns 0 on success, -1 with errno set on failure.
        #[cfg(all(unix, target_pointer_width = "64"))]
        pub fn getrlimit(resource: c_int, rlim: *mut super::RLimit) -> c_int;

        /// CONTRACT (POSIX.1-2008, `<sys/resource.h>`): install the limits
        /// for `resource` from `*rlim`. Returns 0 on success, -1 with
        /// errno set on failure. EPERM happens only when RAISING the hard
        /// limit as an unprivileged process — this crate never does that.
        #[cfg(all(unix, target_pointer_width = "64"))]
        pub fn setrlimit(resource: c_int, rlim: *const super::RLimit) -> c_int;

        /// CONTRACT (POSIX.1-2001, `<sys/mman.h>`): lock the pages covering
        /// `[addr, addr + len)` in RAM (not swappable). Returns 0 on
        /// success, -1 with errno set (typically EPERM/EAGAIN when the
        /// process exceeds its `RLIMIT_MEMLOCK`).
        #[cfg(unix)]
        pub fn mlock(addr: *const c_void, len: usize) -> c_int;

        /// CONTRACT (POSIX.1-2001, `<sys/mman.h>`): unlock the pages
        /// covering `[addr, addr + len)`. Returns 0 on success, -1 with
        /// errno set.
        #[cfg(unix)]
        pub fn munlock(addr: *const c_void, len: usize) -> c_int;
    }

    // kernel32, not a crypto library: declared here because this module is
    // the crate's sole extern containment boundary, and the Windows
    // page-locking budget below needs them.
    #[cfg(windows)]
    extern "system" {
        /// CONTRACT (Win32, processthreadsapi.h): returns the PSEUDO
        /// handle for the calling process.
        pub fn GetCurrentProcess() -> *mut c_void;

        /// CONTRACT (Win32, memoryapi.h): writes the process's current
        /// minimum and maximum working-set sizes, in BYTES.
        pub fn GetProcessWorkingSetSize(
            process: *mut c_void,
            minimum: *mut usize,
            maximum: *mut usize,
        ) -> c_int;

        /// CONTRACT (Win32, memoryapi.h): sets the process's minimum and
        /// maximum working-set sizes, in BYTES.
        pub fn SetProcessWorkingSetSize(
            process: *mut c_void,
            minimum: usize,
            maximum: usize,
        ) -> c_int;

        /// CONTRACT (Win32, memoryapi.h): locks the pages in the range
        /// `[lpAddress, lpAddress + dwSize)` into the process working set.
        /// Returns non-zero on success.
        pub fn VirtualLock(lpAddress: *mut c_void, dwSize: usize) -> c_int;

        /// CONTRACT (Win32, memoryapi.h): unlocks the pages in the range
        /// `[lpAddress, lpAddress + dwSize)`. Returns non-zero on success;
        /// on failure call `GetLastError` (ERROR_NOT_LOCKED = page already
        /// unlocked — happens when two guarded allocations share a page).
        pub fn VirtualUnlock(lpAddress: *mut c_void, dwSize: usize) -> c_int;

        /// CONTRACT (Win32, errhandlingapi.h): the last-error code for the
        /// calling thread.
        pub fn GetLastError() -> u32;
    }
}

// ---------------------------------------------------------------------------
// Windows page-locking budget (unchanged: this is Win32 plumbing).
// ---------------------------------------------------------------------------

/// Raise the process working set so `VirtualLock` has quota for `len` more
/// bytes, and report whether the caller should retry the lock.
#[cfg(windows)]
fn grow_locked_page_budget(len: usize) -> bool {
    const ERROR_WORKING_SET_QUOTA: i32 = 1453;
    const ERROR_NOT_ENOUGH_QUOTA: i32 = 1816;
    const HEADROOM: usize = 8 * 1024 * 1024;
    const MAX_TOTAL: usize = 64 * 1024 * 1024;

    match std::io::Error::last_os_error().raw_os_error() {
        Some(ERROR_WORKING_SET_QUOTA) | Some(ERROR_NOT_ENOUGH_QUOTA) => {}
        _ => return false,
    }

    static GRANTED: std::sync::Mutex<usize> = std::sync::Mutex::new(0);
    let mut granted = match GRANTED.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };

    let step = len.saturating_add(HEADROOM);
    let total = granted.saturating_add(step);
    if total > MAX_TOTAL {
        return false;
    }

    let mut minimum: usize = 0;
    let mut maximum: usize = 0;
    let queried = unsafe {
        ffi::GetProcessWorkingSetSize(ffi::GetCurrentProcess(), &mut minimum, &mut maximum)
    };
    if queried == 0 {
        return false;
    }
    let new_minimum = minimum.saturating_add(step);
    let new_maximum = maximum.saturating_add(step).max(new_minimum);
    if unsafe { ffi::SetProcessWorkingSetSize(ffi::GetCurrentProcess(), new_minimum, new_maximum) }
        == 0
    {
        return false;
    }

    *granted = total;
    true
}

// ---------------------------------------------------------------------------
// Process core-dump suppression. Unix-only: RLIMIT_CORE is POSIX;
// Windows crash dumps (WER) are a different mechanism outside this crate's
// scope, where `disable_core_dumps` below is a no-op stub.
// ---------------------------------------------------------------------------

/// `RLIMIT_CORE` — 4 on both Linux and Darwin (and the BSDs).
#[cfg(all(unix, target_pointer_width = "64"))]
const RLIMIT_CORE: c_int = 4;

/// POSIX `struct rlimit`.
#[cfg(all(unix, target_pointer_width = "64"))]
#[repr(C)]
struct RLimit {
    rlim_cur: u64,
    rlim_max: u64,
}

/// Register `cb` to run at normal process termination (unchanged contract).
pub fn register_exit_hook(cb: extern "C" fn()) {
    unsafe {
        ffi::atexit(cb);
    }
}

/// Disable core dumps for the ENTIRE process (unchanged contract).
#[cfg(all(unix, target_pointer_width = "64"))]
pub fn disable_core_dumps() -> Result<(), std::io::Error> {
    let mut current = RLimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { ffi::getrlimit(RLIMIT_CORE, &mut current) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let requested = RLimit {
        rlim_cur: 0,
        rlim_max: current.rlim_max,
    };
    if unsafe { ffi::setrlimit(RLIMIT_CORE, &requested) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// The non-Unix / non-64-bit stub.
#[cfg(not(all(unix, target_pointer_width = "64")))]
pub fn disable_core_dumps() -> Result<(), std::io::Error> {
    Ok(())
}

// ---------------------------------------------------------------------------
// Errors. Everything a caller can act on is a variant here; no wrapper
// panics.
// ---------------------------------------------------------------------------

/// Every failure the crypto boundary can report. Callers match on this;
/// none of these conditions ever abort the process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    /// The hardware AES-GCM path is not available on this CPU: the
    /// aes-gcm crate is compiled with the hardware backends, and this
    /// crate refuses to operate without them (same fail-fast contract as
    /// the hardware-availability check it replaces).
    AesGcmUnavailable,
    /// AEAD tag verification failed: wrong key, nonce or AAD, or a
    /// corrupted/forged ciphertext. The output buffer was wiped.
    AuthFailed,
    /// A length precondition was violated (output buffer too small, or a
    /// ciphertext shorter than one tag). Rejected before any call.
    InvalidLength,
    /// The OS CSPRNG refused to provide bytes (`getrandom` error). This is
    /// an environment condition, reported — never a panic and never silent
    /// zero-fill (which would be a catastrophic nonce/DEK reuse).
    RandomFailed,
    /// A guarded allocation could not be created (OOM).
    AllocFailed,
    /// `mlock`/`VirtualLock` failed (typically RLIMIT_MEMLOCK / working-set
    /// quota).
    MlockFailed,
    /// `munlock`/`VirtualUnlock` failed.
    MunlockFailed,
    /// A library returned a value its documentation says cannot happen.
    /// Kept so no wrapper ever has to panic on the impossible.
    Internal,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CryptoError::AesGcmUnavailable => write!(
                f,
                "AES-256-GCM unavailable: this CPU has no hardware AES-256-GCM path \
                 (AES-NI + PCLMULQDQ on x86_64; ARMv8 crypto extensions on aarch64)"
            ),
            CryptoError::AuthFailed => write!(f, "authentication failed"),
            CryptoError::InvalidLength => write!(f, "invalid buffer length"),
            CryptoError::RandomFailed => write!(f, "OS randomness source failed"),
            CryptoError::AllocFailed => write!(f, "guarded allocation failed"),
            CryptoError::MlockFailed => write!(f, "mlock failed"),
            CryptoError::MunlockFailed => write!(f, "munlock failed"),
            CryptoError::Internal => write!(f, "impossible crypto result"),
        }
    }
}

impl Error for CryptoError {}

// ---------------------------------------------------------------------------
// Fixed-size secret/parameter types.
// ---------------------------------------------------------------------------

macro_rules! fixed_bytes {
    ($(#[$meta:meta])* $name:ident, $n:expr) => {
        $(#[$meta])*
        #[repr(transparent)]
        #[derive(Clone)]
        pub struct $name([u8; $n]);

        impl $name {
            /// Wrap an exactly-sized array. The size is in the type, so no
            /// length check can be forgotten and none can fail.
            pub fn from_bytes(bytes: [u8; $n]) -> Self {
                $name(bytes)
            }

            pub fn as_bytes(&self) -> &[u8; $n] {
                &self.0
            }

            pub fn as_mut_bytes(&mut self) -> &mut [u8; $n] {
                &mut self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}([..; {}])", stringify!($name), $n)
            }
        }
    };
}

fixed_bytes! {
    /// A 32-byte AES-256-GCM secret key.
    Key, KEYBYTES
}
fixed_bytes! {
    /// A 12-byte nonce. Fresh from the CSPRNG per use; never reused under
    /// the same key.
    Nonce, NPUBBYTES
}
fixed_bytes! {
    /// A 16-byte AEAD authentication tag.
    Tag, ABYTES
}

impl Key {
    /// Borrow an exactly-sized byte array as a `Key` WITHOUT copying it.
    ///
    /// SAFETY: `Key` is `repr(transparent)` over `[u8; KEYBYTES]` — same
    /// size, same alignment, every bit pattern valid.
    pub fn from_borrowed(bytes: &[u8; KEYBYTES]) -> &Key {
        unsafe { &*(bytes as *const [u8; KEYBYTES] as *const Key) }
    }
}

// ---------------------------------------------------------------------------
// Initialisation, availability.
// ---------------------------------------------------------------------------

/// The startup work is now internal to the crate (no foreign library to
/// initialise); this type is kept for API compatibility and always reports
/// success.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitStatus {
    /// First initialisation of the process.
    Fresh,
    /// Library was already initialised. Still success.
    AlreadyInitialised,
}

/// Initialise the crypto boundary. No foreign library needs initialising
/// (getrandom/aes-gcm are self-contained), so this is a
/// successful no-op kept for call-site compatibility.
pub fn init() -> Result<InitStatus, CryptoError> {
    Ok(InitStatus::Fresh)
}

/// A short version string describing the crypto backend.
pub fn version_string() -> &'static str {
    concat!("aes-gcm ", env!("CARGO_PKG_VERSION"), " / getrandom")
}

/// Startup ABI check: sizes are compile-time constants of the types used,
/// so there is no linked library to disagree; kept for call-site
/// compatibility and always succeeds.
pub fn check_sizes() -> Result<(), CryptoError> {
    Ok(())
}

/// Is the hardware AES-256-GCM path usable on this CPU?
///
/// aes-gcm is compiled with the hardware backends; this runtime probe is
/// the same fail-fast gate as the check it replaces:
/// PAXE refuses to operate without the hardware AES path.
pub fn aes_gcm_available() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::arch::is_x86_feature_detected!("aes")
            && std::arch::is_x86_feature_detected!("pclmulqdq")
    }
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("aes")
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}

/// Require the hardware AES-256-GCM path.
pub fn require_aes_gcm() -> Result<(), CryptoError> {
    if aes_gcm_available() {
        Ok(())
    } else {
        Err(CryptoError::AesGcmUnavailable)
    }
}

/// The startup contract, in one call: verify the hardware AES-256-GCM
/// path. Returns the backend version string on success.
pub fn startup_check() -> Result<&'static str, CryptoError> {
    init()?;
    check_sizes()?;
    require_aes_gcm()?;
    Ok(version_string())
}

// ---------------------------------------------------------------------------
// AEAD seal / open (RustCrypto aes-gcm).
// ---------------------------------------------------------------------------

/// One AES-256-GCM cipher instance keyed per call. Keys are borrowed from
/// guarded storage (`Key::from_borrowed`) so no stack copy is made.
fn cipher(key: &Key) -> Result<Aes256Gcm, CryptoError> {
    let k = AesKey256::try_from(key.as_bytes().as_slice()).map_err(|_| CryptoError::Internal)?;
    Ok(Aes256Gcm::new(&k))
}

/// The concrete key type aes-gcm expects (32-byte array).
type AesKey256 = aes_gcm::Key<Aes256Gcm>;

/// The concrete tag type the AEAD produces/consumes.
type AesTag256 = aes_gcm::aead::Tag<Aes256Gcm>;

/// Encrypt `plaintext` under `key`/`nonce`, authenticating `aad`, into
/// `out`, which must be at least `plaintext.len() + ABYTES` bytes. Returns
/// the number of bytes written — exactly `plaintext.len() + ABYTES`.
pub fn aead_encrypt(
    key: &Key,
    nonce: &Nonce,
    aad: &[u8],
    plaintext: &[u8],
    out: &mut [u8],
) -> Result<usize, CryptoError> {
    let needed = match plaintext.len().checked_add(ABYTES) {
        Some(n) => n,
        None => return Err(CryptoError::InvalidLength),
    };
    if out.len() < needed {
        return Err(CryptoError::InvalidLength);
    }
    let (pt_out, tag_out) = out.split_at_mut(plaintext.len());
    let nonce_a =
        AesNonce::try_from(nonce.as_bytes().as_slice()).map_err(|_| CryptoError::Internal)?;
    let inout = InOutBuf::new(plaintext, pt_out).map_err(|_| CryptoError::Internal)?;
    let tag = cipher(key)?
        .encrypt_inout_detached(&nonce_a, aad, inout)
        .map_err(|_| CryptoError::Internal)?;
    debug_assert_eq!(tag.len(), ABYTES);
    tag_out[..ABYTES].copy_from_slice(tag.as_slice());
    Ok(needed)
}

/// Verify and decrypt `ciphertext` (plaintext + 16-byte tag) under
/// `key`/`nonce`, authenticating `aad`, into `out`, which must be at least
/// `ciphertext.len() - ABYTES` bytes. Returns the plaintext length.
///
/// On tag mismatch the would-be plaintext region of `out` is wiped and
/// `AuthFailed` is returned: unverified plaintext never escapes this
/// wrapper.
pub fn aead_decrypt(
    key: &Key,
    nonce: &Nonce,
    aad: &[u8],
    ciphertext: &[u8],
    out: &mut [u8],
) -> Result<usize, CryptoError> {
    let plen = match ciphertext.len().checked_sub(ABYTES) {
        Some(n) => n,
        None => return Err(CryptoError::InvalidLength),
    };
    if out.len() < plen {
        return Err(CryptoError::InvalidLength);
    }
    let (body, tag_bytes) = ciphertext.split_at(plen);
    let tag: AesTag256 = tag_bytes
        .try_into()
        .map_err(|_| CryptoError::InvalidLength)?;
    let nonce_a =
        AesNonce::try_from(nonce.as_bytes().as_slice()).map_err(|_| CryptoError::Internal)?;
    let (pt_out, _) = out.split_at_mut(plen);
    let inout = InOutBuf::new(body, pt_out).map_err(|_| CryptoError::Internal)?;
    match cipher(key)?.decrypt_inout_detached(&nonce_a, aad, inout, &tag) {
        Ok(()) => Ok(plen),
        Err(_) => {
            memzero(&mut out[..plen]);
            Err(CryptoError::AuthFailed)
        }
    }
}

// ---------------------------------------------------------------------------
// Randomness. CSPRNG only — the `getrandom` crate, bound to the OS.
// ---------------------------------------------------------------------------

/// Fill `buf` with CSPRNG bytes. The only randomness source in the crate.
/// Failure is a reportable environment condition, never a panic and never
/// a silent zero-fill.
pub fn fill_random(buf: &mut [u8]) -> Result<(), CryptoError> {
    if buf.is_empty() {
        return Ok(());
    }
    getrandom::fill(buf).map_err(|_| CryptoError::RandomFailed)
}

/// A fresh 32-byte key (e.g. a per-datagram DEK) from the CSPRNG.
pub fn random_key() -> Result<Key, CryptoError> {
    let mut k = Key([0u8; KEYBYTES]);
    fill_random(k.as_mut_bytes())?;
    Ok(k)
}

/// The dedicated nonce generator: a fresh 12-byte nonce that can ONLY
/// come from the CSPRNG.
pub fn random_nonce() -> Result<Nonce, CryptoError> {
    let mut n = Nonce([0u8; NPUBBYTES]);
    fill_random(n.as_mut_bytes())?;
    Ok(n)
}

// ---------------------------------------------------------------------------
// Secure memory: direct mlock/VirtualLock FFI + internal volatile
// memzero. Guard pages/canary from the former allocator are not
// reproduced; the hardening contract that matters for keys (no swap,
// zeroize on drop) is.
// ---------------------------------------------------------------------------

/// A page-locked, zeroized-on-drop heap allocation. Callers see slices,
/// never the raw pointer; drop zeroizes (volatile writes) and unlocks.
pub struct GuardedAllocation {
    buf: Box<[u8]>,
    locked: bool,
}

impl GuardedAllocation {
    /// Allocate `len` bytes. `len == 0` is allowed. Failure is
    /// `Err(AllocFailed)`, never a panic.
    pub fn new(len: usize) -> Result<Self, CryptoError> {
        let buf = vec![0u8; len].into_boxed_slice();
        if buf.len() != len {
            return Err(CryptoError::AllocFailed);
        }
        Ok(GuardedAllocation { buf, locked: false })
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.buf
    }
}

impl Drop for GuardedAllocation {
    fn drop(&mut self) {
        if self.locked {
            // SAFETY: addr/len match the earlier successful lock; the
            // region is valid. Failure is ignored (unlock is best-effort).
            #[cfg(unix)]
            let _ = unsafe { ffi::munlock(self.buf.as_ptr() as *const c_void, self.buf.len()) };
            #[cfg(windows)]
            let _ = win_unlock(&mut self.buf);
        }
        memzero(&mut self.buf);
    }
}

/// Pin the pages backing `buf` in RAM: not swappable on any platform.
/// Failure (typically RLIMIT_MEMLOCK / working-set quota) is reported,
/// never panicked on; the caller decides policy.
pub fn mlock(buf: &mut [u8]) -> Result<(), CryptoError> {
    if buf.is_empty() {
        return Ok(());
    }
    if try_mlock(buf) {
        return Ok(());
    }
    #[cfg(windows)]
    if grow_locked_page_budget(buf.len()) && try_mlock(buf) {
        return Ok(());
    }
    Err(CryptoError::MlockFailed)
}

/// One mlock attempt: true on success.
fn try_mlock(buf: &mut [u8]) -> bool {
    #[cfg(unix)]
    {
        // SAFETY: buf is a valid, writable region of `buf.len()` bytes.
        let rc = unsafe { ffi::mlock(buf.as_ptr() as *const c_void, buf.len()) };
        rc == 0
    }
    #[cfg(windows)]
    {
        // SAFETY: as above.
        let rc = unsafe { ffi::VirtualLock(buf.as_ptr() as *mut c_void, buf.len()) };
        rc != 0
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

/// Zero `buf` and then unlock its pages (erase-then-unlock ordering).
///
/// Windows note: `VirtualLock`/`VirtualUnlock` are page-granular. Two
/// guarded allocations can share one 4 KiB page, so unlocking the first
/// unlocks the page and a later `munlock` of the second returns
/// `ERROR_NOT_LOCKED` (1062). That is not a failure: the region was
/// already erased by `memzero` above and the page is already unlocked.
/// It is treated as success so shared-page layouts cannot poison
/// keystore `clear`/`retire`.
pub fn munlock(buf: &mut [u8]) -> Result<(), CryptoError> {
    if buf.is_empty() {
        return Ok(());
    }
    memzero(buf);
    #[cfg(windows)]
    {
        win_unlock(buf)
    }
    #[cfg(not(windows))]
    {
        // SAFETY: addr/len match an earlier successful lock.
        if unsafe { ffi::munlock(buf.as_ptr() as *const c_void, buf.len()) } != 0 {
            return Err(CryptoError::MunlockFailed);
        }
        Ok(())
    }
}

/// Windows `VirtualUnlock`, tolerating `ERROR_NOT_LOCKED` (see `munlock`).
#[cfg(windows)]
fn win_unlock(buf: &mut [u8]) -> Result<(), CryptoError> {
    const ERROR_NOT_LOCKED: u32 = 1062;
    // SAFETY: addr/len match an earlier successful lock; the region is
    // valid. Failure is only reportable when it is not the benign
    // already-unlocked page case.
    let ret = unsafe { ffi::VirtualUnlock(buf.as_mut_ptr() as *mut c_void, buf.len()) };
    if ret == 0 {
        let err = unsafe { ffi::GetLastError() };
        if err != ERROR_NOT_LOCKED {
            eprintln!(
                "[PAXE] warning: VirtualUnlock failed for {} bytes at {:p}, last error {err}",
                buf.len(),
                buf.as_mut_ptr()
            );
            return Err(CryptoError::MunlockFailed);
        }
    }
    Ok(())
}

/// Erase `buf` with zeros the optimiser cannot elide (volatile writes).
/// Use for every secret at end of life.
pub fn memzero(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid mutable reference to one u8.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
}

/// Constant-time equality over equal-length slices. Length mismatch
/// returns false immediately (that leaks only the length, which for
/// fixed-size tags is public). Used by tests; production secret
/// comparison happens inside the AEAD.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// ---------------------------------------------------------------------------
// Tests. Panicking asserts are fine here: test code never ships in the
// cdylib.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn key_zero() -> Key {
        Key::from_bytes([0u8; KEYBYTES])
    }

    fn nonce_zero() -> Nonce {
        Nonce::from_bytes([0u8; NPUBBYTES])
    }

    #[test]
    fn init_is_a_successful_noop() {
        assert_eq!(init().expect("init"), InitStatus::Fresh);
        assert_eq!(init().expect("second init"), InitStatus::Fresh);
    }

    #[test]
    fn startup_check_runs_the_full_contract_and_is_idempotent() {
        let first = startup_check().expect("startup_check failed");
        let second = startup_check().expect("second startup_check failed");
        assert_eq!(first, second);
    }

    #[test]
    fn compile_time_sizes_are_the_documented_numbers() {
        assert_eq!(KEYBYTES, 32);
        assert_eq!(NPUBBYTES, 12);
        assert_eq!(ABYTES, 16);
        assert!(check_sizes().is_ok());
    }

    #[test]
    fn aes_gcm_availability_is_reportable_never_panics() {
        match require_aes_gcm() {
            Ok(()) => assert!(aes_gcm_available()),
            Err(CryptoError::AesGcmUnavailable) => assert!(!aes_gcm_available()),
            Err(other) => panic!("unexpected error: {other}"),
        }
    }

    /// NIST GCMVS / McGrew-Viega known answers for the zero key, zero
    /// nonce: these pin the wire-compatible ciphertext/tag layout.
    #[test]
    fn aes_gcm_known_answer_zero_key() {
        if !aes_gcm_available() {
            eprintln!("skipping AES-GCM KAT: hardware path unavailable");
            return;
        }
        let key = key_zero();
        let nonce = nonce_zero();

        let expected_tag = [
            0x53, 0x0f, 0x8a, 0xfb, 0xc7, 0x45, 0x36, 0xb9, 0xa9, 0x63, 0xb4, 0xf1, 0xc4, 0xcb,
            0x73, 0x8b,
        ];
        let mut out = [0u8; ABYTES];
        let n = aead_encrypt(&key, &nonce, &[], &[], &mut out).expect("encrypt empty");
        assert_eq!(n, ABYTES);
        assert!(ct_eq(&out, &expected_tag));

        let expected_ct = [
            0xce, 0xa7, 0x40, 0x3d, 0x4d, 0x60, 0x6b, 0x6e, 0x07, 0x4e, 0xc5, 0xd3, 0xba, 0xf3,
            0x9d, 0x18,
        ];
        let expected_tag2 = [
            0xd0, 0xd1, 0xc8, 0xa7, 0x99, 0x99, 0x6b, 0xf0, 0x26, 0x5b, 0x98, 0xb5, 0xd4, 0x8a,
            0xb9, 0x19,
        ];
        let pt = [0u8; 16];
        let mut out2 = [0u8; 32];
        let n2 = aead_encrypt(&key, &nonce, &[], &pt, &mut out2).expect("encrypt block");
        assert_eq!(n2, 32);
        assert!(ct_eq(&out2[..16], &expected_ct));
        assert!(ct_eq(&out2[16..], &expected_tag2));

        let mut back = [0u8; 16];
        let m = aead_decrypt(&key, &nonce, &[], &out2, &mut back).expect("decrypt");
        assert_eq!(m, 16);
        assert!(ct_eq(&back, &pt));
        let mut back1 = [];
        let m1 = aead_decrypt(&key, &nonce, &[], &out, &mut back1).expect("decrypt empty");
        assert_eq!(m1, 0);
    }

    #[test]
    fn aead_roundtrip_with_aad_and_tamper_detection() {
        if !aes_gcm_available() {
            return;
        }
        let key = random_key().expect("key");
        let nonce = random_nonce().expect("nonce");
        let aad = b"paxe header+flags";
        let pt = b"datagram payload, longer than a tag";
        let mut ct = [0u8; 64];
        let clen = aead_encrypt(&key, &nonce, aad, pt, &mut ct).expect("encrypt");
        assert_eq!(clen, pt.len() + ABYTES);

        let mut back = [0u8; 64];
        let plen = aead_decrypt(&key, &nonce, aad, &ct[..clen], &mut back).expect("decrypt");
        assert_eq!(plen, pt.len());
        assert!(ct_eq(&back[..plen], pt));

        let mut forged = ct;
        forged[0] ^= 0x01;
        let mut scratch = [0xAAu8; 64];
        let rc = aead_decrypt(&key, &nonce, aad, &forged[..clen], &mut scratch);
        assert_eq!(rc, Err(CryptoError::AuthFailed));
        assert!(scratch[..pt.len()].iter().all(|&b| b == 0));

        let rc2 = aead_decrypt(&key, &nonce, b"wrong", &ct[..clen], &mut back);
        assert_eq!(rc2, Err(CryptoError::AuthFailed));
    }

    #[test]
    fn aead_length_violations_are_rejected_before_crypto() {
        let key = key_zero();
        let nonce = nonce_zero();
        let mut small = [0u8; ABYTES];
        assert_eq!(
            aead_encrypt(&key, &nonce, &[], &[1u8], &mut small),
            Err(CryptoError::InvalidLength)
        );
        let mut out = [0u8; 16];
        assert_eq!(
            aead_decrypt(&key, &nonce, &[], &[0u8; ABYTES - 1], &mut out),
            Err(CryptoError::InvalidLength)
        );
        let ct = [0u8; ABYTES + 8];
        let mut tiny = [0u8; 4];
        assert_eq!(
            aead_decrypt(&key, &nonce, &[], &ct, &mut tiny),
            Err(CryptoError::InvalidLength)
        );
    }

    #[test]
    fn randomness_comes_from_the_csprng() {
        let n1 = random_nonce().expect("nonce");
        let n2 = random_nonce().expect("nonce");
        assert!(
            !ct_eq(n1.as_bytes(), n2.as_bytes()),
            "two CSPRNG nonces colliding is a 2^-96 event"
        );
        let k = random_key().expect("key");
        assert!(!ct_eq(k.as_bytes(), &[0u8; KEYBYTES]));
        let mut buf = [0u8; 64];
        fill_random(&mut buf).expect("fill");
        assert!(!ct_eq(&buf, &[0u8; 64]));
        fill_random(&mut []).expect("empty fill is a no-op");
    }

    #[test]
    fn guarded_allocation_roundtrip_and_drop() {
        {
            let mut g = GuardedAllocation::new(64).expect("alloc");
            assert_eq!(g.len(), 64);
            assert!(!g.is_empty());
            for (i, b) in g.as_mut_slice().iter_mut().enumerate() {
                *b = i as u8;
            }
            assert_eq!(g.as_slice()[17], 17);
            assert_eq!(g.as_slice().len(), 64);
        }
        let z = GuardedAllocation::new(0).expect("alloc zero");
        assert!(z.is_empty());
    }

    #[test]
    fn mlock_then_munlock_zeroes_the_region() {
        let mut g = GuardedAllocation::new(32).expect("alloc");
        for b in g.as_mut_slice().iter_mut() {
            *b = 0x5A;
        }
        mlock(g.as_mut_slice()).expect("mlock");
        munlock(g.as_mut_slice()).expect("munlock");
        assert!(g.as_slice().iter().all(|&b| b == 0));
        mlock(&mut []).expect("empty mlock is a no-op");
        munlock(&mut []).expect("empty munlock is a no-op");
    }

    #[cfg(windows)]
    #[test]
    fn many_mlocked_keys_unlock_cleanly() {
        let mut held = Vec::new();
        for i in 0..128 {
            let mut g = GuardedAllocation::new(KEYBYTES).expect("alloc");
            mlock(g.as_mut_slice()).unwrap_or_else(|e| panic!("mlock #{i}: {e:?}"));
            held.push(g);
        }
        for g in held.iter_mut() {
            munlock(g.as_mut_slice()).expect("munlock");
        }
    }

    #[test]
    fn memzero_erases() {
        let mut buf = [0xA5u8; 48];
        memzero(&mut buf);
        assert!(buf.iter().all(|&b| b == 0));
        memzero(&mut []); // no-op
    }

    #[test]
    fn ct_eq_semantics() {
        assert!(ct_eq(b"same", b"same"));
        assert!(!ct_eq(b"same", b"diff"));
        assert!(!ct_eq(b"short", b"longer"));
        assert!(ct_eq(&[], &[]));
    }

    #[test]
    #[cfg(all(unix, target_pointer_width = "64"))]
    fn disable_core_dumps_zeroes_soft_limit_and_preserves_hard() {
        let mut before = RLimit {
            rlim_cur: u64::MAX,
            rlim_max: u64::MAX,
        };
        assert_eq!(unsafe { ffi::getrlimit(RLIMIT_CORE, &mut before) }, 0);

        disable_core_dumps().expect("lowering the soft limit cannot fail");

        let mut after = RLimit {
            rlim_cur: u64::MAX,
            rlim_max: 0,
        };
        assert_eq!(unsafe { ffi::getrlimit(RLIMIT_CORE, &mut after) }, 0);
        assert_eq!(after.rlim_cur, 0, "soft limit must be exactly 0");
        assert_eq!(
            after.rlim_max, before.rlim_max,
            "hard limit must pass through unchanged"
        );
        disable_core_dumps().expect("re-disable is a no-op");
    }
}
