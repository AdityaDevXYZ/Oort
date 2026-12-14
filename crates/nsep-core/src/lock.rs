//! Cross-process and intra-process OS advisory locking for shared OORT/NSEP state.
//!
//! # Locking Architecture (AUDIT-012)
//! - **Unix platforms (`#[cfg(unix)]`):** Uses kernel-managed `flock(2)` advisory file locks via
//!   `rustix::fs::flock` (`OFlags::NOFOLLOW`, `OFlags::CLOEXEC`, explicit `0o600` lock files inside
//!   `0o700` `.locks/` directories on enclave/store roots), paired with an in-process per-inode
//!   read/write coordinator (`Mutex` + `Condvar` keyed by `(st_dev, st_ino)`).
//!   - Kernel releases locks automatically when the owning process exits, unwinds, or terminates
//!     abruptly (including `SIGKILL`).
//!   - Persistent lock files are **never** unlinked on unlock/drop and **never** opened with
//!     `O_TRUNC`, ensuring concurrent processes and first-time initializers always coordinate on the
//!     same underlying inode.
//!   - Symlinks, FIFOs, sockets, device nodes, directories, or overly permissive (`mode & 0o077 != 0`)
//!     objects at lock paths fail closed with [`NsepError::UnsafePath`].
//! - **Non-Unix platforms (`#[cfg(not(unix))]`):** Advisory file locking fails closed with
//!   [`NsepError::LockError`] rather than silently executing unlocked.
//! - **Strict Non-Reentrancy & Global Acyclic Lock Hierarchy:**
//!   1. `TrustStore` lock (`TsLock`, Level 0: `<parent>/.<name>.oort.lock`). May be held `Shared`
//!      across enclave verification, rotation/recovery, import, approval, deployment, or updates so
//!      concurrent `TrustStore` updates cannot invalidate an in-flight verification snapshot.
//!   2. Enclave root lock (`L1`, Level 1: `<enclave_dir>/.locks/enclave.lock`) — or external
//!      capsule sibling lock (`L1_cap`, Level 1) for non-enclave capsules (`L1` and `L1_cap` are
//!      mutually disjoint and never nested on the same thread).
//!   3. Metering scope lock (`L2`, Level 2: `<enclave_dir>/.locks/<metering_scope_id>.lock` or
//!      standalone `<parent>/.locks/ledger-<sha256>.lock`), strictly after `L1` when scoped.
//!   4. Anti-rollback scope lock (`L3`, Level 3: `<arb_root>/.locks/arb-<sha256>.lock`), always
//!      lowest in the hierarchy.
//!
//!   Thread-local tier tracking rejects any downward or cross-tier inversion (`L1 -> TsLock`,
//!   `L2 -> L1`, `L3 -> L2`, `L1 <-> L1_cap`) immediately with [`NsepError::LockError`].

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread::{self, ThreadId};
use std::time::{Duration, Instant};

use crate::cbor::sha256_hex;
use crate::error::{NsepError, Result};
use crate::fs_safe::{
    check_no_intermediate_user_symlinks, ensure_dir_nofollow, ensure_private_dir_nofollow,
    map_io_path_err, path_parent_or_dot, validate_new_dir_output_path_syntax,
    validate_regular_file_path_syntax,
};
#[cfg(unix)]
use crate::fs_safe::{map_nofollow_err, open_dir_nofollow};
use crate::manifest::validate_non_empty_identifier;

/// Default bounded wait duration before failing contention lock acquisition cleanly.
pub const DEFAULT_LOCK_TIMEOUT: Duration = Duration::from_secs(30);

/// Environment variable overriding [`DEFAULT_LOCK_TIMEOUT`] in milliseconds (`>= 0`).
pub const ENV_LOCK_TIMEOUT_MS: &str = "OORT_LOCK_TIMEOUT_MS";

const MAX_INODE_RACE_RETRIES: usize = 8;

/// Global acyclic lock hierarchy tiers enforced per-thread across typed OORT lock acquisitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum LockTier {
    TrustStore = 0,
    Enclave = 1,
    Capsule = 2,
    Metering = 3,
    TufRepo = 4,
    AntiRollback = 5,
}

impl LockTier {
    fn rank(self) -> u8 {
        match self {
            LockTier::TrustStore => 0,
            LockTier::Enclave => 1,
            LockTier::Capsule | LockTier::Metering | LockTier::TufRepo => 2,
            LockTier::AntiRollback => 3,
        }
    }
}

thread_local! {
    static HELD_LOCK_TIERS: RefCell<Vec<LockTier>> = const { RefCell::new(Vec::new()) };
}

#[derive(Debug)]
struct TierPermit {
    tier: LockTier,
}

impl TierPermit {
    fn acquire(tier: LockTier, lock_desc: &str) -> Result<Self> {
        HELD_LOCK_TIERS.with(|cell| {
            let mut held = cell.borrow_mut();
            let req_rank = tier.rank();
            for &existing in held.iter() {
                if existing.rank() > req_rank {
                    return Err(NsepError::LockError(format!(
                        "lock hierarchy violation acquiring {tier:?} `{lock_desc}` while thread holds higher-numbered tier {existing:?}"
                    )));
                }
                if (req_rank == 2 && existing.rank() == 2 && tier != existing)
                    || (tier == LockTier::TufRepo && existing == LockTier::TufRepo)
                {
                    return Err(NsepError::LockError(format!(
                        "lock hierarchy violation: cannot nest {tier:?} `{lock_desc}` while holding {existing:?}"
                    )));
                }
            }
            held.push(tier);
            Ok(Self { tier })
        })
    }
}

impl Drop for TierPermit {
    fn drop(&mut self) {
        HELD_LOCK_TIERS.with(|cell| {
            let mut held = cell.borrow_mut();
            if let Some(pos) = held.iter().rposition(|t| *t == self.tier) {
                held.remove(pos);
            }
        });
    }
}

/// Lock compatibility mode requested from [`OortAdvisoryLock`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockMode {
    /// Concurrent read access compatible with other [`LockMode::Shared`] holders.
    Shared,
    /// Mutual exclusion preventing all concurrent readers and writers.
    Exclusive,
}

/// Wait behavior when an advisory lock is currently contended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockWait {
    /// Wait indefinitely until the lock becomes available (retries `EINTR`).
    Blocking,
    /// Wait up to the specified bounded duration before returning [`NsepError::LockError`].
    Timeout(Duration),
    /// Fail immediately with [`NsepError::LockError`] if the lock cannot be acquired without waiting.
    NonBlocking,
}

/// Returns the effective default lock wait policy (honoring [`ENV_LOCK_TIMEOUT_MS`] when valid).
pub(crate) fn default_lock_wait() -> LockWait {
    if let Ok(raw) = std::env::var(ENV_LOCK_TIMEOUT_MS) {
        if let Ok(ms) = raw.trim().parse::<u64>() {
            return if ms == 0 {
                LockWait::NonBlocking
            } else {
                LockWait::Timeout(Duration::from_millis(ms))
            };
        }
    }
    LockWait::Timeout(DEFAULT_LOCK_TIMEOUT)
}

#[derive(Debug, Default)]
struct InProcRwInner {
    writer: Option<ThreadId>,
    readers: HashMap<ThreadId, usize>,
    waiting_writers: usize,
}

#[derive(Debug, Default)]
struct InProcRwState {
    mu: Mutex<InProcRwInner>,
    cv: Condvar,
}

type InodeKey = (u64, u64);

fn inproc_lock_table() -> &'static Mutex<BTreeMap<InodeKey, Arc<InProcRwState>>> {
    static TABLE: OnceLock<Mutex<BTreeMap<InodeKey, Arc<InProcRwState>>>> = OnceLock::new();
    TABLE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

struct InProcWaitingWriterGuard {
    state: Arc<InProcRwState>,
    active: bool,
}

impl InProcWaitingWriterGuard {
    fn new(state: Arc<InProcRwState>, inner: &mut InProcRwInner) -> Self {
        inner.waiting_writers = inner.waiting_writers.saturating_add(1);
        Self {
            state,
            active: true,
        }
    }

    fn disarm(&mut self, inner: &mut InProcRwInner) {
        if self.active {
            inner.waiting_writers = inner.waiting_writers.saturating_sub(1);
            self.active = false;
        }
    }
}

impl Drop for InProcWaitingWriterGuard {
    fn drop(&mut self) {
        if self.active {
            if let Ok(mut inner) = self.state.mu.lock() {
                inner.waiting_writers = inner.waiting_writers.saturating_sub(1);
            }
            self.state.cv.notify_all();
            self.active = false;
        }
    }
}

#[derive(Debug)]
struct InProcLockPermit {
    key: InodeKey,
    state: Arc<InProcRwState>,
    mode: LockMode,
    thread: ThreadId,
}

impl InProcLockPermit {
    fn acquire(key: InodeKey, mode: LockMode, wait: LockWait) -> Result<Self> {
        let state = {
            let mut table = inproc_lock_table().lock().map_err(|_| {
                NsepError::LockError("in-process lock registry mutex poisoned".to_string())
            })?;
            Arc::clone(table.entry(key).or_default())
        };

        let me = thread::current().id();
        let deadline = match wait {
            LockWait::Blocking => None,
            LockWait::NonBlocking => Some(Instant::now()),
            LockWait::Timeout(dur) => Some(Instant::now() + dur),
        };

        let mut inner = state.mu.lock().map_err(|_| {
            NsepError::LockError("in-process lock state mutex poisoned".to_string())
        })?;

        // Strict non-reentrancy: detect same-thread double acquisition immediately rather than
        // deadlocking or hiding nested lock calls.
        if inner.writer == Some(me) || inner.readers.contains_key(&me) {
            return Err(NsepError::LockError(format!(
                "illegal nested or reentrant {:?} lock acquisition by current thread on inode ({}, {})",
                mode, key.0, key.1
            )));
        }

        match mode {
            LockMode::Exclusive => {
                let mut wait_guard = InProcWaitingWriterGuard::new(Arc::clone(&state), &mut inner);
                loop {
                    if inner.writer.is_none() && inner.readers.is_empty() {
                        wait_guard.disarm(&mut inner);
                        inner.writer = Some(me);
                        break;
                    }
                    if let Some(dl) = deadline {
                        let now = Instant::now();
                        if now >= dl || wait == LockWait::NonBlocking {
                            drop(inner);
                            drop(wait_guard);
                            cleanup_inproc_entry_if_idle(key, &state);
                            return Err(NsepError::LockError(format!(
                                "timed out waiting for intra-process exclusive lock on inode ({}, {})",
                                key.0, key.1
                            )));
                        }
                        let (next_inner, _) = state
                            .cv
                            .wait_timeout(inner, dl.saturating_duration_since(now))
                            .map_err(|_| {
                                NsepError::LockError(
                                    "in-process lock state mutex poisoned".to_string(),
                                )
                            })?;
                        inner = next_inner;
                    } else {
                        inner = state.cv.wait(inner).map_err(|_| {
                            NsepError::LockError("in-process lock state mutex poisoned".to_string())
                        })?;
                    }
                }
            }
            LockMode::Shared => loop {
                if inner.writer.is_none() && inner.waiting_writers == 0 {
                    *inner.readers.entry(me).or_insert(0) += 1;
                    break;
                }
                if let Some(dl) = deadline {
                    let now = Instant::now();
                    if now >= dl || wait == LockWait::NonBlocking {
                        drop(inner);
                        cleanup_inproc_entry_if_idle(key, &state);
                        return Err(NsepError::LockError(format!(
                            "timed out waiting for intra-process shared lock on inode ({}, {})",
                            key.0, key.1
                        )));
                    }
                    let (next_inner, _) = state
                        .cv
                        .wait_timeout(inner, dl.saturating_duration_since(now))
                        .map_err(|_| {
                            NsepError::LockError("in-process lock state mutex poisoned".to_string())
                        })?;
                    inner = next_inner;
                } else {
                    inner = state.cv.wait(inner).map_err(|_| {
                        NsepError::LockError("in-process lock state mutex poisoned".to_string())
                    })?;
                }
            },
        }

        drop(inner);

        Ok(Self {
            key,
            state,
            mode,
            thread: me,
        })
    }
}

impl Drop for InProcLockPermit {
    fn drop(&mut self) {
        if let Ok(mut inner) = self.state.mu.lock() {
            match self.mode {
                LockMode::Exclusive => {
                    if inner.writer == Some(self.thread) {
                        inner.writer = None;
                    }
                }
                LockMode::Shared => {
                    if let Some(cnt) = inner.readers.get_mut(&self.thread) {
                        if *cnt <= 1 {
                            inner.readers.remove(&self.thread);
                        } else {
                            *cnt -= 1;
                        }
                    }
                }
            }
            self.state.cv.notify_all();
        }
        cleanup_inproc_entry_if_idle(self.key, &self.state);
    }
}

fn cleanup_inproc_entry_if_idle(key: InodeKey, candidate: &Arc<InProcRwState>) {
    if let Ok(mut table) = inproc_lock_table().lock() {
        let should_remove = table.get(&key).is_some_and(|entry| {
            Arc::ptr_eq(entry, candidate)
                && entry.mu.lock().is_ok_and(|inner| {
                    inner.writer.is_none() && inner.readers.is_empty() && inner.waiting_writers == 0
                })
        });
        if should_remove {
            table.remove(&key);
        }
    }
}

/// RAII guard owning both an OS-level `flock(2)` file descriptor lock and the corresponding
/// in-process RW synchronization permit.
///
/// Dropping this guard releases the OS `flock`, closes the open descriptor, and wakes any
/// intra-process waiters automatically on normal return, `?` error propagation, or panic unwind.
/// Persistent lock files are intentionally kept on disk (never unlinked).
#[derive(Debug)]
pub struct AdvisoryLockGuard {
    path: PathBuf,
    mode: LockMode,
    #[cfg(unix)]
    file: Option<File>,
    #[cfg(unix)]
    inproc: Option<InProcLockPermit>,
    _tier: Option<TierPermit>,
}

impl AdvisoryLockGuard {
    /// Returns the filesystem path of the lock file held by this guard.
    pub fn lock_path(&self) -> &Path {
        &self.path
    }

    /// Returns whether this guard holds a [`LockMode::Shared`] or [`LockMode::Exclusive`] lock.
    pub fn mode(&self) -> LockMode {
        self.mode
    }
}

impl Drop for AdvisoryLockGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            if let Some(file) = self.file.take() {
                let _ = rustix::fs::flock(&file, rustix::fs::FlockOperation::Unlock);
                drop(file);
            }
            let _ = self.inproc.take();
        }
    }
}

/// Resource entrypoints for safe cross-process advisory locks.
pub struct OortAdvisoryLock;

impl OortAdvisoryLock {
    /// Acquires an OS advisory lock on `lock_path` whose parent directory already exists as a
    /// verified non-symlink regular directory.
    ///
    /// Rejects symlinks, FIFOs, sockets, directories, device nodes, or overly permissive
    /// (`mode & 0o077 != 0`) lock targets with [`NsepError::UnsafePath`]. Never truncates or
    /// unlinks the lock file.
    pub fn acquire_in_existing_dir(
        lock_path: &Path,
        mode: LockMode,
        wait: LockWait,
    ) -> Result<AdvisoryLockGuard> {
        acquire_lock_internal(lock_path, mode, wait, false, None)
    }
}

#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
fn inode_key(st: &rustix::fs::Stat) -> InodeKey {
    (st.st_dev as u64, st.st_ino as u64)
}

#[cfg(unix)]
fn flock_with_wait(file: &File, mode: LockMode, wait: LockWait, lock_path: &Path) -> Result<()> {
    use rustix::fs::{flock, FlockOperation};
    use rustix::io::Errno;

    let nb_op = match mode {
        LockMode::Shared => FlockOperation::NonBlockingLockShared,
        LockMode::Exclusive => FlockOperation::NonBlockingLockExclusive,
    };
    let blocking_op = match mode {
        LockMode::Shared => FlockOperation::LockShared,
        LockMode::Exclusive => FlockOperation::LockExclusive,
    };

    let map_unsupported_or_other = |err: Errno| -> NsepError {
        if err == Errno::NOSYS || err == Errno::NOTSUP || err == Errno::OPNOTSUPP {
            NsepError::LockError(format!(
                "OS advisory locking is unsupported on `{}` ({err})",
                lock_path.display()
            ))
        } else {
            NsepError::Io(err.into())
        }
    };

    match wait {
        LockWait::Blocking => loop {
            match flock(file, blocking_op) {
                Ok(()) => return Ok(()),
                Err(Errno::INTR) => continue,
                Err(e) => return Err(map_unsupported_or_other(e)),
            }
        },
        LockWait::NonBlocking => loop {
            match flock(file, nb_op) {
                Ok(()) => return Ok(()),
                Err(Errno::INTR) => continue,
                Err(Errno::WOULDBLOCK) => {
                    return Err(NsepError::LockError(format!(
                        "{mode:?} advisory lock `{}` is held by another process",
                        lock_path.display()
                    )));
                }
                Err(e) => return Err(map_unsupported_or_other(e)),
            }
        },
        LockWait::Timeout(timeout) => {
            let deadline = Instant::now() + timeout;
            let mut backoff_ms = 1u64;
            loop {
                match flock(file, nb_op) {
                    Ok(()) => return Ok(()),
                    Err(Errno::INTR) => {
                        if Instant::now() >= deadline {
                            return Err(NsepError::LockError(format!(
                                "timed out after {}ms acquiring {mode:?} advisory lock `{}`",
                                timeout.as_millis(),
                                lock_path.display()
                            )));
                        }
                    }
                    Err(Errno::WOULDBLOCK) => {
                        let now = Instant::now();
                        if now >= deadline {
                            return Err(NsepError::LockError(format!(
                                "timed out after {}ms acquiring {mode:?} advisory lock `{}`",
                                timeout.as_millis(),
                                lock_path.display()
                            )));
                        }
                        let rem = deadline.saturating_duration_since(now);
                        thread::sleep(rem.min(Duration::from_millis(backoff_ms)));
                        backoff_ms = (backoff_ms * 2).min(10);
                    }
                    Err(e) => return Err(map_unsupported_or_other(e)),
                }
            }
        }
    }
}

fn acquire_lock_internal(
    lock_path: &Path,
    mode: LockMode,
    wait: LockWait,
    allow_rofs_if_missing_for_shared: bool,
    tier: Option<LockTier>,
) -> Result<AdvisoryLockGuard> {
    let _ = allow_rofs_if_missing_for_shared;
    validate_regular_file_path_syntax(lock_path)?;
    let parent = path_parent_or_dot(lock_path);
    check_no_intermediate_user_symlinks(parent)?;
    let tier_permit = match tier {
        Some(t) => Some(TierPermit::acquire(t, &lock_path.display().to_string())?),
        None => None,
    };

    #[cfg(not(unix))]
    {
        let _ = (mode, wait);
        Err(NsepError::LockError(format!(
            "cross-process OS advisory locking for `{}` is unsupported on non-Unix platforms",
            lock_path.display()
        )))
    }

    #[cfg(unix)]
    {
        use rustix::fs::{fchmod, fstat, fsync, openat, statat, AtFlags, FileType, Mode, OFlags};
        use rustix::io::Errno;

        let lock_name = lock_path.file_name().ok_or_else(|| {
            NsepError::UnsafePath(format!("invalid lock file path `{}`", lock_path.display()))
        })?;
        let dir_fd = open_dir_nofollow(parent)?;
        let lock_desc = lock_path.display().to_string();

        let deadline = match wait {
            LockWait::Blocking => None,
            LockWait::NonBlocking => Some(Instant::now()),
            LockWait::Timeout(dur) => Some(Instant::now() + dur),
        };

        for attempt in 0..MAX_INODE_RACE_RETRIES {
            match statat(&dir_fd, lock_name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(st) => {
                    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
                        return Err(NsepError::UnsafePath(format!(
                            "lock target `{lock_desc}` must be a regular non-symlink file"
                        )));
                    }
                    if (st.st_mode & 0o077) != 0 {
                        return Err(NsepError::UnsafePath(format!(
                            "refusing overly permissive lock file `{lock_desc}` (mode {:03o})",
                            st.st_mode & 0o777
                        )));
                    }
                }
                Err(Errno::NOENT) => {}
                Err(e) => return Err(map_nofollow_err(&lock_desc, e)),
            }

            let file_res = match openat(
                &dir_fd,
                lock_name,
                OFlags::RDWR
                    | OFlags::CREATE
                    | OFlags::EXCL
                    | OFlags::NOFOLLOW
                    | OFlags::CLOEXEC
                    | OFlags::NONBLOCK,
                Mode::RUSR | Mode::WUSR,
            ) {
                Ok(fd) => {
                    fchmod(&fd, Mode::RUSR | Mode::WUSR).map_err(|e| NsepError::Io(e.into()))?;
                    fsync(&dir_fd).map_err(|e| NsepError::Io(e.into()))?;
                    Ok(File::from(fd))
                }
                Err(Errno::EXIST) => match openat(
                    &dir_fd,
                    lock_name,
                    OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
                    Mode::empty(),
                ) {
                    Ok(fd) => Ok(File::from(fd)),
                    Err(Errno::ROFS | Errno::ACCESS) if mode == LockMode::Shared => openat(
                        &dir_fd,
                        lock_name,
                        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
                        Mode::empty(),
                    )
                    .map(File::from)
                    .map_err(|e| map_nofollow_err(&lock_desc, e)),
                    Err(e) => Err(map_nofollow_err(&lock_desc, e)),
                },
                Err(Errno::ROFS | Errno::ACCESS) if mode == LockMode::Shared => openat(
                    &dir_fd,
                    lock_name,
                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
                    Mode::empty(),
                )
                .map(File::from)
                .map_err(|e| map_nofollow_err(&lock_desc, e)),
                Err(e) => Err(map_nofollow_err(&lock_desc, e)),
            };

            let file = file_res?;
            let st = fstat(&file).map_err(|e| NsepError::Io(e.into()))?;
            if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
                return Err(NsepError::UnsafePath(format!(
                    "opened lock file `{lock_desc}` is not a regular file"
                )));
            }
            if (st.st_mode & 0o077) != 0 {
                return Err(NsepError::UnsafePath(format!(
                    "refusing overly permissive lock file `{lock_desc}` (mode {:03o})",
                    st.st_mode & 0o777
                )));
            }
            let key = inode_key(&st);

            let remaining_wait = match deadline {
                None => LockWait::Blocking,
                Some(_) if wait == LockWait::NonBlocking => LockWait::NonBlocking,
                Some(dl) => {
                    let now = Instant::now();
                    if now >= dl {
                        return Err(NsepError::LockError(format!(
                            "timed out acquiring {mode:?} advisory lock `{lock_desc}`"
                        )));
                    }
                    LockWait::Timeout(dl.saturating_duration_since(now))
                }
            };

            let inproc = InProcLockPermit::acquire(key, mode, remaining_wait)?;

            let flock_wait = match deadline {
                None => LockWait::Blocking,
                Some(_) if wait == LockWait::NonBlocking => LockWait::NonBlocking,
                Some(dl) => {
                    let now = Instant::now();
                    if now >= dl {
                        return Err(NsepError::LockError(format!(
                            "timed out acquiring {mode:?} advisory lock `{lock_desc}`"
                        )));
                    }
                    LockWait::Timeout(dl.saturating_duration_since(now))
                }
            };

            flock_with_wait(&file, mode, flock_wait, lock_path)?;

            // Confirm the path still resolves to the exact regular file inode we hold flocked.
            match statat(&dir_fd, lock_name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(cur) => {
                    if FileType::from_raw_mode(cur.st_mode) != FileType::RegularFile
                        || (cur.st_mode & 0o077) != 0
                    {
                        return Err(NsepError::UnsafePath(format!(
                            "lock target `{lock_desc}` changed to symlink, non-regular object, or unsafe mode while locking"
                        )));
                    }
                    if inode_key(&cur) == key {
                        return Ok(AdvisoryLockGuard {
                            path: lock_path.to_path_buf(),
                            mode,
                            file: Some(file),
                            inproc: Some(inproc),
                            _tier: tier_permit,
                        });
                    }
                    if attempt + 1 >= MAX_INODE_RACE_RETRIES {
                        return Err(NsepError::UnsafePath(format!(
                            "lock target `{lock_desc}` inode changed repeatedly while locking"
                        )));
                    }
                    drop(file);
                    drop(inproc);
                }
                Err(e) => return Err(map_nofollow_err(&lock_desc, e)),
            }
        }

        Err(NsepError::UnsafePath(format!(
            "lock target `{lock_desc}` could not stabilize across concurrent replacements"
        )))
    }
}

/// Level-1 per-enclave lock guard (`<enclave_dir>/.locks/enclave.lock`).
#[derive(Debug)]
pub struct EnclaveLockGuard {
    _guard: AdvisoryLockGuard,
}

impl EnclaveLockGuard {
    /// Returns a borrowable proof token authorizing enclave-locked internal operations.
    pub(crate) fn proof(&self) -> EnclaveLockProof<'_> {
        EnclaveLockProof { _guard: self }
    }

    /// Returns whether this guard holds an exclusive lock.
    pub(crate) fn is_exclusive(&self) -> bool {
        self._guard.mode() == LockMode::Exclusive
    }
}

/// Internal compile-time proof token indicating an [`EnclaveLockGuard`] is currently held.
#[derive(Clone, Copy)]
pub(crate) struct EnclaveLockProof<'a> {
    _guard: &'a EnclaveLockGuard,
}

impl<'a> EnclaveLockProof<'a> {
    pub(crate) fn is_exclusive(self) -> bool {
        self._guard.is_exclusive()
    }
}

/// Level-2 metering scope or standalone ledger lock guard.
#[derive(Debug)]
pub struct MeteringLockGuard {
    _guard: AdvisoryLockGuard,
}

impl MeteringLockGuard {
    pub(crate) fn proof(&self) -> MeteringLockProof<'_> {
        MeteringLockProof { _guard: self }
    }
}

/// Internal compile-time proof token indicating a [`MeteringLockGuard`] is currently held.
#[derive(Clone, Copy)]
pub(crate) struct MeteringLockProof<'a> {
    _guard: &'a MeteringLockGuard,
}

/// Combined Level-1 (`enclave.lock Shared`) + Level-2 (`<scope_id>.lock`) RAII lock guard for
/// scoped metering transactions and reads.
#[derive(Debug)]
pub struct ScopedMeteringLockGuard {
    // Field drop order is top-down: drop Level-2 metering lock BEFORE Level-1 enclave lock.
    metering: MeteringLockGuard,
    _enclave: Option<EnclaveLockGuard>,
}

impl ScopedMeteringLockGuard {
    pub(crate) fn proof(&self) -> MeteringLockProof<'_> {
        self.metering.proof()
    }
}

/// Level-2 TUF repository lock guard (`<enclave_dir>/.locks/tuf-<sha256>.lock`).
#[derive(Debug)]
pub struct TufRepoLockGuard {
    _guard: AdvisoryLockGuard,
}

impl TufRepoLockGuard {
    pub(crate) fn proof(&self) -> TufRepoLockProof<'_> {
        TufRepoLockProof { _guard: self }
    }
}

/// Internal compile-time proof token indicating a [`TufRepoLockGuard`] is currently held.
#[derive(Clone, Copy)]
pub(crate) struct TufRepoLockProof<'a> {
    _guard: &'a TufRepoLockGuard,
}

impl<'a> TufRepoLockProof<'a> {
    pub(crate) fn is_exclusive(self) -> bool {
        self._guard._guard.mode() == LockMode::Exclusive
    }
}

/// Combined Level-1 (`enclave.lock`) + Level-2 (`tuf-<sha256>.lock`) RAII lock guard.
#[derive(Debug)]
pub struct ScopedTufRepoLockGuard {
    // Field drop order is top-down: drop Level-2 TUF lock BEFORE Level-1 enclave lock.
    _tuf_repo: TufRepoLockGuard,
    _enclave: Option<EnclaveLockGuard>,
}

/// Level-3 `FileAntiRollbackStore` per-scope lock guard (`<root_dir>/.locks/arb-<sha256>.lock`).
#[derive(Debug)]
pub struct AntiRollbackLockGuard {
    _guard: AdvisoryLockGuard,
}

/// Dedicated standalone `TrustStore` lock guard (`<parent>/.<name>.oort.lock`).
#[derive(Debug)]
pub struct TrustStoreLockGuard {
    _guard: AdvisoryLockGuard,
}

/// Dedicated external-capsule lock guard (`<parent>/.<name>.oort-capsule.lock`).
#[derive(Debug)]
pub struct CapsuleLockGuard {
    _guard: AdvisoryLockGuard,
}

pub(crate) fn enclave_locks_dir(enclave_dir: &Path) -> PathBuf {
    enclave_dir.join(".locks")
}

/// Acquires Level-1 (`enclave.lock`) on an existing non-symlink `enclave_dir`.
pub fn acquire_enclave_lock(
    enclave_dir: &Path,
    mode: LockMode,
    wait: LockWait,
) -> Result<EnclaveLockGuard> {
    ensure_dir_nofollow(enclave_dir)?;
    let locks_dir = enclave_locks_dir(enclave_dir);
    ensure_private_dir_nofollow(&locks_dir)?;
    let lock_path = locks_dir.join("enclave.lock");
    let guard = acquire_lock_internal(&lock_path, mode, wait, false, Some(LockTier::Enclave))?;
    Ok(EnclaveLockGuard { _guard: guard })
}

/// Acquires Level-2 (`<metering_scope_id>.lock`) strictly while holding Level-1 (`EnclaveLockGuard`).
pub(crate) fn acquire_metering_lock_under_enclave(
    _enclave_lock: &EnclaveLockGuard,
    enclave_dir: &Path,
    scope_id: &str,
    mode: LockMode,
    wait: LockWait,
) -> Result<MeteringLockGuard> {
    validate_non_empty_identifier("metering_scope_id", scope_id)?;
    let locks_dir = enclave_locks_dir(enclave_dir);
    ensure_private_dir_nofollow(&locks_dir)?;
    let lock_path = locks_dir.join(format!("{scope_id}.lock"));
    let guard = acquire_lock_internal(&lock_path, mode, wait, false, Some(LockTier::Metering))?;
    Ok(MeteringLockGuard { _guard: guard })
}

/// Acquires `(L1 Shared -> L2)` locks for a scoped metering ledger under `enclave_dir`,
/// allowing unrelated metering scopes and unrelated enclaves to operate concurrently while
/// serializing operations on the same `(vendor_id, application_id)` scope and coordinating cleanly
/// with exclusive enclave lifecycle operations.
pub fn acquire_scoped_metering_locks(
    enclave_dir: &Path,
    scope_id: &str,
    mode: LockMode,
    wait: LockWait,
) -> Result<ScopedMeteringLockGuard> {
    validate_non_empty_identifier("metering_scope_id", scope_id)?;
    let enclave = acquire_enclave_lock(enclave_dir, LockMode::Shared, wait)?;
    let metering =
        acquire_metering_lock_under_enclave(&enclave, enclave_dir, scope_id, mode, wait)?;
    Ok(ScopedMeteringLockGuard {
        metering,
        _enclave: Some(enclave),
    })
}

/// Acquires a lock for a standalone [`UsageLedger`](crate::metering::UsageLedger) opened without
/// an `enclave_dir`.
pub(crate) fn acquire_standalone_ledger_lock(
    ledger_path: &Path,
    mode: LockMode,
    wait: LockWait,
) -> Result<ScopedMeteringLockGuard> {
    validate_regular_file_path_syntax(ledger_path)?;
    let parent = path_parent_or_dot(ledger_path);
    ensure_dir_nofollow(parent)?;
    let locks_dir = parent.join(".locks");
    ensure_private_dir_nofollow(&locks_dir)?;
    let file_bytes = ledger_path
        .file_name()
        .ok_or_else(|| {
            NsepError::UnsafePath(format!("invalid ledger path `{}`", ledger_path.display()))
        })?
        .as_encoded_bytes();
    let lock_path = locks_dir.join(format!("ledger-{}.lock", sha256_hex(file_bytes)));
    let guard = acquire_lock_internal(&lock_path, mode, wait, false, Some(LockTier::Metering))?;
    Ok(ScopedMeteringLockGuard {
        metering: MeteringLockGuard { _guard: guard },
        _enclave: None,
    })
}

/// Acquires Level-2 (`tuf-<sha256>.lock`) strictly while holding Level-1 (`EnclaveLockProof`).
pub(crate) fn acquire_tuf_repo_lock_under_enclave(
    _enclave_lock: &EnclaveLockProof<'_>,
    enclave_dir: &Path,
    repo_id: &str,
    mode: LockMode,
    wait: LockWait,
) -> Result<TufRepoLockGuard> {
    validate_non_empty_identifier("tuf_repo_id", repo_id)?;
    let locks_dir = enclave_locks_dir(enclave_dir);
    ensure_private_dir_nofollow(&locks_dir)?;
    let lock_path = locks_dir.join(format!("tuf-{}.lock", sha256_hex(repo_id.as_bytes())));
    let guard = acquire_lock_internal(&lock_path, mode, wait, false, Some(LockTier::TufRepo))?;
    Ok(TufRepoLockGuard { _guard: guard })
}

/// Acquires `(L1 -> L2 TUF)` locks for one offline repository under `enclave_dir`.
pub fn acquire_scoped_tuf_repo_locks(
    enclave_dir: &Path,
    repo_id: &str,
    mode: LockMode,
    wait: LockWait,
) -> Result<ScopedTufRepoLockGuard> {
    validate_non_empty_identifier("tuf_repo_id", repo_id)?;
    let enclave = acquire_enclave_lock(enclave_dir, LockMode::Shared, wait)?;
    let enclave_proof = enclave.proof();
    let tuf_repo =
        acquire_tuf_repo_lock_under_enclave(&enclave_proof, enclave_dir, repo_id, mode, wait)?;
    Ok(ScopedTufRepoLockGuard {
        _tuf_repo: tuf_repo,
        _enclave: Some(enclave),
    })
}

/// Acquires Level-3 per-scope lock inside [`FileAntiRollbackStore`](crate::providers::FileAntiRollbackStore).
pub(crate) fn acquire_anti_rollback_lock(
    arb_root_dir: &Path,
    scope_id: &str,
    mode: LockMode,
    wait: LockWait,
) -> Result<AntiRollbackLockGuard> {
    validate_non_empty_identifier("anti_rollback_scope", scope_id)?;
    ensure_dir_nofollow(arb_root_dir)?;
    let locks_dir = arb_root_dir.join(".locks");
    ensure_private_dir_nofollow(&locks_dir)?;
    let lock_path = locks_dir.join(format!("arb-{}.lock", sha256_hex(scope_id.as_bytes())));
    let guard = acquire_lock_internal(&lock_path, mode, wait, false, Some(LockTier::AntiRollback))?;
    Ok(AntiRollbackLockGuard { _guard: guard })
}

pub(crate) fn trust_store_lock_path(store_path: &Path) -> Result<PathBuf> {
    validate_regular_file_path_syntax(store_path)?;
    let parent = path_parent_or_dot(store_path);
    let name_os = store_path.file_name().ok_or_else(|| {
        NsepError::UnsafePath(format!(
            "invalid trust store path `{}`",
            store_path.display()
        ))
    })?;
    let lock_name = if let Some(s) = name_os.to_str() {
        if s.len() <= 200 && !s.starts_with('.') {
            format!(".{s}.oort.lock")
        } else {
            format!(".oort-ts-{}.lock", sha256_hex(s.as_bytes()))
        }
    } else {
        format!(".oort-ts-{}.lock", sha256_hex(name_os.as_encoded_bytes()))
    };
    Ok(parent.join(lock_name))
}

#[cfg(unix)]
fn is_erofs_error(err: &NsepError) -> bool {
    match err {
        NsepError::Io(io_e) => io_e.raw_os_error().is_some_and(|raw| {
            rustix::io::Errno::from_raw_os_error(raw) == rustix::io::Errno::ROFS
        }),
        _ => false,
    }
}

#[cfg(not(unix))]
fn is_erofs_error(_err: &NsepError) -> bool {
    false
}

/// Acquires an exclusive lock protecting read-modify-write or persistence of a `TrustStore`.
pub(crate) fn acquire_trust_store_write_lock(
    store_path: &Path,
    wait: LockWait,
) -> Result<TrustStoreLockGuard> {
    let lock_path = trust_store_lock_path(store_path)?;
    let parent = path_parent_or_dot(&lock_path);
    ensure_dir_nofollow(parent)?;
    let guard = acquire_lock_internal(
        &lock_path,
        LockMode::Exclusive,
        wait,
        false,
        Some(LockTier::TrustStore),
    )?;
    Ok(TrustStoreLockGuard { _guard: guard })
}

/// Acquires a shared lock for reading a `TrustStore` from `store_path`.
///
/// Always fails closed if OS locking is unsupported or if `lock_path` is a symlink/non-regular/
/// overly-permissive file. On Unix read-only transfer media (`EROFS`) where no lock file exists,
/// permits immutable read-only reads cleanly.
pub(crate) fn acquire_trust_store_read_lock(
    store_path: &Path,
    wait: LockWait,
) -> Result<Option<TrustStoreLockGuard>> {
    let lock_path = trust_store_lock_path(store_path)?;
    let parent = path_parent_or_dot(&lock_path);
    ensure_dir_nofollow(parent)?;
    match fs::symlink_metadata(&lock_path) {
        Ok(_) => {
            let guard = acquire_lock_internal(
                &lock_path,
                LockMode::Shared,
                wait,
                false,
                Some(LockTier::TrustStore),
            )?;
            Ok(Some(TrustStoreLockGuard { _guard: guard }))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            match acquire_lock_internal(
                &lock_path,
                LockMode::Shared,
                wait,
                false,
                Some(LockTier::TrustStore),
            ) {
                Ok(guard) => Ok(Some(TrustStoreLockGuard { _guard: guard })),
                Err(err) if cfg!(unix) && is_erofs_error(&err) => Ok(None),
                Err(err) => Err(err),
            }
        }
        Err(e) => Err(map_io_path_err(&lock_path.display().to_string(), e)),
    }
}

/// Returns `Some(enclave_dir)` if `capsule_dir` resolves inside an enclave's `capsules/<dir>` tree.
pub(crate) fn detect_enclave_root_for_capsule(capsule_dir: &Path) -> Option<PathBuf> {
    let norm = validate_new_dir_output_path_syntax(capsule_dir).ok()?;
    let capsules_dir = norm.parent()?;
    if capsules_dir.file_name().and_then(|n| n.to_str()) != Some("capsules") {
        return None;
    }
    let enclave_dir = capsules_dir.parent()?;
    let meta = fs::symlink_metadata(enclave_dir).ok()?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return None;
    }
    const ENCLAVE_MARKERS: &[&str] = &[
        ".locks",
        "identity",
        "deployments",
        "anti_rollback",
        "imports",
        "metering",
        "staging",
    ];
    for marker in ENCLAVE_MARKERS {
        let p = enclave_dir.join(marker);
        if let Ok(m) = fs::symlink_metadata(&p) {
            if !m.file_type().is_symlink() && m.is_dir() {
                return Some(enclave_dir.to_path_buf());
            }
        }
    }
    None
}

fn external_capsule_lock_path(capsule_dir: &Path) -> Result<PathBuf> {
    let norm = validate_new_dir_output_path_syntax(capsule_dir)?;
    let parent = path_parent_or_dot(&norm);
    let name_os = norm.file_name().ok_or_else(|| {
        NsepError::UnsafePath(format!("invalid capsule path `{}`", capsule_dir.display()))
    })?;
    let lock_name = if let Some(s) = name_os.to_str() {
        if s.len() <= 190 && !s.starts_with('.') {
            format!(".{s}.oort-capsule.lock")
        } else {
            format!(".oort-cap-{}.lock", sha256_hex(s.as_bytes()))
        }
    } else {
        format!(".oort-cap-{}.lock", sha256_hex(name_os.as_encoded_bytes()))
    };
    Ok(parent.join(lock_name))
}

/// Acquires an exclusive lock for mutating an external (non-enclave) capsule directory (e.g.
/// `approve_capsule`), placing the persistent lock file alongside the capsule directory so strict
/// capsule layout rules inside `capsule_dir` are preserved.
pub(crate) fn acquire_external_capsule_write_lock(
    capsule_dir: &Path,
    wait: LockWait,
) -> Result<CapsuleLockGuard> {
    let lock_path = external_capsule_lock_path(capsule_dir)?;
    let parent = path_parent_or_dot(&lock_path);
    ensure_dir_nofollow(parent)?;
    let guard = acquire_lock_internal(
        &lock_path,
        LockMode::Exclusive,
        wait,
        false,
        Some(LockTier::Capsule),
    )?;
    Ok(CapsuleLockGuard { _guard: guard })
}

/// Acquires a shared lock for reading/verifying/inspecting an external (non-enclave) capsule
/// directory. Tolerates `EROFS` on read-only transfer media only when no lock file exists, while
/// always rejecting symlinks/non-regular targets and unsupported locking platforms.
pub(crate) fn acquire_external_capsule_read_lock(
    capsule_dir: &Path,
    wait: LockWait,
) -> Result<Option<CapsuleLockGuard>> {
    let lock_path = external_capsule_lock_path(capsule_dir)?;
    let parent = path_parent_or_dot(&lock_path);
    ensure_dir_nofollow(parent)?;
    match fs::symlink_metadata(&lock_path) {
        Ok(_) => {
            let guard = acquire_lock_internal(
                &lock_path,
                LockMode::Shared,
                wait,
                false,
                Some(LockTier::Capsule),
            )?;
            Ok(Some(CapsuleLockGuard { _guard: guard }))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            match acquire_lock_internal(
                &lock_path,
                LockMode::Shared,
                wait,
                false,
                Some(LockTier::Capsule),
            ) {
                Ok(guard) => Ok(Some(CapsuleLockGuard { _guard: guard })),
                Err(err) if cfg!(unix) && is_erofs_error(&err) => Ok(None),
                Err(err) => Err(err),
            }
        }
        Err(e) => Err(map_io_path_err(&lock_path.display().to_string(), e)),
    }
}
