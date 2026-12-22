//! Lock and atomic-write helpers shared across layers.

#[cfg(feature = "session")]
use std::fs;
#[cfg(feature = "session")]
use std::io::{self, Write};
#[cfg(feature = "session")]
use std::path::Path;
#[cfg(feature = "session")]
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
#[cfg(feature = "session")]
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

/// The permissions of a private state file on Unix: owner read/write only.
#[cfg(all(unix, feature = "session"))]
const STATE_FILE_MODE: u32 = 0o600;

/// Makes the name of each temporary file unique within the process.
#[cfg(feature = "session")]
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Locks `mutex`, carrying on if another thread panicked while holding it.
///
/// Every critical section guarded this way is a single read, insert or remove,
/// so a panic cannot leave the data half-updated. Continuing is safe, and it
/// keeps one failed task from taking down a long-running server.
#[expect(
    clippy::disallowed_methods,
    reason = "centralized single-operation lock helper so one failed task cannot poison the server"
)]
pub(crate) fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Acquires a shared read lock, continuing past poison for single-operation snapshot reads.
#[cfg(feature = "session")]
#[expect(
    clippy::disallowed_methods,
    reason = "centralized single-operation RwLock read helper so one failed task cannot poison readers"
)]
pub(crate) fn read_locked<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(PoisonError::into_inner)
}

/// Acquires an exclusive write lock, continuing past poison for atomic swap/replace writes.
#[cfg(feature = "session")]
#[expect(
    clippy::disallowed_methods,
    reason = "centralized single-operation RwLock write helper for whole-value swaps"
)]
pub(crate) fn write_locked<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(PoisonError::into_inner)
}

/// Replaces the file at `path` with `bytes`, so that a reader or a crash never sees a mixture.
///
/// The bytes go to a sibling temporary file (created new, readable by the owner only on Unix),
/// which is synced and renamed over `path`; then the directory is synced so the rename survives
/// a power cut. A temporary file left by a failure is removed.
///
/// A failed directory sync is only logged: the data is in place by then, and not every file
/// system lets a directory be synced.
///
/// # Errors
///
/// Returns the first I/O error of creating, writing, syncing or renaming the file.
#[cfg(feature = "session")]
pub fn atomic_write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "the path has no file name"))?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let temp = parent.join(format!(
        ".{}.{}.{}.tmp",
        name.to_string_lossy(),
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let written = write_synced(&temp, bytes).and_then(|()| fs::rename(&temp, path));
    if written.is_err()
        && let Err(cleanup_error) = fs::remove_file(&temp)
    {
        tracing::debug!(path = %temp.display(), error = %cleanup_error, "could not remove temp file");
    }
    written?;
    if let Err(error) = sync_directory(parent) {
        tracing::debug!(directory = %parent.display(), %error, "could not sync the directory");
    }
    Ok(())
}

/// Creates `path` (it must not exist), writes `bytes` and flushes them to disk.
#[cfg(feature = "session")]
fn write_synced(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    owner_only(&mut options);
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// Asks for a file that only its owner can read or write. Other systems have no such mode, and
/// the file there gets the permissions of its directory.
#[cfg(all(unix, feature = "session"))]
fn owner_only(options: &mut fs::OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt;
    options.mode(STATE_FILE_MODE);
}

/// Asks for a file that only its owner can read or write. Other systems have no such mode, and
/// the file there gets the permissions of its directory.
#[cfg(all(not(unix), feature = "session"))]
fn owner_only(_options: &mut fs::OpenOptions) {}

/// Flushes the directory entry of a renamed file.
#[cfg(feature = "session")]
fn sync_directory(directory: &Path) -> io::Result<()> {
    fs::File::open(directory)?.sync_all()
}
