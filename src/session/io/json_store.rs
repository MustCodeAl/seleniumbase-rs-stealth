//! The `JsonLedger`: one state file, written atomically with owner-only permissions.
//!
//! The file holds `{ "schema": 1, "sites": { "<site>": { ... } } }`. A missing file is an empty
//! store. A file that cannot be read as state is an error and is left alone: it is never reset,
//! because a reset would silently throw away the history of every site. A write goes to a
//! sibling temporary file that is synced and then renamed over the target, so a crash leaves the
//! old file or the new one, never half of one.
//!
//! One process writes a file at a time; there is no lock between processes. A store keeps the
//! whole table in memory, and each change writes the whole file, so it suits a few thousand sites
//! at most ([`MAX_STATE_SITES`] is the bound).

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::{PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use async_trait::async_trait;
use serde::de::Error as _;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::session::ledger::state::{
    Ledger, LedgerError, MAX_STATE_SITES, STATE_SCHEMA, SiteRecord, insert_bounded,
};

pub use crate::sync::atomic_write;

/// The largest state file that is read. A state file this big holds far more sites than
/// [`MAX_STATE_SITES`] allows, so something else wrote it.
pub const MAX_STATE_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Just the schema of a file, read first so that a file of another layout is reported as that
/// and not as corrupt.
#[derive(Deserialize)]
struct Header {
    schema: u32,
}

/// The sites of a file.
#[derive(Deserialize)]
struct Sites {
    sites: BTreeMap<String, SiteRecord>,
}

/// A file as written.
#[derive(Serialize)]
struct StateFile<'a> {
    schema: u32,
    sites: &'a BTreeMap<String, SiteRecord>,
}

/// A state store backed by one JSON file.
pub struct JsonLedger {
    path: PathBuf,
    /// Serializes writes so disk snapshots and in-memory publications stay ordered.
    write_lock: Mutex<()>,
    /// In-memory snapshot; readers never stall behind disk `fsync`.
    sites: RwLock<BTreeMap<String, SiteRecord>>,
}

impl fmt::Debug for JsonLedger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JsonLedger")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl JsonLedger {
    /// Opens the store at `path`, reading the file if there is one. This reads the file at once
    /// on the calling thread; do it at start-up.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError::Io`] when the file exists and cannot be read, [`LedgerError::TooLarge`]
    /// when it is over [`MAX_STATE_FILE_BYTES`], [`LedgerError::Schema`] when it was written with
    /// another layout, and [`LedgerError::Corrupt`] when it is not valid state. A missing file is
    /// not an error: the store is empty, and the file appears with the first change.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, LedgerError> {
        Self::open_with_limit(path.into(), MAX_STATE_FILE_BYTES)
    }

    fn open_with_limit(path: PathBuf, limit: u64) -> Result<Self, LedgerError> {
        let sites = load(&path, limit)?;
        Ok(Self {
            path,
            write_lock: Mutex::new(()),
            sites: RwLock::new(sites),
        })
    }

    /// The file this store writes.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Acquires the in-memory snapshot for reading, recovering from a poisoned lock.
    fn read_sites(&self) -> RwLockReadGuard<'_, BTreeMap<String, SiteRecord>> {
        self.sites.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Acquires the in-memory snapshot for writing, recovering from a poisoned lock.
    fn write_sites(&self) -> RwLockWriteGuard<'_, BTreeMap<String, SiteRecord>> {
        self.sites.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// Serializes and writes `sites` off the async worker threads, returning `sites` once
    /// persisted so the caller can publish it without cloning again.
    async fn save(
        &self,
        sites: BTreeMap<String, SiteRecord>,
    ) -> Result<BTreeMap<String, SiteRecord>, LedgerError> {
        let io_error = |source| LedgerError::Io {
            path: self.path.clone(),
            source,
        };
        let path = self.path.clone();
        tokio::task::spawn_blocking(move || -> io::Result<_> {
            let bytes = serde_json::to_vec_pretty(&StateFile {
                schema: STATE_SCHEMA,
                sites: &sites,
            })
            .map_err(io::Error::other)?;
            persist(&path, &bytes)?;
            Ok(sites)
        })
        .await
        .map_err(|source| io_error(io::Error::other(source)))?
        .map_err(io_error)
    }
}

#[async_trait]
impl Ledger for JsonLedger {
    #[tracing::instrument(skip_all, fields(site = %site))]
    async fn get(&self, site: &str) -> Result<Option<SiteRecord>, LedgerError> {
        Ok(self.read_sites().get(site).cloned())
    }

    #[tracing::instrument(skip_all, fields(site = %state.site))]
    async fn put(&self, state: SiteRecord) -> Result<(), LedgerError> {
        let _writer = self.write_lock.lock().await;
        // Write to disk first and publish in memory second so memory never gets ahead of the file.
        let mut next = self.read_sites().clone();
        insert_bounded(&mut next, state, MAX_STATE_SITES);
        let persisted = self.save(next).await?;
        *self.write_sites() = persisted;
        Ok(())
    }

    #[tracing::instrument(skip_all, fields(site = %site))]
    async fn remove(&self, site: &str) -> Result<(), LedgerError> {
        let _writer = self.write_lock.lock().await;
        let mut next = {
            let current = self.read_sites();
            if !current.contains_key(site) {
                return Ok(());
            }
            current.clone()
        };
        next.remove(site);
        let persisted = self.save(next).await?;
        *self.write_sites() = persisted;
        Ok(())
    }

    #[tracing::instrument(skip_all)]
    async fn sites(&self) -> Result<Vec<String>, LedgerError> {
        Ok(self.read_sites().keys().cloned().collect())
    }
}

/// Reads the state file at `path`: no file is an empty table, anything unreadable is an error.
fn load(path: &Path, limit: u64) -> Result<BTreeMap<String, SiteRecord>, LedgerError> {
    let io_error = |source| LedgerError::Io {
        path: path.to_path_buf(),
        source,
    };
    let corrupt = |source| LedgerError::Corrupt {
        path: path.to_path_buf(),
        source,
    };
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => return Err(io_error(error)),
    };
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(io_error)?;
    if u64::try_from(bytes.len()).map_or(true, |length| length > limit) {
        return Err(LedgerError::TooLarge {
            path: path.to_path_buf(),
            limit,
        });
    }
    let header: Header = serde_json::from_slice(&bytes).map_err(corrupt)?;
    if header.schema != STATE_SCHEMA {
        return Err(LedgerError::Schema(header.schema));
    }
    let file: Sites = serde_json::from_slice(&bytes).map_err(corrupt)?;
    for (key, state) in &file.sites {
        if key != &state.site {
            return Err(corrupt(serde_json::Error::custom(format!(
                "the entry {key:?} holds the state of {:?}",
                state.site
            ))));
        }
    }
    Ok(file.sites)
}

/// Writes `bytes` to `path`, creating the directories above it first.
pub(super) fn persist(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)?;
    }
    atomic_write(path, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::proxy::geo::CountryCode;
    use crate::network::proxy::route::ProxyKey;
    use crate::session::challenge::detect::{ChallengeEvidence, ChallengeKind, Detection};
    use crate::session::challenge::mitigation::FetchKind;
    use std::sync::Arc;

    fn site(name: &str) -> SiteRecord {
        let mut state = SiteRecord::new(name);
        state.record(
            &Detection {
                kind: ChallengeKind::JsChallenge,
                evidence: ChallengeEvidence::default(),
            },
            FetchKind::Http,
            1_000,
        );
        state.start_cooldown(5_000);
        state.last_proxy = Some(ProxyKey {
            scheme: "http".to_owned(),
            host: "p1.example".to_owned(),
            port: 8080,
            country: CountryCode::try_new("DE").ok(),
        });
        state
    }

    fn state_path(dir: &tempfile::TempDir) -> PathBuf {
        dir.path().join("state.json")
    }

    fn open(path: &Path) -> JsonLedger {
        JsonLedger::open(path).expect("opens")
    }

    /// The names of the files in `dir`, sorted.
    fn files(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .expect("lists")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    }

    #[tokio::test]
    async fn a_missing_file_is_an_empty_store_and_stays_missing_until_a_change() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = state_path(&dir);
        let store = open(&path);
        assert_eq!(store.sites().await.expect("reads"), Vec::<String>::new());
        assert_eq!(store.get("a.test").await.expect("reads"), None);
        store
            .remove("a.test")
            .await
            .expect("removing nothing is fine");
        assert!(!path.exists(), "reading and removing nothing write nothing");
        store.put(site("a.test")).await.expect("writes");
        assert!(path.exists());
    }

    #[tokio::test]
    async fn state_survives_a_reopen() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = state_path(&dir);
        let store = open(&path);
        store.put(site("b.test")).await.expect("writes");
        store.put(site("a.test")).await.expect("writes");
        let again = open(&path);
        assert_eq!(again.sites().await.expect("reads"), ["a.test", "b.test"]);
        assert_eq!(
            again.get("a.test").await.expect("reads"),
            Some(site("a.test"))
        );
        assert_eq!(again.path(), path);
    }

    #[tokio::test]
    async fn a_put_replaces_and_a_remove_forgets_on_disk_too() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = state_path(&dir);
        let store = open(&path);
        store.put(site("a.test")).await.expect("writes");
        let mut changed = site("a.test");
        changed.successes = 41;
        store.put(changed.clone()).await.expect("writes");
        store.put(site("b.test")).await.expect("writes");
        store.remove("b.test").await.expect("removes");
        let again = open(&path);
        assert_eq!(again.sites().await.expect("reads"), ["a.test"]);
        assert_eq!(again.get("a.test").await.expect("reads"), Some(changed));
    }

    #[tokio::test]
    async fn the_file_carries_its_schema_and_is_plain_json() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = state_path(&dir);
        open(&path).put(site("a.test")).await.expect("writes");
        let value: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).expect("reads")).expect("is json");
        assert_eq!(value["schema"], 1);
        assert_eq!(value["sites"]["a.test"]["site"], "a.test");
        assert_eq!(value["sites"]["a.test"]["last_proxy"]["country"], "DE");
    }

    #[tokio::test]
    async fn a_put_creates_the_directories_above_the_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("deep").join("er").join("state.json");
        open(&path).put(site("a.test")).await.expect("writes");
        assert!(path.exists());
    }

    #[test]
    fn a_corrupt_file_is_an_error_and_is_left_exactly_as_it_was() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = state_path(&dir);
        let broken: [&[u8]; 8] = [
            b"",
            b"not json",
            b"{\"schema\": 1, \"sites\": {",
            b"{\"schema\": 1}",
            b"{\"sites\": {}}",
            b"{\"schema\": 1, \"sites\": {\"a.test\": {\"successes\": 1}}}",
            b"[1, 2, 3]",
            &[0xff, 0xfe, 0x00, 0x01, 0x80],
        ];
        for bytes in broken {
            fs::write(&path, bytes).expect("writes");
            let error = JsonLedger::open(&path).expect_err("refused");
            assert!(
                matches!(error, LedgerError::Corrupt { .. }),
                "{bytes:?}: {error}"
            );
            assert!(error.to_string().contains("state.json"), "{error}");
            assert_eq!(
                fs::read(&path).expect("reads"),
                bytes,
                "the file must not be touched"
            );
        }
    }

    #[test]
    fn a_half_written_file_is_corrupt_not_empty() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = state_path(&dir);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            open(&path).put(site("a.test")).await.expect("writes");
        });
        let whole = fs::read(&path).expect("reads");
        fs::write(&path, &whole[..whole.len() / 2]).expect("cuts");
        assert!(matches!(
            JsonLedger::open(&path),
            Err(LedgerError::Corrupt { .. })
        ));
    }

    #[test]
    fn an_entry_filed_under_the_wrong_site_is_corrupt() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = state_path(&dir);
        fs::write(
            &path,
            r#"{"schema":1,"sites":{"a.test":{"site":"b.test"}}}"#,
        )
        .expect("writes");
        let error = JsonLedger::open(&path).expect_err("refused");
        assert!(matches!(error, LedgerError::Corrupt { .. }), "{error}");
        assert!(error.to_string().contains("b.test"), "{error}");
    }

    #[test]
    fn hostile_nesting_is_an_error_not_a_stack_overflow() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = state_path(&dir);
        let deep = format!("{{\"schema\":1,\"sites\":{}", "[".repeat(200_000));
        fs::write(&path, deep).expect("writes");
        assert!(matches!(
            JsonLedger::open(&path),
            Err(LedgerError::Corrupt { .. })
        ));
    }

    #[test]
    fn another_schema_is_named_not_called_corrupt() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = state_path(&dir);
        for (text, schema) in [
            (r#"{"schema":2,"sites":{}}"#, 2),
            (r#"{"schema":0,"sites":{}}"#, 0),
            (r#"{"schema":7,"sites":"some other layout"}"#, 7),
        ] {
            fs::write(&path, text).expect("writes");
            let error = JsonLedger::open(&path).expect_err("refused");
            assert!(
                matches!(error, LedgerError::Schema(found) if found == schema),
                "{text}: {error}"
            );
        }
    }

    #[test]
    fn a_file_over_the_limit_is_refused_unread() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = state_path(&dir);
        fs::write(
            &path,
            format!("{{\"schema\":1,\"sites\":{{}}}}{}", " ".repeat(100)),
        )
        .expect("writes");
        let error = JsonLedger::open_with_limit(path.clone(), 64).expect_err("too big");
        assert!(
            matches!(error, LedgerError::TooLarge { limit: 64, .. }),
            "{error}"
        );
        assert!(JsonLedger::open_with_limit(path, 4096).is_ok());
    }

    #[test]
    fn a_directory_where_the_file_should_be_is_an_io_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let error = JsonLedger::open(dir.path()).expect_err("refused");
        assert!(matches!(error, LedgerError::Io { .. }), "{error}");
    }

    #[tokio::test]
    async fn a_leftover_temp_file_is_ignored_and_swept_by_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = state_path(&dir);
        let leftover = dir.path().join(".state.json.99999.0.tmp");
        fs::write(&leftover, "half a wri").expect("writes");
        let store = open(&path);
        assert_eq!(store.sites().await.expect("reads"), Vec::<String>::new());
        store.put(site("a.test")).await.expect("writes");
        assert!(
            leftover.exists(),
            "a file the store did not make is not the store's to delete"
        );
        assert_eq!(files(dir.path()), [".state.json.99999.0.tmp", "state.json"]);
    }

    #[tokio::test]
    async fn a_write_leaves_no_temp_file_behind() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = open(&state_path(&dir));
        for name in ["a.test", "b.test", "c.test"] {
            store.put(site(name)).await.expect("writes");
        }
        assert_eq!(files(dir.path()), ["state.json"]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_file_is_readable_by_its_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let path = state_path(&dir);
        open(&path).put(site("a.test")).await.expect("writes");
        let mode = |p: &Path| fs::metadata(p).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod");
        open(&path).put(site("b.test")).await.expect("writes");
        assert_eq!(mode(&path), 0o600);
    }

    #[test]
    fn atomic_write_replaces_the_whole_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("data.bin");
        atomic_write(&path, b"first, and a good deal longer").expect("writes");
        atomic_write(&path, b"second").expect("writes");
        assert_eq!(fs::read(&path).expect("reads"), b"second");
        atomic_write(&path, b"").expect("writes");
        assert_eq!(fs::read(&path).expect("reads"), b"");
        assert_eq!(files(dir.path()), ["data.bin"]);
    }

    #[test]
    fn atomic_write_into_a_missing_directory_fails_cleanly() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("missing").join("data.bin");
        let error = atomic_write(&path, b"x").expect_err("no directory");
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert_eq!(files(dir.path()), Vec::<String>::new());
    }

    #[test]
    fn atomic_write_over_a_directory_fails_and_cleans_up() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("target");
        fs::create_dir(&target).expect("mkdir");
        fs::write(target.join("keep"), "inside").expect("writes");
        assert!(atomic_write(&target, b"x").is_err());
        assert_eq!(files(dir.path()), ["target"], "the temp file is removed");
        assert_eq!(fs::read(target.join("keep")).expect("reads"), b"inside");
    }

    #[test]
    fn atomic_write_needs_a_file_name() {
        for path in [Path::new("/"), Path::new("..")] {
            let error = atomic_write(path, b"x").expect_err("no name");
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{path:?}");
        }
    }

    #[test]
    fn writers_racing_on_one_file_never_leave_a_mixture() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = Arc::new(dir.path().join("race.bin"));
        let contents: Vec<Vec<u8>> = (0..8u8).map(|i| vec![b'a' + i; 64 * 1024]).collect();
        let handles: Vec<_> = contents
            .iter()
            .cloned()
            .map(|bytes| {
                let path = Arc::clone(&path);
                std::thread::spawn(move || {
                    for _ in 0..20 {
                        atomic_write(&path, &bytes).expect("writes");
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.join().expect("joins");
        }
        let finished = fs::read(&*path).expect("reads");
        assert!(
            contents.contains(&finished),
            "the file is one writer's whole content"
        );
        assert_eq!(files(dir.path()), ["race.bin"]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_puts_all_land() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = state_path(&dir);
        let store = Arc::new(open(&path));
        let tasks: Vec<_> = (0..16)
            .map(|i| {
                let store = Arc::clone(&store);
                tokio::spawn(async move { store.put(site(&format!("s{i:02}.test"))).await })
            })
            .collect();
        for task in tasks {
            task.await.expect("joins").expect("writes");
        }
        assert_eq!(store.sites().await.expect("reads").len(), 16);
        assert_eq!(open(&path).sites().await.expect("reads").len(), 16);
    }

    #[tokio::test]
    async fn a_failed_write_changes_nothing_in_memory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("sub").join("state.json");
        let store = open(&path);
        store.put(site("a.test")).await.expect("writes");
        // Something that is not a directory now sits where the directory must be.
        fs::remove_dir_all(dir.path().join("sub")).expect("rm");
        fs::write(dir.path().join("sub"), "a file").expect("writes");
        let error = store.put(site("b.test")).await.expect_err("cannot write");
        assert!(matches!(error, LedgerError::Io { .. }), "{error}");
        assert_eq!(store.sites().await.expect("reads"), ["a.test"]);
    }

    #[test]
    fn the_debug_form_names_the_file_and_nothing_else() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = open(&state_path(&dir));
        let shown = format!("{store:?}");
        assert!(shown.starts_with("JsonLedger"), "{shown}");
        assert!(shown.contains("state.json"), "{shown}");
    }
}
