//! `LayerFS`-style ephemeral copy-on-write workspaces paired with a durable
//! content-addressed deduplicated store (`$ORDITELA_HOME/layers/`), SQLite
//! commit/branch/workspace index, shared keyed warm build cache
//! (`$ORDITELA_HOME/build-cache/<workspace-key>/target`), and automatic
//! post-exit snapshot garbage collection.
//!
//! All file hashing and CAS ingestion streams in fixed 64 KiB chunks (`O(1)`
//! heap RAM) — never loading whole files into memory — and workspace
//! materialization uses OS native copy-on-write reflinks (`clonefile(2)` on
//! macOS APFS, `FICLONE` ioctl on Linux) while excluding heavy ephemeral build
//! directories (`target/`, `node_modules/`, `.git/objects`, `.dart_tool/`,
//! `build/`, `.cache/`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::host::{
    HostError, canonicalize_clean, canonicalize_clean_or_self, ensure_private_dir, now_unix_ms,
};

fn sql_integer(value: impl TryInto<i64>) -> Result<i64, HostError> {
    value
        .try_into()
        .map_err(|_| HostError::Storage("layer value exceeds SQLite integer range".into()))
}

fn read_count<T: TryFrom<i64, Error = std::num::TryFromIntError>>(
    row: &rusqlite::Row<'_>,
    index: usize,
) -> rusqlite::Result<T> {
    T::try_from(row.get::<_, i64>(index)?).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            index,
            rusqlite::types::Type::Integer,
            Box::new(error),
        )
    })
}

/// Fixed streaming I/O chunk size (64 KiB) guaranteeing `O(1)` heap memory
/// during CAS ingestion and workspace hashing.
pub const STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Environment variable configuring retention TTL (seconds) for failed CoW
/// workspaces to support post-mortem inspection before automatic GC.
pub const COW_FAILED_TTL_SECS_ENV: &str = "ORDITELA_COW_FAILED_TTL_SECS";

/// Heavy ephemeral build/cache directories excluded from CAS ingestion,
/// candidate hashing, and zero-copy workspace cloning.
pub const DEFAULT_EXCLUDED_DIRS: &[&str] = &[
    "target",
    "node_modules",
    ".dart_tool",
    "build",
    ".cache",
    "__pycache__",
    ".venv",
    ".next",
    ".turbo",
];

/// Returns `true` when `dir_name` is an excluded heavy build/cache directory.
pub fn is_excluded_dir_name(dir_name: &str) -> bool {
    DEFAULT_EXCLUDED_DIRS.contains(&dir_name)
}

/// Stream-hash a regular file in 64 KiB chunks without loading it into RAM.
pub fn hash_file_streaming(path: &Path) -> io::Result<(String, u64)> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; STREAM_CHUNK_BYTES];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((format!("{:x}", hasher.finalize()), total))
}

/// Stable workspace cache key derived from the canonical `source_root` path.
pub fn workspace_key_for(source_root: &Path) -> String {
    let canonical = canonicalize_clean_or_self(source_root);
    let digest = format!(
        "{:x}",
        Sha256::digest(canonical.to_string_lossy().as_bytes())
    );
    digest[..24].to_owned()
}

/// Entry kind recorded inside a [`LayerCommit`] manifest.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LayerEntryKind {
    File,
    Symlink,
}

impl LayerEntryKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Symlink => "symlink",
        }
    }

    fn from_str(s: &str) -> Self {
        match s {
            "symlink" => Self::Symlink,
            _ => Self::File,
        }
    }
}

/// One tracked file or symlink entry inside a [`LayerCommit`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LayerEntry {
    pub rel_path: String,
    pub kind: LayerEntryKind,
    pub mode: u32,
    pub size: u64,
    pub mtime_ns: i64,
    /// For [`LayerEntryKind::File`], lowercase SHA-256 hex digest in the CAS.
    /// For [`LayerEntryKind::Symlink`], UTF-8 symlink target path.
    pub digest: String,
}

/// Immutable deduplicated tree commit persisted in `$ORDITELA_HOME/layers/index.sqlite`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LayerCommit {
    pub commit_id: String,
    pub parent_id: Option<String>,
    pub workspace_key: String,
    pub message: String,
    pub created_at_ms: u64,
    pub file_count: usize,
    pub total_bytes: u64,
}

/// Provisioned zero-copy ephemeral workspace overlay backed by [`LayerStore`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WorkspaceOverlay {
    pub workspace_id: String,
    pub workspace_key: String,
    pub base_commit_id: String,
    pub branch: Option<String>,
    /// Root confinement directory (`$ORDITELA_HOME/cow/<workspace_id>`).
    pub overlay_root: PathBuf,
    /// Materialized writable working tree (`<overlay_root>/workspace`).
    pub work_dir: PathBuf,
    /// Isolated per-workspace scratch `TMPDIR` (`<overlay_root>/tmp`).
    pub tmp_dir: PathBuf,
    /// Shared keyed warm build cache (`$ORDITELA_HOME/build-cache/<workspace_key>/target`).
    pub build_cache_dir: PathBuf,
}

/// Garbage-collection retention policy for ephemeral CoW workspace overlays.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GcPolicy {
    /// Retention TTL after successful task/evolution completion (`0` = immediate cleanup).
    pub completed_ttl: Duration,
    /// Retention TTL after failed task/evolution completion (`0` = immediate cleanup,
    /// or non-zero to retain failed overlays for post-mortem inspection).
    pub failed_ttl: Duration,
}

impl Default for GcPolicy {
    fn default() -> Self {
        let failed_secs = std::env::var(COW_FAILED_TTL_SECS_ENV)
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(0);
        Self {
            completed_ttl: Duration::ZERO,
            failed_ttl: Duration::from_secs(failed_secs),
        }
    }
}

impl GcPolicy {
    /// Immediate GC for both succeeded and failed workspaces.
    pub const fn immediate() -> Self {
        Self {
            completed_ttl: Duration::ZERO,
            failed_ttl: Duration::ZERO,
        }
    }
}

const LAYERFS_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS commits (
    commit_id TEXT PRIMARY KEY,
    parent_id TEXT,
    workspace_key TEXT NOT NULL,
    message TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    file_count INTEGER NOT NULL,
    total_bytes INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS commits_workspace_time ON commits(workspace_key, created_at_ms DESC);

CREATE TABLE IF NOT EXISTS commit_entries (
    commit_id TEXT NOT NULL,
    rel_path TEXT NOT NULL,
    kind TEXT NOT NULL,
    mode INTEGER NOT NULL,
    size INTEGER NOT NULL,
    mtime_ns INTEGER NOT NULL,
    digest TEXT NOT NULL,
    PRIMARY KEY (commit_id, rel_path),
    FOREIGN KEY (commit_id) REFERENCES commits(commit_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS branches (
    name TEXT PRIMARY KEY,
    head_commit_id TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    FOREIGN KEY (head_commit_id) REFERENCES commits(commit_id)
);

CREATE TABLE IF NOT EXISTS workspaces (
    workspace_id TEXT PRIMARY KEY,
    workspace_key TEXT NOT NULL,
    base_commit_id TEXT NOT NULL,
    branch_name TEXT,
    overlay_root TEXT NOT NULL,
    work_dir TEXT NOT NULL,
    state TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    finished_at_ms INTEGER,
    retain_until_ms INTEGER
);
";

/// `LayerFS`-style content-addressed layer store & ephemeral workspace engine.
pub struct LayerStore {
    home: PathBuf,
    cas_root: PathBuf,
    cow_root: PathBuf,
    build_cache_root: PathBuf,
    conn: Connection,
}

impl LayerStore {
    /// Open or initialize the `LayerStore` under `$ORDITELA_HOME`.
    pub fn open(home: impl AsRef<Path>) -> Result<Self, HostError> {
        let home = ensure_private_dir(home.as_ref())?;
        let layers_dir = home.join("layers");
        let cas_root = layers_dir.join("cas");
        let cow_root = home.join("cow");
        let build_cache_root = home.join("build-cache");
        fs::create_dir_all(cas_root.join("tmp"))?;
        fs::create_dir_all(&cow_root)?;
        fs::create_dir_all(&build_cache_root)?;

        let db_path = layers_dir.join("index.sqlite");
        let open_flags = {
            let base = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE;
            #[cfg(unix)]
            {
                base | OpenFlags::SQLITE_OPEN_NOFOLLOW
            }
            #[cfg(not(unix))]
            {
                base
            }
        };
        let conn = Connection::open_with_flags(&db_path, open_flags)?;
        #[cfg(unix)]
        {
            fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600))?;
        }
        conn.busy_timeout(Duration::from_millis(5000))?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             PRAGMA wal_autocheckpoint=1000;
             PRAGMA foreign_keys=ON;",
        )?;
        conn.execute_batch(LAYERFS_SCHEMA)?;
        Ok(Self {
            home,
            cas_root,
            cow_root,
            build_cache_root,
            conn,
        })
    }

    pub fn home(&self) -> &Path {
        &self.home
    }

    pub fn cas_root(&self) -> &Path {
        &self.cas_root
    }

    /// Return (and create) the shared keyed warm build cache directory for
    /// `source_root`: `$ORDITELA_HOME/build-cache/<workspace-key>/target`.
    pub fn shared_build_cache_dir(&self, source_root: &Path) -> io::Result<PathBuf> {
        let key = workspace_key_for(source_root);
        self.shared_build_cache_dir_for_key(&key)
    }

    pub fn shared_build_cache_dir_for_key(&self, workspace_key: &str) -> io::Result<PathBuf> {
        let target = self.build_cache_root.join(workspace_key).join("target");
        fs::create_dir_all(&target)?;
        canonicalize_clean(&target)
    }

    /// Path to a deduplicated read-only CAS object by lowercase SHA-256 hex digest.
    pub fn cas_blob_path(&self, digest: &str) -> PathBuf {
        let prefix = if digest.len() >= 2 {
            &digest[..2]
        } else {
            "00"
        };
        self.cas_root.join(prefix).join(digest)
    }

    /// Read raw bytes of a committed CAS blob.
    pub fn read_blob(&self, digest: &str) -> io::Result<Vec<u8>> {
        fs::read(self.cas_blob_path(digest))
    }

    /// Count unique deduplicated blob objects currently stored in CAS.
    pub fn cas_object_count(&self) -> io::Result<usize> {
        let mut count = 0usize;
        if !self.cas_root.is_dir() {
            return Ok(0);
        }
        for shard in fs::read_dir(&self.cas_root)? {
            let shard = shard?;
            if shard.file_name() == "tmp" || !shard.file_type()?.is_dir() {
                continue;
            }
            for obj in fs::read_dir(shard.path())? {
                if obj?.file_type()?.is_file() {
                    count += 1;
                }
            }
        }
        Ok(count)
    }

    /// Stream-ingest one regular file into the deduplicated CAS in 64 KiB chunks.
    /// Returns `(digest, size)`.
    fn store_file_streaming(&self, src: &Path) -> io::Result<(String, u64)> {
        let mut reader = File::open(src)?;
        let tmp_dir = self.cas_root.join("tmp");
        fs::create_dir_all(&tmp_dir)?;
        let tmp_path = tmp_dir.join(format!("obj-{}", Uuid::new_v4()));
        let mut writer = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;

        let mut hasher = Sha256::new();
        let mut buf = [0u8; STREAM_CHUNK_BYTES];
        let mut total = 0u64;
        let stream_res: io::Result<()> = (|| {
            loop {
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                writer.write_all(&buf[..n])?;
                total = total.saturating_add(n as u64);
            }
            writer.flush()
        })();
        if let Err(err) = stream_res {
            drop(writer);
            if let Err(error) = fs::remove_file(&tmp_path)
                && error.kind() != std::io::ErrorKind::NotFound
            {
                eprintln!("cleanup failed: {}", error.kind());
            }
            return Err(err);
        }
        drop(writer);

        let digest = format!("{:x}", hasher.finalize());
        let blob_path = self.cas_blob_path(&digest);
        if blob_path.is_file() {
            if let Err(error) = fs::remove_file(&tmp_path)
                && error.kind() != std::io::ErrorKind::NotFound
            {
                eprintln!("cleanup failed: {}", error.kind());
            }
            return Ok((digest, total));
        }
        if let Some(parent) = blob_path.parent() {
            fs::create_dir_all(parent)?;
        }
        // Do NOT set `FILE_ATTRIBUTE_READONLY` (via `0o444`) on Windows NTFS:
        // read-only bits block atomic replacement / GC removal with ACCESS_DENIED.
        #[cfg(unix)]
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o444))?;
        if let Err(err) = fs::rename(&tmp_path, &blob_path) {
            if remove_file_force(&tmp_path).is_err() {
                eprintln!("orditela: remove_file_force failed");
            }
            if !blob_path.is_file() {
                return Err(err);
            }
        }
        Ok((digest, total))
    }

    /// Snapshot `source_root` (excluding heavy build dirs & `.git`) into a
    /// deduplicated [`LayerCommit`]. Reuses the latest commit directly when
    /// every tracked file's `(size, mtime_ns, mode, digest)` is identical.
    pub fn ingest_base(
        &mut self,
        source_root: &Path,
        message: &str,
    ) -> Result<LayerCommit, HostError> {
        let canon = canonicalize_clean(source_root)?;
        if !canon.is_dir() {
            return Err(HostError::InvalidInput(format!(
                "source_root '{}' is not a directory",
                source_root.display()
            )));
        }
        let workspace_key = workspace_key_for(&canon);
        let latest = self.latest_commit_for_key(&workspace_key)?;
        let prev_entries = match &latest {
            Some(c) => self.commit_entries_map(&c.commit_id)?,
            None => BTreeMap::new(),
        };

        let entries = self.scan_and_ingest_tree(&canon, &prev_entries)?;
        if let Some(prev_commit) = &latest
            && manifests_equal(&prev_entries, &entries)
        {
            return Ok(prev_commit.clone());
        }

        let parent_id = latest.map(|c| c.commit_id);
        self.insert_commit(&workspace_key, parent_id.as_deref(), message, &entries)
    }

    /// Provision an ephemeral zero-copy CoW workspace overlay over `source_root`.
    /// Excludes `target/`, `node_modules/`, `.dart_tool/`, `build/`, `.cache/`,
    /// and `.git/objects` copy bloat; returns a [`WorkspaceOverlay`] wired to a
    /// shared keyed warm build cache directory.
    pub fn provision_workspace(
        &mut self,
        workspace_id: &str,
        source_root: &Path,
        branch: Option<&str>,
    ) -> Result<WorkspaceOverlay, HostError> {
        let canon_src = canonicalize_clean(source_root)?;
        let base_commit = self.ingest_base(&canon_src, "base snapshot")?;

        if let Some(branch_name) = branch {
            self.set_branch_head(branch_name, &base_commit.commit_id)?;
        }

        let overlay = self.materialize_workspace_from_commit(
            workspace_id,
            &base_commit.workspace_key,
            &base_commit.commit_id,
            branch,
            Some(&canon_src),
        )?;
        Ok(overlay)
    }

    /// Scan `workspace_id`'s overlay directory for dirty/new/deleted files
    /// compared against its base manifest, stream-store only changed files into
    /// CAS, and record a new deduplicated [`LayerCommit`].
    pub fn commit_checkpoint(
        &mut self,
        workspace_id: &str,
        message: &str,
    ) -> Result<LayerCommit, HostError> {
        let (workspace_key, base_commit_id, branch_name, work_dir) =
            self.load_workspace_row(workspace_id)?;
        if !work_dir.is_dir() {
            return Err(HostError::NotFound(format!(
                "workspace overlay '{}' no longer exists at {}",
                workspace_id,
                work_dir.display()
            )));
        }
        let base_entries = self.commit_entries_map(&base_commit_id)?;
        let next_entries = self.scan_and_ingest_tree(&work_dir, &base_entries)?;
        let commit = self.insert_commit(
            &workspace_key,
            Some(&base_commit_id),
            message,
            &next_entries,
        )?;

        self.conn.execute(
            "UPDATE workspaces SET base_commit_id=?2 WHERE workspace_id=?1",
            params![workspace_id, &commit.commit_id],
        )?;
        if let Some(branch) = branch_name {
            self.set_branch_head(&branch, &commit.commit_id)?;
        }
        Ok(commit)
    }

    /// Create (or update) `branch_name` at `from_commit_id` and materialize a
    /// fresh zero-copy ephemeral workspace overlay from that commit's CAS tree.
    pub fn branch_workspace(
        &mut self,
        new_workspace_id: &str,
        branch_name: &str,
        from_commit_id: &str,
    ) -> Result<WorkspaceOverlay, HostError> {
        let commit = self
            .get_commit(from_commit_id)?
            .ok_or_else(|| HostError::NotFound(format!("commit '{from_commit_id}' not found")))?;
        self.set_branch_head(branch_name, &commit.commit_id)?;
        self.materialize_workspace_from_commit(
            new_workspace_id,
            &commit.workspace_key,
            &commit.commit_id,
            Some(branch_name),
            None,
        )
    }

    /// Rewind an existing live workspace overlay in-place back to
    /// `target_commit_id`, removing added files and restoring modified/deleted
    /// files from deduplicated CAS via zero-copy `clonefile` / copy.
    pub fn rewind_workspace(
        &mut self,
        workspace_id: &str,
        target_commit_id: &str,
    ) -> Result<LayerCommit, HostError> {
        let target_commit = self
            .get_commit(target_commit_id)?
            .ok_or_else(|| HostError::NotFound(format!("commit '{target_commit_id}' not found")))?;
        let (_workspace_key, _current_base, branch_name, work_dir) =
            self.load_workspace_row(workspace_id)?;
        if !work_dir.is_dir() {
            return Err(HostError::NotFound(format!(
                "workspace overlay '{}' does not exist",
                workspace_id
            )));
        }

        let target_entries = self.commit_entries_map(target_commit_id)?;
        let current_paths = collect_live_relative_paths(&work_dir)?;

        // 1. Delete any file/symlink present in work_dir that is absent from target.
        for rel in &current_paths {
            if !target_entries.contains_key(rel) {
                let full = work_dir.join(rel);
                if remove_file_force(&full).is_err() {
                    eprintln!("orditela: remove_file_force failed");
                }
                prune_empty_parents(&work_dir, full.parent());
            }
        }

        // 2. Restore every entry in target_entries cleanly from CAS.
        for entry in target_entries.values() {
            let dst = work_dir.join(&entry.rel_path);
            let needs_restore = match fs::symlink_metadata(&dst) {
                Err(_) => true,
                Ok(meta) => match entry.kind {
                    LayerEntryKind::Symlink => {
                        !meta.file_type().is_symlink()
                            || fs::read_link(&dst)
                                .map(|t| t.to_string_lossy().into_owned())
                                .ok()
                                .as_deref()
                                != Some(entry.digest.as_str())
                    }
                    LayerEntryKind::File => {
                        if !meta.is_file() || meta.len() != entry.size {
                            true
                        } else {
                            // Verify content digest to guarantee exact rewind even when
                            // edits happen within the same filesystem mtime tick.
                            hash_file_streaming(&dst)
                                .map(|(d, _)| d != entry.digest)
                                .unwrap_or(true)
                        }
                    }
                },
            };
            if needs_restore {
                if fs::symlink_metadata(&dst).is_ok() && remove_file_force(&dst).is_err() {
                    eprintln!("orditela: remove_file_force failed");
                }
                self.materialize_entry(&work_dir, entry)?;
            }
        }

        self.conn.execute(
            "UPDATE workspaces SET base_commit_id=?2 WHERE workspace_id=?1",
            params![workspace_id, target_commit_id],
        )?;
        if let Some(branch) = branch_name {
            self.set_branch_head(&branch, target_commit_id)?;
        }
        Ok(target_commit)
    }

    /// Finalize an ephemeral workspace overlay on task/evolution completion:
    /// commits its final deduplicated checkpoint into CAS (preserving any
    /// modified files) and automatically cleans up the ephemeral overlay
    /// directory according to `policy` (immediate cleanup by default, or
    /// delayed by `policy.failed_ttl` for failed-run inspection).
    pub fn finish_workspace(
        &mut self,
        workspace_id: &str,
        succeeded: bool,
        policy: GcPolicy,
    ) -> Result<Option<LayerCommit>, HostError> {
        let row: Option<(String, String)> = self
            .conn
            .query_row(
                "SELECT overlay_root, work_dir FROM workspaces WHERE workspace_id=?1",
                params![workspace_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((overlay_root_str, work_dir_str)) = row else {
            return Ok(None);
        };
        let overlay_root = PathBuf::from(overlay_root_str);
        let work_dir = PathBuf::from(work_dir_str);

        let committed = if work_dir.is_dir() {
            self.commit_checkpoint(
                workspace_id,
                if succeeded {
                    "final checkpoint (completed)"
                } else {
                    "final checkpoint (failed)"
                },
            )
            .ok()
        } else {
            None
        };

        let now = now_unix_ms();
        let ttl = if succeeded {
            policy.completed_ttl
        } else {
            policy.failed_ttl
        };
        if ttl.is_zero() {
            if overlay_root.exists() && remove_dir_all_force(&overlay_root).is_err() {
                eprintln!("orditela: remove_dir_all_force failed");
            }
            self.conn.execute(
                "UPDATE workspaces SET state='gc_collected', finished_at_ms=?2, retain_until_ms=?2
                 WHERE workspace_id=?1",
                params![workspace_id, sql_integer(now)?],
            )?;
        } else {
            let retain_until = now.saturating_add(
                u64::try_from(ttl.as_millis())
                    .map_err(|_| HostError::InvalidInput("invalid retention".into()))?,
            );
            self.conn.execute(
                "UPDATE workspaces SET state='pending_gc', finished_at_ms=?2, retain_until_ms=?3
                 WHERE workspace_id=?1",
                params![workspace_id, sql_integer(now)?, sql_integer(retain_until)?],
            )?;
        }
        Ok(committed)
    }

    /// Sweep expired `pending_gc` workspaces AND any stale/orphaned directories
    /// under `$ORDITELA_HOME/cow/*` that are not in `active_ids` and not inside
    /// an active failure-retention window. Returns the number of removed dirs.
    pub fn sweep_stale_workspaces(
        &mut self,
        active_ids: &BTreeSet<String>,
    ) -> Result<usize, HostError> {
        let now = now_unix_ms();
        let db_now = sql_integer(now)?;
        let mut removed = 0usize;

        // 1. Collect workspaces tracked in SQLite.
        let mut retained_dirs = BTreeSet::new();
        let mut stmt = self
            .conn
            .prepare("SELECT workspace_id, overlay_root, state, retain_until_ms FROM workspaces")?;
        let rows: Vec<(String, String, String, Option<i64>)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);

        for (ws_id, overlay_str, state, retain_until) in rows {
            if active_ids.contains(&ws_id) {
                retained_dirs.insert(ws_id);
                continue;
            }
            if state == "pending_gc" && retain_until.is_some_and(|until| until > db_now) {
                retained_dirs.insert(ws_id);
                continue;
            }
            let path = PathBuf::from(&overlay_str);
            if path.exists() && remove_dir_all_force(&path).is_ok() {
                removed += 1;
            }
            if state != "gc_collected" {
                self.conn.execute(
                    "UPDATE workspaces SET state='gc_collected', finished_at_ms=COALESCE(finished_at_ms, ?2)
                     WHERE workspace_id=?1",
                    params![&ws_id, db_now],
                )?;
            }
        }

        // 2. Sweep any untracked leftover directories directly under `$ORDITELA_HOME/cow/`.
        if self.cow_root.is_dir() {
            for entry in fs::read_dir(&self.cow_root)? {
                let entry = entry?;
                let name = entry.file_name().to_string_lossy().into_owned();
                if active_ids.contains(&name) || retained_dirs.contains(&name) {
                    continue;
                }
                let path = entry.path();
                let res = if path.is_dir() {
                    remove_dir_all_force(&path)
                } else {
                    remove_file_force(&path)
                };
                if res.is_ok() {
                    removed += 1;
                }
            }
        }
        Ok(removed)
    }

    /// Look up one commit by `commit_id`.
    pub fn get_commit(&self, commit_id: &str) -> Result<Option<LayerCommit>, HostError> {
        self.conn
            .query_row(
                "SELECT commit_id, parent_id, workspace_key, message, created_at_ms, file_count, total_bytes
                 FROM commits WHERE commit_id=?1",
                params![commit_id],
                |r| {
                    Ok(LayerCommit {
                        commit_id: r.get(0)?,
                        parent_id: r.get(1)?,
                        workspace_key: r.get(2)?,
                        message: r.get(3)?,
                        created_at_ms: read_count::<u64>(r, 4)?,
                        file_count: read_count::<usize>(r, 5)?,
                        total_bytes: read_count::<u64>(r, 6)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
    }

    /// List every manifest entry recorded under `commit_id`.
    pub fn commit_entries(&self, commit_id: &str) -> Result<Vec<LayerEntry>, HostError> {
        let mut stmt = self.conn.prepare(
            "SELECT rel_path, kind, mode, size, mtime_ns, digest
             FROM commit_entries WHERE commit_id=?1 ORDER BY rel_path ASC",
        )?;
        let rows = stmt.query_map(params![commit_id], |r| {
            Ok(LayerEntry {
                rel_path: r.get(0)?,
                kind: LayerEntryKind::from_str(&r.get::<_, String>(1)?),
                mode: read_count::<u32>(r, 2)?,
                size: read_count::<u64>(r, 3)?,
                mtime_ns: r.get(4)?,
                digest: r.get(5)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    /// Look up the current head commit ID of `branch_name`.
    pub fn branch_head(&self, branch_name: &str) -> Result<Option<String>, HostError> {
        self.conn
            .query_row(
                "SELECT head_commit_id FROM branches WHERE name=?1",
                params![branch_name],
                |r| r.get(0),
            )
            .optional()
            .map_err(Into::into)
    }

    /// Look up the latest commit recorded for `workspace_id`.
    pub fn workspace_commit(&self, workspace_id: &str) -> Result<Option<String>, HostError> {
        self.conn
            .query_row(
                "SELECT base_commit_id FROM workspaces WHERE workspace_id=?1",
                params![workspace_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(Into::into)
    }

    fn latest_commit_for_key(&self, workspace_key: &str) -> Result<Option<LayerCommit>, HostError> {
        self.conn
            .query_row(
                "SELECT commit_id, parent_id, workspace_key, message, created_at_ms, file_count, total_bytes
                 FROM commits WHERE workspace_key=?1
                 ORDER BY created_at_ms DESC, rowid DESC LIMIT 1",
                params![workspace_key],
                |r| {
                    Ok(LayerCommit {
                        commit_id: r.get(0)?,
                        parent_id: r.get(1)?,
                        workspace_key: r.get(2)?,
                        message: r.get(3)?,
                        created_at_ms: read_count::<u64>(r, 4)?,
                        file_count: read_count::<usize>(r, 5)?,
                        total_bytes: read_count::<u64>(r, 6)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
    }

    fn commit_entries_map(
        &self,
        commit_id: &str,
    ) -> Result<BTreeMap<String, LayerEntry>, HostError> {
        let mut map = BTreeMap::new();
        for entry in self.commit_entries(commit_id)? {
            map.insert(entry.rel_path.clone(), entry);
        }
        Ok(map)
    }

    fn set_branch_head(&self, branch_name: &str, commit_id: &str) -> Result<(), HostError> {
        let now = now_unix_ms();
        self.conn.execute(
            "INSERT INTO branches(name, head_commit_id, updated_at_ms)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(name) DO UPDATE SET
               head_commit_id=excluded.head_commit_id,
               updated_at_ms=excluded.updated_at_ms",
            params![branch_name, commit_id, sql_integer(now)?],
        )?;
        Ok(())
    }

    fn load_workspace_row(
        &self,
        workspace_id: &str,
    ) -> Result<(String, String, Option<String>, PathBuf), HostError> {
        self.conn
            .query_row(
                "SELECT workspace_key, base_commit_id, branch_name, work_dir
                 FROM workspaces WHERE workspace_id=?1",
                params![workspace_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        PathBuf::from(r.get::<_, String>(3)?),
                    ))
                },
            )
            .optional()?
            .ok_or_else(|| HostError::NotFound(format!("workspace '{workspace_id}' not found")))
    }

    fn scan_and_ingest_tree(
        &self,
        root: &Path,
        base_entries: &BTreeMap<String, LayerEntry>,
    ) -> Result<BTreeMap<String, LayerEntry>, HostError> {
        let mut out = BTreeMap::new();
        self.scan_dir_recursive(root, root, base_entries, &mut out)?;
        Ok(out)
    }

    fn scan_dir_recursive(
        &self,
        root: &Path,
        current: &Path,
        base_entries: &BTreeMap<String, LayerEntry>,
        out: &mut BTreeMap<String, LayerEntry>,
    ) -> Result<(), HostError> {
        let mut entries: Vec<_> = fs::read_dir(current)?.collect::<Result<_, _>>()?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let name = entry.file_name();
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            if meta.file_type().is_dir() {
                if let Some(name_str) = name.to_str()
                    && (name_str == ".git" || is_excluded_dir_name(name_str))
                {
                    continue;
                }
                self.scan_dir_recursive(root, &path, base_entries, out)?;
                continue;
            }
            let Ok(rel_path) = path.strip_prefix(root) else {
                continue;
            };
            let rel_str = rel_path.to_string_lossy().replace('\\', "/");
            if meta.file_type().is_symlink() {
                let target = fs::read_link(&path)?;
                let target_str = target.to_string_lossy().into_owned();
                out.insert(
                    rel_str.clone(),
                    LayerEntry {
                        rel_path: rel_str,
                        kind: LayerEntryKind::Symlink,
                        mode: 0o777,
                        size: target_str.len() as u64,
                        mtime_ns: mtime_nanos(&meta),
                        digest: target_str,
                    },
                );
            } else if meta.is_file() {
                #[cfg(unix)]
                let mode = meta.mode() & 0o777;
                #[cfg(not(unix))]
                let mode = if meta.permissions().readonly() {
                    0o444
                } else {
                    0o644
                };
                let size = meta.len();
                let mtime_ns = mtime_nanos(&meta);
                // Fast path: unchanged `(size, mtime_ns, mode)` with an intact
                // CAS object reuses the base digest with zero file reads.
                if let Some(prev) = base_entries.get(&rel_str)
                    && prev.kind == LayerEntryKind::File
                    && prev.size == size
                    && prev.mtime_ns == mtime_ns
                    && prev.mode == mode
                    && self.cas_blob_path(&prev.digest).is_file()
                {
                    out.insert(rel_str, prev.clone());
                    continue;
                }
                let (digest, streamed_size) = self.store_file_streaming(&path)?;
                out.insert(
                    rel_str.clone(),
                    LayerEntry {
                        rel_path: rel_str,
                        kind: LayerEntryKind::File,
                        mode,
                        size: streamed_size,
                        mtime_ns,
                        digest,
                    },
                );
            }
        }
        Ok(())
    }

    fn insert_commit(
        &mut self,
        workspace_key: &str,
        parent_id: Option<&str>,
        message: &str,
        entries: &BTreeMap<String, LayerEntry>,
    ) -> Result<LayerCommit, HostError> {
        let now = now_unix_ms();
        let mut total_bytes = 0u64;
        let mut tree_hasher = Sha256::new();
        tree_hasher.update(workspace_key.as_bytes());
        tree_hasher.update(b"\0");
        if let Some(p) = parent_id {
            tree_hasher.update(p.as_bytes());
        }
        tree_hasher.update(b"\0");
        tree_hasher.update(now.to_le_bytes());
        tree_hasher.update(b"\0");
        tree_hasher.update(Uuid::new_v4().as_bytes());
        for entry in entries.values() {
            total_bytes = total_bytes.saturating_add(entry.size);
            tree_hasher.update(entry.rel_path.as_bytes());
            tree_hasher.update(b":");
            tree_hasher.update(entry.digest.as_bytes());
            tree_hasher.update(b"\0");
        }
        let commit_id = format!("c-{}", &format!("{:x}", tree_hasher.finalize())[..24]);
        let file_count = entries.len();

        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO commits(commit_id, parent_id, workspace_key, message, created_at_ms, file_count, total_bytes)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                &commit_id,
                parent_id,
                workspace_key,
                message,
                sql_integer(now)?,
                sql_integer(file_count)?,
                sql_integer(total_bytes)?,
            ],
        )?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO commit_entries(commit_id, rel_path, kind, mode, size, mtime_ns, digest)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )?;
            for entry in entries.values() {
                stmt.execute(params![
                    &commit_id,
                    &entry.rel_path,
                    entry.kind.as_str(),
                    i64::from(entry.mode),
                    sql_integer(entry.size)?,
                    entry.mtime_ns,
                    &entry.digest,
                ])?;
            }
        }
        tx.commit()?;

        Ok(LayerCommit {
            commit_id,
            parent_id: parent_id.map(str::to_owned),
            workspace_key: workspace_key.to_owned(),
            message: message.to_owned(),
            created_at_ms: now,
            file_count,
            total_bytes,
        })
    }

    fn materialize_workspace_from_commit(
        &mut self,
        workspace_id: &str,
        workspace_key: &str,
        commit_id: &str,
        branch: Option<&str>,
        source_for_git: Option<&Path>,
    ) -> Result<WorkspaceOverlay, HostError> {
        let overlay_root = self.cow_root.join(workspace_id);
        if overlay_root.exists() && remove_dir_all_force(&overlay_root).is_err() {
            eprintln!("orditela: remove_dir_all_force failed");
        }
        let work_dir = overlay_root.join("workspace");
        let tmp_dir = overlay_root.join("tmp");
        fs::create_dir_all(&work_dir)?;
        fs::create_dir_all(&tmp_dir)?;

        let entries = self.commit_entries(commit_id)?;
        for entry in &entries {
            self.materialize_entry(&work_dir, entry)?;
        }

        // Attach lightweight `.git` metadata using `objects/info/alternates`
        // so git inspection works inside the CoW overlay with zero `.git/objects`
        // copy bloat and zero mutation risk to the live repository.
        if let Some(src_root) = source_for_git {
            let src_git = src_root.join(".git");
            if src_git.is_dir()
                && mirror_lightweight_git_dir(&src_git, &work_dir.join(".git")).is_err()
            {
                eprintln!("orditela: mirror_lightweight_git_dir failed");
            }
        }

        let canon_overlay = canonicalize_clean(&overlay_root)?;
        let canon_work = canonicalize_clean(&work_dir)?;
        let canon_tmp = canonicalize_clean(&tmp_dir)?;
        let build_cache_dir = self.shared_build_cache_dir_for_key(workspace_key)?;

        let now = now_unix_ms();
        self.conn.execute(
            "INSERT INTO workspaces(workspace_id, workspace_key, base_commit_id, branch_name, overlay_root, work_dir, state, created_at_ms, finished_at_ms, retain_until_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'active', ?7, NULL, NULL)
             ON CONFLICT(workspace_id) DO UPDATE SET
               workspace_key=excluded.workspace_key,
               base_commit_id=excluded.base_commit_id,
               branch_name=excluded.branch_name,
               overlay_root=excluded.overlay_root,
               work_dir=excluded.work_dir,
               state='active',
               created_at_ms=excluded.created_at_ms,
               finished_at_ms=NULL,
               retain_until_ms=NULL",
            params![
                workspace_id,
                workspace_key,
                commit_id,
                branch,
                canon_overlay.to_string_lossy().as_ref(),
                canon_work.to_string_lossy().as_ref(),
                sql_integer(now)?,
            ],
        )?;

        Ok(WorkspaceOverlay {
            workspace_id: workspace_id.to_owned(),
            workspace_key: workspace_key.to_owned(),
            base_commit_id: commit_id.to_owned(),
            branch: branch.map(str::to_owned),
            overlay_root: canon_overlay,
            work_dir: canon_work,
            tmp_dir: canon_tmp,
            build_cache_dir,
        })
    }

    fn materialize_entry(&self, work_dir: &Path, entry: &LayerEntry) -> io::Result<()> {
        let dst = work_dir.join(&entry.rel_path);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        match entry.kind {
            LayerEntryKind::Symlink => {
                #[cfg(unix)]
                {
                    std::os::unix::fs::symlink(&entry.digest, &dst)?;
                }
                #[cfg(windows)]
                {
                    let target = Path::new(&entry.digest);
                    let resolved = if target.is_absolute() {
                        target.to_path_buf()
                    } else {
                        dst.parent().unwrap_or(work_dir).join(target)
                    };
                    let is_dir = resolved.is_dir();
                    let sym_res = if is_dir {
                        std::os::windows::fs::symlink_dir(target, &dst)
                    } else {
                        std::os::windows::fs::symlink_file(target, &dst)
                    };
                    if let Err(err) = sym_res {
                        if err.raw_os_error() == Some(1314) {
                            if is_dir {
                                if !dst.starts_with(&resolved) {
                                    copy_small_tree(&resolved, &dst)?;
                                } else {
                                    return Err(err);
                                }
                            } else if resolved.is_file() {
                                if fs::hard_link(&resolved, &dst).is_err() {
                                    stream_copy_file(&resolved, &dst)?;
                                }
                            } else {
                                return Err(err);
                            }
                        } else {
                            return Err(err);
                        }
                    }
                }
                #[cfg(not(any(unix, windows)))]
                {
                    let _ = dst;
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "symlinks are not supported on this platform",
                    ));
                }
            }
            LayerEntryKind::File => {
                let blob = self.cas_blob_path(&entry.digest);
                if orditela_sandbox::clone_file(&blob, &dst).is_err() {
                    stream_copy_file(&blob, &dst)?;
                }
                #[cfg(unix)]
                {
                    let mode = if entry.mode == 0 { 0o644 } else { entry.mode };
                    fs::set_permissions(&dst, fs::Permissions::from_mode(mode))?;
                }
            }
        }
        Ok(())
    }
}

fn stream_copy_file(src: &Path, dst: &Path) -> io::Result<()> {
    let mut reader = File::open(src)?;
    let mut writer = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(dst)?;
    let mut buf = [0u8; STREAM_CHUNK_BYTES];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n])?;
    }
    Ok(())
}

/// Mirror only lightweight `.git` control metadata (`HEAD`, `config`, `refs/`,
/// `packed-refs`, `index`) and point `.git/objects/info/alternates` at the
/// source repository's object store so `.git/objects` is never copied.
fn mirror_lightweight_git_dir(src_git: &Path, dst_git: &Path) -> io::Result<()> {
    fs::create_dir_all(dst_git.join("objects").join("info"))?;
    let src_objects = canonicalize_clean(src_git.join("objects").as_path())?;
    fs::write(
        dst_git.join("objects").join("info").join("alternates"),
        format!("{}\n", src_objects.display()),
    )?;
    for name in ["HEAD", "config", "packed-refs", "index"] {
        let src_file = src_git.join(name);
        if src_file.is_file() {
            let dst_file = dst_git.join(name);
            if orditela_sandbox::clone_file(&src_file, &dst_file).is_err()
                && stream_copy_file(&src_file, &dst_file).is_err()
            {
                eprintln!("orditela: stream_copy_file failed");
            }
        }
    }
    let src_refs = src_git.join("refs");
    if src_refs.is_dir() {
        copy_small_tree(&src_refs, &dst_git.join("refs"))?;
    }
    Ok(())
}

fn copy_small_tree(src: &Path, dst: &Path) -> io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let target = dst.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_small_tree(&entry.path(), &target)?;
        } else if entry.file_type()?.is_file()
            && orditela_sandbox::clone_file(&entry.path(), &target).is_err()
        {
            stream_copy_file(&entry.path(), &target)?;
        }
    }
    Ok(())
}

fn collect_live_relative_paths(root: &Path) -> io::Result<Vec<String>> {
    fn walk(root: &Path, current: &Path, out: &mut Vec<String>) -> io::Result<()> {
        for entry in fs::read_dir(current)? {
            let entry = entry?;
            let name = entry.file_name();
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            if meta.file_type().is_dir() {
                if let Some(s) = name.to_str()
                    && (s == ".git" || is_excluded_dir_name(s))
                {
                    continue;
                }
                walk(root, &path, out)?;
            } else if let Ok(rel) = path.strip_prefix(root) {
                out.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    walk(root, root, &mut out)?;
    Ok(out)
}

fn prune_empty_parents(root: &Path, mut cursor: Option<&Path>) {
    while let Some(dir) = cursor {
        if dir == root || !dir.starts_with(root) {
            break;
        }
        if fs::remove_dir(dir).is_err() {
            break;
        }
        cursor = dir.parent();
    }
}

#[cfg_attr(windows, allow(clippy::permissions_set_readonly_false))]
fn remove_file_force(path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        if let Ok(meta) = fs::symlink_metadata(path)
            && meta.permissions().readonly()
        {
            let mut perms = meta.permissions();
            perms.set_readonly(false);
            fs::set_permissions(path, perms)?;
        }
    }
    fs::remove_file(path)
}

#[cfg_attr(windows, allow(clippy::permissions_set_readonly_false))]
fn remove_dir_all_force(path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        #[allow(clippy::permissions_set_readonly_false)]
        fn clear_readonly_tree(dir: &Path) {
            let Ok(entries) = fs::read_dir(dir) else {
                return;
            };
            for entry in entries.flatten() {
                let p = entry.path();
                let Ok(meta) = fs::symlink_metadata(&p) else {
                    continue;
                };
                if meta.permissions().readonly() {
                    let mut perms = meta.permissions();
                    perms.set_readonly(false);
                    fs::set_permissions(&p, perms)?;
                }
                if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
                    clear_readonly_tree(&p);
                }
            }
        }
        if let Ok(meta) = fs::symlink_metadata(path)
            && meta.permissions().readonly()
        {
            let mut perms = meta.permissions();
            perms.set_readonly(false);
            fs::set_permissions(path, perms)?;
        }
        clear_readonly_tree(path);
    }
    fs::remove_dir_all(path)
}

fn mtime_nanos(meta: &fs::Metadata) -> i64 {
    #[cfg(unix)]
    {
        meta.mtime()
            .saturating_mul(1_000_000_000)
            .saturating_add(meta.mtime_nsec())
    }
    #[cfg(not(unix))]
    {
        meta.modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .and_then(|d| i64::try_from(d.as_nanos()).ok())
            .unwrap_or(0)
    }
}

fn manifests_equal(a: &BTreeMap<String, LayerEntry>, b: &BTreeMap<String, LayerEntry>) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b.iter()).all(|((ka, va), (kb, vb))| {
        ka == kb
            && va.kind == vb.kind
            && va.mode == vb.mode
            && va.size == vb.size
            && va.digest == vb.digest
    })
}

#[cfg(test)]
mod integer_tests {
    use super::*;

    #[test]
    fn corrupt_layer_counts_are_not_unsigned_values() {
        let db = Connection::open_in_memory().unwrap();
        assert!(
            db.query_row("SELECT -1", [], |row| read_count::<u64>(row, 0))
                .is_err()
        );
        assert!(
            db.query_row("SELECT -1", [], |row| read_count::<usize>(row, 0))
                .is_err()
        );
        assert!(
            db.query_row("SELECT 4294967296", [], |row| read_count::<u32>(row, 0))
                .is_err()
        );
        assert!(sql_integer(u64::MAX).is_err());
    }
}
