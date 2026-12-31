//! Directory Merkle trees, reusable native workspaces and reversible promotions.
//! SQLite owns the index. Blob storage may be shared with Telostate.
use crate::host::{
    HostError, canonicalize_clean, canonicalize_clean_or_self, ensure_private_dir, now_unix_ms,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

mod gc;
mod merge;
mod migration;
mod slots;
pub use gc::*;
pub use merge::*;
pub use slots::*;

pub const STREAM_CHUNK_BYTES: usize = 64 * 1024;
const LAYERFS_SCHEMA_VERSION: i32 = 2;
pub const DEFAULT_EXCLUDED_DIRS: &[&str] = &[
    ".git",
    ".claude",
    ".codex",
    ".gemini",
    ".cursor",
    ".opencode",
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
pub fn is_excluded_dir_name(name: &str) -> bool {
    DEFAULT_EXCLUDED_DIRS.contains(&name) || name.starts_with(".ahe")
}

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

fn stream(mut input: impl Read, mut output: impl Write) -> io::Result<(String, u64)> {
    let mut buf = [0; STREAM_CHUNK_BYTES];
    let mut hash = blake3::Hasher::new();
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = buf
            .get(..n)
            .ok_or_else(|| io::Error::other("invalid read length"))?;
        hash.update(chunk);
        output.write_all(chunk)?;
    }
    Ok((hash.finalize().to_hex().to_string(), hash.count()))
}

pub fn hash_file_streaming(path: &Path) -> io::Result<(String, u64)> {
    stream(File::open(path)?, io::sink())
}
pub fn hash_bytes_blake3(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}
pub fn workspace_key_for(root: &Path) -> String {
    canonical_workspace_key(&canonicalize_clean_or_self(root))
}
fn canonical_workspace_key(root: &Path) -> String {
    hash_bytes_blake3(root.as_os_str().as_encoded_bytes())
        .chars()
        .take(24)
        .collect()
}
fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn utf8(path: &Path) -> io::Result<&str> {
    path.to_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "LayerFS paths must be UTF-8"))
}
fn check_name(name: &str) -> Result<(), HostError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains(['/', '\\', '\0', ':'])
        || name.eq_ignore_ascii_case(".git")
    {
        return Err(HostError::InvalidInput(format!(
            "invalid path component {name:?}"
        )));
    }
    Ok(())
}
fn metadata(path: &Path) -> io::Result<Option<fs::Metadata>> {
    match path.symlink_metadata() {
        Ok(m) => Ok(Some(m)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}
fn is_link(m: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        m.file_attributes() & 0x400 != 0
    }
    #[cfg(unix)]
    {
        m.is_symlink()
    }
}
fn mode(m: &fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        m.permissions().mode() & 0o777
    }
    #[cfg(windows)]
    {
        u32::from(m.permissions().readonly())
    }
}
fn nanos(time: SystemTime) -> io::Result<i64> {
    let ns = match time.duration_since(UNIX_EPOCH) {
        Ok(t) => i128::try_from(t.as_nanos()),
        Err(e) => i128::try_from(e.duration().as_nanos()).map(std::ops::Neg::neg),
    };
    ns.and_then(i64::try_from).map_err(io::Error::other)
}
fn modified(ns: i64) -> SystemTime {
    let d = Duration::from_nanos(ns.unsigned_abs());
    if ns < 0 {
        UNIX_EPOCH - d
    } else {
        UNIX_EPOCH + d
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MerkleEntryKind {
    File,
    Symlink,
    Dir,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MerkleTreeEntry {
    pub name: String,
    pub kind: MerkleEntryKind,
    pub mode: u32,
    pub size: u64,
    pub mtime_ns: i64,
    pub hash: String,
    pub symlink_target: Option<String>,
    // Equal content can have distinct timestamps at different directory edges.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    timestamps: Option<String>,
}
pub type LayerEntry = MerkleTreeEntry;
type Entries = BTreeMap<String, MerkleTreeEntry>;
impl MerkleTreeEntry {
    fn directory(&self) -> Option<(&str, Option<&str>)> {
        (self.kind == MerkleEntryKind::Dir).then_some((&self.hash, self.timestamps.as_deref()))
    }
    fn identity(&self) -> (&str, MerkleEntryKind, u32, &str, Option<&str>) {
        (
            &self.name,
            self.kind,
            self.mode,
            &self.hash,
            self.symlink_target.as_deref(),
        )
    }
    fn matches_file(&self, m: &fs::Metadata) -> io::Result<bool> {
        Ok(self.kind == MerkleEntryKind::File
            && m.is_file()
            && self.size == m.len()
            && self.mode == mode(m)
            && self.mtime_ns == nanos(m.modified()?)?)
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LayerCommit {
    pub commit_id: String,
    pub parent_id: Option<String>,
    pub workspace_key: String,
    pub root_tree_hash: String,
    pub message: String,
    pub created_at_ms: u64,
    pub file_count: usize,
    pub total_bytes: u64,
}

const SCHEMA: &str = "
CREATE TABLE tree_times(id TEXT PRIMARY KEY, stamps TEXT NOT NULL);
CREATE TABLE shared_objects(pool TEXT NOT NULL, digest TEXT NOT NULL, PRIMARY KEY(pool,digest));
CREATE TABLE trees(tree_hash TEXT PRIMARY KEY,entries_json TEXT NOT NULL,file_count INTEGER NOT NULL,total_bytes INTEGER NOT NULL,created_at_ms INTEGER NOT NULL);
CREATE TABLE commits(commit_id TEXT PRIMARY KEY,parent_id TEXT,workspace_key TEXT NOT NULL,root_tree_hash TEXT NOT NULL,message TEXT NOT NULL,created_at_ms INTEGER NOT NULL,file_count INTEGER NOT NULL,total_bytes INTEGER NOT NULL);
CREATE INDEX commits_workspace ON commits(workspace_key);
CREATE TABLE branches(name TEXT PRIMARY KEY,commit_id TEXT NOT NULL REFERENCES commits);
CREATE TABLE overlay_slots(workspace_key TEXT,slot_index INTEGER,state TEXT NOT NULL,owner_pid INTEGER,work_dir TEXT NOT NULL,build_cache_dir TEXT NOT NULL,base_tree_hash TEXT,current_tree_hash TEXT,leased_at_ms INTEGER,updated_at_ms INTEGER NOT NULL,PRIMARY KEY(workspace_key,slot_index));
CREATE TABLE ops(op_id TEXT PRIMARY KEY,workspace_key TEXT NOT NULL,turn_id TEXT NOT NULL,tree_before TEXT NOT NULL,tree_after TEXT NOT NULL,undone_at_ms INTEGER,created_at_ms INTEGER NOT NULL);
CREATE INDEX ops_workspace ON ops(workspace_key);
CREATE TABLE cas_leases(lease_id TEXT PRIMARY KEY,tree_hash TEXT NOT NULL,created_at_ms INTEGER NOT NULL);
";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Pool {
    Private,
    Shared,
}

pub struct LayerStore {
    pool: Pool,
    home: PathBuf,
    cas_root: PathBuf,
    conn: Connection,
}
impl LayerStore {
    pub fn open(home: impl AsRef<Path>) -> Result<Self, HostError> {
        Self::open_pool(home.as_ref(), None)
    }
    /// A supplied pool is always shared, even when its path aliases the default CAS.
    /// Only the pool owner may physically collect its blobs.
    pub fn open_with_cas_root(
        home: impl AsRef<Path>,
        external_blobs_dir: impl AsRef<Path>,
    ) -> Result<Self, HostError> {
        Self::open_pool(home.as_ref(), Some(external_blobs_dir.as_ref()))
    }

    fn open_pool(home: &Path, external: Option<&Path>) -> Result<Self, HostError> {
        let home = ensure_private_dir(home)?;
        let layers = ensure_private_dir(&home.join("layers"))?;
        let conn = Connection::open(layers.join("index.sqlite"))?;
        conn.busy_timeout(Duration::from_secs(30))?;
        conn.execute_batch("PRAGMA foreign_keys=ON;")?;
        let private = layers.join("cas");
        let root = external.unwrap_or(&private);
        let mut store = Self {
            home,
            cas_root: root.to_owned(),
            pool: if external.is_some() {
                Pool::Shared
            } else {
                Pool::Private
            },
            conn,
        };
        store.initialize()?;
        store.conn.execute_batch("PRAGMA journal_mode=WAL;")?;
        Ok(store)
    }
    pub fn home(&self) -> &Path {
        &self.home
    }
    pub fn cas_root(&self) -> &Path {
        &self.cas_root
    }
    pub fn cas_blob_path(&self, digest: &str) -> PathBuf {
        if !valid_digest(digest) {
            return PathBuf::new();
        }
        self.cas_root
            .join(digest.chars().take(2).collect::<String>())
            .join(digest)
    }
    pub fn has_blob(&self, digest: &str) -> bool {
        self.cas_blob_path(digest).is_file()
    }
    pub fn read_blob(&self, digest: &str) -> io::Result<Vec<u8>> {
        fs::read(self.cas_blob_path(digest))
    }
    pub fn cas_object_count(&self) -> io::Result<usize> {
        Ok(self.blobs()?.len())
    }
    fn store(&self, source: impl Read) -> io::Result<(String, u64)> {
        let tmp = self.cas_root.join("tmp");
        fs::create_dir_all(&tmp)?;
        let mut staged = tempfile::NamedTempFile::new_in(tmp)?;
        let (digest, size) = stream(source, &mut staged)?;
        let dest = self.cas_blob_path(&digest);
        if !dest.try_exists()? {
            fs::create_dir_all(
                dest.parent()
                    .ok_or_else(|| io::Error::other("missing shard"))?,
            )?;
            staged.as_file().sync_data()?;
            fs::rename(staged.path(), dest)?;
            if self.pool == Pool::Shared {
                self.conn
                    .execute(
                        "INSERT OR IGNORE INTO shared_objects VALUES(?,?)",
                        params![utf8(&self.cas_root)?, digest],
                    )
                    .map_err(io::Error::other)?;
            }
        }
        Ok((digest, size))
    }
    pub fn store_bytes(&self, bytes: &[u8]) -> io::Result<String> {
        Ok(self.store(bytes)?.0)
    }
    pub fn load_tree(&self, hash: &str) -> Result<Vec<MerkleTreeEntry>, HostError> {
        let json: String = self
            .conn
            .query_row(
                "SELECT entries_json FROM trees WHERE tree_hash=?",
                [hash],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| HostError::NotFound(format!("tree {hash}")))?;
        let entries: Vec<MerkleTreeEntry> =
            serde_json::from_str(&json).map_err(io::Error::other)?;
        for entry in &entries {
            check_name(&entry.name)?;
        }
        Ok(entries)
    }
    fn entries(&self, hash: Option<&str>) -> Result<Entries, HostError> {
        self.directory_entries(hash.map(|h| (h, None)))
    }
    fn directory_entries(&self, tree: Option<(&str, Option<&str>)>) -> Result<Entries, HostError> {
        let Some((hash, times)) = tree else {
            return Ok(Entries::new());
        };
        let mut entries = self.load_tree(hash)?;
        if let Some(id) = times {
            let json: String =
                self.conn
                    .query_row("SELECT stamps FROM tree_times WHERE id=?", [id], |r| {
                        r.get(0)
                    })?;
            let stamps: Vec<(i64, Option<String>)> =
                serde_json::from_str(&json).map_err(io::Error::other)?;
            if entries.len() != stamps.len() {
                return Err(HostError::InvalidState(
                    "inconsistent directory timestamps".into(),
                ));
            }
            for (entry, (mtime, child)) in entries.iter_mut().zip(stamps) {
                entry.mtime_ns = mtime;
                entry.timestamps = child;
            }
        }
        Ok(entries.into_iter().map(|e| (e.name.clone(), e)).collect())
    }
    fn totals(&self, hash: &str) -> Result<(usize, u64), HostError> {
        Ok(self.conn.query_row(
            "SELECT file_count,total_bytes FROM trees WHERE tree_hash=?",
            [hash],
            |r| Ok((read_count(r, 0)?, read_count(r, 1)?)),
        )?)
    }
    fn save_tree(
        &self,
        entries: &Entries,
        root: bool,
    ) -> Result<(String, Option<String>), HostError> {
        let mut hash = blake3::Hasher::new();
        let (mut count, mut bytes) = (0usize, 0u64);
        for entry in entries.values() {
            serde_json::to_writer(&mut hash, &entry.identity()).map_err(io::Error::other)?;
            let (n, b) = if entry.kind == MerkleEntryKind::Dir {
                self.totals(&entry.hash)?
            } else {
                (1, entry.size)
            };
            count = count
                .checked_add(n)
                .ok_or_else(|| HostError::InvalidState("tree file count overflow".into()))?;
            bytes = bytes
                .checked_add(b)
                .ok_or_else(|| HostError::InvalidState("tree size overflow".into()))?;
        }
        let hash = hash.finalize().to_hex().to_string();
        let json = serde_json::to_string(&entries.values().collect::<Vec<_>>())
            .map_err(io::Error::other)?;
        // The root names the latest snapshot of this content. Each incoming
        // directory edge pins its own small, ordered timestamp vector.
        self.conn.execute(
            "INSERT INTO trees VALUES(?1,?2,?3,?4,?5)
             ON CONFLICT(tree_hash) DO UPDATE SET entries_json=excluded.entries_json
             WHERE entries_json<>excluded.entries_json",
            params![
                hash,
                json,
                sql_integer(count)?,
                sql_integer(bytes)?,
                sql_integer(now_unix_ms())?
            ],
        )?;
        if root {
            return Ok((hash, None));
        }
        let times = serde_json::to_string(
            &entries
                .values()
                .map(|e| (e.mtime_ns, &e.timestamps))
                .collect::<Vec<_>>(),
        )
        .map_err(io::Error::other)?;
        let id = hash_bytes_blake3(times.as_bytes());
        self.conn.execute(
            "INSERT OR IGNORE INTO tree_times VALUES(?,?)",
            params![id, times],
        )?;
        Ok((hash, Some(id)))
    }
    pub fn flatten_tree_entries(
        &self,
        tree_hash: &str,
    ) -> Result<BTreeMap<String, LayerEntry>, HostError> {
        self.flatten_dir((tree_hash, None))
    }
    fn flatten_dir(&self, tree: (&str, Option<&str>)) -> Result<Entries, HostError> {
        let mut output = Entries::new();
        for entry in self.directory_entries(Some(tree))?.into_values() {
            if entry.kind == MerkleEntryKind::Dir {
                for (path, file) in self.flatten_dir((&entry.hash, entry.timestamps.as_deref()))? {
                    output.insert(format!("{}/{path}", entry.name), file);
                }
            } else {
                output.insert(entry.name.clone(), entry);
            }
        }
        Ok(output)
    }
    fn scan(
        &self,
        dir: &Path,
        base: Option<(&str, Option<&str>)>,
        root: bool,
    ) -> Result<(String, Option<String>), HostError> {
        let old = self.directory_entries(base)?;
        let mut entries = Entries::new();
        for item in fs::read_dir(dir)? {
            let path = item?.path();
            let name = utf8(
                path.file_name()
                    .map(Path::new)
                    .ok_or_else(|| io::Error::other("missing name"))?,
            )?;
            if is_excluded_dir_name(name) || path == self.home || path == self.cas_root {
                continue;
            }
            check_name(name)?;
            let m = path.symlink_metadata()?;
            let prev = old.get(name);
            let mut e = MerkleTreeEntry {
                name: name.into(),
                kind: MerkleEntryKind::File,
                mode: mode(&m),
                size: m.len(),
                mtime_ns: nanos(m.modified()?)?,
                hash: String::new(),
                symlink_target: None,
                timestamps: None,
            };
            if is_link(&m) {
                let target = fs::read_link(&path)?;
                e.kind = MerkleEntryKind::Symlink;
                e.hash = hash_bytes_blake3(utf8(&target)?.as_bytes());
                e.symlink_target = Some(utf8(&target)?.to_owned());
            } else if m.is_dir() {
                e.kind = MerkleEntryKind::Dir;
                (e.hash, e.timestamps) =
                    self.scan(&path, prev.and_then(LayerEntry::directory), false)?;
                e.size = self.totals(&e.hash)?.1;
            } else if m.is_file() {
                if let Some(p) = prev
                    && p.matches_file(&m)?
                    && self.has_blob(&p.hash)
                {
                    e.hash.clone_from(&p.hash);
                } else {
                    (e.hash, e.size) = self.store(File::open(&path)?)?;
                }
            } else {
                continue;
            }
            entries.insert(name.into(), e);
        }
        if let Some((hash, times)) = base
            && old == entries
        {
            return Ok((hash.into(), times.map(str::to_owned)));
        }
        self.save_tree(&entries, root)
    }
    pub fn ingest_tree(&mut self, root: &Path) -> Result<String, HostError> {
        self.ingest_tree_with_base(root, None)
    }
    pub fn ingest_tree_with_base(
        &mut self,
        root: &Path,
        base_tree: Option<&str>,
    ) -> Result<String, HostError> {
        let root = canonicalize_clean(root)?;
        if root == self.home || root.starts_with(&self.cas_root) {
            return Err(HostError::InvalidInput(
                "cannot snapshot LayerFS storage".into(),
            ));
        }
        let tx = rusqlite::Transaction::new_unchecked(
            &self.conn,
            rusqlite::TransactionBehavior::Immediate,
        )?;
        let (hash, _) = self.scan(&root, base_tree.map(|h| (h, None)), true)?;
        tx.commit()?;
        Ok(hash)
    }
    pub fn ingest_base(
        &mut self,
        source_root: &Path,
        message: &str,
    ) -> Result<LayerCommit, HostError> {
        let canonical = canonicalize_clean(source_root)?;
        let key = canonical_workspace_key(&canonical);
        let prev: Option<(String, String)> = self
            .conn
            .query_row(
                "SELECT commit_id,root_tree_hash FROM commits
             WHERE workspace_key IN (?1,?2) ORDER BY rowid DESC LIMIT 1",
                params![key, migration::flat_workspace_key(&canonical)],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let hash = self.ingest_tree_with_base(source_root, prev.as_ref().map(|p| p.1.as_str()))?;
        let (file_count, total_bytes) = self.totals(&hash)?;
        let commit = LayerCommit {
            commit_id: Uuid::new_v4().to_string(),
            parent_id: prev.map(|p| p.0),
            workspace_key: key,
            root_tree_hash: hash,
            message: message.into(),
            created_at_ms: now_unix_ms(),
            file_count,
            total_bytes,
        };
        self.conn.execute(
            "INSERT INTO commits VALUES(?,?,?,?,?,?,?,?)",
            params![
                commit.commit_id,
                commit.parent_id,
                commit.workspace_key,
                commit.root_tree_hash,
                message,
                sql_integer(commit.created_at_ms)?,
                sql_integer(file_count)?,
                sql_integer(total_bytes)?
            ],
        )?;
        Ok(commit)
    }
    pub fn get_commit(&self, id: &str) -> Result<Option<LayerCommit>, HostError> {
        Ok(self
            .conn
            .query_row(
                "SELECT commit_id,parent_id,workspace_key,root_tree_hash,message,
             created_at_ms,file_count,total_bytes FROM commits WHERE commit_id=?",
                [id],
                |r| {
                    Ok(LayerCommit {
                        commit_id: r.get(0)?,
                        parent_id: r.get(1)?,
                        workspace_key: r.get(2)?,
                        root_tree_hash: r.get(3)?,
                        message: r.get(4)?,
                        created_at_ms: read_count(r, 5)?,
                        file_count: read_count(r, 6)?,
                        total_bytes: read_count(r, 7)?,
                    })
                },
            )
            .optional()?)
    }
    pub fn set_branch_head(&self, name: &str, id: &str) -> Result<(), HostError> {
        self.conn.execute("INSERT INTO branches VALUES(?,?) ON CONFLICT(name) DO UPDATE SET commit_id=excluded.commit_id",params![name,id])?;
        Ok(())
    }
}
