//! The first published index used flat SHA-256 manifests and left user_version at zero.
use super::*;
use sha2::{Digest, Sha256};
use std::io::Seek;

// v1 stored only a hash of the source root. It can first be linked to the
// new key when the caller supplies that path again.
pub(super) fn flat_workspace_key(root: &Path) -> String {
    let digest = Sha256::digest(root.to_string_lossy().as_bytes());
    format!("{digest:x}").chars().take(24).collect()
}

impl LayerStore {
    pub(super) fn initialize(&mut self) -> Result<(), HostError> {
        let tx = rusqlite::Transaction::new_unchecked(
            &self.conn,
            rusqlite::TransactionBehavior::Immediate,
        )?;
        let version: i32 = tx.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if !(0..=LAYERFS_SCHEMA_VERSION).contains(&version) {
            return Err(HostError::InvalidState(format!(
                "unsupported LayerFS schema version {version} (supported through {LAYERFS_SCHEMA_VERSION})"
            )));
        }
        fs::create_dir_all(&self.cas_root)?;
        self.cas_root = canonicalize_clean(&self.cas_root)?;
        if self.pool == Pool::Private && self.cas_root != self.home.join("layers/cas") {
            return Err(HostError::InvalidState(
                "private CAS must not be redirected".into(),
            ));
        }
        if version != LAYERFS_SCHEMA_VERSION {
            let mut query = tx.prepare(
                "SELECT name FROM sqlite_schema
                 WHERE type='table' AND name NOT GLOB 'sqlite_*' ORDER BY name",
            )?;
            let tables = query
                .query_map([], |r| r.get::<_, String>(0))?
                .collect::<Result<Vec<_>, _>>()?;
            if tables == ["branches", "commit_entries", "commits", "workspaces"] {
                self.migrate_flat_index()?;
            } else if is_empty_index(&tx, version, &tables)? {
                tx.execute_batch(SCHEMA)?;
            } else {
                return Err(HostError::InvalidState(format!(
                    "unrecognized LayerFS schema at version {version}"
                )));
            }
            tx.pragma_update(None, "user_version", LAYERFS_SCHEMA_VERSION)?;
        }
        tx.commit()?;
        Ok(())
    }

    fn migrate_flat_index(&self) -> Result<(), HostError> {
        // Keep original manifests, branch times and CoW workspace records intact.
        // A legacy workspace cannot be claimed as an unlocked native slot.
        self.conn.execute_batch(
            "
            ALTER TABLE commits RENAME TO v1_commits;
            ALTER TABLE branches RENAME TO v1_branches;",
        )?;
        self.conn.execute_batch(SCHEMA)?;
        let mut commits = self
            .conn
            .prepare("SELECT commit_id,file_count,total_bytes FROM v1_commits ORDER BY rowid")?;
        let mut rows = commits.query([])?;
        let mut converted = BTreeMap::new();
        while let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            let root = self.migrate_manifest(&id, &mut converted)?;
            if self.totals(&root)? != (read_count(row, 1)?, read_count(row, 2)?) {
                return Err(HostError::InvalidState(format!(
                    "incomplete LayerFS manifest for {id}"
                )));
            }
            self.conn.execute(
                "INSERT INTO commits SELECT commit_id,parent_id,workspace_key,?1,message,created_at_ms,file_count,total_bytes
                 FROM v1_commits WHERE commit_id=?2", params![root,id])?;
        }
        self.conn.execute_batch("
            INSERT INTO branches SELECT name,head_commit_id FROM v1_branches;
            INSERT INTO cas_leases SELECT 'v1:' || commit_id,root_tree_hash,created_at_ms FROM commits;")?;
        Ok(())
    }

    fn migrate_manifest(
        &self,
        id: &str,
        converted: &mut BTreeMap<String, (String, u64)>,
    ) -> Result<String, HostError> {
        let mut dirs = BTreeMap::from([(String::new(), Entries::new())]);
        let mut stmt = self.conn.prepare(
            "SELECT rel_path,kind,mode,size,mtime_ns,digest FROM commit_entries WHERE commit_id=?",
        )?;
        let mut rows = stmt.query([id])?;
        while let Some(row) = rows.next()? {
            let path: String = row.get(0)?;
            for part in path.split('/') {
                check_name(part)?;
            }
            let kind: String = row.get(1)?;
            let digest: String = row.get(5)?;
            let size = read_count(row, 3)?;
            let (kind, hash, symlink_target) = match kind.as_str() {
                "file" if valid_digest(&digest) => {
                    let (hash, bytes) = match converted.entry(digest.clone()) {
                        std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
                        std::collections::btree_map::Entry::Vacant(e) => {
                            e.insert(self.convert_blob(&digest)?)
                        }
                    };
                    if *bytes != size {
                        return Err(HostError::InvalidState("v1 blob size mismatch".into()));
                    }
                    (MerkleEntryKind::File, hash.clone(), None)
                }
                "symlink" => (
                    MerkleEntryKind::Symlink,
                    hash_bytes_blake3(digest.as_bytes()),
                    Some(digest),
                ),
                _ => return Err(HostError::InvalidState("invalid v1 manifest entry".into())),
            };
            let (parent, name) = path.rsplit_once('/').unwrap_or(("", &path));
            let mode = read_count::<u32>(row, 2)? & 0o777;
            #[cfg(windows)]
            let mode = u32::from(mode & 0o222 == 0);
            dirs.entry(parent.to_owned()).or_default().insert(
                name.to_owned(),
                MerkleTreeEntry {
                    name: name.to_owned(),
                    kind,
                    mode,
                    size,
                    mtime_ns: row.get(4)?,
                    hash,
                    symlink_target,
                    timestamps: None,
                },
            );
        }
        // A parent is a strict prefix, so reverse lexical order saves children first.
        while let Some((path, entries)) = dirs.pop_last() {
            let (hash, timestamps) = self.save_tree(&entries, path.is_empty())?;
            if path.is_empty() {
                return Ok(hash);
            }
            let (parent, name) = path.rsplit_once('/').unwrap_or(("", &path));
            let entry = MerkleTreeEntry {
                name: name.to_owned(),
                kind: MerkleEntryKind::Dir,
                mode: if cfg!(windows) { 0 } else { 0o755 },
                size: self.totals(&hash)?.1,
                mtime_ns: 0,
                hash,
                symlink_target: None,
                timestamps,
            };
            if dirs
                .entry(parent.to_owned())
                .or_default()
                .insert(name.to_owned(), entry)
                .is_some()
            {
                return Err(HostError::InvalidState("v1 file/directory conflict".into()));
            }
        }
        Err(HostError::InvalidState("missing v1 tree root".into()))
    }

    fn convert_blob(&self, digest: &str) -> Result<(String, u64), HostError> {
        // v1 always wrote to the private pool, even if v2 opens with a shared destination.
        let path = self
            .home
            .join("layers/cas")
            .join(digest.chars().take(2).collect::<String>())
            .join(digest);
        if !path.symlink_metadata()?.is_file() {
            return Err(HostError::InvalidState("invalid v1 blob".into()));
        }
        let mut file = File::open(path)?;
        let mut sha = Sha256::new();
        let expected = stream(&mut file, &mut sha)?;
        if format!("{:x}", sha.finalize()) != digest {
            return Err(HostError::InvalidState("v1 blob checksum mismatch".into()));
        }
        file.rewind()?;
        if self.store(file)? != expected {
            return Err(HostError::InvalidState(
                "v1 blob changed during migration".into(),
            ));
        }
        Ok(expected)
    }
}

fn is_empty_index(conn: &Connection, version: i32, tables: &[String]) -> Result<bool, HostError> {
    let query = if tables.is_empty() {
        "SELECT NOT EXISTS(SELECT 1 FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*')"
    } else if version == 1 && tables == ["commit_entries", "workspaces"] {
        // An incomplete v1 index is safe to initialize only if both tables are empty.
        "SELECT NOT EXISTS(SELECT 1 FROM commit_entries UNION ALL SELECT 1 FROM workspaces)"
    } else {
        return Ok(false);
    };
    Ok(conn.query_row(query, [], |r| r.get(0))?)
}
