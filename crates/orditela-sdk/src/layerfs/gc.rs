use super::*;

pub const DEFAULT_BUILD_CACHE_BUDGET_BYTES: u64 = 6 * 1024 * 1024 * 1024;
pub const DEFAULT_CAS_KEEP_WINDOW: Duration = Duration::from_secs(7 * 86400);
pub const DEFAULT_CAS_MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;

#[derive(Debug, Default)]
pub struct BuildCacheSweepStats {
    pub bytes_before: u64,
    pub bytes_after: u64,
    pub removed_artifacts: usize,
    pub skipped_locked: usize,
}
#[derive(Debug, Default)]
pub struct CasGcStats {
    pub bytes_before: u64,
    pub bytes_after: u64,
    pub removed_blobs: usize,
    pub protected_blobs: usize,
}
#[derive(Debug)]
pub struct CasLease {
    pub lease_id: String,
    pub tree_hash: String,
}

fn children(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let Some(m) = metadata(dir)? else {
        return Ok(Vec::new());
    };
    if !m.is_dir() || is_link(&m) {
        return Ok(Vec::new());
    }
    fs::read_dir(dir)?.map(|v| v.map(|e| e.path())).collect()
}
fn walk_files(
    path: &Path,
    visit: &mut impl FnMut(&Path, &fs::Metadata) -> io::Result<()>,
) -> io::Result<()> {
    let Some(m) = metadata(path)? else {
        return Ok(());
    };
    if is_link(&m) {
        return Ok(());
    }
    if m.is_file() {
        visit(path, &m)?;
    } else if m.is_dir() {
        for child in children(path)? {
            walk_files(&child, visit)?;
        }
    }
    Ok(())
}
pub(super) fn lock_paths(target: &Path) -> io::Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    walk_files(target, &mut |p, _| {
        if p.ends_with(".cargo-lock") {
            paths.push(p.to_owned())
        }
        Ok(())
    })?;
    Ok(paths)
}
pub(super) fn cargo_locks(target: &Path) -> io::Result<Option<Vec<File>>> {
    let mut guards = Vec::new();
    for p in lock_paths(target)? {
        let file = File::options().read(true).write(true).open(p)?;
        if !try_lock(&file)? {
            return Ok(None);
        }
        guards.push(file);
    }
    Ok(Some(guards))
}
fn artifact(path: &Path, target: &Path) -> Option<PathBuf> {
    let mut dir = path;
    while let Some(parent) = dir.parent() {
        if parent == target {
            break;
        }
        if ["deps", "incremental", "build", ".fingerprint"]
            .iter()
            .any(|n| parent.ends_with(n))
        {
            return Some(dir.to_owned());
        }
        dir = parent;
    }
    None
}

impl LayerStore {
    pub fn sweep_build_cache(&self, budget_bytes: u64) -> Result<BuildCacheSweepStats, HostError> {
        let mut stats = BuildCacheSweepStats::default();
        let mut targets = Vec::new();
        for workspace in children(&self.home.join("slots"))? {
            for slot in children(&workspace)? {
                if !is_link(&slot.symlink_metadata()?)
                    && slot
                        .file_name()
                        .is_some_and(|s| s.to_string_lossy().starts_with("slot-"))
                {
                    for t in children(&slot.join("build-cache"))? {
                        if t.ends_with("target") {
                            targets.push(t)
                        }
                    }
                }
            }
        }
        for dir in children(&self.home.join("build-cache"))? {
            for t in children(&dir)? {
                if t.ends_with("target") {
                    targets.push(t)
                }
            }
        }
        let mut guards = Vec::new();
        let mut candidates = BTreeMap::new();
        for target in targets {
            let locks = cargo_locks(&target)?;
            let locked = locks.is_none();
            if let Some(locks) = locks {
                guards.extend(locks)
            } else {
                stats.skipped_locked += 1;
            }
            walk_files(&target, &mut |path, m| {
                stats.bytes_before += m.len();
                if !locked
                    && !path.ends_with(".cargo-lock")
                    && let Some(p) = artifact(path, &target)
                {
                    let v = candidates
                        .entry(p.clone())
                        .or_insert((p.symlink_metadata()?.modified()?, 0u64));
                    v.0 = v.0.max(m.modified()?);
                    v.1 += m.len();
                }
                Ok(())
            })?;
        }
        let mut sorted: Vec<_> = candidates.into_iter().collect();
        sorted.sort_by_key(|(_, v)| v.0);
        stats.bytes_after = stats.bytes_before;
        for (p, (_, size)) in sorted {
            if stats.bytes_after <= budget_bytes {
                break;
            }
            if p.symlink_metadata()?.is_dir() {
                fs::remove_dir_all(p)?
            } else {
                fs::remove_file(p)?
            }
            stats.bytes_after -= size;
            stats.removed_artifacts += 1;
        }
        Ok(stats)
    }
    pub(super) fn blobs(&self) -> io::Result<Vec<PathBuf>> {
        let mut files = Vec::new();
        for shard in children(&self.cas_root)? {
            let Some(prefix) = shard.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if prefix.len() != 2 {
                continue;
            }
            for file in children(&shard)? {
                if file
                    .file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|s| valid_digest(s) && s.starts_with(prefix))
                    && file.symlink_metadata()?.is_file()
                {
                    files.push(file)
                }
            }
        }
        Ok(files)
    }
    pub fn acquire_cas_lease(&mut self, tree_hash: &str) -> Result<CasLease, HostError> {
        self.totals(tree_hash)?;
        let lease = CasLease {
            lease_id: Uuid::new_v4().to_string(),
            tree_hash: tree_hash.into(),
        };
        self.conn.execute(
            "INSERT INTO cas_leases VALUES(?,?,?)",
            params![lease.lease_id, tree_hash, sql_integer(now_unix_ms())?],
        )?;
        Ok(lease)
    }
    pub fn release_cas_lease(&mut self, lease: CasLease) -> Result<(), HostError> {
        if self
            .conn
            .execute("DELETE FROM cas_leases WHERE lease_id=?", [&lease.lease_id])?
            == 0
        {
            return Err(HostError::NotFound(lease.lease_id));
        }
        Ok(())
    }
    fn mark_tree(
        &self,
        hash: &str,
        seen: &mut BTreeSet<String>,
        pinned: &mut BTreeSet<String>,
    ) -> Result<(), HostError> {
        if !seen.insert(hash.into()) {
            return Ok(());
        }
        for entry in self.load_tree(hash)? {
            match entry.kind {
                MerkleEntryKind::Dir => self.mark_tree(&entry.hash, seen, pinned)?,
                MerkleEntryKind::File => {
                    pinned.insert(entry.hash);
                }
                MerkleEntryKind::Symlink => {}
            }
        }
        Ok(())
    }
    /// In a shared pool, retire only this index's unpinned registrations.
    /// Byte and removal counters always describe physical storage.
    pub fn gc_cas_generational(
        &mut self,
        keep_window: Duration,
        max_bytes: u64,
    ) -> Result<CasGcStats, HostError> {
        let tx = rusqlite::Transaction::new_unchecked(
            &self.conn,
            rusqlite::TransactionBehavior::Immediate,
        )?;
        let mut stats = CasGcStats::default();
        let mut seen = BTreeSet::new();
        let mut pinned = BTreeSet::new();
        {
            let mut stmt=tx.prepare("SELECT tree_hash FROM cas_leases
              UNION SELECT root_tree_hash FROM branches JOIN commits USING(commit_id)
              UNION SELECT current_tree_hash FROM overlay_slots WHERE state='leased' AND current_tree_hash IS NOT NULL
              UNION SELECT base_tree_hash FROM overlay_slots WHERE state='leased'")?;
            for hash in stmt.query_map([], |r| r.get::<_, String>(0))? {
                self.mark_tree(&hash?, &mut seen, &mut pinned)?;
            }
        }
        if self.pool == Pool::Shared {
            let pool = utf8(&self.cas_root)?;
            let registered = tx
                .prepare("SELECT digest FROM shared_objects WHERE pool=?")?
                .query_map([pool], |r| r.get::<_, String>(0))?
                .collect::<Result<Vec<_>, _>>()?;
            for digest in registered {
                if !pinned.contains(&digest) {
                    tx.execute(
                        "DELETE FROM shared_objects WHERE pool=? AND digest=?",
                        params![pool, digest],
                    )?;
                }
            }
            tx.commit()?;
            for file in self.blobs()? {
                stats.bytes_before += file.symlink_metadata()?.len();
                stats.protected_blobs += 1;
            }
            stats.bytes_after = stats.bytes_before;
            return Ok(stats);
        }
        let now = SystemTime::now();
        let mut files = Vec::new();
        for file in self.blobs()? {
            let m = file.symlink_metadata()?;
            stats.bytes_before += m.len();
            let digest = file
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(|| io::Error::other("invalid blob path"))?;
            if pinned.contains(digest) {
                stats.protected_blobs += 1;
            } else {
                files.push((m.modified()?, file, m.len()));
            }
        }
        stats.bytes_after = stats.bytes_before;
        files.sort();
        for (time, path, size) in files {
            if stats.bytes_after <= max_bytes
                && !now.duration_since(time).is_ok_and(|age| age >= keep_window)
            {
                break;
            }
            fs::remove_file(&path)?;
            stats.bytes_after -= size;
            stats.removed_blobs += 1;
        }
        tx.commit()?;
        Ok(stats)
    }
}
