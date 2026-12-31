use super::*;
use std::fs::{FileTimes, TryLockError};

pub const DEFAULT_OVERLAY_SLOTS: usize = 2;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct SlotSyncStats {
    pub added: usize,
    pub modified: usize,
    pub deleted: usize,
    pub unchanged: usize,
}

#[derive(Debug)]
pub struct OverlaySlotLease {
    lock: Option<File>,
    db: Connection,
    workspace_key: String,
    slot_index: usize,
    source_root: PathBuf,
    work_dir: PathBuf,
    build_cache_dir: PathBuf,
    tmp_dir: PathBuf,
    base_tree_hash: String,
    current_tree_hash: Option<String>,
}
/// Explicit build directories take precedence over caller-provided variables.
pub(crate) fn build_env_overrides(
    mut vars: BTreeMap<String, String>,
    target: Option<&Path>,
) -> BTreeMap<String, String> {
    if let Some(target) = target {
        vars.insert("CARGO_TARGET_DIR".into(), target.display().to_string());
    }
    vars
}

impl OverlaySlotLease {
    pub fn workspace_key(&self) -> &str {
        &self.workspace_key
    }
    pub fn slot_index(&self) -> usize {
        self.slot_index
    }
    pub fn work_dir(&self) -> &Path {
        &self.work_dir
    }
    pub fn build_cache_dir(&self) -> &Path {
        &self.build_cache_dir
    }
    pub fn tmp_dir(&self) -> &Path {
        &self.tmp_dir
    }
    pub fn base_tree_hash(&self) -> &str {
        &self.base_tree_hash
    }
    pub fn current_tree_hash(&self) -> Option<&str> {
        self.current_tree_hash.as_deref()
    }
    pub fn source_root(&self) -> &Path {
        &self.source_root
    }
    fn release(&mut self) -> Result<(), HostError> {
        if let Some(lock) = self.lock.take() {
            self.db.execute("UPDATE overlay_slots SET state='idle',owner_pid=NULL,leased_at_ms=NULL,updated_at_ms=? WHERE workspace_key=? AND slot_index=?",params![sql_integer(now_unix_ms())?,self.workspace_key,sql_integer(self.slot_index)?])?;
            lock.unlock()?;
        }
        Ok(())
    }
    pub fn build_env_overrides(&self, enable_sccache: bool) -> BTreeMap<String, String> {
        let mut vars = BTreeMap::from([
            ("CARGO_PROFILE_DEV_DEBUG".into(), "line-tables-only".into()),
            ("CARGO_PROFILE_TEST_DEBUG".into(), "line-tables-only".into()),
        ]);
        for name in ["TMPDIR", "TEMP", "TMP"] {
            vars.insert(name.into(), self.tmp_dir.display().to_string());
        }
        #[cfg(unix)]
        vars.insert(
            "CARGO_PROFILE_DEV_SPLIT_DEBUGINFO".into(),
            "unpacked".into(),
        );
        if enable_sccache && let Some(path) = detect_sccache_binary() {
            vars.insert("RUSTC_WRAPPER".into(), path.display().to_string());
            vars.insert(
                "SCCACHE_BASEDIRS".into(),
                self.work_dir.display().to_string(),
            );
        }
        build_env_overrides(vars, Some(&self.build_cache_dir))
    }
    pub fn link_readonly_host_dependencies(&self, writes: &[String]) -> io::Result<Vec<String>> {
        link_readonly_host_dependencies(&self.work_dir, &self.source_root, writes)
    }
}
impl Drop for OverlaySlotLease {
    fn drop(&mut self) {
        if let Err(e) = self.release() {
            eprintln!("orditela: releasing overlay slot failed: {e}")
        }
    }
}

pub fn detect_sccache_binary() -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|d| d.join(format!("sccache{}", std::env::consts::EXE_SUFFIX)))
        .find(|p| {
            p.metadata()
                .is_ok_and(|m| m.is_file() && (!cfg!(unix) || mode(&m) & 0o111 != 0))
        })
}
fn unlink(path: &Path, m: &fs::Metadata) -> io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if m.file_attributes() & 0x10 != 0 {
            return fs::remove_dir(path);
        }
    }
    if m.is_dir() && !is_link(m) {
        fs::remove_dir(path)
    } else {
        fs::remove_file(path)
    }
}
#[cfg(windows)]
fn link_dependency(src: &Path, dst: &Path) -> io::Result<()> {
    let status=std::process::Command::new("powershell.exe").args(["-NoProfile","-NonInteractive","-Command","$ErrorActionPreference='Stop'; New-Item -ItemType Junction -Path $env:ORDITELA_LINK -Target $env:ORDITELA_DEP | Out-Null"])
        .env("ORDITELA_LINK",dst).env("ORDITELA_DEP",src).status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other("creating dependency junction failed"))
    }
}
#[cfg(unix)]
use std::os::unix::fs::symlink as link_dependency;

/// Only callers that treat host dependencies as immutable should opt in.
/// A native directory link does not enforce access permissions.
pub fn link_readonly_host_dependencies(
    slot_work_dir: &Path,
    source_root: &Path,
    declared_write_paths: &[String],
) -> io::Result<Vec<String>> {
    let mut linked = Vec::new();
    let root = canonicalize_clean(source_root)?;
    if canonicalize_clean(slot_work_dir)? == root {
        return Err(io::Error::other("slot must differ from source"));
    }
    for (dep, manifests) in [
        (
            "node_modules",
            &[
                "package.json",
                "package-lock.json",
                "pnpm-lock.yaml",
                "yarn.lock",
                "bun.lock",
                "bun.lockb",
            ][..],
        ),
        (".dart_tool", &["pubspec.yaml", "pubspec.lock"][..]),
    ] {
        let dst = slot_work_dir.join(dep);
        if let Some(m) = metadata(&dst)? {
            if !is_link(&m) {
                continue;
            }
            unlink(&dst, &m)?;
        }
        if declared_write_paths.iter().any(|p| {
            let normalized = p.replace('\\', "/");
            let path = Path::new(&normalized);
            let mut components = path
                .components()
                .filter(|c| !matches!(c, std::path::Component::CurDir));
            let Some(std::path::Component::Normal(first)) = components.next() else {
                return true;
            };
            first.eq_ignore_ascii_case(dep)
                || manifests.iter().any(|n| first.eq_ignore_ascii_case(n))
                || components.any(|c| matches!(c, std::path::Component::ParentDir))
        }) {
            continue;
        }
        let src = root.join(dep);
        if src.is_dir() {
            link_dependency(&canonicalize_clean(&src)?, &dst)?;
            linked.push(dep.to_owned());
        }
    }
    Ok(linked)
}

pub(super) fn try_lock(file: &File) -> io::Result<bool> {
    match file.try_lock() {
        Ok(()) => Ok(true),
        Err(TryLockError::WouldBlock) => Ok(false),
        Err(TryLockError::Error(e)) => Err(e),
    }
}
fn real_dir(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let m = dir.symlink_metadata()?;
    if !m.is_dir() || is_link(&m) {
        return Err(io::Error::other("expected a real slot directory"));
    }
    Ok(())
}
fn seed_target(first: &Path, target: &Path) -> io::Result<()> {
    if !target.try_exists()?
        && first != target
        && first.is_dir()
        && let Some(_guards) = cargo_locks(first)?
        && orditela_sandbox::clone_file(first, target).is_ok()
    {
        for lock in lock_paths(target)? {
            fs::remove_file(lock)?;
        }
    }
    real_dir(target)
}

impl LayerStore {
    pub fn acquire_overlay_slot(
        &mut self,
        workspace_key: &str,
        source_root: &Path,
        max_slots: usize,
    ) -> Result<OverlaySlotLease, HostError> {
        check_name(workspace_key)?;
        let source_root = canonicalize_clean(source_root)?;
        let slots = self.home.join("slots");
        real_dir(&slots)?;
        let root = slots.join(workspace_key);
        real_dir(&root)?;
        let limit = if max_slots == 0 {
            DEFAULT_OVERLAY_SLOTS
        } else {
            max_slots
        };
        for i in 0..limit {
            let dir = root.join(format!("slot-{i}"));
            real_dir(&dir)?;
            let lock = File::options()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(dir.join("slot.lock"))?;
            if !try_lock(&lock)? {
                continue;
            }
            let work_dir = dir.join("workspace");
            let tmp_dir = dir.join("tmp");
            let cache = dir.join("build-cache");
            for path in [&work_dir, &tmp_dir, &cache] {
                real_dir(path)?;
            }
            let target = cache.join("target");
            seed_target(&root.join("slot-0/build-cache/target"), &target)?;
            let current: Option<String> = self
                .conn
                .query_row(
                    "SELECT current_tree_hash FROM overlay_slots
                 WHERE workspace_key=? AND slot_index=?",
                    params![workspace_key, sql_integer(i)?],
                    |r| r.get(0),
                )
                .optional()?
                .flatten();
            let base = self.ingest_tree_with_base(&source_root, current.as_deref())?;
            let db = Connection::open(self.home.join("layers/index.sqlite"))?;
            db.execute(
                "INSERT OR REPLACE INTO overlay_slots VALUES(?1,?2,'leased',?3,?4,?5,?6,?7,?8,?8)",
                params![
                    workspace_key,
                    sql_integer(i)?,
                    std::process::id(),
                    utf8(&work_dir)?,
                    utf8(&target)?,
                    base,
                    current,
                    sql_integer(now_unix_ms())?
                ],
            )?;
            let mut lease = OverlaySlotLease {
                lock: Some(lock),
                db,
                workspace_key: workspace_key.to_owned(),
                slot_index: i,
                source_root,
                work_dir,
                build_cache_dir: target,
                tmp_dir,
                base_tree_hash: base.clone(),
                current_tree_hash: current,
            };
            // Previous clients may have opted into host links. Never inherit that opt-in.
            lease.link_readonly_host_dependencies(&[String::new()])?;
            mirror_git(&lease.source_root, &lease.work_dir)?;
            self.sync_slot_to_tree(&mut lease, &base)?;
            return Ok(lease);
        }
        Err(HostError::Conflict(format!(
            "all slots for {workspace_key} are busy"
        )))
    }
    pub fn release_overlay_slot(&mut self, mut lease: OverlaySlotLease) -> Result<(), HostError> {
        lease.release()
    }
    pub fn sync_slot_to_tree(
        &mut self,
        lease: &mut OverlaySlotLease,
        target_tree_hash: &str,
    ) -> Result<SlotSyncStats, HostError> {
        if !lease.work_dir.starts_with(self.home.join("slots"))
            || canonicalize_clean(lease.work_dir())? != lease.work_dir
        {
            return Err(HostError::InvalidInput(
                "slot directory changed or belongs to another store".into(),
            ));
        }
        let mut stats = SlotSyncStats::default();
        self.sync_dir(
            lease.work_dir(),
            lease.current_tree_hash(),
            Some((target_tree_hash, None)),
            false,
            &mut stats,
        )?;
        self.conn.execute("UPDATE overlay_slots SET current_tree_hash=?,updated_at_ms=? WHERE workspace_key=? AND slot_index=?",params![target_tree_hash,sql_integer(now_unix_ms())?,lease.workspace_key,sql_integer(lease.slot_index)?])?;
        lease.current_tree_hash = Some(target_tree_hash.into());
        Ok(stats)
    }

    /// Slots may contain uncommitted edits. A live promotion instead visits
    /// only changed branches of the already checked before/after pair.
    pub(super) fn sync_dir(
        &self,
        dir: &Path,
        before: Option<&str>,
        after: Option<(&str, Option<&str>)>,
        live: bool,
        stats: &mut SlotSyncStats,
    ) -> Result<(), HostError> {
        if live && before == after.map(|(hash, _)| hash) {
            return Ok(());
        }
        let previous = self.entries(before)?;
        let next = self.directory_entries(after)?;
        let mut names: BTreeSet<_> = next.keys().chain(previous.keys()).cloned().collect();
        if !live {
            for item in fs::read_dir(dir)? {
                let name = item?
                    .file_name()
                    .into_string()
                    .map_err(|_| io::Error::other("non-UTF-8 slot path"))?;
                if !is_excluded_dir_name(&name) {
                    names.insert(name);
                }
            }
        }
        for name in names {
            let old = previous.get(&name);
            let new = next.get(&name);
            if live && old.map(LayerEntry::identity) == new.map(LayerEntry::identity) {
                continue;
            }
            let path = dir.join(&name);
            let existing = metadata(&path)?;
            let old_dir = old
                .filter(|e| e.kind == MerkleEntryKind::Dir)
                .map(|e| e.hash.as_str());
            let new_dir = new.and_then(LayerEntry::directory);
            if let Some(m) = &existing {
                if m.is_dir() && !is_link(m) {
                    self.sync_dir(&path, old_dir, new_dir, live, stats)?;
                    if let Some(e) = new
                        && new_dir.is_some()
                    {
                        if mode(m) != e.mode {
                            set_mode(&path, e.mode)?;
                        }
                        continue;
                    }
                    // Never recursively remove excluded build data or dependencies.
                    if let Err(err) = fs::remove_dir(&path) {
                        if err.kind() == io::ErrorKind::DirectoryNotEmpty && new.is_none() {
                            continue;
                        }
                        return Err(err.into());
                    }
                } else {
                    if let Some(e) = new {
                        if is_link(m)
                            && e.kind == MerkleEntryKind::Symlink
                            && Some(utf8(&fs::read_link(&path)?)?) == e.symlink_target.as_deref()
                        {
                            stats.unchanged += 1;
                            continue;
                        }
                        if !is_link(m)
                            && e.matches_file(m)?
                            && (old.is_some_and(|p| p.hash == e.hash)
                                || hash_file_streaming(&path)?.0 == e.hash)
                        {
                            stats.unchanged += 1;
                            continue;
                        }
                    }
                    if !m.is_file()
                        || is_link(m)
                        || new.is_none_or(|e| e.kind != MerkleEntryKind::File)
                    {
                        unlink(&path, m)?;
                    }
                }
            }
            let Some(entry) = new else {
                if existing.is_some() {
                    stats.deleted += 1;
                }
                continue;
            };
            match entry.kind {
                MerkleEntryKind::Dir => {
                    fs::create_dir(&path)?;
                    self.sync_dir(&path, None, new_dir, live, stats)?;
                    set_mode(&path, entry.mode)?;
                }
                MerkleEntryKind::Symlink => {
                    let target = entry
                        .symlink_target
                        .as_deref()
                        .ok_or_else(|| HostError::InvalidState("missing symlink target".into()))?;
                    #[cfg(unix)]
                    std::os::unix::fs::symlink(target, &path)?;
                    #[cfg(windows)]
                    if dir.join(target).is_dir() {
                        std::os::windows::fs::symlink_dir(target, &path)?
                    } else {
                        std::os::windows::fs::symlink_file(target, &path)?
                    }
                }
                MerkleEntryKind::File => {
                    let staged = dir.join(format!(".layer-{}", Uuid::new_v4()));
                    let temp = tempfile::TempPath::try_from_path(staged)?;
                    clone_or_copy(&self.cas_blob_path(&entry.hash), &temp)?;
                    File::options()
                        .write(true)
                        .open(&temp)?
                        .set_times(FileTimes::new().set_modified(modified(entry.mtime_ns)))?;
                    set_mode(&temp, entry.mode)?;
                    temp.persist(&path).map_err(|e| e.error)?;
                }
            }
            if existing.is_some() {
                stats.modified += 1
            } else {
                stats.added += 1
            }
        }
        Ok(())
    }
}
fn set_mode(path: &Path, value: u32) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(value))
    }
    #[cfg(windows)]
    {
        let mut p = path.metadata()?.permissions();
        p.set_readonly(value != 0);
        fs::set_permissions(path, p)
    }
}
fn clone_or_copy(src: &Path, dst: &Path) -> io::Result<()> {
    if orditela_sandbox::clone_file(src, dst).is_err() {
        stream(File::open(src)?, File::create_new(dst)?)?;
    }
    Ok(())
}
fn mirror_git(source: &Path, work: &Path) -> io::Result<()> {
    let src = source.join(".git");
    let dst = work.join(".git");
    if let Some(m) = metadata(&dst)? {
        if is_link(&m) || !m.is_dir() {
            unlink(&dst, &m)?
        } else {
            fs::remove_dir_all(&dst)?
        }
    }
    if !src.is_dir() {
        return Ok(());
    }
    fs::create_dir_all(dst.join("objects/info"))?;
    fs::create_dir_all(dst.join("refs"))?;
    fs::write(
        dst.join("objects/info/alternates"),
        format!("{}\n", src.join("objects").display()),
    )?;
    for name in ["HEAD", "config", "packed-refs", "index"] {
        if src.join(name).is_file() {
            clone_or_copy(&src.join(name), &dst.join(name))?;
        }
    }
    fn refs(src: &Path, dst: &Path) -> io::Result<()> {
        fs::create_dir_all(dst)?;
        for item in fs::read_dir(src)? {
            let item = item?;
            let to = dst.join(item.file_name());
            let m = item.path().symlink_metadata()?;
            if is_link(&m) {
                continue;
            }
            if m.is_dir() {
                refs(&item.path(), &to)?
            } else if m.is_file() {
                clone_or_copy(&item.path(), &to)?
            }
        }
        Ok(())
    }
    if src.join("refs").is_dir() {
        refs(&src.join("refs"), &dst.join("refs"))?;
    }
    Ok(())
}
