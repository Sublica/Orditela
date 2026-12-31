use super::*;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictKind {
    DeleteModify,
    IncompatibleEdits,
    Binary,
    OverlappingHunks,
    LiveChanged,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeConflict {
    pub path: String,
    pub kind: ConflictKind,
}
#[derive(Debug, Default)]
pub struct TreeMergeOutcome {
    pub merged_tree_hash: String,
    pub dual_edited_merged_paths: Vec<String>,
    pub conflicts: Vec<MergeConflict>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictReceipt {
    pub turn_id: String,
    pub base_tree: String,
    pub live_tree: String,
    pub candidate_tree: String,
    pub conflicts: Vec<MergeConflict>,
    pub verify_failure: Option<String>,
}
#[derive(Debug)]
pub enum SlotPromotionOutcome {
    Applied {
        op_id: String,
        merged_tree_hash: String,
    },
    Conflict {
        receipt_hash: String,
        receipt: ConflictReceipt,
    },
}
#[derive(Debug)]
pub enum UndoOutcome {
    Applied {
        op_id: String,
        merged_tree_hash: String,
    },
    Conflict {
        receipt_hash: String,
        receipt: ConflictReceipt,
    },
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Operation {
    pub op_id: String,
    pub workspace_key: String,
    pub turn_id: String,
    pub tree_before: String,
    pub tree_after: String,
    pub undone_at_ms: Option<u64>,
    pub created_at_ms: u64,
}

// Hirschberg's linear-space LCS splits each edit into hunks in base coordinates.
fn scores<'a, 'b: 'a>(
    a: impl Iterator<Item = &'a &'b str>,
    b: impl ExactSizeIterator<Item = &'a &'b str> + Clone,
) -> Vec<usize> {
    let mut row = vec![0; b.len() + 1];
    for x in a {
        let (mut diagonal, mut left) = (0, 0);
        for (cell, y) in row.iter_mut().skip(1).zip(b.clone()) {
            let above = *cell;
            *cell = if x == y {
                diagonal + 1
            } else {
                above.max(left)
            };
            diagonal = above;
            left = *cell;
        }
    }
    row
}
#[derive(Debug, PartialEq, Eq)]
struct Hunk {
    start: usize,
    end: usize,
    text: String,
}
fn hunks(mut base: &[&str], mut side: &[&str], mut offset: usize, out: &mut Vec<Hunk>) {
    while let (Some((x, a)), Some((y, b))) = (base.split_first(), side.split_first()) {
        if x != y {
            break;
        }
        base = a;
        side = b;
        offset += 1;
    }
    while let (Some((x, a)), Some((y, b))) = (base.split_last(), side.split_last()) {
        if x != y {
            break;
        }
        base = a;
        side = b;
    }
    if base.is_empty() && side.is_empty() {
        return;
    }
    if let [line] = base
        && let Some(i) = side.iter().position(|s| s == line)
    {
        let (left, right) = side.split_at(i);
        hunks(&[], left, offset, out);
        hunks(base, right, offset, out);
        return;
    }
    if base.len() <= 1 || side.is_empty() {
        if let Some(h) = out.last_mut()
            && h.end == offset
        {
            h.end += base.len();
            h.text.extend(side.iter().copied());
        } else {
            out.push(Hunk {
                start: offset,
                end: offset + base.len(),
                text: side.concat(),
            });
        }
        return;
    }
    let (a, b) = base.split_at(base.len() / 2);
    let split = scores(a.iter(), side.iter())
        .into_iter()
        .zip(scores(b.iter().rev(), side.iter().rev()).into_iter().rev())
        .enumerate()
        .max_by_key(|(_, (x, y))| x + y)
        .map_or(0, |(i, _)| i);
    let (c, d) = side.split_at(split);
    hunks(a, c, offset, out);
    hunks(b, d, offset + a.len(), out);
}
fn merge_lines(base: &str, live: &str, candidate: &str) -> Option<String> {
    let lines: Vec<_> = base.split_inclusive('\n').collect();
    let mut edits = Vec::new();
    for (side, text) in [live, candidate].into_iter().enumerate() {
        let mut changes = Vec::new();
        hunks(
            &lines,
            &text.split_inclusive('\n').collect::<Vec<_>>(),
            0,
            &mut changes,
        );
        edits.extend(changes.into_iter().map(|h| (h, side)));
    }
    edits.sort_by_key(|(h, _)| (h.start, h.end));
    let mut result = String::new();
    let mut cursor = 0;
    let mut last_side = None;
    for (h, side) in edits {
        if last_side.is_some_and(|s| s != side) && cursor + 2 > h.start {
            return None;
        }
        result.extend(lines.get(cursor..h.start)?.iter().copied());
        result.push_str(&h.text);
        cursor = h.end;
        last_side = Some(side);
    }
    result.extend(lines.get(cursor..)?.iter().copied());
    Some(result)
}

fn select<T: Eq>(base: T, live: T, candidate: T) -> Option<T> {
    if live == candidate || base == candidate {
        Some(live)
    } else if base == live {
        Some(candidate)
    } else {
        None
    }
}
fn operation(r: &rusqlite::Row<'_>) -> rusqlite::Result<Operation> {
    Ok(Operation {
        op_id: r.get(0)?,
        workspace_key: r.get(1)?,
        turn_id: r.get(2)?,
        tree_before: r.get(3)?,
        tree_after: r.get(4)?,
        undone_at_ms: if matches!(r.get_ref(5)?, rusqlite::types::ValueRef::Null) {
            None
        } else {
            Some(read_count(r, 5)?)
        },
        created_at_ms: read_count(r, 6)?,
    })
}
// A concurrent spawn can retain a duplicate descriptor until exec. Closing
// our descriptor alone would keep the next promotion or undo locked out.
struct LiveLock(File);

impl Drop for LiveLock {
    fn drop(&mut self) {
        if let Err(error) = self.0.unlock() {
            eprintln!("orditela: releasing live workspace lock failed: {error}");
        }
    }
}

impl LayerStore {
    pub fn merge_trees_three_way(
        &mut self,
        base_tree: &str,
        live_tree: &str,
        candidate_tree: &str,
    ) -> Result<TreeMergeOutcome, HostError> {
        let mut result = TreeMergeOutcome::default();
        result.merged_tree_hash =
            self.merge_dir("", Some(base_tree), live_tree, candidate_tree, &mut result)?;
        Ok(result)
    }
    fn merge_dir(
        &self,
        prefix: &str,
        base: Option<&str>,
        live: &str,
        candidate: &str,
        out: &mut TreeMergeOutcome,
    ) -> Result<String, HostError> {
        if live == candidate || base == Some(candidate) {
            return Ok(live.into());
        }
        if base == Some(live) {
            return Ok(candidate.into());
        }
        let b = self.entries(base)?;
        let l = self.entries(Some(live))?;
        let c = self.entries(Some(candidate))?;
        let mut merged = Entries::new();
        for name in l.keys().chain(c.keys()).collect::<BTreeSet<_>>() {
            let path = format!("{prefix}{name}");
            let (before, left, right) = (b.get(name), l.get(name), c.get(name));
            let (bi, li, ri) = (
                before.map(LayerEntry::identity),
                left.map(LayerEntry::identity),
                right.map(LayerEntry::identity),
            );
            if let Some(chosen) = select(bi, li, ri) {
                if let Some(e) = if chosen == li { left } else { right } {
                    merged.insert(name.clone(), e.clone());
                }
                continue;
            }
            let mut conflict = |kind| {
                out.conflicts.push(MergeConflict {
                    path: path.clone(),
                    kind,
                })
            };
            let (Some(x), Some(y)) = (left, right) else {
                conflict(ConflictKind::DeleteModify);
                continue;
            };
            if x.kind != y.kind || before.is_some_and(|z| z.kind != x.kind) {
                conflict(ConflictKind::IncompatibleEdits);
                continue;
            }
            let Some(mode) = select(before.map(|e| e.mode), Some(x.mode), Some(y.mode)).flatten()
            else {
                conflict(ConflictKind::IncompatibleEdits);
                continue;
            };
            let mut entry = x.clone();
            entry.mode = mode;
            if x.kind == MerkleEntryKind::Dir {
                entry.hash = self.merge_dir(
                    &format!("{path}/"),
                    before.map(|e| e.hash.as_str()),
                    &x.hash,
                    &y.hash,
                    out,
                )?;
                entry.timestamps = if entry.hash == x.hash {
                    x.timestamps.clone()
                } else if entry.hash == y.hash {
                    y.timestamps.clone()
                } else {
                    None
                };
                entry.size = self.totals(&entry.hash)?.1;
            } else if let Some(z) = before
                && x.kind == MerkleEntryKind::File
            {
                if let Some(hash) = select(&z.hash, &x.hash, &y.hash) {
                    if hash == &y.hash {
                        entry = y.clone();
                        entry.mode = mode;
                    }
                } else {
                    let [a, b, c] = [
                        self.read_blob(&z.hash)?,
                        self.read_blob(&x.hash)?,
                        self.read_blob(&y.hash)?,
                    ];
                    let (Ok(a), Ok(b), Ok(c)) = (
                        std::str::from_utf8(&a),
                        std::str::from_utf8(&b),
                        std::str::from_utf8(&c),
                    ) else {
                        conflict(ConflictKind::Binary);
                        continue;
                    };
                    if [a, b, c].iter().any(|s| s.contains('\0')) {
                        conflict(ConflictKind::Binary);
                        continue;
                    };
                    let Some(content) = merge_lines(a, b, c) else {
                        conflict(ConflictKind::OverlappingHunks);
                        continue;
                    };
                    (entry.hash, entry.size) = self.store(content.as_bytes())?;
                    entry.mtime_ns = nanos(SystemTime::now())?;
                    out.dual_edited_merged_paths.push(path);
                }
            } else {
                conflict(ConflictKind::IncompatibleEdits);
                continue;
            }
            merged.insert(name.clone(), entry);
        }
        Ok(self.save_tree(&merged, true)?.0)
    }
    pub fn record_operation(
        &mut self,
        workspace_key: &str,
        turn_id: &str,
        tree_before: &str,
        tree_after: &str,
    ) -> Result<Operation, HostError> {
        self.totals(tree_before)?;
        self.totals(tree_after)?;
        let op = Operation {
            op_id: Uuid::new_v4().to_string(),
            workspace_key: workspace_key.into(),
            turn_id: turn_id.into(),
            tree_before: tree_before.into(),
            tree_after: tree_after.into(),
            undone_at_ms: None,
            created_at_ms: now_unix_ms(),
        };
        self.conn.execute(
            "INSERT INTO ops VALUES(?,?,?,?,?,NULL,?)",
            params![
                op.op_id,
                workspace_key,
                turn_id,
                tree_before,
                tree_after,
                sql_integer(op.created_at_ms)?
            ],
        )?;
        Ok(op)
    }
    pub fn get_operation(&self, id: &str) -> Result<Option<Operation>, HostError> {
        Ok(self
            .conn
            .query_row("SELECT * FROM ops WHERE op_id=?", [id], operation)
            .optional()?)
    }
    pub fn list_operations(&self, key: &str) -> Result<Vec<Operation>, HostError> {
        Ok(self
            .conn
            .prepare("SELECT * FROM ops WHERE workspace_key=? ORDER BY rowid")?
            .query_map([key], operation)?
            .collect::<Result<_, _>>()?)
    }
    fn receipt(&self, r: &ConflictReceipt) -> io::Result<String> {
        self.store_bytes(&serde_json::to_vec(r).map_err(io::Error::other)?)
    }
    fn live_lock(&self, root: &Path) -> Result<LiveLock, HostError> {
        let lock = File::options()
            .read(true)
            .write(true)
            .truncate(false)
            .create(true)
            .open(
                self.home
                    .join("layers")
                    .join(format!("{}.lock", workspace_key_for(root))),
            )?;
        if !try_lock(&lock)? {
            return Err(HostError::Conflict("live workspace is busy".into()));
        }
        Ok(LiveLock(lock))
    }
    pub fn promote_slot_to_live<F>(
        &mut self,
        lease: &mut OverlaySlotLease,
        live_root: &Path,
        turn_id: &str,
        verify_fn: Option<F>,
    ) -> Result<SlotPromotionOutcome, HostError>
    where
        F: FnOnce(&Path) -> Result<(), String>,
    {
        let live_root = canonicalize_clean(live_root)?;
        if live_root != lease.source_root() {
            return Err(HostError::InvalidInput("wrong live root for slot".into()));
        }
        let _lock = self.live_lock(&live_root)?;
        let base = lease.base_tree_hash().to_owned();
        let live = self.ingest_tree_with_base(&live_root, Some(&base))?;
        let candidate = self.ingest_tree_with_base(lease.work_dir(), lease.current_tree_hash())?;
        let outcome = self.merge_trees_three_way(&base, &live, &candidate)?;
        let merged_tree_hash = outcome.merged_tree_hash;
        let mut receipt = ConflictReceipt {
            turn_id: turn_id.into(),
            base_tree: base,
            live_tree: live,
            candidate_tree: candidate,
            conflicts: outcome.conflicts,
            verify_failure: None,
        };
        if receipt.conflicts.is_empty()
            && !outcome.dual_edited_merged_paths.is_empty()
            && let Some(verify) = verify_fn
        {
            self.sync_slot_to_tree(lease, &merged_tree_hash)?;
            receipt.verify_failure = verify(lease.work_dir()).err();
            if receipt.verify_failure.is_some() {
                // A retry must verify the original candidate again.
                self.sync_slot_to_tree(lease, &receipt.candidate_tree)?;
            }
        }
        if receipt.conflicts.is_empty()
            && receipt.verify_failure.is_none()
            && self.ingest_tree_with_base(&live_root, Some(&receipt.live_tree))?
                != receipt.live_tree
        {
            receipt.conflicts.push(MergeConflict {
                path: ".".into(),
                kind: ConflictKind::LiveChanged,
            });
        }
        if !receipt.conflicts.is_empty() || receipt.verify_failure.is_some() {
            return Ok(SlotPromotionOutcome::Conflict {
                receipt_hash: self.receipt(&receipt)?,
                receipt,
            });
        }
        self.sync_dir(
            &live_root,
            Some(&receipt.live_tree),
            Some((&merged_tree_hash, None)),
            true,
            &mut SlotSyncStats::default(),
        )?;
        let op = self.record_operation(
            &workspace_key_for(&live_root),
            turn_id,
            &receipt.live_tree,
            &merged_tree_hash,
        )?;
        Ok(SlotPromotionOutcome::Applied {
            op_id: op.op_id,
            merged_tree_hash,
        })
    }
    pub fn undo_operation(
        &mut self,
        live_root: &Path,
        op_id: &str,
    ) -> Result<UndoOutcome, HostError> {
        let root = canonicalize_clean(live_root)?;
        let _lock = self.live_lock(&root)?;
        let op = self
            .get_operation(op_id)?
            .ok_or_else(|| HostError::NotFound(op_id.into()))?;
        if op.workspace_key != workspace_key_for(&root) || op.undone_at_ms.is_some() {
            return Err(HostError::Conflict(
                "operation already undone or wrong workspace".into(),
            ));
        }
        let live = self.ingest_tree_with_base(&root, Some(&op.tree_after))?;
        let result = self.merge_trees_three_way(&op.tree_after, &live, &op.tree_before)?;
        if !result.conflicts.is_empty() {
            let receipt = ConflictReceipt {
                turn_id: op.turn_id,
                base_tree: op.tree_after,
                live_tree: live,
                candidate_tree: op.tree_before,
                conflicts: result.conflicts,
                verify_failure: None,
            };
            return Ok(UndoOutcome::Conflict {
                receipt_hash: self.receipt(&receipt)?,
                receipt,
            });
        }
        self.sync_dir(
            &root,
            Some(&live),
            Some((&result.merged_tree_hash, None)),
            true,
            &mut SlotSyncStats::default(),
        )?;
        self.conn.execute(
            "UPDATE ops SET undone_at_ms=? WHERE op_id=?",
            params![sql_integer(now_unix_ms())?, op_id],
        )?;
        Ok(UndoOutcome::Applied {
            op_id: op.op_id,
            merged_tree_hash: result.merged_tree_hash,
        })
    }
}

#[cfg(all(test, unix))]
#[test]
fn live_lock_ends_with_the_operation_even_with_a_duplicate_descriptor() {
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let store = LayerStore::open(home.path()).unwrap();
    let guard = store.live_lock(root.path()).unwrap();
    let duplicate = guard.0.try_clone().unwrap();
    assert!(matches!(
        store.live_lock(root.path()),
        Err(HostError::Conflict(_))
    ));
    drop(guard);
    let next = store.live_lock(root.path()).unwrap();
    drop(duplicate);
    assert!(matches!(
        store.live_lock(root.path()),
        Err(HostError::Conflict(_))
    ));
    drop(next);
}
