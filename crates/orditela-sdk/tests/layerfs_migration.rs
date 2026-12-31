#![cfg(any(target_os = "macos", target_os = "linux", windows))]

use orditela_sdk::layerfs::{LayerStore, hash_bytes_blake3};
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use std::{fs, path::Path, time::Duration};

// Published 0.1.1 index. Some installations did not stamp user_version.
const FLAT: &str = "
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

fn index(home: &Path, version: i32) -> Result<Connection, Box<dyn std::error::Error>> {
    fs::create_dir_all(home.join("layers"))?;
    let db = Connection::open(home.join("layers/index.sqlite"))?;
    db.pragma_update(None, "user_version", version)?;
    Ok(db)
}

fn seed(home: &Path, version: i32) -> Result<Connection, Box<dyn std::error::Error>> {
    let db = index(home, version)?;
    db.execute_batch(FLAT)?;
    db.execute_batch("
        INSERT INTO commits VALUES('one',NULL,'wk','first',100,1,5);
        INSERT INTO commits VALUES('two','one','wk','second',101,2,12);
        INSERT INTO branches VALUES('main','two',102);
        INSERT INTO workspaces VALUES('active','wk','one','main','cow','cow/workspace','active',100,NULL,NULL);
        INSERT INTO commit_entries VALUES('two','link','symlink',511,7,120,'src/lib');
    ")?;
    let digest = format!("{:x}", Sha256::digest(b"hello"));
    let dir = home.join("layers/cas").join(&digest[..2]);
    fs::create_dir_all(&dir)?;
    fs::write(dir.join(&digest), b"hello")?;
    db.execute(
        "INSERT INTO commit_entries SELECT commit_id,'src/lib','file',420,5,123,? FROM commits",
        [digest],
    )?;
    Ok(db)
}

#[test]
fn flat_history_survives_upgrade_reopen_and_collection() {
    for version in [0, 1] {
        let home = tempfile::tempdir().unwrap();
        let db = seed(home.path(), version).unwrap();
        let store = LayerStore::open(home.path()).unwrap();
        let first = store.get_commit("one").unwrap().unwrap();
        assert_eq!(first.message, "first");
        let second = store.get_commit("two").unwrap().unwrap();
        assert_eq!(second.parent_id.as_deref(), Some("one"));
        assert_eq!(second.workspace_key, "wk");
        assert_eq!(second.created_at_ms, 101);
        assert_eq!(
            db.query_row(
                "SELECT commit_id FROM branches WHERE name='main'",
                [],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
            "two"
        );
        assert_eq!(
            db.query_row(
                "SELECT base_commit_id FROM workspaces WHERE workspace_id='active'",
                [],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
            "one"
        );
        assert_eq!(
            db.query_row("SELECT count(*) FROM cas_leases", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            2
        );
        db.execute("DELETE FROM branches", []).unwrap();
        drop(store);
        let mut reopened = LayerStore::open(home.path()).unwrap();
        reopened.gc_cas_generational(Duration::ZERO, 0).unwrap();
        let entries = reopened
            .flatten_tree_entries(&second.root_tree_hash)
            .unwrap();
        assert_eq!(entries["link"].symlink_target.as_deref(), Some("src/lib"));
        assert_eq!(entries["src/lib"].mtime_ns, 123);
        assert_eq!(entries["src/lib"].hash, hash_bytes_blake3(b"hello"));
        assert_eq!(
            reopened.read_blob(&entries["src/lib"].hash).unwrap(),
            b"hello"
        );
        assert_eq!(
            db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))
                .unwrap(),
            2
        );
    }
}

#[test]
fn bad_manifest_rolls_back_schema_data_and_version() {
    let home = tempfile::tempdir().unwrap();
    let db = seed(home.path(), 1).unwrap();
    db.execute("UPDATE commits SET file_count=3 WHERE commit_id='two'", [])
        .unwrap();
    assert!(LayerStore::open(home.path()).is_err());
    assert_eq!(
        db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))
            .unwrap(),
        1
    );
    assert_eq!(
        db.query_row(
            "SELECT parent_id FROM commits WHERE commit_id='two'",
            [],
            |r| r.get::<_, String>(0)
        )
        .unwrap(),
        "one"
    );
    assert_eq!(
        db.query_row("SELECT count(*) FROM commit_entries", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        3
    );
    db.execute("UPDATE commits SET file_count=2 WHERE commit_id='two'", [])
        .unwrap();
    LayerStore::open(home.path()).unwrap();
}

#[test]
fn unknown_indexes_are_never_reinitialized() {
    for version in [0, 1, 3, 99] {
        let home = tempfile::tempdir().unwrap();
        let db = index(home.path(), version).unwrap();
        db.execute_batch("CREATE TABLE commits(data TEXT); INSERT INTO commits VALUES('keep');")
            .unwrap();
        let err = LayerStore::open(home.path()).err().unwrap();
        assert!(err.to_string().contains(&version.to_string()));
        assert_eq!(
            db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))
                .unwrap(),
            version
        );
        assert_eq!(
            db.query_row("SELECT data FROM commits", [], |r| r.get::<_, String>(0))
                .unwrap(),
            "keep"
        );
    }
}

#[cfg(feature = "agentops")]
#[test]
fn telostate_can_keep_using_layerfs_blobs_after_gc() {
    let home = tempfile::tempdir().unwrap();
    let pool = telostate::BlobPool::open(home.path().join("layers/cas")).unwrap();
    let mut store = LayerStore::open_with_cas_root(home.path(), pool.blobs_dir()).unwrap();
    let digest = store.store_bytes(b"adopted").unwrap();
    assert_eq!(pool.put_bytes(b"adopted").unwrap().digest, digest);
    let stats = store.gc_cas_generational(Duration::ZERO, 0).unwrap();
    assert_eq!(stats.removed_blobs, 0);
    assert_eq!(pool.get_bytes(&digest).unwrap(), b"adopted");
}

#[cfg(unix)]
#[test]
fn first_new_commit_continues_the_flat_workspace_history() {
    let home = tempfile::tempdir().unwrap();
    let source = tempfile::tempdir().unwrap();
    let db = seed(home.path(), 0).unwrap();
    let key = format!(
        "{:x}",
        Sha256::digest(
            source
                .path()
                .canonicalize()
                .unwrap()
                .to_string_lossy()
                .as_bytes()
        )
    );
    db.execute("UPDATE commits SET workspace_key=?", [&key[..24]])
        .unwrap();
    let mut store = LayerStore::open(home.path()).unwrap();
    let next = store.ingest_base(source.path(), "next").unwrap();
    assert_eq!(next.parent_id.as_deref(), Some("two"));
}
