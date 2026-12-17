use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::differ::DiffReport;
use crate::scanner::{FileRecord, bytes_to_lower_hex};

/// Errors produced when saving, loading, or verifying a baseline database.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("baseline integrity check failed: {reason}")]
    TamperedBaseline { reason: String },

    #[error("invalid numeric value for field '{field}': {detail}")]
    InvalidNumericValue { field: &'static str, detail: String },

    #[error("invalid metadata '{key}': {detail}")]
    InvalidMetadata { key: &'static str, detail: String },

    #[error("no diff report found; run 'hashwatch check' first")]
    MissingReport,
}

/// Full snapshot loaded from a verified baseline database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineSnapshot {
    pub records: HashMap<String, FileRecord>,
    pub scan_time: String,
    pub scanned_roots: String,
    pub baseline_digest: String,
}

impl BaselineSnapshot {
    /// Parses the stored `scanned_roots` metadata into filesystem paths.
    pub fn root_paths(&self) -> Result<Vec<PathBuf>, StoreError> {
        let roots: Vec<String> = serde_json::from_str(&self.scanned_roots).map_err(|err| {
            StoreError::InvalidMetadata {
                key: "scanned_roots",
                detail: err.to_string(),
            }
        })?;
        Ok(roots.into_iter().map(PathBuf::from).collect())
    }
}

/// SQLite-backed tamper-evident baseline store.
pub struct BaselineStore;

impl BaselineStore {
    /// Atomically saves a baseline snapshot to `db_path` inside a SQLite transaction.
    pub fn save<P, R>(db_path: P, records: &[FileRecord], roots: &[R]) -> Result<(), StoreError>
    where
        P: AsRef<Path>,
        R: AsRef<Path>,
    {
        let mut sorted_records = records.to_vec();
        sorted_records.sort_by(|a, b| a.path.cmp(&b.path));

        let scan_time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            .to_string();
        let scanned_roots = encode_roots(roots);
        let baseline_digest = compute_baseline_digest(&scan_time, &scanned_roots, &sorted_records);

        let mut conn = Connection::open(db_path.as_ref())?;
        let tx = conn.transaction()?;

        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS files (
                path TEXT PRIMARY KEY,
                sha256 TEXT NOT NULL,
                size INTEGER NOT NULL,
                mode INTEGER NOT NULL,
                uid INTEGER NOT NULL,
                gid INTEGER NOT NULL,
                mtime INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            DELETE FROM files;
            DELETE FROM meta;",
        )?;

        {
            let mut insert_file = tx.prepare(
                "INSERT INTO files (path, sha256, size, mode, uid, gid, mtime)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )?;

            for record in &sorted_records {
                let size_i64 =
                    i64::try_from(record.size).map_err(|err| StoreError::InvalidNumericValue {
                        field: "size",
                        detail: err.to_string(),
                    })?;

                insert_file.execute(params![
                    record.path,
                    record.sha256,
                    size_i64,
                    i64::from(record.mode),
                    i64::from(record.uid),
                    i64::from(record.gid),
                    record.mtime,
                ])?;
            }
        }

        tx.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)",
            params!["scan_time", scan_time],
        )?;
        tx.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)",
            params!["scanned_roots", scanned_roots],
        )?;
        tx.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)",
            params!["baseline_digest", baseline_digest],
        )?;

        tx.commit()?;
        Ok(())
    }

    /// Loads and verifies a baseline from `db_path`, returning `Err(StoreError::TamperedBaseline)`
    /// if required metadata is missing or the recomputed SHA-256 digest does not match.
    pub fn load<P: AsRef<Path>>(db_path: P) -> Result<HashMap<String, FileRecord>, StoreError> {
        Ok(Self::load_with_metadata(db_path)?.records)
    }

    /// Loads and verifies a baseline along with its stored metadata fields.
    pub fn load_with_metadata<P: AsRef<Path>>(db_path: P) -> Result<BaselineSnapshot, StoreError> {
        let conn = Connection::open_with_flags(db_path.as_ref(), OpenFlags::SQLITE_OPEN_READ_ONLY)?;

        let scan_time = read_required_meta(&conn, "scan_time")?;
        let scanned_roots = read_required_meta(&conn, "scanned_roots")?;
        let stored_digest = read_required_meta(&conn, "baseline_digest")?;

        let mut stmt = conn.prepare(
            "SELECT path, sha256, size, mode, uid, gid, mtime
             FROM files
             ORDER BY path ASC",
        )?;

        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, i64>(5)?,
                row.get::<_, i64>(6)?,
            ))
        })?;

        let mut sorted_records = Vec::new();
        for row_result in rows {
            let (path, sha256, size_i64, mode_i64, uid_i64, gid_i64, mtime) = row_result?;
            let size = u64::try_from(size_i64).map_err(|_| StoreError::TamperedBaseline {
                reason: format!("negative size for path '{path}'"),
            })?;
            let mode = u32::try_from(mode_i64).map_err(|_| StoreError::TamperedBaseline {
                reason: format!("out-of-range mode for path '{path}'"),
            })?;
            let uid = u32::try_from(uid_i64).map_err(|_| StoreError::TamperedBaseline {
                reason: format!("out-of-range uid for path '{path}'"),
            })?;
            let gid = u32::try_from(gid_i64).map_err(|_| StoreError::TamperedBaseline {
                reason: format!("out-of-range gid for path '{path}'"),
            })?;

            sorted_records.push(FileRecord {
                path,
                sha256,
                size,
                mode,
                uid,
                gid,
                mtime,
            });
        }

        sorted_records.sort_by(|a, b| a.path.cmp(&b.path));
        let computed_digest = compute_baseline_digest(&scan_time, &scanned_roots, &sorted_records);

        if computed_digest != stored_digest {
            return Err(StoreError::TamperedBaseline {
                reason: format!(
                    "digest mismatch: expected {stored_digest}, computed {computed_digest}"
                ),
            });
        }

        let records = sorted_records
            .into_iter()
            .map(|rec| (rec.path.clone(), rec))
            .collect();

        Ok(BaselineSnapshot {
            records,
            scan_time,
            scanned_roots,
            baseline_digest: stored_digest,
        })
    }

    /// Persists the most recent [`DiffReport`] under the `last_report` key in `meta`
    /// after verifying baseline integrity.
    pub fn save_last_report<P: AsRef<Path>>(
        db_path: P,
        report: &DiffReport,
    ) -> Result<(), StoreError> {
        let db_path = db_path.as_ref();
        // Verify baseline integrity before updating the stored report.
        let _ = Self::load_with_metadata(db_path)?;

        let json = serde_json::to_string(report).map_err(|err| StoreError::InvalidMetadata {
            key: "last_report",
            detail: err.to_string(),
        })?;

        let mut conn = Connection::open(db_path)?;
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)",
            params!["last_report", json],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Loads the most recent [`DiffReport`] from the `meta` table after verifying
    /// baseline integrity.
    pub fn load_last_report<P: AsRef<Path>>(db_path: P) -> Result<DiffReport, StoreError> {
        let db_path = db_path.as_ref();
        let _ = Self::load_with_metadata(db_path)?;

        let conn = Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let raw: Option<String> = conn
            .query_row(
                "SELECT value FROM meta WHERE key = ?1",
                params!["last_report"],
                |row| row.get(0),
            )
            .optional()?;

        let json = raw.ok_or(StoreError::MissingReport)?;
        serde_json::from_str(&json).map_err(|err| StoreError::InvalidMetadata {
            key: "last_report",
            detail: err.to_string(),
        })
    }
}

fn read_required_meta(conn: &Connection, key: &str) -> Result<String, StoreError> {
    let value: Option<String> = conn
        .query_row(
            "SELECT value FROM meta WHERE key = ?1",
            params![key],
            |row| row.get(0),
        )
        .optional()?;

    value.ok_or_else(|| StoreError::TamperedBaseline {
        reason: format!("missing required metadata key '{key}'"),
    })
}

fn encode_roots<R: AsRef<Path>>(roots: &[R]) -> String {
    let mut root_strings: Vec<String> = roots
        .iter()
        .map(|r| r.as_ref().to_string_lossy().into_owned())
        .collect();
    root_strings.sort();
    serde_json::to_string(&root_strings).unwrap_or_else(|_| "[]".to_string())
}

fn compute_baseline_digest(
    scan_time: &str,
    scanned_roots: &str,
    sorted_records: &[FileRecord],
) -> String {
    let mut hasher = Sha256::new();
    hash_len_prefixed(&mut hasher, b"scan_time");
    hash_len_prefixed(&mut hasher, scan_time.as_bytes());
    hash_len_prefixed(&mut hasher, b"scanned_roots");
    hash_len_prefixed(&mut hasher, scanned_roots.as_bytes());
    hasher.update((sorted_records.len() as u64).to_le_bytes());

    for record in sorted_records {
        hash_len_prefixed(&mut hasher, record.path.as_bytes());
        hash_len_prefixed(&mut hasher, record.sha256.as_bytes());
        hasher.update(record.size.to_le_bytes());
        hasher.update(record.mode.to_le_bytes());
        hasher.update(record.uid.to_le_bytes());
        hasher.update(record.gid.to_le_bytes());
        hasher.update(record.mtime.to_le_bytes());
    }

    bytes_to_lower_hex(&hasher.finalize())
}

fn hash_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use tempfile::TempDir;

    fn sample_records() -> Vec<FileRecord> {
        vec![
            FileRecord {
                path: "/etc/hosts".to_string(),
                sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .to_string(),
                size: 128,
                mode: 0o644,
                uid: 0,
                gid: 0,
                mtime: 1_700_000_000,
            },
            FileRecord {
                path: "/etc/passwd".to_string(),
                sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                    .to_string(),
                size: 2048,
                mode: 0o644,
                uid: 0,
                gid: 0,
                mtime: 1_700_000_123,
            },
        ]
    }

    #[test]
    fn saves_and_loads_verified_baseline() {
        let temp = TempDir::new().expect("create tempdir");
        let db_path = temp.path().join("baseline.db");
        let records = sample_records();
        let roots = vec![PathBuf::from("/etc")];

        BaselineStore::save(&db_path, &records, &roots).expect("save baseline");

        let loaded = BaselineStore::load(&db_path).expect("load baseline");
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded["/etc/hosts"], records[0]);
        assert_eq!(loaded["/etc/passwd"], records[1]);

        let snapshot = BaselineStore::load_with_metadata(&db_path).expect("load snapshot");
        assert_eq!(snapshot.scanned_roots, r#"["/etc"]"#);
        assert!(!snapshot.scan_time.is_empty());
        assert_eq!(snapshot.baseline_digest.len(), 64);
    }

    #[test]
    fn save_overwrites_previous_baseline_atomically() {
        let temp = TempDir::new().expect("create tempdir");
        let db_path = temp.path().join("baseline.db");
        let initial = sample_records();
        let updated = vec![FileRecord {
            path: "/var/app.conf".to_string(),
            sha256: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".to_string(),
            size: 64,
            mode: 0o600,
            uid: 1000,
            gid: 1000,
            mtime: 1_700_000_500,
        }];

        BaselineStore::save(&db_path, &initial, &[PathBuf::from("/etc")])
            .expect("save initial baseline");
        BaselineStore::save(&db_path, &updated, &[PathBuf::from("/var")])
            .expect("overwrite baseline");

        let loaded = BaselineStore::load(&db_path).expect("load updated baseline");
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded["/var/app.conf"], updated[0]);
    }

    #[test]
    fn detects_tampered_file_row_in_sqlite() {
        let temp = TempDir::new().expect("create tempdir");
        let db_path = temp.path().join("baseline.db");
        let records = sample_records();

        BaselineStore::save(&db_path, &records, &[PathBuf::from("/etc")]).expect("save baseline");

        // Tamper with a file's sha256 directly in SQLite.
        let conn = Connection::open(&db_path).expect("open db for tampering");
        conn.execute(
            "UPDATE files SET sha256 = ?1 WHERE path = ?2",
            params![
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                "/etc/hosts"
            ],
        )
        .expect("tamper row");
        drop(conn);

        let err = BaselineStore::load(&db_path).expect_err("tampered row must fail");
        assert!(matches!(err, StoreError::TamperedBaseline { .. }));

        // Also verify metadata tampering (e.g. mode) is detected even when hash is untouched.
        let db_path_mode = temp.path().join("baseline_mode.db");
        BaselineStore::save(&db_path_mode, &records, &[PathBuf::from("/etc")])
            .expect("save baseline");
        let conn = Connection::open(&db_path_mode).expect("open db for mode tampering");
        conn.execute(
            "UPDATE files SET mode = ?1 WHERE path = ?2",
            params![0o777_i64, "/etc/hosts"],
        )
        .expect("tamper mode");
        drop(conn);

        let err = BaselineStore::load(&db_path_mode).expect_err("tampered mode must fail");
        assert!(matches!(err, StoreError::TamperedBaseline { .. }));
    }

    #[test]
    fn detects_inserted_or_deleted_file_rows() {
        let temp = TempDir::new().expect("create tempdir");
        let db_path = temp.path().join("baseline.db");
        let records = sample_records();

        BaselineStore::save(&db_path, &records, &[PathBuf::from("/etc")]).expect("save baseline");

        let conn = Connection::open(&db_path).expect("open db");
        conn.execute("DELETE FROM files WHERE path = '/etc/passwd'", [])
            .expect("delete row");
        drop(conn);

        let err = BaselineStore::load(&db_path).expect_err("deleted row must fail");
        assert!(matches!(err, StoreError::TamperedBaseline { .. }));
    }

    #[test]
    fn detects_tampered_or_missing_meta_entries() {
        let temp = TempDir::new().expect("create tempdir");
        let db_path = temp.path().join("baseline.db");
        let records = sample_records();

        BaselineStore::save(&db_path, &records, &[PathBuf::from("/etc")]).expect("save baseline");

        let conn = Connection::open(&db_path).expect("open db");
        conn.execute(
            "UPDATE meta SET value = '[\"/tmp\"]' WHERE key = 'scanned_roots'",
            [],
        )
        .expect("tamper meta");
        drop(conn);

        let err = BaselineStore::load(&db_path).expect_err("tampered meta must fail");
        assert!(matches!(err, StoreError::TamperedBaseline { .. }));

        // Deleting baseline_digest must also trigger TamperedBaseline.
        let conn = Connection::open(&db_path).expect("open db");
        conn.execute("DELETE FROM meta WHERE key = 'baseline_digest'", [])
            .expect("delete digest");
        drop(conn);

        let err = BaselineStore::load(&db_path).expect_err("missing digest must fail");
        assert!(matches!(err, StoreError::TamperedBaseline { .. }));
    }

    #[test]
    fn returns_error_when_loading_missing_or_unreadable_db() {
        let temp = TempDir::new().expect("create tempdir");
        let missing_db = temp.path().join("missing.db");

        let err = BaselineStore::load(&missing_db).expect_err("missing db must fail");
        assert!(matches!(err, StoreError::Sqlite(_)));
        assert!(!missing_db.exists(), "load must not create missing db file");

        // Passing a directory path as db_path simulates an unreadable/invalid database target.
        let dir_as_db = temp.path().join("not_a_file");
        std::fs::create_dir(&dir_as_db).expect("create dir");
        let err = BaselineStore::load(&dir_as_db).expect_err("directory as db must fail");
        assert!(matches!(err, StoreError::Sqlite(_)));

        let uncreatable_db = temp.path().join("missing_parent").join("baseline.db");
        let err = BaselineStore::save(&uncreatable_db, &[], &[temp.path()])
            .expect_err("saving to missing parent dir must fail");
        assert!(matches!(err, StoreError::Sqlite(_)));
    }
}
