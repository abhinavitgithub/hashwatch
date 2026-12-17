use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::scanner::FileRecord;

/// Summary of filesystem changes detected between a baseline and a new scan.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffReport {
    /// Paths present in the current scan but absent from the baseline.
    pub added: Vec<String>,
    /// Paths present in the baseline but missing from the current scan.
    pub deleted: Vec<String>,
    /// Paths whose content digest (`sha256`) or `size` changed.
    pub modified: Vec<String>,
    /// Paths whose `sha256` and `size` are identical, but `mode`, `uid`, or `gid` changed.
    pub permission_changed: Vec<String>,
}

impl DiffReport {
    /// Returns `true` when no differences were detected in any category.
    pub fn is_clean(&self) -> bool {
        self.added.is_empty()
            && self.deleted.is_empty()
            && self.modified.is_empty()
            && self.permission_changed.is_empty()
    }

    /// Returns the total number of changed paths across all categories.
    pub fn total_changes(&self) -> usize {
        self.added.len() + self.deleted.len() + self.modified.len() + self.permission_changed.len()
    }
}

/// Compares a loaded `baseline` map against a `current` scan slice and returns sorted diff lists.
pub fn diff(baseline: &HashMap<String, FileRecord>, current: &[FileRecord]) -> DiffReport {
    let mut added = Vec::new();
    let mut deleted = Vec::new();
    let mut modified = Vec::new();
    let mut permission_changed = Vec::new();
    let mut seen_current = HashSet::with_capacity(current.len());

    for record in current {
        if !seen_current.insert(record.path.as_str()) {
            continue;
        }

        match baseline.get(&record.path) {
            None => added.push(record.path.clone()),
            Some(base) => {
                if record.sha256 != base.sha256 || record.size != base.size {
                    modified.push(record.path.clone());
                } else if record.mode != base.mode
                    || record.uid != base.uid
                    || record.gid != base.gid
                {
                    permission_changed.push(record.path.clone());
                }
            }
        }
    }

    for path in baseline.keys() {
        if !seen_current.contains(path.as_str()) {
            deleted.push(path.clone());
        }
    }

    added.sort();
    deleted.sort();
    modified.sort();
    permission_changed.sort();

    DiffReport {
        added,
        deleted,
        modified,
        permission_changed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_record(
        path: &str,
        sha256: &str,
        size: u64,
        mode: u32,
        uid: u32,
        gid: u32,
        mtime: i64,
    ) -> FileRecord {
        FileRecord {
            path: path.to_string(),
            sha256: sha256.to_string(),
            size,
            mode,
            uid,
            gid,
            mtime,
        }
    }

    #[test]
    fn identical_files_including_mtime_only_changes_are_clean() {
        let mut baseline = HashMap::new();
        baseline.insert(
            "a.txt".to_string(),
            make_record("a.txt", "hash_a", 10, 0o644, 1000, 1000, 100),
        );
        baseline.insert(
            "b.txt".to_string(),
            make_record("b.txt", "hash_b", 20, 0o600, 0, 0, 200),
        );

        let current = vec![
            make_record("b.txt", "hash_b", 20, 0o600, 0, 0, 999),
            make_record("a.txt", "hash_a", 10, 0o644, 1000, 1000, 100),
        ];

        let report = diff(&baseline, &current);
        assert!(report.is_clean());
        assert_eq!(report.total_changes(), 0);
        assert_eq!(report, DiffReport::default());
    }

    #[test]
    fn classifies_added_deleted_modified_and_permission_changed_in_sorted_order() {
        let mut baseline = HashMap::new();
        // Deleted entries (inserted out of sorted order)
        baseline.insert(
            "z_deleted.txt".to_string(),
            make_record("z_deleted.txt", "h1", 10, 0o644, 0, 0, 10),
        );
        baseline.insert(
            "a_deleted.txt".to_string(),
            make_record("a_deleted.txt", "h2", 10, 0o644, 0, 0, 10),
        );

        // Modified entries (sha256 changed, size changed, or both content & mode changed)
        baseline.insert(
            "m_hash.txt".to_string(),
            make_record("m_hash.txt", "old_hash", 10, 0o644, 0, 0, 10),
        );
        baseline.insert(
            "m_size_and_mode.txt".to_string(),
            make_record("m_size_and_mode.txt", "same_hash", 10, 0o644, 0, 0, 10),
        );

        // Permission-changed entries (mode, uid, gid)
        baseline.insert(
            "p_mode.txt".to_string(),
            make_record("p_mode.txt", "h_mode", 50, 0o644, 1000, 1000, 10),
        );
        baseline.insert(
            "p_uid.txt".to_string(),
            make_record("p_uid.txt", "h_uid", 50, 0o644, 1000, 1000, 10),
        );
        baseline.insert(
            "p_gid.txt".to_string(),
            make_record("p_gid.txt", "h_gid", 50, 0o644, 1000, 1000, 10),
        );

        // Unchanged entry
        baseline.insert(
            "unchanged.txt".to_string(),
            make_record("unchanged.txt", "h_same", 5, 0o644, 0, 0, 10),
        );

        let current = vec![
            make_record("z_added.txt", "h_add_z", 12, 0o644, 0, 0, 20),
            make_record("a_added.txt", "h_add_a", 12, 0o644, 0, 0, 20),
            make_record("m_size_and_mode.txt", "same_hash", 99, 0o755, 0, 0, 20),
            make_record("m_hash.txt", "new_hash", 10, 0o644, 0, 0, 20),
            make_record("p_uid.txt", "h_uid", 50, 0o644, 0, 1000, 20),
            make_record("p_mode.txt", "h_mode", 50, 0o755, 1000, 1000, 20),
            make_record("p_gid.txt", "h_gid", 50, 0o644, 1000, 2000, 20),
            make_record("unchanged.txt", "h_same", 5, 0o644, 0, 0, 20),
        ];

        let report = diff(&baseline, &current);

        assert!(!report.is_clean());
        assert_eq!(report.added, vec!["a_added.txt", "z_added.txt"]);
        assert_eq!(report.deleted, vec!["a_deleted.txt", "z_deleted.txt"]);
        assert_eq!(report.modified, vec!["m_hash.txt", "m_size_and_mode.txt"]);
        assert_eq!(
            report.permission_changed,
            vec!["p_gid.txt", "p_mode.txt", "p_uid.txt"]
        );
        assert_eq!(report.total_changes(), 9);
    }

    #[test]
    fn diff_report_implements_serialize_and_deserialize() {
        fn assert_serde<T: Serialize + for<'de> Deserialize<'de>>() {}
        assert_serde::<DiffReport>();
    }
}
