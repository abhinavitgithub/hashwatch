use std::path::Path;

use serde_json;
use thiserror::Error;

use crate::differ::DiffReport;
use crate::store::{BaselineStore, StoreError};

/// Supported output formats for diff reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReportFormat {
    #[default]
    Text,
    Json,
}

/// Errors that can occur when formatting, saving, or loading diff reports.
#[derive(Debug, Error)]
pub enum ReportError {
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Formats a [`DiffReport`] as human-readable text.
pub fn format_text(report: &DiffReport) -> String {
    if report.is_clean() {
        return "Status: clean (no changes detected)\n".to_string();
    }

    let mut out = format!(
        "Status: changes detected ({} total)\n",
        report.total_changes()
    );

    append_section(&mut out, "Added", '+', &report.added);
    append_section(&mut out, "Deleted", '-', &report.deleted);
    append_section(&mut out, "Modified", '~', &report.modified);
    append_section(
        &mut out,
        "Permission Changed",
        '!',
        &report.permission_changed,
    );

    out
}

fn append_section(out: &mut String, title: &str, marker: char, items: &[String]) {
    if items.is_empty() {
        return;
    }

    out.push_str(&format!("\n{title} ({}):\n", items.len()));
    for path in items {
        out.push_str(&format!("  {marker} {path}\n"));
    }
}

/// Formats a [`DiffReport`] as pretty-printed JSON.
pub fn format_json(report: &DiffReport) -> Result<String, ReportError> {
    Ok(serde_json::to_string_pretty(report)?)
}

/// Formats a [`DiffReport`] with systemd journald priority prefixes (`<6>` Info when clean,
/// `<4>` Warning when changes are detected).
pub fn format_journald(report: &DiffReport) -> String {
    if report.is_clean() {
        return "<6>hashwatch: status=clean added=0 deleted=0 modified=0 permission_changed=0\n"
            .to_string();
    }

    let mut out = format!(
        "<4>hashwatch: status=changed total={} added={} deleted={} modified={} permission_changed={}\n",
        report.total_changes(),
        report.added.len(),
        report.deleted.len(),
        report.modified.len(),
        report.permission_changed.len()
    );

    append_journald_entries(&mut out, "added", &report.added);
    append_journald_entries(&mut out, "deleted", &report.deleted);
    append_journald_entries(&mut out, "modified", &report.modified);
    append_journald_entries(&mut out, "permission_changed", &report.permission_changed);

    out
}

fn append_journald_entries(out: &mut String, kind: &str, items: &[String]) {
    for path in items {
        let sanitized = sanitize_journald_field(path);
        out.push_str(&format!("<4>hashwatch: change={kind} path={sanitized}\n"));
    }
}

/// Formats an error or baseline tampering message with systemd journald `<3>` (Error) prefix.
pub fn format_journald_error(message: &str) -> String {
    let sanitized = sanitize_journald_field(message);
    format!("<3>hashwatch: status=error detail={sanitized}\n")
}

fn sanitize_journald_field(value: &str) -> String {
    value
        .chars()
        .map(|ch| match ch {
            '\n' | '\r' => ' ',
            other => other,
        })
        .collect()
}

/// Formats a [`DiffReport`] in the requested [`ReportFormat`].
pub fn format_report(report: &DiffReport, format: ReportFormat) -> Result<String, ReportError> {
    match format {
        ReportFormat::Text => Ok(format_text(report)),
        ReportFormat::Json => format_json(report),
    }
}

/// Persists the most recent [`DiffReport`] into the baseline SQLite database's `meta` table.
pub fn save_last_report<P: AsRef<Path>>(
    db_path: P,
    report: &DiffReport,
) -> Result<(), ReportError> {
    BaselineStore::save_last_report(db_path, report)?;
    Ok(())
}

/// Loads the most recent [`DiffReport`] from the baseline SQLite database after verifying integrity.
pub fn load_last_report<P: AsRef<Path>>(db_path: P) -> Result<DiffReport, ReportError> {
    Ok(BaselineStore::load_last_report(db_path)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use tempfile::TempDir;

    use crate::scanner::FileRecord;

    #[test]
    fn formats_clean_and_dirty_text_reports() {
        let clean = DiffReport::default();
        let text = format_text(&clean);
        assert!(text.contains("clean"));

        let dirty = DiffReport {
            added: vec!["new.txt".to_string()],
            deleted: vec!["old.txt".to_string()],
            modified: vec!["changed.txt".to_string()],
            permission_changed: vec!["chmod.txt".to_string()],
        };
        let dirty_text = format_text(&dirty);
        assert!(dirty_text.contains("Added (1):"));
        assert!(dirty_text.contains("+ new.txt"));
        assert!(dirty_text.contains("Deleted (1):"));
        assert!(dirty_text.contains("- old.txt"));
        assert!(dirty_text.contains("Modified (1):"));
        assert!(dirty_text.contains("~ changed.txt"));
        assert!(dirty_text.contains("Permission Changed (1):"));
        assert!(dirty_text.contains("! chmod.txt"));
    }

    #[test]
    fn formats_and_roundtrips_json_report() {
        let report = DiffReport {
            added: vec!["a.txt".to_string()],
            deleted: vec![],
            modified: vec!["b.txt".to_string()],
            permission_changed: vec!["c.txt".to_string()],
        };

        let json = format_report(&report, ReportFormat::Json).expect("format json");
        let parsed: DiffReport = serde_json::from_str(&json).expect("parse json");
        assert_eq!(parsed, report);
    }

    #[test]
    fn saves_and_loads_last_report_in_sqlite_meta() {
        let temp = TempDir::new().expect("create tempdir");
        let db_path = temp.path().join("baseline.db");
        let records = vec![FileRecord {
            path: "/tmp/file.txt".to_string(),
            sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            size: 10,
            mode: 0o644,
            uid: 0,
            gid: 0,
            mtime: 1_700_000_000,
        }];

        BaselineStore::save(&db_path, &records, &[PathBuf::from("/tmp")]).expect("save baseline");

        let report = DiffReport {
            added: vec!["/tmp/added.txt".to_string()],
            deleted: vec![],
            modified: vec!["/tmp/file.txt".to_string()],
            permission_changed: vec![],
        };

        save_last_report(&db_path, &report).expect("save last report");
        let loaded = load_last_report(&db_path).expect("load last report");
        assert_eq!(loaded, report);

        // Baseline verification must still succeed after saving last_report.
        let baseline = BaselineStore::load(&db_path).expect("baseline remains valid");
        assert_eq!(baseline.len(), 1);
    }

    #[test]
    fn formats_journald_clean_changed_and_error_entries() {
        let clean = DiffReport::default();
        let clean_log = format_journald(&clean);
        assert!(clean_log.starts_with("<6>"));
        assert!(clean_log.contains("status=clean"));

        let dirty = DiffReport {
            added: vec!["/etc/new.conf".to_string()],
            deleted: vec!["/etc/old.conf".to_string()],
            modified: vec!["/etc/hosts".to_string()],
            permission_changed: vec!["/etc/shadow".to_string()],
        };
        let dirty_log = format_journald(&dirty);
        let lines: Vec<&str> = dirty_log.lines().collect();
        assert_eq!(lines.len(), 5);
        assert!(lines.iter().all(|line| line.starts_with("<4>")));
        assert!(lines[0].contains("status=changed total=4"));
        assert!(dirty_log.contains("<4>hashwatch: change=added path=/etc/new.conf"));
        assert!(dirty_log.contains("<4>hashwatch: change=deleted path=/etc/old.conf"));
        assert!(dirty_log.contains("<4>hashwatch: change=modified path=/etc/hosts"));
        assert!(dirty_log.contains("<4>hashwatch: change=permission_changed path=/etc/shadow"));

        let err_log = format_journald_error("baseline integrity check failed:\ndigest mismatch");
        assert!(err_log.starts_with("<3>"));
        assert!(err_log.contains("status=error"));
        assert!(err_log.contains("baseline integrity check failed: digest mismatch"));
        assert_eq!(err_log.lines().count(), 1);
    }
}
