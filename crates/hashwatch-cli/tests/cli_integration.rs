use std::fs;
use std::path::Path;

use assert_cmd::Command;
use hashwatch_core::DiffReport;
use rusqlite::{Connection, params};
use tempfile::TempDir;

fn hashwatch_cmd() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hashwatch"));
    cmd.env_remove("JOURNAL_STREAM");
    cmd
}

fn write_file(path: &Path, content: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, content).expect("write test file");
}

#[test]
fn cli_end_to_end_init_check_report_and_tamper_detection() {
    let temp = TempDir::new().expect("create tempdir");
    let watch_dir = temp.path().join("watched");
    let db_path = temp.path().join("hashwatch.db");

    let keep_file = watch_dir.join("keep.txt");
    let modify_file = watch_dir.join("modify.txt");
    let delete_file = watch_dir.join("delete.txt");
    let excluded_log = watch_dir.join("ignored.log");

    write_file(&keep_file, b"initial keep");
    write_file(&modify_file, b"initial modify");
    write_file(&delete_file, b"initial delete");
    write_file(&excluded_log, b"ignored log");

    // 1. `hashwatch init` exits 0 and creates the SQLite baseline.
    let init_assert = hashwatch_cmd()
        .args(["--db"])
        .arg(&db_path)
        .args(["--exclude", "*.log", "--threads", "2", "init"])
        .arg(&watch_dir)
        .assert()
        .success();
    let init_stdout = String::from_utf8_lossy(&init_assert.get_output().stdout);
    assert!(init_stdout.contains("3 files"), "stdout was: {init_stdout}");
    assert!(db_path.exists());

    // 2. Clean `hashwatch check` exits 0.
    let clean_assert = hashwatch_cmd()
        .args(["check", "--db"])
        .arg(&db_path)
        .args(["--exclude", "*.log"])
        .assert()
        .success();
    let clean_stdout = String::from_utf8_lossy(&clean_assert.get_output().stdout);
    assert!(
        clean_stdout.contains("clean"),
        "expected clean message, got: {clean_stdout}"
    );

    // 3. Mutate watched directory: add, modify, delete, and add an excluded log file.
    let added_file = watch_dir.join("added.txt");
    write_file(&added_file, b"brand new file");
    write_file(&modify_file, b"updated content");
    fs::remove_file(&delete_file).expect("delete file");
    write_file(&watch_dir.join("new_ignored.log"), b"should be excluded");

    // Dirty `hashwatch check` must exit 1 and print changes.
    let dirty_assert = hashwatch_cmd()
        .args(["--db"])
        .arg(&db_path)
        .args(["--exclude", "*.log", "check"])
        .assert()
        .code(1);
    let dirty_stdout = String::from_utf8_lossy(&dirty_assert.get_output().stdout);
    assert!(dirty_stdout.contains("Added"));
    assert!(dirty_stdout.contains("Deleted"));
    assert!(dirty_stdout.contains("Modified"));

    // 4. `hashwatch report --format text` prints last diff and exits 0.
    let text_assert = hashwatch_cmd()
        .args(["report", "--db"])
        .arg(&db_path)
        .args(["--format", "text"])
        .assert()
        .success();
    let text_stdout = String::from_utf8_lossy(&text_assert.get_output().stdout);
    assert!(text_stdout.contains(&added_file.to_string_lossy().into_owned()));
    assert!(text_stdout.contains(&delete_file.to_string_lossy().into_owned()));
    assert!(text_stdout.contains(&modify_file.to_string_lossy().into_owned()));

    // 5. `hashwatch report --format json` outputs valid DiffReport JSON and exits 0.
    let json_assert = hashwatch_cmd()
        .args(["--db"])
        .arg(&db_path)
        .args(["report", "--format", "json"])
        .assert()
        .success();
    let json_stdout = String::from_utf8_lossy(&json_assert.get_output().stdout);
    let parsed: DiffReport = serde_json::from_str(&json_stdout).expect("valid DiffReport JSON");
    assert_eq!(
        parsed.added,
        vec![added_file.to_string_lossy().into_owned()]
    );
    assert_eq!(
        parsed.deleted,
        vec![delete_file.to_string_lossy().into_owned()]
    );
    assert_eq!(
        parsed.modified,
        vec![modify_file.to_string_lossy().into_owned()]
    );
    assert!(parsed.permission_changed.is_empty());

    // 6. Tamper with SQLite DB directly -> `check` and `report` must exit 2.
    let conn = Connection::open(&db_path).expect("open db to tamper");
    conn.execute(
        "UPDATE files SET sha256 = ?1 WHERE path = ?2",
        params![
            "0000000000000000000000000000000000000000000000000000000000000000",
            keep_file.to_string_lossy().as_ref()
        ],
    )
    .expect("tamper sqlite row");
    drop(conn);

    let tamper_check = hashwatch_cmd()
        .args(["check", "--db"])
        .arg(&db_path)
        .assert()
        .code(2);
    let tamper_stderr = String::from_utf8_lossy(&tamper_check.get_output().stderr);
    assert!(
        tamper_stderr.contains("integrity") || tamper_stderr.contains("digest"),
        "expected tamper error on stderr, got: {tamper_stderr}"
    );

    hashwatch_cmd()
        .args(["report", "--db"])
        .arg(&db_path)
        .assert()
        .code(2);
}

#[test]
fn cli_exits_2_when_db_missing_or_report_not_yet_generated() {
    let temp = TempDir::new().expect("create tempdir");
    let missing_db = temp.path().join("does_not_exist.db");

    hashwatch_cmd()
        .args(["check", "--db"])
        .arg(&missing_db)
        .assert()
        .code(2);
    assert!(!missing_db.exists());

    // Initialize DB without running `check`, then call `report` -> exits 2.
    let watch_dir = temp.path().join("dir");
    let db_path = temp.path().join("init_only.db");
    write_file(&watch_dir.join("a.txt"), b"hello");

    hashwatch_cmd()
        .args(["init", "--db"])
        .arg(&db_path)
        .arg(&watch_dir)
        .assert()
        .success();

    let report_err = hashwatch_cmd()
        .args(["report", "--db"])
        .arg(&db_path)
        .assert()
        .code(2);
    let stderr = String::from_utf8_lossy(&report_err.get_output().stderr);
    assert!(
        stderr.contains("no diff report found"),
        "expected missing report error, got: {stderr}"
    );
}

#[test]
fn cli_journald_formatting_via_flag_and_journal_stream_env() {
    let temp = TempDir::new().expect("create tempdir");
    let watch_dir = temp.path().join("watched");
    let db_path = temp.path().join("hashwatch.db");
    let file_a = watch_dir.join("a.txt");
    write_file(&file_a, b"initial");

    hashwatch_cmd()
        .args(["init", "--db"])
        .arg(&db_path)
        .arg(&watch_dir)
        .assert()
        .success();

    // Clean check via automatic JOURNAL_STREAM detection emits <6>.
    let clean_env = hashwatch_cmd()
        .env("JOURNAL_STREAM", "8:12345")
        .args(["check", "--db"])
        .arg(&db_path)
        .assert()
        .success();
    let clean_stdout = String::from_utf8_lossy(&clean_env.get_output().stdout);
    assert!(
        clean_stdout.starts_with("<6>hashwatch: status=clean"),
        "expected <6> clean journald line, got: {clean_stdout}"
    );

    // Dirty check via --journald flag emits <4> and exits 1.
    write_file(&file_a, b"modified");
    let dirty_flag = hashwatch_cmd()
        .args(["check", "--journald", "--db"])
        .arg(&db_path)
        .assert()
        .code(1);
    let dirty_stdout = String::from_utf8_lossy(&dirty_flag.get_output().stdout);
    assert!(
        dirty_stdout.starts_with("<4>hashwatch: status=changed"),
        "expected <4> changed journald line, got: {dirty_stdout}"
    );
    assert!(dirty_stdout.contains("<4>hashwatch: change=modified"));

    // Tampered DB in journald mode emits <3> on stderr and exits 2.
    let conn = Connection::open(&db_path).expect("open db");
    conn.execute(
        "UPDATE files SET sha256 = ?1 WHERE path = ?2",
        params![
            "1111111111111111111111111111111111111111111111111111111111111111",
            file_a.to_string_lossy().as_ref()
        ],
    )
    .expect("tamper row");
    drop(conn);

    let tamper_err = hashwatch_cmd()
        .args(["check", "--journald", "--db"])
        .arg(&db_path)
        .assert()
        .code(2);
    let tamper_stderr = String::from_utf8_lossy(&tamper_err.get_output().stderr);
    assert!(
        tamper_stderr.starts_with("<3>hashwatch: status=error"),
        "expected <3> error journald line, got: {tamper_stderr}"
    );
}
