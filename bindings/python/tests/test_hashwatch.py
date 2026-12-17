import sqlite3
import pytest

import hashwatch


def test_python_integrity_report_and_tamper_detection(tmp_path):
    watch_dir = tmp_path / "watched"
    watch_dir.mkdir()
    keep = watch_dir / "keep.txt"
    modify = watch_dir / "modify.txt"
    delete = watch_dir / "delete.txt"
    ignored = watch_dir / "debug.log"

    keep.write_text("stable", encoding="utf-8")
    modify.write_text("v1", encoding="utf-8")
    delete.write_text("remove me", encoding="utf-8")
    ignored.write_text("ignored", encoding="utf-8")

    db_path = tmp_path / "baseline.db"

    initial = hashwatch.scan([str(watch_dir)], exclude=["*.log"], threads=2)
    assert len(initial) == 3
    assert all(
        {"path", "sha256", "size", "mode", "uid", "gid", "mtime"} <= set(rec.keys())
        for rec in initial
    )

    hashwatch.save_baseline(str(db_path), initial, [str(watch_dir)])
    baseline = hashwatch.load_baseline(str(db_path))
    assert len(baseline) == 3

    clean_report = hashwatch.diff(baseline, initial)
    assert clean_report == {
        "added": [],
        "deleted": [],
        "modified": [],
        "permission_changed": [],
    }

    # Mutate files and verify custom integrity report categories.
    added = watch_dir / "added.txt"
    added.write_text("new file", encoding="utf-8")
    modify.write_text("v2-updated", encoding="utf-8")
    delete.unlink()

    current = hashwatch.scan([str(watch_dir)], exclude=["*.log"])
    report = hashwatch.diff(baseline, current)

    assert report["added"] == [str(added)]
    assert report["deleted"] == [str(delete)]
    assert report["modified"] == [str(modify)]
    assert report["permission_changed"] == []

    # Direct SQLite tampering must be rejected on load_baseline.
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            "UPDATE files SET sha256 = ? WHERE path = ?",
            ("0" * 64, str(keep)),
        )
        conn.commit()
    finally:
        conn.close()

    with pytest.raises(ValueError, match="integrity"):
        hashwatch.load_baseline(str(db_path))
