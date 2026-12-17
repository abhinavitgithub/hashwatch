# Hashwatch

**Hashwatch** is a fast, lightweight, tamper-evident File Integrity Monitoring (FIM) engine, CLI, and systemd service written in Rust, with thin C and Python bindings.

## 3-Layer Architecture

1. **Core Engine (`crates/hashwatch-core`)**
   - `scanner`: Recursive traversal via `walkdir` (`follow_links(false)` to safely skip symlink loops), `globset` exclude filtering, and parallel 64 KB chunked SHA-256 hashing with `rayon` + `sha2`. Extracts POSIX `mode`, `uid`, `gid`, and `mtime` on Unix (`std::os::unix::fs::MetadataExt`) with clean cross-platform fallbacks on Windows.
   - `store`: Atomic SQLite baseline persistence (`files` and `meta` tables) secured by a deterministic `baseline_digest` SHA-256 computed over `scan_time`, `scanned_roots`, and every file row sorted by `path`. Any unauthorized row or metadata modification triggers `StoreError::TamperedBaseline`.
   - `differ`: Computes sorted `added`, `deleted`, `modified` (`sha256` or `size`), and `permission_changed` (`mode`, `uid`, or `gid`) lists.
   - `reporter`: Formats reports as human-readable text, JSON (`serde_json`), or systemd journald priority-prefixed log lines (`<6>`, `<4>`, `<3>`), and persists `last_report` in SQLite `meta`.
   - `ffi`: C-compatible ABI (`hashwatch_scan_json`, `hashwatch_free_string`) wrapped in `std::panic::catch_unwind` with `cbindgen` header generation.
2. **CLI & Linux Integration (`crates/hashwatch-cli`, `packaging/systemd/`, `docs/`)**
   - `hashwatch` binary built with `clap` (`init`, `check`, `report`), deterministic exit codes (`0` clean, `1` changes detected, `2` tampered baseline or error), and automatic `JOURNAL_STREAM` detection.
   - Hardened `systemd` oneshot service & daily timer units plus `/etc/default/hashwatch` and `hashwatch(1)` man page.
3. **Language Interop (`bindings/python/`, `examples/c/`)**
   - `bindings/python`: PyO3 extension module (`hashwatch-py` built with `maturin`) exposing `scan`, `save_baseline`, `load_baseline`, and `diff`.
   - `examples/c`: `cbindgen`-generated `hashwatch.h`, `main.c`, and `Makefile`.

## CLI Usage

```bash
# Initialize a tamper-evident baseline (defaults to ./hashwatch.db, or
# /var/lib/hashwatch/hashwatch.db when running as root on Unix)
hashwatch init /etc /usr/bin --exclude '*.log' --threads 4

# Rescan monitored roots and compare against the baseline
# Exit codes: 0 = clean, 1 = changes detected, 2 = tampered DB or error
hashwatch check --exclude '*.log'

# Print the most recent diff report without rescanning
hashwatch report --format text
hashwatch report --format json
```

## Tamper-Evident SQLite Baseline

`BaselineStore::save` writes two tables inside a single SQLite transaction:

- `files(path TEXT PRIMARY KEY, sha256 TEXT NOT NULL, size INTEGER NOT NULL, mode INTEGER NOT NULL, uid INTEGER NOT NULL, gid INTEGER NOT NULL, mtime INTEGER NOT NULL)`
- `meta(key TEXT PRIMARY KEY, value TEXT NOT NULL)` containing `scan_time`, `scanned_roots`, `baseline_digest`, and (after `check`) `last_report`.

On every `load`, `hashwatch` opens the database read-only, recomputes the length-prefixed SHA-256 `baseline_digest` across `scan_time`, `scanned_roots`, and all `files` rows sorted by `path`, and aborts with exit code `2` (`StoreError::TamperedBaseline`) if anything does not match.

## systemd Deployment (Linux)

```bash
# 1. Install binary, units, default config, and man page (or install the .deb)
sudo install -Dm755 target/release/hashwatch /usr/bin/hashwatch
sudo install -Dm644 packaging/systemd/hashwatch.service /lib/systemd/system/hashwatch.service
sudo install -Dm644 packaging/systemd/hashwatch.timer /lib/systemd/system/hashwatch.timer
sudo install -Dm644 packaging/systemd/hashwatch.default /etc/default/hashwatch
sudo install -Dm644 docs/hashwatch.1 /usr/share/man/man1/hashwatch.1

# 2. Initialize the system baseline and enable the daily timer
sudo hashwatch init /etc /usr/bin /usr/sbin
sudo systemctl daemon-reload
sudo systemctl enable --now hashwatch.timer

# 3. Inspect structured journald entries
journalctl -u hashwatch
```

`hashwatch.service` configures `SuccessExitStatus=0 1` so detected filesystem drift logs `<4>` warnings without marking the service failed, while exit code `2` (tampered baseline or I/O error) logs `<3>` errors and fails the unit for alerting.

## Debian Packaging

Standard debhelper packaging lives in `debian/`. Before building for Launchpad/offline environments, vendor crates locally:

```bash
cargo vendor
dpkg-buildpackage -us -uc
lintian ../hashwatch_0.1.0-1_*.deb
```

## Python & C Interop

- **Python (`maturin` + `pytest`)**: see [bindings/python/README.md](bindings/python/README.md).
- **C FFI (`cbindgen` + `examples/c`)**: see [examples/c/README.md](examples/c/README.md).

## Performance Benchmark

Measure single-threaded vs. parallel Rayon scanning throughput (`2,000` × `4 KiB` files = `7.81 MiB`):

```bash
cargo bench -p hashwatch-core --bench scan_benchmark
```

Measured local results (`2,000 files × 4 KiB = 7.81 MiB`):

| Mode | Time | Throughput (files/sec) | Throughput (MiB/sec) | Speedup |
| :--- | ---: | ---: | ---: | ---: |
| Single-threaded (`--threads 1`) | 344.53 ms | 5,805.0 files/sec | 22.68 MiB/sec | 1.00× |
| Multi-threaded (Rayon default) | 84.06 ms | 23,793.6 files/sec | 92.94 MiB/sec | **4.10×** |

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
