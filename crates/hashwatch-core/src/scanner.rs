use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use globset::{Glob, GlobSet, GlobSetBuilder};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use walkdir::{DirEntry, WalkDir};

const CHUNK_SIZE: usize = 64 * 1024;

/// Metadata and cryptographic digest for a single scanned regular file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRecord {
    pub path: String,
    pub sha256: String,
    pub size: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub mtime: i64,
}

/// Errors that can occur while configuring or executing a filesystem scan.
#[derive(Debug, Error)]
pub enum ScanError {
    #[error("I/O error at {}: {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("directory traversal error: {0}")]
    Walk(#[from] walkdir::Error),

    #[error("invalid exclude glob pattern: {0}")]
    Glob(#[from] globset::Error),

    #[error("failed to build rayon thread pool: {0}")]
    ThreadPool(#[from] rayon::ThreadPoolBuildError),
}

/// Configuration for recursive directory scanning and parallel SHA-256 hashing.
#[derive(Debug, Clone, Default)]
pub struct ScannerConfig {
    pub roots: Vec<PathBuf>,
    pub exclude: Option<GlobSet>,
    pub num_threads: Option<usize>,
}

impl ScannerConfig {
    /// Creates a new configuration scanning the provided root paths.
    pub fn new<I, P>(roots: I) -> Self
    where
        I: IntoIterator<Item = P>,
        P: Into<PathBuf>,
    {
        Self {
            roots: roots.into_iter().map(Into::into).collect(),
            exclude: None,
            num_threads: None,
        }
    }

    /// Sets a compiled [`GlobSet`] of exclude patterns.
    pub fn with_exclude(mut self, exclude: GlobSet) -> Self {
        self.exclude = Some(exclude);
        self
    }

    /// Compiles and sets exclude patterns from an iterator of glob strings.
    pub fn with_exclude_patterns<I, S>(mut self, patterns: I) -> Result<Self, ScanError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut builder = GlobSetBuilder::new();
        for pattern in patterns {
            builder.add(Glob::new(pattern.as_ref())?);
        }
        self.exclude = Some(builder.build()?);
        Ok(self)
    }

    /// Sets the number of worker threads to use for parallel hashing.
    pub fn with_num_threads(mut self, num_threads: usize) -> Self {
        self.num_threads = Some(num_threads);
        self
    }

    /// Executes the scan using this configuration.
    pub fn scan(&self) -> Result<Vec<FileRecord>, ScanError> {
        scan(self)
    }
}

/// Recursively walks all configured root paths and hashes regular files in parallel.
///
/// Symbolic links are never followed (`follow_links(false)`), and symlink entries
/// are skipped so symlink loops cannot cause infinite recursion.
pub fn scan(config: &ScannerConfig) -> Result<Vec<FileRecord>, ScanError> {
    let files = collect_files(config)?;

    let process = || -> Result<Vec<FileRecord>, ScanError> {
        let mut records = files
            .par_iter()
            .map(|path| hash_and_stat_file(path))
            .collect::<Result<Vec<_>, _>>()?;
        records.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(records)
    };

    match config.num_threads {
        Some(num_threads) => {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(num_threads)
                .build()?;
            pool.install(process)
        }
        None => process(),
    }
}

fn collect_files(config: &ScannerConfig) -> Result<Vec<PathBuf>, ScanError> {
    let mut files = Vec::new();

    for root in &config.roots {
        let walker = WalkDir::new(root)
            .follow_links(false)
            .into_iter()
            .filter_entry(|entry| !should_prune(entry, config.exclude.as_ref()));

        for entry_result in walker {
            let entry = entry_result?;
            if entry.path_is_symlink() || !entry.file_type().is_file() {
                continue;
            }
            if is_excluded(entry.path(), entry.relative_path(), config.exclude.as_ref()) {
                continue;
            }
            files.push(entry.into_path());
        }
    }

    Ok(files)
}

fn should_prune(entry: &DirEntry, exclude: Option<&GlobSet>) -> bool {
    if entry.depth() > 0 && entry.path_is_symlink() {
        return true;
    }
    if entry.depth() == 0 {
        return false;
    }
    is_excluded(entry.path(), entry.relative_path(), exclude)
}

fn is_excluded(full_path: &Path, relative_path: &Path, exclude: Option<&GlobSet>) -> bool {
    let Some(glob_set) = exclude else {
        return false;
    };

    if !relative_path.as_os_str().is_empty() && glob_set.is_match(relative_path) {
        return true;
    }

    glob_set.is_match(full_path)
}

fn hash_and_stat_file(path: &Path) -> Result<FileRecord, ScanError> {
    let mut file = File::open(path).map_err(|source| ScanError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    let metadata = file.metadata().map_err(|source| ScanError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    let sha256 = hash_reader(&mut file).map_err(|source| ScanError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    let (mode, uid, gid, mtime) = extract_metadata(&metadata);

    Ok(FileRecord {
        path: path.to_string_lossy().into_owned(),
        sha256,
        size: metadata.len(),
        mode,
        uid,
        gid,
        mtime,
    })
}

fn hash_reader<R: Read>(reader: &mut R) -> io::Result<String> {
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; CHUNK_SIZE];

    loop {
        let bytes_read = reader.read(&mut buffer)?;
        if bytes_read == 0 {
            break;
        }
        hasher.update(&buffer[..bytes_read]);
    }

    let digest = hasher.finalize();
    Ok(bytes_to_lower_hex(&digest))
}

pub(crate) fn bytes_to_lower_hex(bytes: &[u8]) -> String {
    const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut hex = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        hex.push(HEX_DIGITS[(byte >> 4) as usize] as char);
        hex.push(HEX_DIGITS[(byte & 0x0f) as usize] as char);
    }
    hex
}

#[cfg(unix)]
fn extract_metadata(metadata: &fs::Metadata) -> (u32, u32, u32, i64) {
    use std::os::unix::fs::MetadataExt;
    (
        metadata.mode(),
        metadata.uid(),
        metadata.gid(),
        metadata.mtime(),
    )
}

#[cfg(not(unix))]
fn extract_metadata(metadata: &fs::Metadata) -> (u32, u32, u32, i64) {
    use std::time::UNIX_EPOCH;

    let mode = if metadata.permissions().readonly() {
        0o444
    } else {
        0o644
    };

    let mtime = match metadata.modified() {
        Ok(time) => match time.duration_since(UNIX_EPOCH) {
            Ok(duration) => i64::try_from(duration.as_secs()).unwrap_or(i64::MAX),
            Err(err) => {
                let secs = i64::try_from(err.duration().as_secs()).unwrap_or(i64::MAX);
                -secs
            }
        },
        Err(_) => 0,
    };

    (mode, 0, 0, mtime)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use tempfile::TempDir;

    fn write_test_file(path: &Path, contents: &[u8]) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent directories");
        }
        fs::write(path, contents).expect("write test file");
    }

    fn expected_sha256(data: &[u8]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(data);
        bytes_to_lower_hex(&hasher.finalize())
    }

    #[test]
    fn scans_normal_files_and_nested_subdirectories() {
        let temp = TempDir::new().expect("create tempdir");
        let root = temp.path();

        let root_file = root.join("hello.txt");
        let empty_file = root.join("nested").join("empty.bin");
        let large_file = root.join("nested").join("deep").join("large.dat");

        let large_data = vec![b'A'; 150 * 1024 + 17]; // spans multiple 64 KB chunks
        write_test_file(&root_file, b"hello world");
        write_test_file(&empty_file, b"");
        write_test_file(&large_file, &large_data);

        let config = ScannerConfig::new([root]).with_num_threads(2);
        let records = scan(&config).expect("scan succeeds");

        assert_eq!(records.len(), 3);

        let by_path: HashMap<&str, &FileRecord> =
            records.iter().map(|r| (r.path.as_str(), r)).collect();

        let hello_rec = by_path[root_file.to_string_lossy().as_ref()];
        assert_eq!(
            hello_rec.sha256,
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
        );
        assert_eq!(hello_rec.size, 11);
        assert!(hello_rec.mtime > 0);

        let empty_rec = by_path[empty_file.to_string_lossy().as_ref()];
        assert_eq!(
            empty_rec.sha256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(empty_rec.size, 0);

        let large_rec = by_path[large_file.to_string_lossy().as_ref()];
        assert_eq!(large_rec.sha256, expected_sha256(&large_data));
        assert_eq!(large_rec.size, large_data.len() as u64);

        #[cfg(not(unix))]
        {
            assert_eq!(hello_rec.uid, 0);
            assert_eq!(hello_rec.gid, 0);
            assert_eq!(hello_rec.mode, 0o644);
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let meta = fs::metadata(&root_file).expect("read metadata");
            assert_eq!(hello_rec.mode, meta.mode());
            assert_eq!(hello_rec.uid, meta.uid());
            assert_eq!(hello_rec.gid, meta.gid());
            assert_eq!(hello_rec.mtime, meta.mtime());
        }
    }

    #[test]
    fn excludes_files_matching_glob_patterns() {
        let temp = TempDir::new().expect("create tempdir");
        let root = temp.path();

        let keep_root = root.join("README.md");
        let keep_src = root.join("src").join("main.rs");
        let skip_log_root = root.join("app.log");
        let skip_log_nested = root.join("logs").join("debug.log");
        let skip_target_file = root.join("target").join("debug").join("hashwatch.exe");

        write_test_file(&keep_root, b"# Hashwatch");
        write_test_file(&keep_src, b"fn main() {}");
        write_test_file(&skip_log_root, b"root log");
        write_test_file(&skip_log_nested, b"nested log");
        write_test_file(&skip_target_file, b"binary");

        let config = ScannerConfig::new([root])
            .with_exclude_patterns(["*.log", "target/**"])
            .expect("compile glob patterns");

        let records = config.scan().expect("scan succeeds");
        let paths: Vec<&str> = records.iter().map(|r| r.path.as_str()).collect();

        assert_eq!(records.len(), 2);
        assert!(paths.contains(&keep_root.to_string_lossy().as_ref()));
        assert!(paths.contains(&keep_src.to_string_lossy().as_ref()));
        assert!(!paths.contains(&skip_log_root.to_string_lossy().as_ref()));
        assert!(!paths.contains(&skip_log_nested.to_string_lossy().as_ref()));
        assert!(!paths.contains(&skip_target_file.to_string_lossy().as_ref()));
    }

    #[test]
    fn handles_empty_directories_without_crashing() {
        let temp = TempDir::new().expect("create tempdir");
        let root = temp.path();

        fs::create_dir_all(root.join("empty_a").join("empty_b"))
            .expect("create empty nested directories");
        fs::create_dir(root.join("empty_c")).expect("create empty directory");

        let config = ScannerConfig::new([root]);
        let records = scan(&config).expect("scan empty tree succeeds");

        assert!(records.is_empty());
    }

    #[test]
    fn skips_symlinks_and_avoids_infinite_loops() {
        let temp = TempDir::new().expect("create tempdir");
        let root = temp.path();

        let real_file = root.join("real.txt");
        write_test_file(&real_file, b"real content");

        let sub_dir = root.join("sub");
        fs::create_dir(&sub_dir).expect("create subdir");

        let file_link = root.join("file_link.txt");
        let loop_dir_link = sub_dir.join("loop_to_root");
        let broken_link = root.join("broken_link.txt");

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink(&real_file, &file_link).expect("create file symlink");
            symlink(root, &loop_dir_link).expect("create directory symlink loop");
            symlink(root.join("does_not_exist.txt"), &broken_link).expect("create broken symlink");
        }

        #[cfg(windows)]
        {
            use std::os::windows::fs::{symlink_dir, symlink_file};
            let is_symlink_privilege_missing = |err: &io::Error| {
                err.raw_os_error() == Some(1314) || err.kind() == io::ErrorKind::PermissionDenied
            };

            if let Err(err) = symlink_file(&real_file, &file_link) {
                if is_symlink_privilege_missing(&err) {
                    // Creating symlinks on Windows requires Developer Mode or elevation (ERROR_PRIVILEGE_NOT_HELD = 1314).
                    return;
                }
                panic!("unexpected error creating file symlink: {err}");
            }
            if let Err(err) = symlink_dir(root, &loop_dir_link) {
                if is_symlink_privilege_missing(&err) {
                    return;
                }
                panic!("unexpected error creating dir symlink: {err}");
            }
            if let Err(err) = symlink_file(root.join("does_not_exist.txt"), &broken_link) {
                if is_symlink_privilege_missing(&err) {
                    return;
                }
                panic!("unexpected error creating broken symlink: {err}");
            }
        }

        let config = ScannerConfig::new([root]);
        let records = scan(&config).expect("scan with symlinks succeeds without looping");

        assert_eq!(records.len(), 1);
        assert_eq!(records[0].path, real_file.to_string_lossy().as_ref());
        assert_eq!(records[0].sha256, expected_sha256(b"real content"));
    }

    #[test]
    fn returns_error_for_nonexistent_root_or_unreadable_file() {
        let temp = TempDir::new().expect("create tempdir");
        let missing_root = temp.path().join("does_not_exist");

        let err = scan(&ScannerConfig::new([&missing_root]))
            .expect_err("scanning nonexistent root must fail");
        assert!(matches!(err, ScanError::Walk(_)));

        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let secret = temp.path().join("unreadable.txt");
            write_test_file(&secret, b"secret");
            fs::set_permissions(&secret, fs::Permissions::from_mode(0o000)).expect("chmod 000");

            // Only assert failure when not running as root (uid 0 bypasses 0o000).
            if fs::metadata(&secret).map(|m| m.uid()).unwrap_or(0) != 0 {
                let res = scan(&ScannerConfig::new([temp.path()]));
                let _ = fs::set_permissions(&secret, fs::Permissions::from_mode(0o644));
                assert!(matches!(res, Err(ScanError::Io { .. })));
            } else {
                let _ = fs::set_permissions(&secret, fs::Permissions::from_mode(0o644));
            }
        }
    }
}
