use std::fs;
use std::time::Instant;

use hashwatch_core::{ScannerConfig, scan};
use tempfile::TempDir;

const FILE_COUNT: usize = 2_000;
const FILE_SIZE: usize = 4 * 1024;

fn main() {
    let temp = TempDir::new().expect("create tempdir");
    let root = temp.path();
    let payload = vec![b'H'; FILE_SIZE];

    for i in 0..FILE_COUNT {
        let dir = root.join(format!("bucket_{:02}", i % 20));
        fs::create_dir_all(&dir).expect("create bucket dir");
        fs::write(dir.join(format!("file_{i:04}.bin")), &payload).expect("write benchmark file");
    }

    let single_cfg = ScannerConfig::new([root]).with_num_threads(1);
    let t1_start = Instant::now();
    let single_records = scan(&single_cfg).expect("single-threaded scan");
    let t1_elapsed = t1_start.elapsed();
    assert_eq!(single_records.len(), FILE_COUNT);

    let multi_cfg = ScannerConfig::new([root]);
    let tn_start = Instant::now();
    let multi_records = scan(&multi_cfg).expect("multi-threaded scan");
    let tn_elapsed = tn_start.elapsed();
    assert_eq!(multi_records.len(), FILE_COUNT);

    let total_mb = (FILE_COUNT * FILE_SIZE) as f64 / (1024.0 * 1024.0);
    let single_fps = FILE_COUNT as f64 / t1_elapsed.as_secs_f64();
    let multi_fps = FILE_COUNT as f64 / tn_elapsed.as_secs_f64();
    let speedup = t1_elapsed.as_secs_f64() / tn_elapsed.as_secs_f64();

    println!(
        "Hashwatch scan benchmark ({FILE_COUNT} files x {FILE_SIZE} bytes = {total_mb:.2} MiB)"
    );
    println!(
        "  1 thread : {:>8.2} ms ({:>9.1} files/sec, {:>6.2} MiB/sec)",
        t1_elapsed.as_secs_f64() * 1000.0,
        single_fps,
        total_mb / t1_elapsed.as_secs_f64()
    );
    println!(
        "  parallel : {:>8.2} ms ({:>9.1} files/sec, {:>6.2} MiB/sec)",
        tn_elapsed.as_secs_f64() * 1000.0,
        multi_fps,
        total_mb / tn_elapsed.as_secs_f64()
    );
    println!("  speedup  : {speedup:.2}x");
}
