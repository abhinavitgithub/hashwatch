use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use globset::{Glob, GlobSet, GlobSetBuilder};
use hashwatch_core::{
    BaselineStore, ReportError, ReportFormat, ScanError, ScannerConfig, StoreError, diff,
    format_journald, format_journald_error, format_report, format_text, load_last_report,
    save_last_report, scan,
};
use serde_json as _;
use thiserror::Error;

#[derive(Debug, Error)]
enum CliError {
    #[error(transparent)]
    Scan(#[from] ScanError),

    #[error(transparent)]
    Store(#[from] StoreError),

    #[error(transparent)]
    Report(#[from] ReportError),

    #[error("invalid exclude glob pattern: {0}")]
    Glob(#[from] globset::Error),
}

#[derive(Debug, Parser)]
#[command(
    name = "hashwatch",
    version,
    about = "Tamper-evident file integrity monitoring tool"
)]
struct Cli {
    /// Exclude files or directories matching this glob pattern (repeatable)
    #[arg(long = "exclude", global = true, value_name = "GLOB")]
    exclude: Vec<String>,

    /// Path to the SQLite baseline database
    #[arg(long = "db", global = true, value_name = "PATH")]
    db: Option<PathBuf>,

    /// Number of worker threads used for parallel hashing
    #[arg(long = "threads", global = true, value_name = "N")]
    threads: Option<usize>,

    /// Emit systemd journald priority prefixes (<6>, <4>, <3>)
    #[arg(long = "journald", global = true)]
    journald: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Scan target paths and initialize a tamper-evident baseline database
    Init {
        /// One or more files or directories to monitor
        #[arg(required = true, value_name = "PATH")]
        paths: Vec<PathBuf>,
    },
    /// Rescan monitored paths and compare against the stored baseline
    Check,
    /// Print the most recent diff report stored in the database
    Report {
        /// Output format
        #[arg(long = "format", value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum OutputFormat {
    Text,
    Json,
}

impl From<OutputFormat> for ReportFormat {
    fn from(value: OutputFormat) -> Self {
        match value {
            OutputFormat::Text => ReportFormat::Text,
            OutputFormat::Json => ReportFormat::Json,
        }
    }
}

fn default_db_path() -> PathBuf {
    #[cfg(unix)]
    {
        if is_effective_root() {
            return PathBuf::from("/var/lib/hashwatch/hashwatch.db");
        }
    }
    PathBuf::from("./hashwatch.db")
}

#[cfg(unix)]
fn is_effective_root() -> bool {
    unsafe extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: `geteuid()` is a thread-safe POSIX libc call taking no arguments.
    unsafe { geteuid() == 0 }
}

fn is_journald_stream() -> bool {
    std::env::var_os("JOURNAL_STREAM").is_some_and(|val| !val.is_empty())
}

fn build_exclude_globset(patterns: &[String]) -> Result<Option<GlobSet>, CliError> {
    if patterns.is_empty() {
        return Ok(None);
    }

    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        builder.add(Glob::new(pattern)?);
    }
    Ok(Some(builder.build()?))
}

fn build_scanner_config(
    roots: Vec<PathBuf>,
    exclude: Option<GlobSet>,
    threads: Option<usize>,
) -> ScannerConfig {
    let mut config = ScannerConfig::new(roots);
    if let Some(glob_set) = exclude {
        config = config.with_exclude(glob_set);
    }
    if let Some(num_threads) = threads {
        config = config.with_num_threads(num_threads);
    }
    config
}

fn run(cli: Cli, use_journald: bool) -> Result<u8, CliError> {
    let db_path = cli.db.unwrap_or_else(default_db_path);
    let exclude = build_exclude_globset(&cli.exclude)?;

    match cli.command {
        Command::Init { paths } => {
            let config = build_scanner_config(paths.clone(), exclude, cli.threads);
            let records = scan(&config)?;
            BaselineStore::save(&db_path, &records, &paths)?;
            println!(
                "Baseline initialized at {} ({} files)",
                db_path.display(),
                records.len()
            );
            Ok(0)
        }
        Command::Check => {
            let snapshot = BaselineStore::load_with_metadata(&db_path)?;
            let roots = snapshot.root_paths()?;
            let config = build_scanner_config(roots, exclude, cli.threads);
            let current_records = scan(&config)?;
            let report = diff(&snapshot.records, &current_records);

            save_last_report(&db_path, &report)?;
            let rendered = if use_journald {
                format_journald(&report)
            } else {
                format_text(&report)
            };
            print!("{rendered}");

            if report.is_clean() { Ok(0) } else { Ok(1) }
        }
        Command::Report { format } => {
            let report = load_last_report(&db_path)?;
            let rendered = format_report(&report, format.into())?;
            println!("{rendered}");
            Ok(0)
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let use_journald = cli.journald || is_journald_stream();
    match run(cli, use_journald) {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            if use_journald {
                eprint!("{}", format_journald_error(&err.to_string()));
            } else {
                eprintln!("Error: {err}");
            }
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_global_flags_before_and_after_subcommand() {
        let cli_before = Cli::try_parse_from([
            "hashwatch",
            "--db",
            "custom.db",
            "--exclude",
            "*.log",
            "--threads",
            "4",
            "init",
            "/tmp/a",
        ])
        .expect("parse flags before subcommand");
        assert_eq!(cli_before.db, Some(PathBuf::from("custom.db")));
        assert_eq!(cli_before.exclude, vec!["*.log"]);
        assert_eq!(cli_before.threads, Some(4));

        let cli_after = Cli::try_parse_from([
            "hashwatch",
            "check",
            "--db",
            "custom.db",
            "--exclude",
            "target/**",
        ])
        .expect("parse flags after subcommand");
        assert_eq!(cli_after.db, Some(PathBuf::from("custom.db")));
        assert_eq!(cli_after.exclude, vec!["target/**"]);
        assert!(!cli_after.journald);

        let cli_journald =
            Cli::try_parse_from(["hashwatch", "check", "--journald"]).expect("parse --journald");
        assert!(cli_journald.journald);
    }
}
