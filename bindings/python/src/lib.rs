use std::collections::HashMap;
use std::path::PathBuf;

use globset::{Glob, GlobSetBuilder};
use hashwatch_core::{BaselineStore, FileRecord, ScannerConfig, StoreError};
use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};

fn record_to_pydict<'py>(py: Python<'py>, record: &FileRecord) -> PyResult<Bound<'py, PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("path", &record.path)?;
    dict.set_item("sha256", &record.sha256)?;
    dict.set_item("size", record.size)?;
    dict.set_item("mode", record.mode)?;
    dict.set_item("uid", record.uid)?;
    dict.set_item("gid", record.gid)?;
    dict.set_item("mtime", record.mtime)?;
    Ok(dict)
}

fn pydict_to_record(dict: &Bound<'_, PyDict>) -> PyResult<FileRecord> {
    let get_required = |key: &str| -> PyResult<Bound<'_, PyAny>> {
        dict.get_item(key)?
            .ok_or_else(|| PyValueError::new_err(format!("missing record key '{key}'")))
    };

    Ok(FileRecord {
        path: get_required("path")?.extract::<String>()?,
        sha256: get_required("sha256")?.extract::<String>()?,
        size: get_required("size")?.extract::<u64>()?,
        mode: get_required("mode")?.extract::<u32>()?,
        uid: get_required("uid")?.extract::<u32>()?,
        gid: get_required("gid")?.extract::<u32>()?,
        mtime: get_required("mtime")?.extract::<i64>()?,
    })
}

fn store_err_to_py(err: StoreError) -> PyErr {
    match err {
        StoreError::TamperedBaseline { .. } | StoreError::InvalidMetadata { .. } => {
            PyValueError::new_err(err.to_string())
        }
        other => PyRuntimeError::new_err(other.to_string()),
    }
}

/// Recursively scans `roots` and returns a list of file-record dicts.
#[pyfunction]
#[pyo3(signature = (roots, exclude=None, threads=None))]
fn scan<'py>(
    py: Python<'py>,
    roots: Vec<String>,
    exclude: Option<Vec<String>>,
    threads: Option<usize>,
) -> PyResult<Bound<'py, PyList>> {
    let mut config = ScannerConfig::new(roots.into_iter().map(PathBuf::from));

    if let Some(patterns) = exclude
        && !patterns.is_empty()
    {
        let mut builder = GlobSetBuilder::new();
        for pattern in patterns {
            let glob = Glob::new(&pattern)
                .map_err(|err| PyValueError::new_err(format!("invalid glob '{pattern}': {err}")))?;
            builder.add(glob);
        }
        let glob_set = builder
            .build()
            .map_err(|err| PyValueError::new_err(format!("failed to build glob set: {err}")))?;
        config = config.with_exclude(glob_set);
    }

    if let Some(num_threads) = threads {
        config = config.with_num_threads(num_threads);
    }

    let records = py
        .detach(|| hashwatch_core::scan(&config))
        .map_err(|err| PyRuntimeError::new_err(err.to_string()))?;

    let py_records = PyList::empty(py);
    for record in &records {
        py_records.append(record_to_pydict(py, record)?)?;
    }
    Ok(py_records)
}

/// Saves file records and scanned roots to a tamper-evident SQLite baseline database.
#[pyfunction]
fn save_baseline(
    py: Python<'_>,
    db_path: &str,
    records: Vec<Bound<'_, PyDict>>,
    roots: Vec<String>,
) -> PyResult<()> {
    let rust_records: Vec<FileRecord> = records
        .iter()
        .map(pydict_to_record)
        .collect::<PyResult<Vec<_>>>()?;
    let root_paths: Vec<PathBuf> = roots.into_iter().map(PathBuf::from).collect();
    let db_path = db_path.to_owned();

    py.detach(|| BaselineStore::save(&db_path, &rust_records, &root_paths))
        .map_err(store_err_to_py)
}

/// Loads and verifies a baseline database, returning a dict mapping `path -> record dict`.
#[pyfunction]
fn load_baseline<'py>(py: Python<'py>, db_path: &str) -> PyResult<Bound<'py, PyDict>> {
    let db_path = db_path.to_owned();
    let baseline = py
        .detach(|| BaselineStore::load(&db_path))
        .map_err(store_err_to_py)?;

    let out = PyDict::new(py);
    for (path, record) in &baseline {
        out.set_item(path, record_to_pydict(py, record)?)?;
    }
    Ok(out)
}

/// Compares a baseline dict (`path -> record dict`) against a list of scanned record dicts.
#[pyfunction]
fn diff<'py>(
    py: Python<'py>,
    baseline: &Bound<'_, PyDict>,
    current: Vec<Bound<'_, PyDict>>,
) -> PyResult<Bound<'py, PyDict>> {
    let mut baseline_map = HashMap::with_capacity(baseline.len());
    for (key, value) in baseline.iter() {
        let path = key.extract::<String>()?;
        let record_dict = value.cast::<PyDict>()?;
        baseline_map.insert(path, pydict_to_record(record_dict)?);
    }

    let current_vec: Vec<FileRecord> = current
        .iter()
        .map(pydict_to_record)
        .collect::<PyResult<Vec<_>>>()?;

    let report = py.detach(|| hashwatch_core::diff(&baseline_map, &current_vec));

    let out = PyDict::new(py);
    out.set_item("added", report.added)?;
    out.set_item("deleted", report.deleted)?;
    out.set_item("modified", report.modified)?;
    out.set_item("permission_changed", report.permission_changed)?;
    Ok(out)
}

#[pymodule]
fn hashwatch(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(scan, m)?)?;
    m.add_function(wrap_pyfunction!(save_baseline, m)?)?;
    m.add_function(wrap_pyfunction!(load_baseline, m)?)?;
    m.add_function(wrap_pyfunction!(diff, m)?)?;
    Ok(())
}
