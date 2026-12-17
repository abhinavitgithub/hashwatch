use std::ffi::{CStr, CString, c_char};
use std::panic::catch_unwind;
use std::path::PathBuf;
use std::ptr;

use crate::scanner::{ScannerConfig, scan};

/// Scans `root_path` recursively and returns a heap-allocated, NUL-terminated JSON string
/// representing the `Vec<FileRecord>` array.
///
/// Returns `NULL` if `root_path` is null, invalid UTF-8, if scanning/serialization fails,
/// or if a panic occurs. Any non-null pointer returned by this function MUST be freed with
/// [`hashwatch_free_string`].
///
/// # Safety
///
/// `root_path` must be either `NULL` or a valid pointer to a NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hashwatch_scan_json(root_path: *const c_char) -> *mut c_char {
    let result = catch_unwind(|| {
        if root_path.is_null() {
            return ptr::null_mut();
        }

        // SAFETY: Caller guarantees `root_path` points to a valid NUL-terminated string.
        let c_str = unsafe { CStr::from_ptr(root_path) };
        let Ok(root_str) = c_str.to_str() else {
            return ptr::null_mut();
        };

        let config = ScannerConfig::new([PathBuf::from(root_str)]);
        let Ok(records) = scan(&config) else {
            return ptr::null_mut();
        };

        let Ok(json) = serde_json::to_string(&records) else {
            return ptr::null_mut();
        };

        match CString::new(json) {
            Ok(c_json) => c_json.into_raw(),
            Err(_) => ptr::null_mut(),
        }
    });

    result.unwrap_or(ptr::null_mut())
}

/// Frees a string previously returned by [`hashwatch_scan_json`].
///
/// Passing `NULL` is a safe no-op.
///
/// # Safety
///
/// `ptr` must be `NULL` or a pointer previously returned by `hashwatch_scan_json` that has not
/// already been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hashwatch_free_string(ptr: *mut c_char) {
    let _ = catch_unwind(|| {
        if ptr.is_null() {
            return;
        }
        // SAFETY: `ptr` was created via `CString::into_raw` and has not been freed yet.
        unsafe {
            drop(CString::from_raw(ptr));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::FileRecord;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn ffi_scan_json_and_free_roundtrip() {
        let temp = TempDir::new().expect("create tempdir");
        let sample = temp.path().join("sample.txt");
        fs::write(&sample, b"ffi test data").expect("write file");

        let root_cstr =
            CString::new(temp.path().to_string_lossy().as_ref()).expect("create root CString");

        // SAFETY: `root_cstr` is a valid NUL-terminated C string.
        let json_ptr = unsafe { hashwatch_scan_json(root_cstr.as_ptr()) };
        assert!(!json_ptr.is_null());

        // SAFETY: `json_ptr` was returned by `hashwatch_scan_json` and is non-null.
        let json_str = unsafe { CStr::from_ptr(json_ptr) }
            .to_str()
            .expect("valid UTF-8 JSON")
            .to_owned();

        // SAFETY: `json_ptr` has not been freed yet.
        unsafe { hashwatch_free_string(json_ptr) };

        let records: Vec<FileRecord> = serde_json::from_str(&json_str).expect("parse FFI JSON");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].path, sample.to_string_lossy().as_ref());
        assert_eq!(records[0].size, 13);
    }

    #[test]
    fn ffi_handles_null_and_missing_paths_safely() {
        // SAFETY: Null pointers are explicitly supported.
        unsafe {
            assert!(hashwatch_scan_json(ptr::null()).is_null());
            hashwatch_free_string(ptr::null_mut());
        }

        let missing = CString::new("/nonexistent/hashwatch_ffi_path_12345").expect("CString");
        // SAFETY: `missing` is a valid NUL-terminated C string.
        let res = unsafe { hashwatch_scan_json(missing.as_ptr()) };
        assert!(res.is_null());
    }
}
