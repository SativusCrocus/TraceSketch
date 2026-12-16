use std::cell::RefCell;
use std::slice;
use tracesketch_core::schema::AnalyzeOptions;
#[cfg(feature = "bindgen")]
use wasm_bindgen::prelude::*;

thread_local! {
    static LAST_RESULT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// Allocate `len` bytes in 32-bit WASM linear memory for a single zero-copy drop transfer.
#[no_mangle]
pub extern "C" fn ts_alloc(len: usize) -> *mut u8 {
    let mut buf = Vec::<u8>::with_capacity(len);
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

/// Free a buffer previously allocated by `ts_alloc`.
///
/// # Safety
/// `ptr` must have been allocated by `ts_alloc(len)`.
#[no_mangle]
pub unsafe extern "C" fn ts_free(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len > 0 {
        let _ = Vec::from_raw_parts(ptr, 0, len);
    }
}

/// Single-crossing 32-bit WASM entry point:
/// Reads artifact bytes at `(ptr, len)` and UTF-8 JSON options at `(opts_ptr, opts_len)`,
/// runs full Digital DNA Phenotyping, and stores a single UTF-8 JSON payload (`report` + `card_svg`)
/// retrievable via `ts_result_ptr()` and `ts_result_len()`.
///
/// Returns `1` on success.
///
/// # Safety
/// Pointers must reference valid slices in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn analyze_artifact(
    ptr: *const u8,
    len: usize,
    opts_ptr: *const u8,
    opts_len: usize,
) -> u32 {
    let data = if ptr.is_null() || len == 0 {
        &[][..]
    } else {
        slice::from_raw_parts(ptr, len)
    };

    let opts: AnalyzeOptions = if !opts_ptr.is_null() && opts_len > 0 {
        let opts_slice = slice::from_raw_parts(opts_ptr, opts_len);
        serde_json::from_slice(opts_slice).unwrap_or_default()
    } else {
        AnalyzeOptions::default()
    };

    let bundle = tracesketch_core::analyze_artifact(data, &opts);
    let payload = serde_json::to_vec(&bundle).unwrap_or_else(|_| b"{}".to_vec());

    LAST_RESULT.with(|cell| {
        *cell.borrow_mut() = payload;
    });
    1
}

/// Pointer to the UTF-8 JSON+SVG result buffer produced by `analyze_artifact`.
#[no_mangle]
pub extern "C" fn ts_result_ptr() -> *const u8 {
    LAST_RESULT.with(|cell| cell.borrow().as_ptr())
}

/// Byte length of the UTF-8 JSON+SVG result buffer produced by `analyze_artifact`.
#[no_mangle]
pub extern "C" fn ts_result_len() -> usize {
    LAST_RESULT.with(|cell| cell.borrow().len())
}

/// `wasm-bindgen` wrapper for single-crossing analysis from a JS `Uint8Array` (enabled with `--features bindgen`).
#[cfg(feature = "bindgen")]
#[wasm_bindgen]
pub fn analyze_artifact_js(artifact: &[u8], opts_json: &str) -> String {
    let opts: AnalyzeOptions = serde_json::from_str(opts_json).unwrap_or_default();
    let bundle = tracesketch_core::analyze_artifact(artifact, &opts);
    serde_json::to_string(&bundle).unwrap_or_else(|_| "{}".to_string())
}
