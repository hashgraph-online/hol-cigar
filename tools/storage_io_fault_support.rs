//! Explicit unpublished test-build VFS. Never compiled into production packages.
//!
//! SAFETY: installation is once, before any SQLite connection, in a single-test
//! child process. SQLite owns each file buffer. We preserve its size/layout and
//! forward every method except the registered one-shot write/sync error. Method
//! tables live until xClose; no callback unwinds through the C boundary.
use rusqlite::ffi;
use std::collections::BTreeMap;
use std::ffi::{c_char, c_int, c_void};
use std::sync::Mutex;
use std::sync::atomic::{AtomicPtr, Ordering};

struct Entry {
    original: ffi::sqlite3_io_methods,
    original_pointer: usize,
    wrapped: usize,
    flags: c_int,
}
struct State {
    entries: BTreeMap<usize, Entry>,
    phase: &'static str,
    armed: bool,
    calls: [u64; 4],
    injected: u64,
}
static STATE: Mutex<State> = Mutex::new(State {
    entries: BTreeMap::new(),
    phase: "off",
    armed: false,
    calls: [0; 4],
    injected: 0,
});
// SQLite keeps the original VFS registered for the lifetime of this test child.
static ORIGINAL_VFS: AtomicPtr<ffi::sqlite3_vfs> = AtomicPtr::new(std::ptr::null_mut());

/// Install in an isolated child before opening SQLite. Leaked VFS lifetime is
/// exactly the child lifetime; at most one registration is allowed.
pub fn install() {
    unsafe {
        let original = ffi::sqlite3_vfs_find(std::ptr::null());
        assert!(!original.is_null());
        ORIGINAL_VFS
            .compare_exchange(
                std::ptr::null_mut(),
                original,
                Ordering::Release,
                Ordering::Relaxed,
            )
            .expect("VFS installation must be once");
        let mut wrapper = Box::new(*original);
        wrapper.zName = c"cigar-explicit-io-fault-test".as_ptr();
        wrapper.xOpen = Some(open);
        assert_eq!(
            ffi::sqlite3_vfs_register(Box::into_raw(wrapper), 1),
            ffi::SQLITE_OK
        );
    }
}

/// Arm only after the last successful baseline commit. One error, no retry.
pub fn arm(phase: &'static str) {
    assert!(
        [
            "off",
            "journal-write",
            "database-write",
            "journal-sync",
            "database-sync"
        ]
        .contains(&phase)
    );
    let mut state = STATE.lock().unwrap();
    state.phase = phase;
    state.armed = true;
    state.calls = [0; 4];
    state.injected = 0;
}

/// Disarm before closing/recovery; retain all armed callback counters.
pub fn disarm() -> ([u64; 4], u64) {
    let mut state = STATE.lock().unwrap();
    state.phase = "off";
    state.armed = false;
    (state.calls, state.injected)
}

unsafe extern "C" fn open(
    _: *mut ffi::sqlite3_vfs,
    name: *const c_char,
    file: *mut ffi::sqlite3_file,
    flags: c_int,
    out: *mut c_int,
) -> c_int {
    unsafe {
        let original = ORIGINAL_VFS.load(Ordering::Acquire);
        if original.is_null() || file.is_null() {
            return ffi::SQLITE_IOERR;
        }
        let Some(delegate) = (*original).xOpen else {
            return ffi::SQLITE_IOERR;
        };
        let result = delegate(original, name, file, flags, out);
        if result != ffi::SQLITE_OK {
            return result;
        }
        if (*file).pMethods.is_null() {
            return ffi::SQLITE_IOERR;
        }
        let original_pointer = (*file).pMethods as usize;
        let methods = *(*file).pMethods;
        let mut wrapped = Box::new(methods);
        wrapped.xWrite = Some(write);
        wrapped.xSync = Some(sync);
        wrapped.xClose = Some(close);
        let pointer = Box::into_raw(wrapped);
        let Ok(mut state) = STATE.lock() else {
            drop(Box::from_raw(pointer));
            if let Some(call) = methods.xClose {
                call(file);
            }
            (*file).pMethods = std::ptr::null();
            return ffi::SQLITE_IOERR;
        };
        state.entries.insert(
            file as usize,
            Entry {
                original: methods,
                original_pointer,
                wrapped: pointer as usize,
                flags,
            },
        );
        (*file).pMethods = pointer;
        result
    }
}

#[cfg(test)]
#[test]
fn open_before_installation_fails_closed() {
    // The registered integration harness installs the VFS in its own process.
    assert!(ORIGINAL_VFS.load(Ordering::Acquire).is_null());
    let mut file = ffi::sqlite3_file {
        pMethods: std::ptr::null(),
    };
    let result = unsafe {
        open(
            std::ptr::null_mut(),
            std::ptr::null(),
            &mut file,
            0,
            std::ptr::null_mut(),
        )
    };
    assert_eq!(result, ffi::SQLITE_IOERR);
    assert!(file.pMethods.is_null());
}

fn decision(file: *mut ffi::sqlite3_file, sync: bool) -> Option<(ffi::sqlite3_io_methods, bool)> {
    let mut state = STATE.lock().ok()?;
    let entry = state.entries.get(&(file as usize))?;
    let methods = entry.original;
    let index = if entry.flags & ffi::SQLITE_OPEN_MAIN_DB != 0 {
        if sync { 3 } else { 1 }
    } else if entry.flags & ffi::SQLITE_OPEN_MAIN_JOURNAL != 0 {
        if sync { 2 } else { 0 }
    } else {
        return Some((methods, false));
    };
    if state.armed {
        state.calls[index] = state.calls[index].saturating_add(1);
        let target = [
            "journal-write",
            "database-write",
            "journal-sync",
            "database-sync",
        ][index];
        if state.phase == target && state.injected == 0 {
            state.injected = 1;
            return Some((methods, true));
        }
    }
    Some((methods, false))
}

unsafe extern "C" fn write(
    file: *mut ffi::sqlite3_file,
    bytes: *const c_void,
    amount: c_int,
    offset: i64,
) -> c_int {
    let Some((methods, inject)) = decision(file, false) else {
        return ffi::SQLITE_IOERR_WRITE;
    };
    if inject {
        return ffi::SQLITE_IOERR_WRITE;
    }
    match methods.xWrite {
        Some(call) => unsafe { call(file, bytes, amount, offset) },
        None => ffi::SQLITE_IOERR_WRITE,
    }
}
unsafe extern "C" fn sync(file: *mut ffi::sqlite3_file, flags: c_int) -> c_int {
    let Some((methods, inject)) = decision(file, true) else {
        return ffi::SQLITE_IOERR_FSYNC;
    };
    if inject {
        return ffi::SQLITE_IOERR_FSYNC;
    }
    match methods.xSync {
        Some(call) => unsafe { call(file, flags) },
        None => ffi::SQLITE_IOERR_FSYNC,
    }
}
unsafe extern "C" fn close(file: *mut ffi::sqlite3_file) -> c_int {
    let entry = match STATE.lock() {
        Ok(mut state) => state.entries.remove(&(file as usize)),
        Err(_) => None,
    };
    let Some(entry) = entry else {
        return ffi::SQLITE_IOERR_CLOSE;
    };
    // The delegated close may inspect pMethods; restore its own immutable table
    // before calling it, then free only our table after the file is closed.
    unsafe {
        let wrapper = entry.wrapped as *mut ffi::sqlite3_io_methods;
        (*file).pMethods = entry.original_pointer as *const ffi::sqlite3_io_methods;
        let result = match entry.original.xClose {
            Some(call) => call(file),
            None => ffi::SQLITE_IOERR_CLOSE,
        };
        drop(Box::from_raw(wrapper));
        result
    }
}
