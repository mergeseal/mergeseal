//! WASM entry for the compact verifier.
//! `portable_verify` returns the same `u32` as `verify_compact_line` on the host.

#![deny(clippy::float_arithmetic)]

pub use mergeseal::{compact_passes, verify_compact, verify_compact_line};

#[cfg(target_arch = "wasm32")]
mod wasm {
    use std::cell::UnsafeCell;

    use super::verify_compact_line;

    const CAP: usize = 8192;

    struct Input {
        bytes: UnsafeCell<[u8; CAP]>,
    }

    // The WASM host is single-threaded. The buffer is the only shared input.
    unsafe impl Sync for Input {}

    static INPUT: Input = Input {
        bytes: UnsafeCell::new([0; CAP]),
    };

    /// Pointer to the input buffer in WASM memory.
    #[no_mangle]
    pub extern "C" fn portable_input_ptr() -> *mut u8 {
        // Safety: the host writes this buffer only between calls, on one thread.
        unsafe { (*INPUT.bytes.get()).as_mut_ptr() }
    }

    #[no_mangle]
    pub extern "C" fn portable_input_cap() -> u32 {
        CAP as u32
    }

    /// `len` bytes of UTF-8 in the input buffer: `token now_ms public_key`.
    /// `public_key` is hex or `did:key:z6Mk...`.
    #[no_mangle]
    pub extern "C" fn portable_verify(len: u32) -> u32 {
        let size = len as usize;
        if size > CAP {
            return 0;
        }
        // Safety: `len` is the host's write length and is bounds-checked above.
        let bytes = unsafe { &(*INPUT.bytes.get())[..size] };
        let Ok(line) = std::str::from_utf8(bytes) else {
            return 0;
        };
        verify_compact_line(line)
    }

    /// getrandom's custom backend. Verification does not draw random bytes.
    #[no_mangle]
    pub unsafe extern "Rust" fn __getrandom_custom(
        _dest: *mut u8,
        _len: usize,
    ) -> Result<(), getrandom::Error> {
        Err(getrandom::Error::UNSUPPORTED)
    }
}
