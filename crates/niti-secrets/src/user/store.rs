//! Blocking libsecret adapter for the per-user worker, not the system daemon.
use crate::{Buffer, Failure, LIMIT};
use std::ffi::{c_char, c_int, CString};

unsafe extern "C" {
    fn niti_wifi_secret(
        profile: *const c_char,
        input: *const c_char,
        length: usize,
        output: *mut c_char,
        capacity: usize,
    ) -> c_int;
}

pub struct WifiPsk(CString);

fn valid(value: &[u8]) -> bool {
    (1..=LIMIT).contains(&value.len())
        && std::str::from_utf8(value).is_ok()
        && !value.iter().any(|byte| matches!(byte, b'\0' | b'\r' | b'\n'))
}

impl WifiPsk {
    pub fn new(ssid: &str) -> Result<Self, Failure> {
        if ssid.is_empty() {
            return Err(Failure::InvalidArg);
        }
        CString::new(format!("wifi:{ssid}")).map(Self).map_err(|_| Failure::InvalidArg)
    }

    pub fn save(&self, value: &[u8]) -> Result<(), Failure> {
        if !valid(value) {
            return Err(Failure::InvalidArg);
        }
        // The synchronous write borrows the input for exactly its byte length.
        let result = unsafe {
            niti_wifi_secret(self.0.as_ptr(), value.as_ptr().cast(), value.len(), std::ptr::null_mut(), 0)
        };
        if result != 0 {
            return Err(Failure::ServiceUnavailable);
        }
        Ok(())
    }

    pub fn apply(&self, provider: impl FnOnce(&[u8]) -> Result<(), Failure>) -> Result<(), Failure> {
        let mut buffer = Box::new(Buffer([0; LIMIT + 1]));
        // A null input selects read; the adapter checks capacity before copying.
        let size = unsafe {
            niti_wifi_secret(self.0.as_ptr(), std::ptr::null(), 0, buffer.0.as_mut_ptr().cast(), LIMIT)
        };
        if size <= 0 || !valid(&buffer.0[..size as usize]) {
            return Err(Failure::ServiceUnavailable);
        }
        provider(&buffer.0[..size as usize])
    }
}
