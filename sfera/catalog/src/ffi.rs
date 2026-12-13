use crate::{Catalog, Error};
use std::ffi::{c_void, OsStr};
use std::os::unix::ffi::OsStrExt;
use std::panic::catch_unwind;
use std::path::Path;

#[repr(C)]
struct Bytes {
    data: *const u8,
    len: usize,
}

impl Bytes {
    fn borrowed(bytes: &[u8]) -> Self {
        Self {
            data: bytes.as_ptr(),
            len: bytes.len(),
        }
    }

    // The private Qt adapter keeps each nonempty span alive for the entire call.
    unsafe fn slice(&self) -> &[u8] {
        if self.len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(self.data, self.len) }
        }
    }
}

#[repr(C)]
struct Directories {
    metadata: Bytes,
    certificates: Bytes,
}

impl Directories {
    unsafe fn catalog(&self) -> Catalog<'_> {
        Catalog {
            metadata: Path::new(OsStr::from_bytes(unsafe { self.metadata.slice() })),
            certificates: Path::new(OsStr::from_bytes(unsafe { self.certificates.slice() })),
        }
    }
}

unsafe extern "C" {
    fn sfera_catalog_matches_der(der: Bytes, id: Bytes) -> i32;
    fn sfera_catalog_append_id(page: *mut c_void, id: Bytes) -> i32;
    fn sfera_catalog_set_der(output: *mut c_void, der: Bytes) -> i32;
}

pub(super) fn matches_der(der: &[u8], id: &str) -> bool {
    unsafe { sfera_catalog_matches_der(Bytes::borrowed(der), Bytes::borrowed(id.as_bytes())) == 1 }
}

fn status(operation: impl FnOnce() -> Result<(), Error> + std::panic::UnwindSafe) -> i32 {
    match catch_unwind(operation) {
        Ok(Ok(())) => 0,
        Ok(Err(error)) => error as i32,
        Err(_) => Error::Failed as i32,
    }
}

#[no_mangle]
unsafe extern "C" fn sfera_catalog_import(dirs: Directories, id: Bytes, der: Bytes) -> i32 {
    status(|| unsafe { dirs.catalog().import_certificate(id.slice(), der.slice()) })
}

#[no_mangle]
unsafe extern "C" fn sfera_catalog_list(
    dirs: Directories,
    after: Bytes,
    limit: u32,
    page: *mut c_void,
) -> i32 {
    status(|| {
        let ids = unsafe { dirs.catalog().list(after.slice(), limit)? };
        for id in ids {
            if unsafe { sfera_catalog_append_id(page, Bytes::borrowed(id.as_bytes())) } != 1 {
                return Err(Error::Failed);
            }
        }
        Ok(())
    })
}

#[no_mangle]
unsafe extern "C" fn sfera_catalog_get(dirs: Directories, id: Bytes, output: *mut c_void) -> i32 {
    status(|| {
        let der = unsafe { dirs.catalog().get(id.slice())? };
        if unsafe { sfera_catalog_set_der(output, Bytes::borrowed(&der)) } != 1 {
            return Err(Error::Failed);
        }
        Ok(())
    })
}

#[no_mangle]
unsafe extern "C" fn sfera_catalog_remove(dirs: Directories, id: Bytes) -> i32 {
    status(|| unsafe { dirs.catalog().remove(id.slice()) })
}
