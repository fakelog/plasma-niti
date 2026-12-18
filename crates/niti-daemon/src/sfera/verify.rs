use super::Scheme;
use std::ffi::{c_char, c_int, c_long, c_void};
use std::ptr::{null_mut, NonNull};

#[link(name = "crypto")]
unsafe extern "C" {
    fn SHA256(data: *const u8, len: usize, digest: *mut u8) -> *mut u8;
    fn d2i_X509(out: *mut *mut c_void, data: *mut *const u8, len: c_long) -> *mut c_void;
    fn X509_free(cert: *mut c_void);
    fn X509_get0_pubkey(cert: *const c_void) -> *mut c_void;
    fn EVP_PKEY_is_a(key: *const c_void, name: *const c_char) -> c_int;
    fn EVP_MD_CTX_new() -> *mut c_void;
    fn EVP_MD_CTX_free(ctx: *mut c_void);
    fn EVP_sha256() -> *const c_void;
    fn EVP_DigestVerifyInit(ctx: *mut c_void, pctx: *mut *mut c_void, md: *const c_void,
                            engine: *mut c_void, key: *mut c_void) -> c_int;
    fn EVP_DigestVerify(ctx: *mut c_void, sig: *const u8, len: usize, data: *const u8,
                        data_len: usize) -> c_int;
}

fn with_key(der: &[u8], check: impl FnOnce(NonNull<c_void>) -> bool) -> bool {
    if !(1..=16 * 1024 * 1024).contains(&der.len()) {
        return false;
    }
    let mut cursor = der.as_ptr();
    // get0 borrows the public key from the X509 until the synchronous check returns.
    unsafe {
        let cert = d2i_X509(null_mut(), &mut cursor, der.len() as c_long);
        if cert.is_null() {
            return false;
        }
        let valid = cursor == der.as_ptr_range().end
            && NonNull::new(X509_get0_pubkey(cert)).is_some_and(check);
        X509_free(cert);
        valid
    }
}

fn digest_matches(der: &[u8], id: &str) -> bool {
    let mut digest = [0u8; 32];
    // SHA256 writes exactly 32 bytes into caller-owned storage.
    unsafe {
        if SHA256(der.as_ptr(), der.len(), digest.as_mut_ptr()).is_null() {
            return false;
        }
    }
    let hex = digest.iter().map(|b| format!("{b:02x}")).collect::<String>();
    id.strip_prefix("sha256:") == Some(&hex)
}

pub(super) fn certificate(der: &[u8], id: &str) -> bool {
    with_key(der, |_| digest_matches(der, id))
}

pub(super) fn matches(der: &[u8], id: &str, scheme: Scheme) -> bool {
    let algorithm = match scheme {
        Scheme::RsaPkcs1Sha256 => c"RSA",
        Scheme::EcdsaSha256 => c"EC",
    };
    with_key(der, |key| unsafe { EVP_PKEY_is_a(key.as_ptr(), algorithm.as_ptr()) == 1 }
        && digest_matches(der, id))
}

pub(super) fn signature(der: &[u8], message: &[u8], signature: &[u8]) -> bool {
    // The slices and borrowed key outlive both EVP calls; the context is not shared.
    with_key(der, |key| unsafe {
        let ctx = EVP_MD_CTX_new();
        if ctx.is_null() {
            return false;
        }
        let valid = EVP_DigestVerifyInit(ctx, null_mut(), EVP_sha256(), null_mut(), key.as_ptr()) == 1
            && EVP_DigestVerify(ctx, signature.as_ptr(), signature.len(), message.as_ptr(), message.len()) == 1;
        EVP_MD_CTX_free(ctx);
        valid
    })
}
