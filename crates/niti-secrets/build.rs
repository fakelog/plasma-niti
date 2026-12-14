fn main() {
    #[cfg(feature = "secret-service")]
    {
        println!("cargo:rerun-if-changed=src/secret_service.c");
        let secret = pkg_config::probe_library("libsecret-1").expect("libsecret-1");
        cc::Build::new()
            .includes(secret.include_paths)
            .file("src/secret_service.c")
            .compile("niti_secret_service");
    }
}
