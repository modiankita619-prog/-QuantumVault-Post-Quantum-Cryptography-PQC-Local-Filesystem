// Compiles the C engine (../c_demo/qv_crypto.c, qv_sign.c, qv_secure.c) and links
// it, plus liboqs and OpenSSL, into the Rust binary.
fn main() {
    cc::Build::new()
        .file("../c_demo/qv_crypto.c")
        .file("../c_demo/qv_sign.c")
        .file("../c_demo/qv_secure.c")
        .include("../c_demo")
        .warnings(true)
        .compile("qvcrypto");

    // liboqs is installed in /usr/local/lib, which rust-lld does not search by
    // default. Set OQS_LIB_DIR to override if liboqs lives elsewhere.
    let dir = std::env::var("OQS_LIB_DIR").unwrap_or_else(|_| "/usr/local/lib".to_string());
    println!("cargo:rustc-link-search=native={dir}");
    println!("cargo:rerun-if-env-changed=OQS_LIB_DIR");

    println!("cargo:rustc-link-lib=oqs");
    println!("cargo:rustc-link-lib=crypto");
    for f in ["qv_crypto", "qv_sign", "qv_secure"] {
        println!("cargo:rerun-if-changed=../c_demo/{f}.c");
        println!("cargo:rerun-if-changed=../c_demo/{f}.h");
    }
}
