fn main() {
    // Existing OpenSSL backend
    cc::Build::new()
        .file("../../../src/c_crypto/quantumvault_crypto_lib.c")
        .include("../../../src/c_crypto")
        .flag_if_supported("-std=c11")
        .warnings(true)
        .compile("quantumvault_crypto");

    // Separate liboqs backend with renamed exported symbols
    let mut oqs = cc::Build::new();

    oqs.file("../../../src/c_crypto/quantumvault_crypto_oqs.c")
        .include("../../../src/c_crypto")
        .include("/usr/local/include")
        .flag_if_supported("-std=c11")
        .warnings(true)
        .define("qv_generate_keypair", "qv_oqs_generate_keypair")
        .define(
            "qv_generate_signing_keypair",
            "qv_oqs_generate_signing_keypair",
        )
        .define("qv_sign_data", "qv_oqs_sign_data")
        .define("qv_verify_signature", "qv_oqs_verify_signature")
        .define("qv_encrypt_file", "qv_oqs_encrypt_file")
        .define("qv_decrypt_file", "qv_oqs_decrypt_file")
        .define("qv_free_buffer", "qv_oqs_free_buffer")
        .compile("quantumvault_crypto_oqs");

    println!("cargo:rustc-link-search=native=/usr/local/lib");
    println!("cargo:rustc-link-lib=crypto");
    println!("cargo:rustc-link-lib=oqs");

    println!("cargo:rerun-if-changed=../../../src/c_crypto/quantumvault_crypto_lib.c");
    println!("cargo:rerun-if-changed=../../../src/c_crypto/quantumvault_crypto_oqs.c");
    println!("cargo:rerun-if-changed=../../../src/c_crypto/quantumvault_crypto.h");
}
