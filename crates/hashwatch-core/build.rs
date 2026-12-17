fn main() {
    #[cfg(feature = "cbindgen")]
    generate_header();
}

#[cfg(feature = "cbindgen")]
fn generate_header() {
    use std::env;
    use std::path::PathBuf;

    println!("cargo:rerun-if-changed=src/ffi.rs");
    println!("cargo:rerun-if-changed=cbindgen.toml");

    let crate_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_header = crate_dir.join("../../examples/c/hashwatch.h");

    let config =
        cbindgen::Config::from_file(crate_dir.join("cbindgen.toml")).expect("read cbindgen.toml");

    cbindgen::Builder::new()
        .with_crate(&crate_dir)
        .with_config(config)
        .generate()
        .expect("unable to generate C bindings with cbindgen")
        .write_to_file(&out_header);
}
