// Commented directives must never produce false-positive edges:
// println!("cargo:rustc-link-lib=ignored_comment_lib");
/*
    pkg_config::probe_library("ignored_block_module").unwrap();
*/
fn main() {
    pkg_config::probe_library("zlib").unwrap();
    pkg_config::Config::new()
        .atleast_version("1.2")
        .probe("libssl")
        .unwrap();
    cc::Build::new().file("native/shim.c").compile("shim");
    println!("cargo::rustc-link-lib=z");
}
