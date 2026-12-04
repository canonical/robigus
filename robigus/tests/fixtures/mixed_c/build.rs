fn main() {
    let _dst = cmake::Config::new("native").build();
    cc::Build::new()
        .include("native/include")
        .file("native/shim.c")
        .compile("mixed_shim");
    println!("cargo:rustc-link-lib=z");
}
