//! Hands the wallet page (`filament_app/index.html`) to the `server` feature, which serves it at `/`.
//! A tree without `filament_app/` still builds: the page is then empty and `/` says so.
use std::{env, fs, path::Path};

fn main() {
    let page = Path::new(&env::var("CARGO_MANIFEST_DIR").unwrap()).join("../../filament_app/index.html");
    println!("cargo:rerun-if-changed=build.rs");
    // Naming a missing file would rebuild the crate every time.
    if page.exists() {
        println!("cargo:rerun-if-changed={}", page.display());
    }
    let html = fs::read_to_string(&page).unwrap_or_default();
    fs::write(Path::new(&env::var("OUT_DIR").unwrap()).join("filament_app.html"), html).unwrap();
}
