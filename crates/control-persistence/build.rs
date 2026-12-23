fn main() {
    // This crate expands `sqlx::migrate!("../../migrations")`, so it is the one
    // that embeds the migration set. Cargo tracks build-script inputs per
    // crate: without this, adding a migration leaves an already compiled
    // control-persistence untouched and the new migration never reaches the
    // binaries. The root crate declares the same dependency for its own
    // embedded copies.
    println!("cargo:rerun-if-changed=../../migrations");
}
