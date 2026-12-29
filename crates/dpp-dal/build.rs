//! Rebuilds this crate when a migration is added or removed.
//!
//! `sqlx::migrate!` compiles the files of `ops/pg` in, and Cargo learns from it only
//! which files there were. A new one would be left out until something else changed.

fn main() {
    println!("cargo:rerun-if-changed=../../ops/pg");
}
