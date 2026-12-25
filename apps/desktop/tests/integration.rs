//! Consolidated integration test binary for `vard-desktop`.
//!
//! Grouping the 25 library-level integration suites into a single test binary eliminates
//! redundant per-file full links and PDB writes while running the exact same test set.
//! Filter by suite or test name, e.g.:
//! `cargo test -p vard-desktop --test integration ui_polish`

mod suites;
