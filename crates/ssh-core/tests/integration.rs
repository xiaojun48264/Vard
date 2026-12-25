//! Consolidated integration test binary for `ssh-core`.
//!
//! Grouping the 10 loopback/protocol seam suites into a single binary avoids redundant
//! per-file `russh` link steps while keeping identical test coverage.

mod suites;
