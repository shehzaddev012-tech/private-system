//! Test helpers shared by Harbor's integration tests.
//!
//! [`TestDb`] hands every test its own freshly migrated PostgreSQL database.
//! When `HARBOR_TEST_DATABASE_URL` is set (CI), databases are created on that
//! server. Otherwise an embedded PostgreSQL server is downloaded once into a
//! per-user cache directory and started for the lifetime of the test binary.
//! The embedded server is stopped and its data directory removed when the last
//! `TestDb` in the process is dropped.

#![forbid(unsafe_code)]
#![warn(missing_docs, rust_2018_idioms)]

pub mod pg;

pub use pg::{RoleDb, TestDb};
