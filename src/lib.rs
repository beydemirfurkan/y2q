//! y2q: post-quantum readiness inventory.
//!
//! The binary is a thin wrapper around this library: parse targets, [`scan`]
//! them, and render a [`model::Report`].

pub mod baseline;
pub mod catalog;
pub mod cbom;
pub mod files;
pub mod mcp;
pub mod model;
pub mod report;
pub mod sarif;
pub mod scan;
pub mod target;

// How a scan works inside; not part of the library's interface.
pub(crate) mod assess;
pub(crate) mod findings;
pub(crate) mod pool;
pub(crate) mod probe;
pub(crate) mod score;
#[cfg(test)]
pub(crate) mod testing;
pub(crate) mod text;
pub(crate) mod timestamp;
pub(crate) mod x509;

pub use probe::Starttls;
