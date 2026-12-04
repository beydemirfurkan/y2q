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
pub mod probe;
pub mod report;
pub mod sarif;
pub mod scan;
pub mod score;
pub mod target;
pub mod timestamp;
pub mod x509;
