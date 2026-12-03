//! y2q: post-quantum readiness inventory.
//!
//! The binary is a thin wrapper around this library: parse targets, [`scan`]
//! them, and render a [`model::Report`].

pub mod catalog;
pub mod files;
pub mod model;
pub mod probe;
pub mod report;
pub mod scan;
pub mod score;
pub mod target;
pub mod x509;
