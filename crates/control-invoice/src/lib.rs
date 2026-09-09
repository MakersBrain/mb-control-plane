//! Provider-neutral invoice and classified-document domain models.
#![forbid(unsafe_code)]

/// Classified-document models referenced by invoice pages.
pub mod document;
/// Coupled invoice normalization, provider, and grouping models.
pub mod invoice;
