//! Provider-neutral invoice and classified-document domain models.
#![allow(missing_docs)]
#![forbid(unsafe_code)]

/// HTTP extraction broker application and provider orchestration.
pub mod broker;
/// Command-line application for deterministic document extraction.
pub mod cli;
/// Classified-document models referenced by invoice pages.
pub mod document;
/// Bounded invoice source inspection and deterministic grouping inputs.
pub mod input;
/// Provider adapters for invoice and inventory extraction.
pub mod integrations;
/// Provider-neutral inventory-label normalization.
pub mod inventory_label;
/// Coupled invoice normalization, provider, and grouping models.
pub mod invoice;
/// Bounded PDF page selection and image-to-PDF assembly.
pub mod pdf;

mod http;
