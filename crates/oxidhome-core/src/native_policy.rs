//! Validation for plugin input to native media and inference (H7).
//!
//! Native media (Phase 9) and inference (Phase 10) run inside the host
//! process with strict limits — see
//! `docs/adr/0002-in-process-native-media-and-inference.md`. Every value a
//! plugin hands to native code must pass these checks first, because a
//! native parser that sees a bad value has no sandbox around it.
//!
//! The rules here are the ones the WIT `media` and `inference` interfaces
//! document; the WIT doc comments and these functions must agree.
//!
//! Media pipelines run [`endpoint`], [`names`] and [`pipeline`] through
//! [`crate::media::validate::validate_pipeline`] before anything starts.
//! [`tensor`] isn't wired in yet: [`crate::host_impl`]'s `HostModel` is a
//! placeholder until Phase 10.
//!
//! - [`endpoint`]: `network-endpoint` syntax and the resolved-address
//!   policy (applied on every connection and every redirect hop).
//! - [`names`]: sink, recording-profile, and model name grammar.
//! - [`pipeline`]: pipeline-size, pipe-write, frame, frame-rate, audio,
//!   encoder, and normalize bounds.
//! - [`tensor`]: tensor rank, shape, element-count, and byte limits with
//!   overflow-checked arithmetic.

pub mod endpoint;
pub mod names;
pub mod pipeline;
pub mod tensor;
