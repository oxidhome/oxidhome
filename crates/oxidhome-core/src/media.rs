//! Native media pipelines (Phase 9).
//!
//! A streaming plugin describes a pipeline (WIT `media-pipeline`); the
//! host validates it whole ([`validate::validate_pipeline`], ADR-0002)
//! and runs it. The default build is passthrough only: a pipeline's
//! source feeds access units into its [`Hub`] without decoding or
//! encoding anything, and consumers read them from there.
//!
//! - [`hub`]: [`AccessUnit`], [`CodecParams`], the per-pipeline [`Hub`]
//!   and its [`Consumer`]s.
//! - [`validate`]: every check of the WIT `media` interface, wiring the
//!   [`crate::native_policy`] helpers.
//! - `ingest`: parsing what a plugin writes into a pipe, and the RTP
//!   packets of an RTSP source.
//! - `source`: network sources the host opens itself (RTSP, MJPEG over HTTP).
//! - [`snapshot`]: one still image of a pipeline, without a decoder.
//! - [`pipeline`]: running pipelines, the per-pipeline task, the
//!   ceilings, and the engine-wide [`MediaRegistry`].
//!
//! The WIT resources (`pipeline-handle`, `pipe-writer`,
//! `talkback-reader`) and `host-media` are implemented in
//! `runtime::media`.

pub(crate) mod fmp4;
pub mod hub;
pub(crate) mod ingest;
pub mod pipeline;
pub mod snapshot;
pub(crate) mod source;
pub mod validate;

pub use hub::{AccessUnit, Codec, CodecParams, Consumer, Hub, SubscribeError};
pub use pipeline::{
    MediaError, MediaRegistry, PipeWriter, PipelineHandle, PipelineView, TalkbackReader,
};
