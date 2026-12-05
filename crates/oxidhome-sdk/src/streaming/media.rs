//! Media pipeline types of the `streaming-plugin` world, and helpers to
//! build the common ones.
//!
//! A plugin describes a pipeline for one of its devices registered with
//! `video-stream` or `audio-stream`, either from
//! [`StreamingPlugin::setup_pipeline`](crate::StreamingPlugin::setup_pipeline)
//! (the host starts it) or with [`start_pipeline`]. The host checks the
//! whole description before anything runs, and answers `unavailable`
//! for what this build doesn't do. Today that is everything but a
//! pipeline without sinks or steps (other than a matching `demux`)
//! whose source is
//!
//! - a [`plugin_pipe`] of `elementary-stream`, `rtp` or `mpeg-ts`
//!   tracks: the plugin writes frames or packets; or
//! - [`MediaSource::Rtsp`]: the host connects to the camera itself, under
//!   the instance's `[capabilities] network` rules (a `tcp` rule for the
//!   camera's address and port), with the credentials the endpoint's
//!   [`CredentialRef`] names in the instance config; or
//! - [`MediaSource::Http`] / [`MediaSource::Https`]: the same for an
//!   MJPEG camera (a `multipart/x-mixed-replace` stream of JPEGs, demuxed
//!   as `multipart-jpeg` if at all), with a `tcp` rule for `http` and an
//!   `https` rule for `https`, and basic or digest auth when the camera
//!   asks for it (`401`) from its own origin. A LAN camera's self-signed
//!   certificate is pinned on first use under the device id.
//!
//! Any `snapshot` source is served: [`SnapshotSource::Http`] /
//! [`SnapshotSource::Https`] name the camera's own JPEG snapshot URL
//! (the same network rules, auth and pin as an MJPEG source; the answer
//! must be a JPEG of at most 4 MiB); without one ([`SnapshotSource::FromStream`]
//! or `None`) the host takes the still from the stream (an MJPEG
//! stream's last JPEG, or an H.264 / H.265 keyframe as a one-frame MP4).
//!
//! Consumers read access units.
//!
//! Feed a pipe through the device's [`PipelineHandle`] ([`pipeline`]):
//! [`PipelineHandle::pipe`] gives one [`PipeWriter`] per track, and
//! dropping (or closing) the writer frees the track for another.
//! Write when the host said the source is wanted
//! ([`StreamingPlugin::on_demand_change`](crate::StreamingPlugin::on_demand_change)).
//!
//! ```ignore
//! use oxidhome_sdk::streaming::media::{self, AudioCodec, VideoCodec};
//!
//! // The camera streams RTSP itself (manifest: `tcp://192.168.1.0/24:554`).
//! fn setup_pipeline(&mut self, _device: String) -> Result<media::MediaPipeline, String> {
//!     Ok(media::MediaPipeline {
//!         source: media::MediaSource::Rtsp(media::NetworkEndpoint {
//!             host: "192.168.1.20".into(),
//!             port: None,
//!             path: "/stream1".into(),
//!             credential: Some(media::CredentialRef {
//!                 username_key: "camera.username".into(),
//!                 password_key: "camera.password".into(),
//!             }),
//!         }),
//!         steps: Vec::new(),
//!         sinks: Vec::new(),
//!         activation: media::ActivationPolicy::OnDemand,
//!         snapshot: None,
//!     })
//! }
//!
//! // Or the plugin feeds the frames.
//! fn setup_pipeline(&mut self, _device: String) -> Result<media::MediaPipeline, String> {
//!     Ok(media::plugin_pipe(
//!         vec![
//!             media::video_track(media::PipeFormat::ElementaryStream, VideoCodec::H264),
//!             media::audio_track(media::PipeFormat::ElementaryStream, AudioCodec::PcmMulaw),
//!         ],
//!         media::ActivationPolicy::OnDemand,
//!     ))
//! }
//! ```

pub use crate::bindings::oxidhome::plugin::host_media::{pipeline, start_pipeline};
pub use crate::bindings::oxidhome::plugin::media::*;

/// A passthrough pipeline fed by the plugin, one pipe per track (track
/// `i` of [`PipelineHandle::pipe`] is `tracks[i]`), with no steps,
/// sinks or snapshots.
#[must_use]
pub fn plugin_pipe(tracks: Vec<PipeTrack>, activation: ActivationPolicy) -> MediaPipeline {
    MediaPipeline {
        source: MediaSource::PluginPipe(PluginPipeConfig { tracks }),
        steps: Vec::new(),
        sinks: Vec::new(),
        activation,
        snapshot: None,
    }
}

/// A video pipe track with the host's defaults (90 kHz clock).
#[must_use]
pub fn video_track(format: PipeFormat, codec: VideoCodec) -> PipeTrack {
    PipeTrack {
        format,
        codec: MediaCodec::Video(codec),
        clock_rate: None,
        sample_rate: None,
        channels: None,
    }
}

/// An audio pipe track with the host's defaults. Set `sample_rate` for
/// AAC and PCM (`PipeTrack { sample_rate: Some(16_000), ..audio_track(..) }`),
/// and `clock_rate` for RTP.
#[must_use]
pub fn audio_track(format: PipeFormat, codec: AudioCodec) -> PipeTrack {
    PipeTrack {
        codec: MediaCodec::Audio(codec),
        ..video_track(format, VideoCodec::H264)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builders_fill_the_defaults() {
        let p = plugin_pipe(
            vec![
                video_track(PipeFormat::ElementaryStream, VideoCodec::H264),
                PipeTrack {
                    sample_rate: Some(16_000),
                    ..audio_track(PipeFormat::ElementaryStream, AudioCodec::PcmS16le)
                },
            ],
            ActivationPolicy::OnDemand,
        );
        let MediaSource::PluginPipe(cfg) = &p.source else {
            panic!("not a pipe");
        };
        assert!(matches!(
            cfg.tracks[0].codec,
            MediaCodec::Video(VideoCodec::H264)
        ));
        assert!(matches!(
            cfg.tracks[1].codec,
            MediaCodec::Audio(AudioCodec::PcmS16le)
        ));
        assert_eq!(cfg.tracks[1].sample_rate, Some(16_000));
        assert_eq!(cfg.tracks[1].clock_rate, None);
        assert!(p.steps.is_empty() && p.sinks.is_empty() && p.snapshot.is_none());
    }
}
