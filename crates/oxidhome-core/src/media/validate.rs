//! `validate_pipeline`: every check the WIT `media` interface documents,
//! run on a whole `media-pipeline` before the host acts on any of it
//! (ADR-0002).
//!
//! A malformed description is refused with `invalid-argument`. A
//! well-formed one asking for something this build can't do (an `http`
//! or `https` source demuxed as anything but `multipart-jpeg`, a
//! transcoding step, a sink other than the host's
//! own live view, motion activation) is refused with
//! `unavailable`, and only once the whole description passed the
//! `invalid-argument` checks, so a plugin sees the same answer whatever
//! the build.

use crate::host_impl::streaming_plugin::oxidhome::plugin::{media as wit, types};
use crate::native_policy::{endpoint, names, pipeline as bounds};

use super::hub::Codec;

/// Most tracks in a `plugin-pipe` source.
pub const MAX_PIPE_TRACKS: usize = 4;
/// The clock rates a track may declare, in Hz.
pub const CLOCK_RATE_RANGE: std::ops::RangeInclusive<u32> = 8_000..=192_000;
/// The clock of video tracks without one, and of every MPEG-TS track.
pub const VIDEO_CLOCK_HZ: u32 = 90_000;

/// How a pipe track's bytes are framed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    Rtp,
    MpegTs,
    ElementaryStream,
}

/// One validated pipe track.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackPlan {
    pub framing: Framing,
    pub codec: Codec,
    /// Hz of the track's timestamps.
    pub clock_rate: u32,
    pub sample_rate: Option<u32>,
    pub channels: Option<u8>,
}

/// A pipeline this host can run: a plugin-pipe source with these
/// tracks, or a network source the host opens.
#[derive(Debug, Clone)]
pub struct Plan {
    /// The plugin-pipe tracks; none for a network source, whose tracks
    /// come from the server.
    pub tracks: Vec<TrackPlan>,
    /// The network source.
    pub network: Option<NetworkPlan>,
    /// The camera's own snapshot URL (`snapshot-source::http` /
    /// `https`); none takes snapshots from the stream.
    pub snapshot: Option<NetworkPlan>,
    /// `on-demand` (else `always`).
    pub on_demand: bool,
}

/// A network source or snapshot URL the host opens.
#[derive(Debug, Clone)]
pub struct NetworkPlan {
    pub scheme: Scheme,
    pub endpoint: wit::NetworkEndpoint,
}

/// The scheme of a network source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Rtsp,
    /// `http://`: MJPEG (`multipart/x-mixed-replace`) for a source,
    /// one JPEG for a snapshot.
    Http,
    /// The same over `https://`.
    Https,
}

/// Every `credential-ref` of `pipeline`: its source's and its snapshot's.
pub fn credential_refs(pipeline: &wit::MediaPipeline) -> impl Iterator<Item = &wit::CredentialRef> {
    let source = match &pipeline.source {
        wit::MediaSource::Rtsp(ep) | wit::MediaSource::Http(ep) | wit::MediaSource::Https(ep) => {
            Some(ep)
        }
        wit::MediaSource::PluginPipe(_) => None,
    };
    let snapshot = match &pipeline.snapshot {
        Some(wit::SnapshotSource::Http(ep) | wit::SnapshotSource::Https(ep)) => Some(ep),
        _ => None,
    };
    source
        .into_iter()
        .chain(snapshot)
        .filter_map(|ep| ep.credential.as_ref())
}

/// Check `pipeline` and, when this build can run it, say how.
///
/// # Errors
///
/// `invalid-argument` for a description the WIT forbids, `unavailable`
/// for a valid one this build can't run.
pub fn validate_pipeline(pipeline: &wit::MediaPipeline) -> Result<Plan, types::Error> {
    let mut check = Check::default();
    check.run(pipeline);
    if let Some(msg) = check.invalid {
        return Err(types::Error::InvalidArgument(msg));
    }
    if let Some(msg) = check.unavailable {
        return Err(types::Error::Unavailable(msg));
    }
    let network = match &pipeline.source {
        wit::MediaSource::Rtsp(endpoint) => Some((Scheme::Rtsp, endpoint)),
        wit::MediaSource::Http(endpoint) => Some((Scheme::Http, endpoint)),
        wit::MediaSource::Https(endpoint) => Some((Scheme::Https, endpoint)),
        wit::MediaSource::PluginPipe(_) => None,
    }
    .map(|(scheme, endpoint)| NetworkPlan {
        scheme,
        endpoint: endpoint.clone(),
    });
    let snapshot = match &pipeline.snapshot {
        Some(wit::SnapshotSource::Http(endpoint)) => Some((Scheme::Http, endpoint)),
        Some(wit::SnapshotSource::Https(endpoint)) => Some((Scheme::Https, endpoint)),
        Some(wit::SnapshotSource::FromStream) | None => None,
    }
    .map(|(scheme, endpoint)| NetworkPlan {
        scheme,
        endpoint: endpoint.clone(),
    });
    Ok(Plan {
        tracks: check.tracks,
        network,
        snapshot,
        on_demand: pipeline.activation == wit::ActivationPolicy::OnDemand,
    })
}

/// The first problem of each kind, in description order.
#[derive(Default)]
struct Check {
    invalid: Option<String>,
    unavailable: Option<String>,
    tracks: Vec<TrackPlan>,
}

impl Check {
    fn invalid(&mut self, msg: impl std::fmt::Display) {
        self.invalid.get_or_insert_with(|| msg.to_string());
    }

    fn unavailable(&mut self, msg: impl std::fmt::Display) {
        self.unavailable.get_or_insert_with(|| msg.to_string());
    }

    fn bound<E: std::fmt::Display>(&mut self, what: &str, result: Result<(), E>) {
        if let Err(e) = result {
            self.invalid(format!("{what}: {e}"));
        }
    }

    fn run(&mut self, p: &wit::MediaPipeline) {
        self.bound(
            "pipeline",
            bounds::validate_pipeline_size(p.steps.len(), p.sinks.len()),
        );
        // Over the bounds the answer is known: don't walk the lists.
        if self.invalid.is_some() {
            return;
        }
        self.source(&p.source);
        if self.invalid.is_some() {
            return;
        }
        for step in &p.steps {
            self.step(step, &p.source);
        }
        self.sinks(&p.sinks);
        if p.activation == wit::ActivationPolicy::MotionTriggered {
            self.unavailable("this host has no motion-triggered activation");
        }
        if let Some(wit::SnapshotSource::Http(ep) | wit::SnapshotSource::Https(ep)) = &p.snapshot {
            self.endpoint("snapshot", ep);
        }
    }

    fn endpoint(&mut self, what: &str, ep: &wit::NetworkEndpoint) {
        self.bound(
            &format!("{what} endpoint"),
            endpoint::validate_endpoint(&ep.host, ep.port, &ep.path),
        );
        if let Some(cred) = &ep.credential
            && (cred.username_key.is_empty() || cred.password_key.is_empty())
        {
            self.invalid(format!("{what} credential: a config key is empty"));
        }
    }

    fn source(&mut self, source: &wit::MediaSource) {
        match source {
            wit::MediaSource::Rtsp(ep)
            | wit::MediaSource::Http(ep)
            | wit::MediaSource::Https(ep) => self.endpoint("source", ep),
            wit::MediaSource::PluginPipe(cfg) => self.pipe(cfg),
        }
    }

    fn pipe(&mut self, cfg: &wit::PluginPipeConfig) {
        if cfg.tracks.is_empty() || cfg.tracks.len() > MAX_PIPE_TRACKS {
            self.invalid(format!(
                "plugin-pipe has {} tracks; 1..={MAX_PIPE_TRACKS} allowed",
                cfg.tracks.len()
            ));
            return;
        }
        let video = cfg
            .tracks
            .iter()
            .filter(|t| matches!(t.codec, wit::MediaCodec::Video(_)))
            .count();
        if video > 1 {
            self.invalid("plugin-pipe has more than one video track");
        }
        for (i, track) in cfg.tracks.iter().enumerate() {
            if let Some(plan) = self.track(i, track) {
                self.tracks.push(plan);
            }
        }
    }

    fn track(&mut self, i: usize, t: &wit::PipeTrack) -> Option<TrackPlan> {
        let what = format!("track {i}");
        let codec = codec(t.codec);
        if let Some(rate) = t.clock_rate
            && !CLOCK_RATE_RANGE.contains(&rate)
        {
            self.invalid(format!(
                "{what}: clock rate {rate} is outside {}..={}",
                CLOCK_RATE_RANGE.start(),
                CLOCK_RATE_RANGE.end()
            ));
        }
        if codec.is_video() && (t.sample_rate.is_some() || t.channels.is_some()) {
            self.invalid(format!(
                "{what}: sample rate and channels are for audio tracks"
            ));
        }
        self.bound(&what, bounds::validate_audio(t.sample_rate, t.channels));
        let framing = match t.format {
            wit::PipeFormat::Rtp => Framing::Rtp,
            wit::PipeFormat::MpegTs => Framing::MpegTs,
            wit::PipeFormat::ElementaryStream => Framing::ElementaryStream,
        };
        if framing == Framing::Rtp && t.clock_rate.is_none() {
            self.invalid(format!("{what}: rtp needs a clock rate"));
        }
        if matches!(codec, Codec::Aac | Codec::PcmS16le) && t.sample_rate.is_none() {
            self.invalid(format!("{what}: {codec:?} needs a sample rate"));
        }
        let served = match framing {
            Framing::ElementaryStream => matches!(
                codec,
                Codec::H264
                    | Codec::H265
                    | Codec::Mjpeg
                    | Codec::PcmS16le
                    | Codec::PcmMulaw
                    | Codec::PcmAlaw
            ),
            Framing::Rtp => matches!(
                codec,
                Codec::H264
                    | Codec::H265
                    | Codec::PcmMulaw
                    | Codec::PcmAlaw
                    | Codec::Opus
                    | Codec::Aac
            ),
            Framing::MpegTs => matches!(codec, Codec::H264 | Codec::H265 | Codec::Aac),
        };
        if !served {
            self.unavailable(format!(
                "{what}: this host can't take {codec:?} as {framing:?}"
            ));
        }
        let clock_rate = match framing {
            Framing::MpegTs => VIDEO_CLOCK_HZ,
            _ => t
                .clock_rate
                .or_else(|| default_clock(codec, t.sample_rate))?,
        };
        Some(TrackPlan {
            framing,
            codec,
            clock_rate,
            sample_rate: t.sample_rate,
            channels: t.channels,
        })
    }

    fn step(&mut self, step: &wit::PipelineStep, source: &wit::MediaSource) {
        let cant = "this host has no decoder, encoder or video filter";
        match step {
            wit::PipelineStep::Demux(container) => self.demux(*container, source),
            wit::PipelineStep::DecodeVideo => self.unavailable(cant),
            wit::PipelineStep::EncodeVideo(p) => {
                self.bound(
                    "encode-video",
                    bounds::validate_encode(p.bitrate_kbps, p.keyframe_interval),
                );
                self.unavailable(cant);
            }
            wit::PipelineStep::TranscodeAudio(p) => {
                self.bound(
                    "transcode-audio",
                    bounds::validate_audio(p.sample_rate, p.channels),
                );
                self.unavailable("this host has no audio transcoder");
            }
            wit::PipelineStep::Filter(f) => {
                let r = match f {
                    wit::VideoFilter::Scale(s) => bounds::validate_frame_size(s.width, s.height),
                    // The rectangle's fit is checked against the frame it
                    // applies to, which only a running pipeline knows.
                    wit::VideoFilter::Crop(c) => bounds::validate_frame_size(c.width, c.height),
                    wit::VideoFilter::Rotate(_) => Ok(()),
                    wit::VideoFilter::MaxFramerate(fps) => bounds::validate_framerate(*fps),
                };
                self.bound("filter", r);
                self.unavailable(cant);
            }
            wit::PipelineStep::InferenceTap(tap) => {
                self.bound("inference-tap", names::validate_model_name(&tap.model));
                if let Some(v) = &tap.model_version {
                    self.bound("inference-tap", names::validate_model_version(v));
                }
                if let Some(fps) = tap.fps {
                    self.bound("inference-tap", bounds::validate_framerate(fps));
                }
                self.bound(
                    "inference-tap",
                    bounds::validate_preprocessing_len(tap.preprocessing.len()),
                );
                if self.invalid.is_some() {
                    return;
                }
                for pre in &tap.preprocessing {
                    let r = match pre {
                        wit::PreprocessingStep::Resize(s)
                        | wit::PreprocessingStep::Letterbox(s) => {
                            bounds::validate_frame_size(s.width, s.height)
                        }
                        wit::PreprocessingStep::Normalize((mean, std)) => {
                            bounds::validate_normalize(*mean, *std)
                        }
                        wit::PreprocessingStep::ToRgb | wit::PreprocessingStep::ToBgr => Ok(()),
                    };
                    self.bound("inference-tap", r);
                }
                self.unavailable("this host has no inference runtime");
            }
        }
    }

    fn demux(&mut self, container: wit::ContainerFormat, source: &wit::MediaSource) {
        use wit::ContainerFormat as C;
        let ok = match source {
            wit::MediaSource::Rtsp(_) => container == C::Rtp,
            wit::MediaSource::Http(_) | wit::MediaSource::Https(_) => container != C::Rtp,
            wit::MediaSource::PluginPipe(cfg) => cfg.tracks.iter().any(|t| {
                matches!(
                    (container, t.format),
                    (C::Rtp, wit::PipeFormat::Rtp) | (C::MpegTs, wit::PipeFormat::MpegTs)
                )
            }),
        };
        if !ok {
            self.invalid(format!(
                "demux({container:?}) doesn't match the source's framing"
            ));
        } else if matches!(
            source,
            wit::MediaSource::Http(_) | wit::MediaSource::Https(_)
        ) && container != C::MultipartJpeg
        {
            self.unavailable(format!(
                "this host takes http sources as multipart-jpeg only, not {container:?}"
            ));
        }
    }

    fn sinks(&mut self, sinks: &[wit::OutputSink]) {
        for (i, sink) in sinks.iter().enumerate() {
            if sinks[..i].iter().any(|s| same_sink(s, sink)) {
                self.invalid(format!("sink {i} repeats an earlier sink"));
            }
            match sink {
                wit::OutputSink::Rtsp(name) | wit::OutputSink::Hls(name) => {
                    self.bound("sink", names::validate_sink_name(name));
                    self.unavailable("this host has no rtsp or hls server yet");
                }
                wit::OutputSink::RecordToStorage(profile) => {
                    self.bound("sink", names::validate_recording_profile(profile));
                    self.unavailable("this host can't record yet");
                }
                wit::OutputSink::Webrtc => self.unavailable("this host has no WebRTC"),
                wit::OutputSink::Talkback(_) => {
                    self.unavailable("this host has no talkback (it needs WebRTC)");
                }
            }
        }
    }
}

fn same_sink(a: &wit::OutputSink, b: &wit::OutputSink) -> bool {
    use wit::OutputSink as S;
    match (a, b) {
        (S::Rtsp(x), S::Rtsp(y))
        | (S::Hls(x), S::Hls(y))
        | (S::RecordToStorage(x), S::RecordToStorage(y)) => x == y,
        (S::Webrtc, S::Webrtc) | (S::Talkback(_), S::Talkback(_)) => true,
        _ => false,
    }
}

/// The internal codec of a WIT `media-codec`.
#[must_use]
pub fn codec(c: wit::MediaCodec) -> Codec {
    use wit::{AudioCodec as A, MediaCodec as M, VideoCodec as V};
    match c {
        M::Video(V::H264) => Codec::H264,
        M::Video(V::H265) => Codec::H265,
        M::Video(V::Vp8) => Codec::Vp8,
        M::Video(V::Vp9) => Codec::Vp9,
        M::Video(V::Av1) => Codec::Av1,
        M::Video(V::Mjpeg) => Codec::Mjpeg,
        M::Audio(A::Aac) => Codec::Aac,
        M::Audio(A::Opus) => Codec::Opus,
        M::Audio(A::PcmS16le) => Codec::PcmS16le,
        M::Audio(A::PcmMulaw) => Codec::PcmMulaw,
        M::Audio(A::PcmAlaw) => Codec::PcmAlaw,
        M::Audio(A::G722) => Codec::G722,
    }
}

/// A track's clock when it names none: 90 kHz for video, else the sample
/// rate, else the codec's fixed rate. `None` when there is none (the
/// codec needs a sample rate, which is reported as invalid).
fn default_clock(codec: Codec, sample_rate: Option<u32>) -> Option<u32> {
    if codec.is_video() {
        return Some(VIDEO_CLOCK_HZ);
    }
    sample_rate.or(match codec {
        Codec::PcmMulaw | Codec::PcmAlaw | Codec::G722 => Some(8_000),
        Codec::Opus => Some(48_000),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use wit::{
        ActivationPolicy, AudioCodec, MediaCodec, MediaPipeline, MediaSource, NetworkEndpoint,
        OutputSink, PipeFormat, PipeTrack, PluginPipeConfig, SnapshotSource, VideoCodec,
    };

    fn track(format: PipeFormat, codec: MediaCodec) -> PipeTrack {
        PipeTrack {
            format,
            codec,
            clock_rate: matches!(format, PipeFormat::Rtp).then_some(90_000),
            sample_rate: None,
            channels: None,
        }
    }

    fn h264(format: PipeFormat) -> PipeTrack {
        track(format, MediaCodec::Video(VideoCodec::H264))
    }

    fn pcmu(format: PipeFormat) -> PipeTrack {
        PipeTrack {
            clock_rate: matches!(format, PipeFormat::Rtp).then_some(8_000),
            ..track(format, MediaCodec::Audio(AudioCodec::PcmMulaw))
        }
    }

    fn pipe(tracks: Vec<PipeTrack>) -> MediaPipeline {
        MediaPipeline {
            source: MediaSource::PluginPipe(PluginPipeConfig { tracks }),
            steps: Vec::new(),
            sinks: Vec::new(),
            activation: ActivationPolicy::OnDemand,
            snapshot: None,
        }
    }

    fn kind(r: &Result<Plan, types::Error>) -> &'static str {
        match r {
            Ok(_) => "ok",
            Err(types::Error::InvalidArgument(_)) => "invalid",
            Err(types::Error::Unavailable(_)) => "unavailable",
            Err(_) => "other",
        }
    }

    #[test]
    fn plan_of_a_served_pipe() {
        let p = pipe(vec![
            h264(PipeFormat::ElementaryStream),
            pcmu(PipeFormat::ElementaryStream),
        ]);
        let plan = validate_pipeline(&p).unwrap();
        assert!(plan.on_demand);
        assert_eq!(plan.tracks[0].clock_rate, 90_000);
        assert_eq!(plan.tracks[1].clock_rate, 8_000);
        assert_eq!(plan.tracks[1].framing, Framing::ElementaryStream);
    }

    #[test]
    fn invalid_wins_over_unavailable() {
        let mut p = pipe(vec![h264(PipeFormat::ElementaryStream)]);
        p.sinks = vec![OutputSink::Webrtc, OutputSink::Rtsp("../x".into())];
        assert_eq!(kind(&validate_pipeline(&p)), "invalid");
        p.sinks = vec![OutputSink::Webrtc, OutputSink::Rtsp("main".into())];
        assert_eq!(kind(&validate_pipeline(&p)), "unavailable");
    }

    #[test]
    fn snapshot_sources_are_served() {
        let mut p = pipe(vec![h264(PipeFormat::ElementaryStream)]);
        p.snapshot = Some(SnapshotSource::FromStream);
        assert!(validate_pipeline(&p).unwrap().snapshot.is_none());
        let ep = |path: &str| NetworkEndpoint {
            host: "cam.local".into(),
            port: None,
            path: path.into(),
            credential: None,
        };
        p.snapshot = Some(SnapshotSource::Https(ep("/snap.jpg")));
        let plan = validate_pipeline(&p).unwrap().snapshot.unwrap();
        assert_eq!(plan.scheme, Scheme::Https);
        assert_eq!(plan.endpoint.path, "/snap.jpg");
        p.snapshot = Some(SnapshotSource::Http(ep("snap.jpg")));
        assert_eq!(kind(&validate_pipeline(&p)), "invalid");
    }
}
