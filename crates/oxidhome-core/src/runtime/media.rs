//! `host-media` and the `media` resources for streaming instances
//! (Phase 9): the plugin side of [`crate::media`].
//!
//! A pipeline runs for a device the instance registered with
//! `video-stream` or `audio-stream`, one per device. The host also starts
//! one from the plugin's `setup-pipeline` export when such a device is
//! registered, and tells the plugin when a pipe source is needed
//! (`on-demand-change`); [`PluginState::media`] queues both calls and the
//! supervisor makes them between other calls
//! (`PluginInstance::drain_media_calls`).

use wasmtime::component::{HasSelf, Linker, Resource};

use super::state::PluginState;
use crate::host_impl::plugin::oxidhome::plugin::capabilities::CapabilitySpec;
use crate::host_impl::streaming_plugin::oxidhome::plugin::{host_media, media, types};
use crate::media::pipeline::{StartError, WriteError};
use crate::media::source::{NetworkSource, SourceEnv};
use crate::media::validate::{NetworkPlan, credential_refs, validate_pipeline};
use crate::media::{PipeWriter, PipelineHandle, TalkbackReader};
use crate::native_policy::pipeline::validate_pipe_write_len;

pub(super) fn add_to_linker(linker: &mut Linker<PluginState>) -> anyhow::Result<()> {
    media::add_to_linker::<PluginState, HasSelf<PluginState>>(linker, |state| state)?;
    host_media::add_to_linker::<PluginState, HasSelf<PluginState>>(linker, |state| state)?;
    Ok(())
}

/// Whether a device with these capabilities streams.
pub(crate) fn streams(capabilities: &[CapabilitySpec]) -> bool {
    capabilities
        .iter()
        .any(|c| matches!(c, CapabilitySpec::VideoStream | CapabilitySpec::AudioStream))
}

fn table_full(e: &wasmtime::component::ResourceTableError) -> types::Error {
    types::Error::Unavailable(format!("too many open handles: {e}"))
}

impl PluginState {
    /// Validate `pipeline` and start it for `device`, replacing the
    /// pipeline the device has when `replace`.
    ///
    /// # Errors
    ///
    /// `not-found` for a device this instance doesn't own,
    /// `invalid-argument` for one without a stream or (unless `replace`)
    /// with a pipeline, and whatever validation and the ceilings answer.
    pub(crate) fn start_pipeline_for(
        &mut self,
        device: &str,
        pipeline: media::MediaPipeline,
        replace: bool,
    ) -> Result<(), types::Error> {
        let meta = self
            .devices
            .get(&self.instance_id, &device.to_owned())
            .map_err(|_| types::Error::NotFound(format!("device {device} not registered")))?;
        if !streams(&meta.info.capabilities) {
            return Err(types::Error::InvalidArgument(format!(
                "device {device} has no video-stream or audio-stream capability"
            )));
        }
        if !replace && self.media.get(device).is_some() {
            return Err(types::Error::InvalidArgument(format!(
                "device {device} already has a pipeline (update it)"
            )));
        }
        let plan = validate_pipeline(&pipeline);
        if let Err(types::Error::InvalidArgument(_)) = plan {
            return plan.map(|_| ());
        }
        // Credential keys must name text now (the values are read again
        // at each connect): an `invalid-argument`, so before `unavailable`.
        for cred in credential_refs(&pipeline) {
            crate::media::source::credentials(&self.config, cred)
                .map_err(types::Error::InvalidArgument)?;
        }
        let plan = plan?;
        let config = std::sync::Arc::new(self.config.clone());
        let open = |network: &NetworkPlan| {
            NetworkSource::new(
                network.clone(),
                SourceEnv {
                    policy: std::sync::Arc::clone(&self.network),
                    tls: self.tls_client(),
                    config: std::sync::Arc::clone(&config),
                    device: device.to_owned(),
                },
            )
        };
        let source = plan.network.as_ref().map(open);
        let snapshot = plan.snapshot.as_ref().map(open);
        self.media
            .start(device, pipeline, plan, source, snapshot, self.clock.clone())
            .map_err(|StartError::Full(msg)| types::Error::Unavailable(msg))
    }

    /// React to a registered or updated device: ask for its pipeline when
    /// it streams, stop the one it has when it doesn't any more.
    pub(crate) fn media_device_changed(&mut self, device: &str, streams: bool) {
        if !super::network::is_streaming(self.manifest.plugin.world) {
            return;
        }
        if streams {
            self.media.request_setup(device);
        } else {
            self.media.stop(device);
        }
    }

    fn handle(&mut self, device: &str) -> Result<Resource<PipelineHandle>, types::Error> {
        self.table
            .push(PipelineHandle {
                device: device.to_owned(),
            })
            .map_err(|e| table_full(&e))
    }

    fn device_of(&self, handle: &Resource<PipelineHandle>) -> Result<String, types::Error> {
        self.table
            .get(handle)
            .map(|h| h.device.clone())
            .map_err(|e| types::Error::Internal(e.to_string()))
    }
}

impl host_media::Host for PluginState {
    async fn start_pipeline(
        &mut self,
        device: types::DeviceId,
        pipeline: media::MediaPipeline,
    ) -> Result<Resource<PipelineHandle>, types::Error> {
        self.start_pipeline_for(&device, pipeline, false)?;
        self.handle(&device).inspect_err(|_| {
            // No handle, no pipeline.
            self.media.stop(&device);
        })
    }

    async fn pipeline(
        &mut self,
        device: types::DeviceId,
    ) -> Result<Resource<PipelineHandle>, types::Error> {
        if self.media.get(&device).is_none() {
            return Err(types::Error::NotFound(format!(
                "device {device} has no pipeline"
            )));
        }
        self.handle(&device)
    }
}

impl media::Host for PluginState {}

impl media::HostPipelineHandle for PluginState {
    async fn stop(&mut self, handle: Resource<PipelineHandle>) {
        if let Ok(device) = self.device_of(&handle) {
            self.media.stop(&device);
        }
    }

    async fn update(
        &mut self,
        handle: Resource<PipelineHandle>,
        pipeline: media::MediaPipeline,
    ) -> Result<(), types::Error> {
        let device = self.device_of(&handle)?;
        if self.media.get(&device).is_none() {
            return Err(types::Error::NotFound(format!(
                "device {device} has no pipeline"
            )));
        }
        self.start_pipeline_for(&device, pipeline, true)
    }

    async fn pipe(
        &mut self,
        handle: Resource<PipelineHandle>,
        track: u8,
    ) -> Result<Resource<PipeWriter>, types::Error> {
        let device = self.device_of(&handle)?;
        let pipeline =
            self.media.get(&device).cloned().ok_or_else(|| {
                types::Error::NotFound(format!("device {device} has no pipeline"))
            })?;
        if pipeline.ended().is_some() {
            return Err(types::Error::Unavailable(
                "the pipeline failed (update restarts it)".into(),
            ));
        }
        pipeline
            .claim(track)
            .map_err(types::Error::InvalidArgument)?;
        self.table
            .push(PipeWriter {
                pipeline: std::sync::Arc::downgrade(&pipeline),
                track,
                open: true,
            })
            .map_err(|e| table_full(&e))
    }

    async fn status(&mut self, handle: Resource<PipelineHandle>) -> media::PipelineStatus {
        self.device_of(&handle)
            .ok()
            .and_then(|device| self.media.get(&device).map(|p| p.status()))
            .unwrap_or(media::PipelineStatus::Stopped)
    }

    async fn talkback(
        &mut self,
        handle: Resource<PipelineHandle>,
    ) -> Result<Option<Resource<TalkbackReader>>, types::Error> {
        let device = self.device_of(&handle)?;
        if self.media.get(&device).is_none() {
            return Err(types::Error::NotFound(format!(
                "device {device} has no pipeline"
            )));
        }
        Err(types::Error::Unavailable(
            "this host has no talkback (it needs WebRTC)".into(),
        ))
    }

    async fn drop(&mut self, handle: Resource<PipelineHandle>) -> wasmtime::Result<()> {
        self.table.delete(handle)?;
        Ok(())
    }
}

/// One write into `writer`'s track: `frame` is `(pts, keyframe)` for
/// `write-frame`.
fn feed(
    state: &PluginState,
    writer: &Resource<PipeWriter>,
    frame: Option<(u64, bool)>,
    data: &[u8],
) -> Result<(), types::Error> {
    validate_pipe_write_len(data.len())
        .map_err(|e| types::Error::InvalidArgument(e.to_string()))?;
    let w = state
        .table
        .get(writer)
        .map_err(|e| types::Error::Internal(e.to_string()))?;
    if !w.open {
        return Err(types::Error::InvalidArgument("the writer is closed".into()));
    }
    let Some(pipeline) = w.pipeline.upgrade() else {
        return Err(types::Error::Unavailable("the pipeline stopped".into()));
    };
    pipeline.feed(w.track, frame, data).map_err(|e| match e {
        WriteError::Refused(e) => types::Error::InvalidArgument(e.to_string()),
        WriteError::Ended(msg) => types::Error::Unavailable(msg),
    })
}

impl media::HostPipeWriter for PluginState {
    async fn write(
        &mut self,
        writer: Resource<PipeWriter>,
        data: Vec<u8>,
    ) -> Result<u64, types::Error> {
        feed(self, &writer, None, &data)?;
        Ok(data.len() as u64)
    }

    async fn write_frame(
        &mut self,
        writer: Resource<PipeWriter>,
        frame: media::MediaFrame,
    ) -> Result<(), types::Error> {
        feed(
            self,
            &writer,
            Some((frame.pts, frame.keyframe)),
            &frame.data,
        )
    }

    async fn close(&mut self, writer: Resource<PipeWriter>) {
        if let Ok(w) = self.table.get_mut(&writer)
            && std::mem::take(&mut w.open)
            && let Some(pipeline) = w.pipeline.upgrade()
        {
            pipeline.release(w.track);
        }
    }

    async fn drop(&mut self, writer: Resource<PipeWriter>) -> wasmtime::Result<()> {
        // Dropping the host side releases the track.
        self.table.delete(writer)?;
        Ok(())
    }
}

impl media::HostTalkbackReader for PluginState {
    async fn read(
        &mut self,
        _reader: Resource<TalkbackReader>,
        _max: u32,
    ) -> Result<Vec<media::MediaFrame>, types::Error> {
        Err(types::Error::Unavailable(
            "this host has no talkback".into(),
        ))
    }

    async fn subscribe(
        &mut self,
        _reader: Resource<TalkbackReader>,
    ) -> wasmtime::Result<Resource<wasmtime_wasi::p2::DynPollable>> {
        Err(wasmtime::format_err!("this host has no talkback reader"))
    }

    async fn drop(&mut self, reader: Resource<TalkbackReader>) -> wasmtime::Result<()> {
        self.table.delete(reader)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::host_impl::plugin::oxidhome::plugin::devices::DeviceInfo;
    use crate::host_impl::plugin::oxidhome::plugin::host_devices::Host as _;
    use crate::host_impl::streaming_plugin::oxidhome::plugin::host_media::Host as _;
    use crate::host_impl::streaming_plugin::oxidhome::plugin::media::{
        ActivationPolicy, AudioCodec, AudioParams, ContainerFormat, CredentialRef, EncodeParams,
        FrameSize, HostPipeWriter as _, HostPipelineHandle as _, InferenceTapConfig, MediaCodec,
        MediaFrame, MediaPipeline, MediaSource, NetworkEndpoint, OutputSink, PipeFormat, PipeTrack,
        PipelineStatus, PipelineStep, PluginPipeConfig, PreprocessingStep, Rotation,
        SnapshotSource, TapPoint, VideoCodec, VideoFilter,
    };
    use crate::media::MediaRegistry;
    use crate::media::pipeline::MediaCall;
    use crate::media::validate::MAX_PIPE_TRACKS;
    use crate::native_policy::pipeline::{
        MAX_PIPE_WRITE_BYTES, MAX_PIPELINE_SINKS, MAX_PIPELINE_STEPS,
    };
    use crate::runtime::InstanceRegistry;
    use crate::state::{DeviceRegistry, EventBus, ServiceRegistry};

    fn state(
        instance_id: &str,
        devices: &Arc<DeviceRegistry>,
        media: &Arc<MediaRegistry>,
    ) -> PluginState {
        networked(
            instance_id,
            devices,
            media,
            oxidhome_manifest::InstanceConfig::new(),
            &[],
        )
    }

    /// A state with this config, granted these `network` rules.
    fn networked(
        instance_id: &str,
        devices: &Arc<DeviceRegistry>,
        media: &Arc<MediaRegistry>,
        config: oxidhome_manifest::InstanceConfig,
        rules: &[String],
    ) -> PluginState {
        use oxidhome_manifest::{
            CapabilitiesSection, PluginManifest, PluginSection, RestartPolicy, RuntimeSection,
            World,
        };
        let manifest = PluginManifest {
            manifest_version: 1,
            plugin: PluginSection {
                id: "test.media".into(),
                name: "test.media".into(),
                version: semver::Version::new(0, 1, 0),
                authors: Vec::new(),
                description: None,
                source: None,
                license: None,
                keywords: Vec::new(),
                world: World::StreamingPlugin,
                sdk_version: semver::Version::new(0, 1, 0),
            },
            runtime: RuntimeSection {
                wasm: "plugin.wasm".into(),
                singleton: false,
                tick_interval_ms: None,
                restart: RestartPolicy::default(),
            },
            capabilities: CapabilitiesSection {
                declares_devices: vec!["video-stream".into(), "switch".into()],
                network: rules.iter().map(|r| r.parse().expect("rule")).collect(),
                ..CapabilitiesSection::default()
            },
            config: std::collections::BTreeMap::new(),
            ui: None,
        };
        let db = || Arc::new(crate::state::Db::open_in_memory().expect("db"));
        PluginState::new(
            instance_id,
            "test.media",
            Arc::new(manifest),
            crate::Actor::plugin(instance_id),
            config,
            Arc::clone(devices),
            Arc::new(crate::state::DeviceStateStore::new()),
            Arc::new(EventBus::new()),
            Arc::new(crate::state::KvStore::new(db())),
            Arc::new(crate::state::EventLog::new(db())),
            Arc::new(crate::state::BlobStore::new(db(), None)),
            Arc::new(ServiceRegistry::new()),
            Arc::new(InstanceRegistry::new()),
        )
        .with_network_access(
            Arc::new(crate::runtime::network::TlsClient::new(Arc::new(
                crate::state::TlsPinStore::detached(),
            ))),
            None,
        )
        .with_media(Arc::clone(media))
    }

    async fn device(state: &mut PluginState, local: &str, capability: CapabilitySpec) -> String {
        state
            .register_device(DeviceInfo {
                local_id: local.into(),
                name: local.into(),
                manufacturer: None,
                model: None,
                firmware: None,
                capabilities: vec![capability],
                initial_state: Vec::new(),
                metadata: Vec::new(),
            })
            .await
            .expect("register")
    }

    /// A state with one camera, and the camera's id.
    async fn camera() -> (PluginState, String, Arc<MediaRegistry>) {
        let media = Arc::new(MediaRegistry::new());
        let mut st = state("inst-a", &Arc::new(DeviceRegistry::new()), &media);
        let cam = device(&mut st, "cam", CapabilitySpec::VideoStream).await;
        (st, cam, media)
    }

    fn h264_es() -> PipeTrack {
        PipeTrack {
            format: PipeFormat::ElementaryStream,
            codec: MediaCodec::Video(VideoCodec::H264),
            clock_rate: None,
            sample_rate: None,
            channels: None,
        }
    }

    fn pcmu_es() -> PipeTrack {
        PipeTrack {
            codec: MediaCodec::Audio(AudioCodec::PcmMulaw),
            ..h264_es()
        }
    }

    fn pipe(tracks: Vec<PipeTrack>) -> MediaPipeline {
        MediaPipeline {
            source: MediaSource::PluginPipe(PluginPipeConfig { tracks }),
            steps: Vec::new(),
            sinks: Vec::new(),
            activation: ActivationPolicy::Always,
            snapshot: None,
        }
    }

    fn good() -> MediaPipeline {
        pipe(vec![h264_es(), pcmu_es()])
    }

    fn ep() -> NetworkEndpoint {
        NetworkEndpoint {
            host: "camera.lan".into(),
            port: Some(554),
            path: "/stream1?x=1".into(),
            credential: Some(CredentialRef {
                username_key: "user".into(),
                password_key: "password".into(),
            }),
        }
    }

    fn with(f: impl FnOnce(&mut MediaPipeline)) -> MediaPipeline {
        let mut p = good();
        f(&mut p);
        p
    }

    fn step(s: PipelineStep) -> MediaPipeline {
        with(|p| p.steps = vec![s])
    }

    fn sink(s: OutputSink) -> MediaPipeline {
        with(|p| p.sinks = vec![s])
    }

    fn track(f: impl FnOnce(&mut PipeTrack)) -> MediaPipeline {
        let mut t = pcmu_es();
        f(&mut t);
        pipe(vec![h264_es(), t])
    }

    fn tap(f: impl FnOnce(&mut InferenceTapConfig)) -> MediaPipeline {
        let mut c = InferenceTapConfig {
            model: "yolo".into(),
            model_version: Some("8.1".into()),
            fps: Some(5.0),
            tap_point: TapPoint::PostDecode,
            event_topic: "detections".into(),
            preprocessing: vec![PreprocessingStep::Resize(FrameSize {
                width: 640,
                height: 640,
            })],
        };
        f(&mut c);
        step(PipelineStep::InferenceTap(c))
    }

    fn kind(r: &Result<(), types::Error>) -> &'static str {
        match r {
            Ok(()) => "ok",
            Err(types::Error::InvalidArgument(_)) => "invalid-argument",
            Err(types::Error::Unavailable(_)) => "unavailable",
            Err(types::Error::NotFound(_)) => "not-found",
            Err(_) => "other",
        }
    }

    /// Every branch of `validate_pipeline`, through `start-pipeline`.
    #[allow(clippy::too_many_lines)] // One table.
    #[tokio::test]
    async fn start_pipeline_validates_every_field() {
        let size = FrameSize {
            width: 640,
            height: 480,
        };
        let cases: Vec<(&str, MediaPipeline, &str)> = vec![
            ("served pipe", good(), "ok"),
            (
                "too many steps",
                with(|p| p.steps = vec![PipelineStep::DecodeVideo; MAX_PIPELINE_STEPS + 1]),
                "invalid-argument",
            ),
            (
                "too many sinks",
                with(|p| {
                    p.sinks = (0..=MAX_PIPELINE_SINKS)
                        .map(|i| OutputSink::Hls(format!("s{i}")))
                        .collect();
                }),
                "invalid-argument",
            ),
            ("no tracks", pipe(Vec::new()), "invalid-argument"),
            (
                "too many tracks",
                pipe(vec![pcmu_es(); MAX_PIPE_TRACKS + 1]),
                "invalid-argument",
            ),
            (
                "two video tracks",
                pipe(vec![h264_es(), h264_es()]),
                "invalid-argument",
            ),
            (
                "clock rate too low",
                track(|t| t.clock_rate = Some(7_999)),
                "invalid-argument",
            ),
            (
                "clock rate too high",
                track(|t| t.clock_rate = Some(192_001)),
                "invalid-argument",
            ),
            (
                "rtp without clock",
                track(|t| {
                    t.format = PipeFormat::Rtp;
                    t.clock_rate = None;
                }),
                "invalid-argument",
            ),
            (
                "audio fields on video",
                pipe(vec![PipeTrack {
                    channels: Some(1),
                    ..h264_es()
                }]),
                "invalid-argument",
            ),
            (
                "sample rate too low",
                track(|t| t.sample_rate = Some(7_999)),
                "invalid-argument",
            ),
            (
                "no channels",
                track(|t| t.channels = Some(0)),
                "invalid-argument",
            ),
            (
                "nine channels",
                track(|t| t.channels = Some(9)),
                "invalid-argument",
            ),
            (
                "pcm without sample rate",
                track(|t| t.codec = MediaCodec::Audio(AudioCodec::PcmS16le)),
                "invalid-argument",
            ),
            (
                "aac without sample rate",
                track(|t| t.codec = MediaCodec::Audio(AudioCodec::Aac)),
                "invalid-argument",
            ),
            (
                "demux not the framing",
                step(PipelineStep::Demux(ContainerFormat::Rtp)),
                "invalid-argument",
            ),
            (
                "rtsp bad host",
                with(|p| {
                    p.source = MediaSource::Rtsp(NetworkEndpoint {
                        host: "a b".into(),
                        ..ep()
                    });
                }),
                "invalid-argument",
            ),
            (
                "rtsp numeric host",
                with(|p| {
                    p.source = MediaSource::Rtsp(NetworkEndpoint {
                        host: "127.1".into(),
                        ..ep()
                    });
                }),
                "invalid-argument",
            ),
            (
                "rtsp port 0",
                with(|p| {
                    p.source = MediaSource::Rtsp(NetworkEndpoint {
                        port: Some(0),
                        ..ep()
                    });
                }),
                "invalid-argument",
            ),
            (
                "http relative path",
                with(|p| {
                    p.source = MediaSource::Http(NetworkEndpoint {
                        path: "x".into(),
                        ..ep()
                    });
                }),
                "invalid-argument",
            ),
            (
                "https fragment",
                with(|p| {
                    p.source = MediaSource::Https(NetworkEndpoint {
                        path: "/a#b".into(),
                        ..ep()
                    });
                }),
                "invalid-argument",
            ),
            (
                "http long path",
                with(|p| {
                    p.source = MediaSource::Http(NetworkEndpoint {
                        path: format!("/{}", "a".repeat(2048)),
                        ..ep()
                    });
                }),
                "invalid-argument",
            ),
            (
                "empty credential key",
                with(|p| {
                    p.source = MediaSource::Rtsp(NetworkEndpoint {
                        credential: Some(CredentialRef {
                            username_key: String::new(),
                            password_key: "p".into(),
                        }),
                        ..ep()
                    });
                }),
                "invalid-argument",
            ),
            (
                "rtsp demuxed as mp4",
                with(|p| {
                    p.source = MediaSource::Rtsp(ep());
                    p.steps = vec![PipelineStep::Demux(ContainerFormat::Mp4)];
                }),
                "invalid-argument",
            ),
            (
                "bitrate",
                step(PipelineStep::EncodeVideo(EncodeParams {
                    codec: VideoCodec::H264,
                    bitrate_kbps: Some(15),
                    keyframe_interval: None,
                })),
                "invalid-argument",
            ),
            (
                "keyframe interval",
                step(PipelineStep::EncodeVideo(EncodeParams {
                    codec: VideoCodec::H264,
                    bitrate_kbps: None,
                    keyframe_interval: Some(1_001),
                })),
                "invalid-argument",
            ),
            (
                "transcode rate",
                step(PipelineStep::TranscodeAudio(AudioParams {
                    codec: AudioCodec::Opus,
                    sample_rate: Some(1),
                    channels: None,
                })),
                "invalid-argument",
            ),
            (
                "scale to zero",
                step(PipelineStep::Filter(VideoFilter::Scale(FrameSize {
                    width: 0,
                    height: 1,
                }))),
                "invalid-argument",
            ),
            (
                "crop too big",
                step(PipelineStep::Filter(VideoFilter::Crop(media::CropRect {
                    x: 0,
                    y: 0,
                    width: 8_193,
                    height: 1,
                }))),
                "invalid-argument",
            ),
            (
                "framerate zero",
                step(PipelineStep::Filter(VideoFilter::MaxFramerate(0.0))),
                "invalid-argument",
            ),
            (
                "framerate NaN",
                step(PipelineStep::Filter(VideoFilter::MaxFramerate(f32::NAN))),
                "invalid-argument",
            ),
            (
                "framerate 121",
                step(PipelineStep::Filter(VideoFilter::MaxFramerate(121.0))),
                "invalid-argument",
            ),
            (
                "model path",
                tap(|c| c.model = "../yolo".into()),
                "invalid-argument",
            ),
            (
                "model version",
                tap(|c| c.model_version = Some("1..2".into())),
                "invalid-argument",
            ),
            ("tap fps", tap(|c| c.fps = Some(-1.0)), "invalid-argument"),
            (
                "tap steps",
                tap(|c| c.preprocessing = vec![PreprocessingStep::ToRgb; 9]),
                "invalid-argument",
            ),
            (
                "letterbox size",
                tap(|c| {
                    c.preprocessing = vec![PreprocessingStep::Letterbox(FrameSize {
                        width: 1,
                        height: 9_000,
                    })];
                }),
                "invalid-argument",
            ),
            (
                "normalize std",
                tap(|c| c.preprocessing = vec![PreprocessingStep::Normalize((0.5, 0.0))]),
                "invalid-argument",
            ),
            (
                "sink name",
                sink(OutputSink::Rtsp("Main".into())),
                "invalid-argument",
            ),
            (
                "hls path",
                sink(OutputSink::Hls("a/b".into())),
                "invalid-argument",
            ),
            (
                "profile path",
                sink(OutputSink::RecordToStorage("../x".into())),
                "invalid-argument",
            ),
            (
                "repeated sink",
                with(|p| p.sinks = vec![OutputSink::Webrtc, OutputSink::Webrtc]),
                "invalid-argument",
            ),
            (
                "snapshot endpoint",
                with(|p| {
                    p.snapshot = Some(SnapshotSource::Https(NetworkEndpoint {
                        port: Some(0),
                        ..ep()
                    }));
                }),
                "invalid-argument",
            ),
            (
                "invalid beats unavailable",
                with(|p| {
                    p.sinks = vec![OutputSink::Webrtc];
                    p.steps = vec![PipelineStep::Filter(VideoFilter::Scale(FrameSize {
                        width: 0,
                        height: 0,
                    }))];
                }),
                "invalid-argument",
            ),
            (
                "rtsp source",
                with(|p| {
                    p.source = MediaSource::Rtsp(NetworkEndpoint {
                        credential: None,
                        ..ep()
                    });
                    p.steps = vec![PipelineStep::Demux(ContainerFormat::Rtp)];
                }),
                "ok",
            ),
            (
                "rtsp credential not in the config",
                with(|p| p.source = MediaSource::Rtsp(ep())),
                "invalid-argument",
            ),
            (
                "http source",
                with(|p| {
                    p.source = MediaSource::Http(NetworkEndpoint {
                        credential: None,
                        ..ep()
                    });
                    p.steps = vec![PipelineStep::Demux(ContainerFormat::MultipartJpeg)];
                }),
                "ok",
            ),
            (
                "https source",
                with(|p| {
                    p.source = MediaSource::Https(NetworkEndpoint {
                        credential: None,
                        ..ep()
                    });
                }),
                "ok",
            ),
            (
                "http source as mpeg-ts",
                with(|p| {
                    p.source = MediaSource::Http(NetworkEndpoint {
                        credential: None,
                        ..ep()
                    });
                    p.steps = vec![PipelineStep::Demux(ContainerFormat::MpegTs)];
                }),
                "unavailable",
            ),
            (
                "https source as rtp",
                with(|p| {
                    p.source = MediaSource::Https(NetworkEndpoint {
                        credential: None,
                        ..ep()
                    });
                    p.steps = vec![PipelineStep::Demux(ContainerFormat::Rtp)];
                }),
                "invalid-argument",
            ),
            (
                // Before `unavailable`, whatever the build serves.
                "https credential not in the config",
                with(|p| p.source = MediaSource::Https(ep())),
                "invalid-argument",
            ),
            (
                "rtp pipe",
                track(|t| {
                    t.format = PipeFormat::Rtp;
                    t.clock_rate = Some(8_000);
                }),
                "ok",
            ),
            (
                "rtp video with demux",
                with(|p| {
                    p.source = MediaSource::PluginPipe(PluginPipeConfig {
                        tracks: vec![PipeTrack {
                            format: PipeFormat::Rtp,
                            clock_rate: Some(90_000),
                            ..h264_es()
                        }],
                    });
                    p.steps = vec![PipelineStep::Demux(ContainerFormat::Rtp)];
                }),
                "ok",
            ),
            (
                "mpeg-ts pipe",
                pipe(vec![
                    PipeTrack {
                        format: PipeFormat::MpegTs,
                        ..h264_es()
                    },
                    PipeTrack {
                        format: PipeFormat::MpegTs,
                        codec: MediaCodec::Audio(AudioCodec::Aac),
                        sample_rate: Some(48_000),
                        ..h264_es()
                    },
                ]),
                "ok",
            ),
            (
                "rtp mjpeg",
                pipe(vec![PipeTrack {
                    format: PipeFormat::Rtp,
                    clock_rate: Some(90_000),
                    codec: MediaCodec::Video(VideoCodec::Mjpeg),
                    ..h264_es()
                }]),
                "unavailable",
            ),
            (
                "mpeg-ts g.711",
                track(|t| t.format = PipeFormat::MpegTs),
                "unavailable",
            ),
            (
                "unserved es codec",
                pipe(vec![PipeTrack {
                    codec: MediaCodec::Video(VideoCodec::Vp8),
                    ..h264_es()
                }]),
                "unavailable",
            ),
            ("decode", step(PipelineStep::DecodeVideo), "unavailable"),
            (
                "encode",
                step(PipelineStep::EncodeVideo(EncodeParams {
                    codec: VideoCodec::H264,
                    bitrate_kbps: Some(2_000),
                    keyframe_interval: Some(50),
                })),
                "unavailable",
            ),
            (
                "transcode",
                step(PipelineStep::TranscodeAudio(AudioParams {
                    codec: AudioCodec::Opus,
                    sample_rate: Some(48_000),
                    channels: Some(2),
                })),
                "unavailable",
            ),
            (
                "scale",
                step(PipelineStep::Filter(VideoFilter::Scale(size))),
                "unavailable",
            ),
            (
                "rotate",
                step(PipelineStep::Filter(VideoFilter::Rotate(
                    Rotation::Rotate90,
                ))),
                "unavailable",
            ),
            ("inference tap", tap(|_| {}), "unavailable"),
            (
                "rtsp sink",
                sink(OutputSink::Rtsp("main".into())),
                "unavailable",
            ),
            (
                "hls sink",
                sink(OutputSink::Hls("main".into())),
                "unavailable",
            ),
            (
                "record sink",
                sink(OutputSink::RecordToStorage("24-7".into())),
                "unavailable",
            ),
            ("webrtc sink", sink(OutputSink::Webrtc), "unavailable"),
            (
                "talkback sink",
                sink(OutputSink::Talkback(AudioCodec::PcmMulaw)),
                "unavailable",
            ),
            (
                "motion",
                with(|p| p.activation = ActivationPolicy::MotionTriggered),
                "unavailable",
            ),
            (
                "snapshot from stream",
                with(|p| p.snapshot = Some(SnapshotSource::FromStream)),
                "ok",
            ),
            (
                "snapshot over http",
                with(|p| {
                    p.snapshot = Some(SnapshotSource::Http(NetworkEndpoint {
                        credential: None,
                        ..ep()
                    }));
                }),
                "ok",
            ),
            (
                "snapshot credential not in the config",
                with(|p| p.snapshot = Some(SnapshotSource::Http(ep()))),
                "invalid-argument",
            ),
        ];
        for (name, pipeline, expected) in cases {
            let (mut st, cam, _media) = camera().await;
            let got = st.start_pipeline(cam, pipeline).await.map(|_| ());
            assert_eq!(kind(&got), expected, "{name}: {got:?}");
        }
    }

    #[tokio::test]
    async fn pipelines_only_for_own_streaming_devices() {
        let devices = Arc::new(DeviceRegistry::new());
        let media = Arc::new(MediaRegistry::new());
        let mut a = state("inst-a", &devices, &media);
        let mut b = state("inst-b", &devices, &media);
        let cam_b = device(&mut b, "cam", CapabilitySpec::VideoStream).await;
        let switch = device(&mut a, "plug", CapabilitySpec::Switch).await;
        let cam = device(&mut a, "cam", CapabilitySpec::VideoStream).await;
        let start = |st: &mut PluginState, d: &str| st.start_pipeline_for(d, good(), false);
        assert_eq!(
            kind(&start(&mut a, &cam_b)),
            "not-found",
            "another instance's camera"
        );
        assert_eq!(kind(&start(&mut a, "dev-nope")), "not-found");
        assert_eq!(
            kind(&start(&mut a, &switch)),
            "invalid-argument",
            "not a stream"
        );
        assert_eq!(kind(&start(&mut a, &cam)), "ok");
        assert_eq!(
            kind(&start(&mut a, &cam)),
            "invalid-argument",
            "one per device"
        );
        // Removing the device stops its pipeline.
        a.remove_device(cam.clone()).await.unwrap();
        assert!(media.pipeline(&cam).is_none());
    }

    /// Another resource for the same table entry, for a method that
    /// takes it by value without dropping the entry.
    fn again<T: 'static>(r: &Resource<T>) -> Resource<T> {
        Resource::new_borrow(r.rep())
    }

    #[tokio::test]
    async fn handle_pipes_frames_into_the_hub() {
        let (mut st, cam, media) = camera().await;
        let handle = st.start_pipeline(cam.clone(), good()).await.unwrap();
        let mut consumer = media.subscribe(&cam).unwrap();
        assert!(matches!(
            st.status(again(&handle)).await,
            PipelineStatus::Starting
        ));
        let video = st.pipe(again(&handle), 0).await.unwrap();
        let taken = st.pipe(again(&handle), 0).await.map(|_| ());
        assert_eq!(kind(&taken), "invalid-argument", "one writer per track");
        let missing = st.pipe(again(&handle), 2).await.map(|_| ());
        assert_eq!(kind(&missing), "invalid-argument", "no track 2");
        let audio = st.pipe(again(&handle), 1).await.unwrap();
        let frame = |pts, data: &[u8]| MediaFrame {
            pts,
            keyframe: true,
            data: data.to_vec(),
        };
        let idr = [0, 0, 0, 1, 0x65, 0x88];
        st.write_frame(again(&video), frame(9_000, &idr))
            .await
            .unwrap();
        st.write_frame(again(&audio), frame(80, &[0xff; 160]))
            .await
            .unwrap();
        // `write` is for rtp / mpeg-ts tracks.
        let r = st.write(again(&audio), vec![1]).await.map(|_| ());
        assert_eq!(kind(&r), "invalid-argument");
        // A malformed frame is refused; the pipeline goes on.
        let r = st.write_frame(again(&video), frame(1, &[0x65])).await;
        assert_eq!(kind(&r), "invalid-argument");
        // The 1 MiB cap.
        let big = vec![0; MAX_PIPE_WRITE_BYTES + 1];
        let r = st.write_frame(again(&audio), frame(2, &big)).await;
        assert_eq!(kind(&r), "invalid-argument");
        let a = consumer.try_recv().unwrap();
        assert_eq!((a.track, a.pts, a.keyframe), (0, 9_000, true));
        assert_eq!(&a.data[..], &[0, 0, 0, 2, 0x65, 0x88]);
        let b = consumer.try_recv().unwrap();
        assert_eq!((b.track, b.pts, b.data.len()), (1, 80, 160));
        assert!(consumer.try_recv().is_none());
        assert!(matches!(
            st.status(again(&handle)).await,
            PipelineStatus::Running
        ));
        // Closing frees the track for a new writer.
        st.close(again(&audio)).await;
        let r = st.write_frame(again(&audio), frame(3, &[1])).await;
        assert_eq!(kind(&r), "invalid-argument");
        let _audio2 = st.pipe(again(&handle), 1).await.unwrap();
        // Talkback needs WebRTC.
        let r = st.talkback(again(&handle)).await.map(|_| ());
        assert_eq!(kind(&r), "unavailable");
        // An invalid update leaves the pipeline as it was.
        let r = st.update(again(&handle), pipe(Vec::new())).await;
        assert_eq!(kind(&r), "invalid-argument");
        assert!(matches!(
            st.status(again(&handle)).await,
            PipelineStatus::Running
        ));
        // A valid one restarts it: old writers fail, old consumers end,
        // and open writers don't keep the old pipeline alive.
        let old = std::sync::Arc::downgrade(st.media.get(&cam).unwrap());
        st.update(again(&handle), pipe(vec![pcmu_es()]))
            .await
            .unwrap();
        let r = st.write_frame(again(&video), frame(4, &idr)).await;
        assert_eq!(kind(&r), "unavailable");
        assert_eq!(consumer.recv().await, None, "the old hub closed");
        assert_eq!(old.strong_count(), 0);
        // A second handle reaches the same pipeline; stop ends it.
        let other = st.pipeline(cam.clone()).await.unwrap();
        st.stop(other).await;
        assert!(matches!(
            st.status(again(&handle)).await,
            PipelineStatus::Stopped
        ));
        let r = st.pipeline(cam.clone()).await.map(|_| ());
        assert_eq!(kind(&r), "not-found");
        assert!(media.pipeline(&cam).is_none());
    }

    #[tokio::test]
    async fn rtp_and_mpeg_ts_pipes_feed_the_hub() {
        use crate::media::ingest::test_packets::{VIDEO_PID, pes, rtp, tables};
        let (mut st, cam, media) = camera().await;
        let rtp_video = PipeTrack {
            format: PipeFormat::Rtp,
            clock_rate: Some(90_000),
            ..h264_es()
        };
        let rtp_audio = PipeTrack {
            format: PipeFormat::Rtp,
            clock_rate: Some(8_000),
            ..pcmu_es()
        };
        let handle = st
            .start_pipeline(cam.clone(), pipe(vec![rtp_video, rtp_audio]))
            .await
            .unwrap();
        let mut consumer = media.subscribe(&cam).unwrap();
        let video = st.pipe(again(&handle), 0).await.unwrap();
        let audio = st.pipe(again(&handle), 1).await.unwrap();
        let n = st
            .write(again(&video), rtp(96, 1, 9_000, true, &[0x65, 0x88]))
            .await
            .unwrap();
        assert_eq!(n, 14);
        st.write(again(&audio), rtp(0, 7, 80, false, &[0xff; 160]))
            .await
            .unwrap();
        // A malformed packet is refused; the pipeline goes on.
        let r = st.write(again(&video), vec![0x80, 96, 0]).await.map(|_| ());
        assert_eq!(kind(&r), "invalid-argument");
        // RTP takes `write`, not `write-frame`.
        let r = st
            .write_frame(
                again(&audio),
                MediaFrame {
                    pts: 0,
                    keyframe: true,
                    data: vec![0xff],
                },
            )
            .await;
        assert_eq!(kind(&r), "invalid-argument");
        let a = consumer.try_recv().unwrap();
        assert_eq!((a.track, a.pts, a.keyframe), (0, 9_000, true));
        assert_eq!(&a.data[..], &[0, 0, 0, 2, 0x65, 0x88]);
        let b = consumer.try_recv().unwrap();
        assert_eq!((b.track, b.pts, b.data.len()), (1, 80, 160));
        assert!(consumer.try_recv().is_none());
        // A new writer starts a new stream: its sequence starts afresh.
        st.close(again(&video)).await;
        let video = st.pipe(again(&handle), 0).await.unwrap();
        st.write(again(&video), rtp(96, 1, 18_000, true, &[0x65, 0x88]))
            .await
            .unwrap();
        assert_eq!(consumer.try_recv().unwrap().pts, 18_000);

        let ts = PipeTrack {
            format: PipeFormat::MpegTs,
            ..h264_es()
        };
        st.update(again(&handle), pipe(vec![ts])).await.unwrap();
        let mut consumer = media.subscribe(&cam).unwrap();
        let video = st.pipe(again(&handle), 0).await.unwrap();
        let mut cc = 0;
        let mut data = tables();
        data.extend(pes(VIDEO_PID, &mut cc, 3_000, &[0, 0, 1, 0x65, 0x88], true));
        st.write(again(&video), data).await.unwrap();
        let r = st.write(again(&video), vec![0x47; 100]).await.map(|_| ());
        assert_eq!(kind(&r), "invalid-argument", "not whole packets");
        let a = consumer.try_recv().unwrap();
        assert_eq!((a.track, a.pts, a.keyframe), (0, 3_000, true));
        assert_eq!(&a.data[..], &[0, 0, 0, 2, 0x65, 0x88]);
    }

    #[tokio::test]
    async fn setup_is_requested_for_streaming_devices() {
        let (mut st, cam, _media) = camera().await;
        assert_eq!(st.media.calls().pop(), Some(MediaCall::Setup(cam.clone())));
        // Asked once while pending.
        device(&mut st, "cam", CapabilitySpec::VideoStream).await;
        device(&mut st, "cam", CapabilitySpec::VideoStream).await;
        assert_eq!(st.media.calls().pop(), Some(MediaCall::Setup(cam.clone())));
        assert_eq!(st.media.calls().pop(), None);
        // Not while a pipeline runs.
        st.start_pipeline_for(&cam, good(), false).unwrap();
        device(&mut st, "cam", CapabilitySpec::VideoStream).await;
        let calls: Vec<_> = std::iter::from_fn(|| st.media.calls().pop()).collect();
        assert!(
            calls.iter().all(|c| !matches!(c, MediaCall::Setup(_))),
            "{calls:?}"
        );
        // A removed device owes nothing.
        let mic = device(&mut st, "cam-2", CapabilitySpec::VideoStream).await;
        st.remove_device(mic).await.unwrap();
        assert_eq!(st.media.calls().len(), 0);
        // Re-registered without a stream: the pipeline stops.
        device(&mut st, "cam", CapabilitySpec::Switch).await;
        assert!(st.media.get(&cam).is_none());
    }

    #[tokio::test]
    async fn dropping_the_instance_stops_its_pipelines() {
        let (mut st, cam, media) = camera().await;
        st.start_pipeline_for(&cam, good(), false).unwrap();
        assert_eq!(media.running(), 1);
        drop(st);
        assert_eq!(media.running(), 0);
        assert!(media.pipeline(&cam).is_none());
    }

    /// Wait (real time) until `device`'s pipeline reaches a status.
    async fn until_status(
        media: &MediaRegistry,
        device: &str,
        want: fn(&PipelineStatus) -> bool,
    ) -> PipelineStatus {
        for _ in 0..5_000 {
            let status = media.pipeline(device).expect("pipeline").status;
            if want(&status) {
                return status;
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        panic!(
            "status stayed {:?}",
            media.pipeline(device).map(|p| p.status)
        );
    }

    #[tokio::test]
    async fn rtsp_pipelines_run_under_the_network_rules() {
        use crate::media::source::test_rtsp::{Mode, Server, capture_logs};
        use oxidhome_manifest::{ConfigValue, SecretString};
        const PASSWORD: &str = "camera-Passw0rd";
        let server = Server::start(Mode::Digest {
            user: "admin",
            password: PASSWORD,
        })
        .await;
        let (logs, _guard) = capture_logs();

        let mut config = oxidhome_manifest::InstanceConfig::new();
        config.insert("user".into(), ConfigValue::String("admin".into()));
        config.insert(
            "password".into(),
            ConfigValue::Secret(SecretString::new(PASSWORD)),
        );
        config.insert(
            "wrong".into(),
            ConfigValue::Secret(SecretString::new("wrong-Passw0rd")),
        );
        let media = Arc::new(MediaRegistry::new());
        let port = server.addr.port();
        let mut st = networked(
            "inst-a",
            &Arc::new(DeviceRegistry::new()),
            &media,
            config,
            &[format!("tcp://127.0.0.1:{port}")],
        );
        let cam = device(&mut st, "cam", CapabilitySpec::VideoStream).await;
        let rtsp = |password: &str, activation| MediaPipeline {
            source: MediaSource::Rtsp(NetworkEndpoint {
                host: "127.0.0.1".into(),
                port: Some(port),
                path: "/clip".into(),
                credential: Some(CredentialRef {
                    username_key: "user".into(),
                    password_key: password.into(),
                }),
            }),
            steps: vec![PipelineStep::Demux(ContainerFormat::Rtp)],
            sinks: Vec::new(),
            activation,
            snapshot: None,
        };
        let handle = st
            .start_pipeline(cam.clone(), rtsp("password", ActivationPolicy::OnDemand))
            .await
            .unwrap();
        // Nobody watches: nothing connects, and the plugin isn't asked
        // for anything.
        tokio::task::yield_now().await;
        assert!(matches!(
            st.status(again(&handle)).await,
            PipelineStatus::Idle
        ));
        assert_eq!(server.requests(), Vec::<String>::new(), "nothing connected");
        let r = st.pipe(again(&handle), 0).await.map(|_| ());
        assert_eq!(kind(&r), "invalid-argument", "no pipe writers");

        let mut consumer = media.subscribe(&cam).unwrap();
        let unit = consumer.recv().await.unwrap();
        assert_eq!((unit.track, unit.keyframe), (0, true));
        until_status(&media, &cam, |s| matches!(s, PipelineStatus::Running)).await;
        assert_eq!(consumer.params()[0].dimensions, Some((160, 120)));
        let calls: Vec<_> = std::iter::from_fn(|| st.media.calls().pop()).collect();
        assert!(
            calls.iter().all(|c| !matches!(c, MediaCall::Demand { .. })),
            "no on-demand-change for a host-opened source: {calls:?}"
        );

        // A wrong password fails the pipeline, not the instance.
        st.update(again(&handle), rtsp("wrong", ActivationPolicy::Always))
            .await
            .unwrap();
        let status = until_status(&media, &cam, |s| matches!(s, PipelineStatus::Failed(_))).await;
        let PipelineStatus::Failed(why) = status else {
            unreachable!()
        };
        assert!(why.contains("401"), "{why}");
        // Restarting with the right one recovers it.
        st.update(again(&handle), rtsp("password", ActivationPolicy::Always))
            .await
            .unwrap();
        until_status(&media, &cam, |s| matches!(s, PipelineStatus::Running)).await;
        // Another restart tears the playing session down before it
        // describes again.
        let before = server.requests().len();
        st.update(again(&handle), rtsp("password", ActivationPolicy::Always))
            .await
            .unwrap();
        until_status(&media, &cam, |s| matches!(s, PipelineStatus::Running)).await;
        let methods: Vec<String> = server.requests()[before..]
            .iter()
            .map(|r| r.split_whitespace().next().unwrap().to_owned())
            .collect();
        let teardown = methods.iter().position(|m| m == "TEARDOWN");
        let describe = methods.iter().position(|m| m == "DESCRIBE");
        assert!(teardown.is_some() && teardown < describe, "{methods:?}");

        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        assert!(logs.contains("media pipeline failed"), "{logs}");
        let requests = server.requests().join("\n");
        for text in [&logs, &requests, &why] {
            assert!(!text.contains(PASSWORD));
            assert!(!text.contains("wrong-Passw0rd"));
        }
    }

    #[tokio::test]
    async fn mjpeg_pipelines_pin_the_device_and_fail_alone() {
        use crate::media::source::test_http::{Reply, Server, jpeg, mjpeg_head, part, self_signed};
        use crate::state::tls_pins::PinKey;
        let server = Server::start_tls(&self_signed(), |request| {
            if request.starts_with("GET /gone ") {
                return Reply::open(
                    b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n".to_vec(),
                );
            }
            let mut body = mjpeg_head("b");
            body.extend(part("b", &jpeg(1), true));
            Reply::open(body)
        })
        .await;
        let media = Arc::new(MediaRegistry::new());
        let port = server.addr.port();
        let mut st = networked(
            "inst-a",
            &Arc::new(DeviceRegistry::new()),
            &media,
            oxidhome_manifest::InstanceConfig::new(),
            &[format!("https://127.0.0.1:{port}")],
        );
        let cam = device(&mut st, "cam", CapabilitySpec::VideoStream).await;
        let mjpeg = |path: &str| MediaPipeline {
            source: MediaSource::Https(NetworkEndpoint {
                host: "127.0.0.1".into(),
                port: Some(port),
                path: path.into(),
                credential: None,
            }),
            steps: vec![PipelineStep::Demux(ContainerFormat::MultipartJpeg)],
            sinks: Vec::new(),
            activation: ActivationPolicy::Always,
            snapshot: None,
        };
        let handle = st
            .start_pipeline(cam.clone(), mjpeg("/video"))
            .await
            .unwrap();
        let mut consumer = media.subscribe(&cam).unwrap();
        let unit = consumer.recv().await.unwrap();
        assert_eq!(&unit.data[..], &jpeg(1)[..]);
        until_status(&media, &cam, |s| matches!(s, PipelineStatus::Running)).await;
        // The certificate is pinned under the device id.
        let key = PinKey::keyed("inst-a", &cam).unwrap();
        assert!(
            st.tls_client()
                .pins()
                .pinned(&key, &st.installation_uuid)
                .is_some()
        );
        // A failing source fails its pipeline only.
        st.update(again(&handle), mjpeg("/gone")).await.unwrap();
        let status = until_status(&media, &cam, |s| matches!(s, PipelineStatus::Failed(_))).await;
        let PipelineStatus::Failed(why) = status else {
            unreachable!()
        };
        assert!(why.contains("404"), "{why}");
    }
}
