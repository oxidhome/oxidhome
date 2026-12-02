//! OxidHome Phase 9 example: a camera fed by its plugin through a pipe.
//!
//! On `init` the plugin registers one camera with `video-stream` and
//! `audio-stream`. The host then asks it for the camera's pipeline
//! (`setup-pipeline`): a `plugin-pipe` source of two `elementary-stream`
//! tracks, H.264 video and G.711 µ-law audio, `on-demand` unless the
//! `always` config is set. When the host says the source is wanted
//! (`on-demand-change`), the plugin takes a pipe writer per track and,
//! on each `tick`, writes the next frame of a bundled clip (looped) and
//! 100 ms of audio; when it is no longer wanted, it drops the writers.
//! The host parses each frame and hands it to whoever watches.
//!
//! Without a camera at hand, the clip stands in for one: the same shape
//! fits a plugin relaying frames it gets from a cloud API or a
//! proprietary protocol.

use oxidhome_sdk::bindings::oxidhome::plugin::capabilities::CapabilitySpec;
use oxidhome_sdk::bindings::oxidhome::plugin::devices::{Command, CommandResult};
use oxidhome_sdk::bindings::oxidhome::plugin::types::Error;
use oxidhome_sdk::streaming::media::{
    self, ActivationPolicy, AudioCodec, MediaFrame, PipeFormat, PipeWriter, VideoCodec,
};
use oxidhome_sdk::{Device, Plugin, StreamingPlugin, host};

/// 2 s of 160x120 H.264 at 10 fps (Annex B, an access unit delimiter
/// before each frame, IDR every 10 frames). See the README.
const VIDEO: &[u8] = include_bytes!("../media/clip.h264");
/// 2 s of 8 kHz G.711 µ-law, a 440 Hz tone.
const AUDIO: &[u8] = include_bytes!("../media/clip.ulaw");
/// Video clock ticks per frame (90 kHz at 10 fps).
const FRAME_TICKS: u64 = 9_000;
/// Audio bytes (= samples) per tick: 100 ms at 8 kHz.
const AUDIO_PER_TICK: usize = 800;
/// Audio bytes per frame written: 20 ms.
const AUDIO_FRAME: usize = 160;

#[derive(Default)]
struct PipeRelay {
    camera: Option<String>,
    frames: Vec<&'static [u8]>,
    /// The writers while the source is wanted.
    writers: Option<(PipeWriter, PipeWriter)>,
    /// Frames and audio bytes written so far: the timestamps.
    video_frames: u64,
    audio_bytes: u64,
}

/// Split an Annex B stream at its access unit delimiters.
fn access_units(stream: &'static [u8]) -> Vec<&'static [u8]> {
    const AUD: [u8; 5] = [0, 0, 0, 1, 0x09];
    let starts: Vec<usize> = (0..stream.len().saturating_sub(AUD.len() - 1))
        .filter(|&i| stream[i..].starts_with(&AUD))
        .collect();
    starts
        .iter()
        .enumerate()
        .map(|(n, &start)| &stream[start..starts.get(n + 1).copied().unwrap_or(stream.len())])
        .collect()
}

impl PipeRelay {
    fn write(&mut self) -> Result<(), Error> {
        let Some((video, audio)) = &self.writers else {
            return Ok(());
        };
        #[allow(clippy::cast_possible_truncation)]
        let frame = self.frames[(self.video_frames % self.frames.len() as u64) as usize];
        video.write_frame(&MediaFrame {
            pts: self.video_frames * FRAME_TICKS,
            // The host reads it from the NAL units.
            keyframe: false,
            data: frame.to_vec(),
        })?;
        self.video_frames += 1;
        for _ in 0..AUDIO_PER_TICK / AUDIO_FRAME {
            #[allow(clippy::cast_possible_truncation)]
            let at = (self.audio_bytes % AUDIO.len() as u64) as usize;
            audio.write_frame(&MediaFrame {
                pts: self.audio_bytes,
                keyframe: true,
                data: AUDIO[at..at + AUDIO_FRAME].to_vec(),
            })?;
            self.audio_bytes += AUDIO_FRAME as u64;
        }
        Ok(())
    }
}

impl Plugin for PipeRelay {
    fn init(&mut self) -> Result<(), String> {
        let _ = oxidhome_sdk::logging::init();
        self.frames = access_units(VIDEO);
        let id = host::register_device(
            Device::new("camera-1", "Pipe Relay Camera")
                .manufacturer("OxidHome Example")
                .model("pipe-relay")
                .capability(CapabilitySpec::VideoStream)
                .capability(CapabilitySpec::AudioStream),
        )
        .map_err(|e| format!("register-device failed: {e:?}"))?;
        self.camera = Some(id);
        Ok(())
    }

    fn shutdown(&mut self) {
        self.writers = None;
    }

    fn tick(&mut self) {
        if let Err(e) = self.write() {
            // The pipeline stopped or was replaced: wait for the host.
            oxidhome_sdk::tracing::warn!(error = ?e, "pipe write failed");
            self.writers = None;
        }
    }

    fn execute_command(&mut self, device: String, _cmd: Command) -> CommandResult {
        CommandResult::Err(Error::InvalidArgument(format!(
            "device {device} takes no commands"
        )))
    }
}

impl StreamingPlugin for PipeRelay {
    fn setup_pipeline(&mut self, device: String) -> Result<media::MediaPipeline, String> {
        if self.camera.as_deref() != Some(device.as_str()) {
            return Err(format!("device {device} isn't this plugin's camera"));
        }
        let always = host::config::get_typed::<bool>("always")
            .map_err(|e| format!("reading the always config: {e}"))?
            .unwrap_or(false);
        Ok(media::plugin_pipe(
            vec![
                media::video_track(PipeFormat::ElementaryStream, VideoCodec::H264),
                media::audio_track(PipeFormat::ElementaryStream, AudioCodec::PcmMulaw),
            ],
            if always {
                ActivationPolicy::Always
            } else {
                ActivationPolicy::OnDemand
            },
        ))
    }

    fn on_demand_change(&mut self, device: String, active: bool) {
        oxidhome_sdk::tracing::info!(%device, active, "on-demand-change");
        self.writers = None;
        if !active {
            return;
        }
        let writers = media::pipeline(&device).and_then(|pipeline| {
            Ok((pipeline.pipe(0)?, pipeline.pipe(1)?))
        });
        match writers {
            Ok(writers) => self.writers = Some(writers),
            Err(e) => oxidhome_sdk::tracing::warn!(error = ?e, "taking the pipe writers failed"),
        }
    }
}

oxidhome_sdk::streaming_plugin!(PipeRelay);
