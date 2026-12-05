//! Snapshots: one still image of a pipeline, without a decoder.
//!
//! In order:
//!
//! 1. **The camera's own snapshot URL** (`snapshot-source::http` /
//!    `https`), when a JPEG is acceptable: one `GET` (at most
//!    [`MAX_CONSUMERS`] at once per pipeline) under the
//!    instance's network policy, with the same redirects, auth and TLS
//!    pins as an MJPEG source; the answer must start with the JPEG SOI
//!    marker and is at most 4 MiB.
//! 2. **MJPEG video**: the last JPEG the hub cached, as is.
//! 3. **H.264 / H.265 video**: the last keyframe (IDR / IRAP) the hub
//!    cached, as a one-frame fMP4 ([`fmp4::keyframe`]) with its parameter
//!    sets. A JPEG of it would need a decoder this host doesn't have:
//!    asking for one only is [`SnapshotError::NotAcceptable`].
//!
//! The stream's still is read as a consumer of the hub: one with a
//! cached keyframe answers at once; an `on-demand` pipeline with nothing
//! cached starts as for a viewer, and the snapshot waits up to
//! [`SNAPSHOT_WAIT`] for its first keyframe (the pipeline then stops
//! after its linger, as when a viewer leaves).

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;

use super::fmp4;
use super::hub::{AccessUnit, Codec, CodecParams, MAX_CONSUMERS, SubscribeError};
use super::pipeline::MediaRegistry;
use super::source::FRAME_TIMEOUT;
use crate::host_impl::streaming_plugin::oxidhome::plugin::media::MediaSource;

/// Longest a snapshot waits for a keyframe: a source's own frame timeout
/// (which counts its connect).
pub const SNAPSHOT_WAIT: Duration = FRAME_TIMEOUT;

/// The still types a client takes (`Accept`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Accept {
    /// `image/jpeg`.
    pub jpeg: bool,
    /// `video/mp4`, one frame.
    pub mp4: bool,
}

impl Accept {
    /// Either type.
    pub const ANY: Self = Self {
        jpeg: true,
        mp4: true,
    };

    /// What an `Accept` header takes: each type by its most specific
    /// media range (`image/jpeg` over `image/*` over `*/*`), refused by
    /// `q=0`. No header takes either.
    #[must_use]
    pub fn from_header(header: Option<&str>) -> Self {
        let Some(header) = header else {
            return Self::ANY;
        };
        let ranges: Vec<(String, bool)> = header
            .split(',')
            .filter_map(|range| {
                let mut parts = range.split(';');
                let media = parts.next()?.trim().to_ascii_lowercase();
                let refused = parts.any(|p| {
                    p.split_once('=').is_some_and(|(k, v)| {
                        k.trim().eq_ignore_ascii_case("q") && v.trim().parse::<f32>() == Ok(0.0)
                    })
                });
                Some((media, !refused))
            })
            .collect();
        let takes = |kind: &str, sub: &str| {
            let exact = format!("{kind}/{sub}");
            let family = format!("{kind}/*");
            [exact.as_str(), family.as_str(), "*/*"]
                .iter()
                .find_map(|want| {
                    ranges
                        .iter()
                        .find(|(media, _)| media == want)
                        .map(|(_, ok)| *ok)
                })
                .unwrap_or(false)
        };
        Self {
            jpeg: takes("image", "jpeg"),
            mp4: takes("video", "mp4"),
        }
    }
}

/// A snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Still {
    /// A JPEG.
    Jpeg(Bytes),
    /// A one-frame fMP4.
    Mp4(Bytes),
}

impl Still {
    /// Its MIME type.
    #[must_use]
    pub fn mime(&self) -> &'static str {
        match self {
            Self::Jpeg(_) => "image/jpeg",
            Self::Mp4(_) => "video/mp4",
        }
    }

    /// Its bytes.
    #[must_use]
    pub fn bytes(&self) -> &Bytes {
        match self {
            Self::Jpeg(b) | Self::Mp4(b) => b,
        }
    }
}

/// Why there is no snapshot.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SnapshotError {
    /// The device has no running pipeline.
    #[error("the device has no running media pipeline")]
    NoPipeline,
    /// The pipeline has no still of an acceptable type.
    #[error("{0}")]
    NotAcceptable(String),
    /// No keyframe in time, or the pipeline is full or stopped.
    #[error("{0}")]
    Unavailable(String),
    /// The camera's snapshot URL failed (scrubbed of secrets).
    #[error("the camera's snapshot URL failed: {0}")]
    Source(String),
}

impl MediaRegistry {
    /// A snapshot of `device`'s pipeline of a type `accept` takes. See
    /// the module docs.
    ///
    /// # Errors
    ///
    /// [`SnapshotError`].
    pub async fn snapshot(&self, device: &str, accept: Accept) -> Result<Still, SnapshotError> {
        let pipeline = self
            .get(device)
            .filter(|p| p.ended().is_none())
            .ok_or(SnapshotError::NoPipeline)?;
        if accept.jpeg
            && let Some(source) = &pipeline.snapshot
        {
            let source = Arc::clone(source);
            drop(pipeline);
            let (source, fetching) = &*source;
            let _permit = fetching.try_acquire().map_err(|_| {
                SnapshotError::Unavailable(format!(
                    "the camera already serves {MAX_CONSUMERS} snapshots"
                ))
            })?;
            return source
                .snapshot()
                .await
                .map(Still::Jpeg)
                .map_err(SnapshotError::Source);
        }
        // What the declared tracks already say; a network source's are
        // known once it connected.
        let declared = match &pipeline.description.source {
            MediaSource::Http(_) | MediaSource::Https(_) => Some(Some(Codec::Mjpeg)),
            MediaSource::PluginPipe(_) => Some(first_video(&pipeline.hub.params()).map(|(_, c)| c)),
            MediaSource::Rtsp(_) => first_video(&pipeline.hub.params()).map(|(_, c)| Some(c)),
        };
        if let Some(no) = declared.and_then(|codec| refusal(codec, accept)) {
            return Err(no);
        }
        let mut consumer = pipeline.hub.subscribe().map_err(|e| match e {
            SubscribeError::Closed => SnapshotError::NoPipeline,
            SubscribeError::TooManyConsumers => SnapshotError::Unavailable(e.to_string()),
        })?;
        drop(pipeline);
        let wait = async {
            while let Some(unit) = consumer.recv().await {
                let params = consumer.params();
                match first_video(&params) {
                    Some((track, _)) if unit.keyframe && track == unit.track => {
                        return Ok((unit, params));
                    }
                    // A network source's tracks are known now: no video.
                    None => {
                        return Err(SnapshotError::NotAcceptable(NO_VIDEO.into()));
                    }
                    Some(_) => {}
                }
            }
            Err(SnapshotError::Unavailable("the pipeline stopped".into()))
        };
        let (unit, params) = tokio::time::timeout(SNAPSHOT_WAIT, wait)
            .await
            .map_err(|_| {
                SnapshotError::Unavailable(format!("no keyframe within {SNAPSHOT_WAIT:?}"))
            })??;
        still(&params, unit, accept)
    }
}

const NO_VIDEO: &str = "the pipeline has no video track";

/// The first video track of `params`: its index and codec.
fn first_video(params: &[CodecParams]) -> Option<(u8, Codec)> {
    params
        .iter()
        .enumerate()
        .find(|(_, p)| p.codec.is_video())
        .and_then(|(i, p)| Some((u8::try_from(i).ok()?, p.codec)))
}

/// Why a pipeline whose video is `codec` (none: no video) has no still
/// `accept` takes, if it has none.
fn refusal(codec: Option<Codec>, accept: Accept) -> Option<SnapshotError> {
    let why = match codec {
        None => NO_VIDEO,
        Some(Codec::Mjpeg) if accept.jpeg => return None,
        Some(Codec::Mjpeg) => "MJPEG video has image/jpeg snapshots only",
        Some(Codec::H264 | Codec::H265) if accept.mp4 => return None,
        Some(Codec::H264 | Codec::H265) => {
            "a JPEG of H.264 / H.265 video needs a decoder this host doesn't have; \
             ask for video/mp4"
        }
        Some(_) => "this video codec has no snapshots (H.264, H.265 and MJPEG do)",
    };
    Some(SnapshotError::NotAcceptable(why.into()))
}

/// The still of `unit`, a keyframe of the first video track.
fn still(params: &[CodecParams], unit: AccessUnit, accept: Accept) -> Result<Still, SnapshotError> {
    if let Some(no) = refusal(Some(unit.codec), accept) {
        return Err(no);
    }
    if unit.codec == Codec::Mjpeg {
        return Ok(Still::Jpeg(unit.data));
    }
    fmp4::keyframe(params, &unit)
        .map(|file| Still::Mp4(file.into()))
        .map_err(|e| SnapshotError::Unavailable(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accept_takes_the_most_specific_range() {
        let a = |h| Accept::from_header(Some(h));
        assert_eq!(Accept::from_header(None), Accept::ANY);
        assert_eq!(a("*/*"), Accept::ANY);
        assert_eq!(
            a("image/jpeg"),
            Accept {
                jpeg: true,
                mp4: false
            }
        );
        assert_eq!(
            a("Video/MP4; q=0.5"),
            Accept {
                jpeg: false,
                mp4: true
            }
        );
        assert_eq!(
            a("*/*, image/jpeg;q=0"),
            Accept {
                jpeg: false,
                mp4: true
            }
        );
        assert_eq!(
            a("image/*, video/*;q=0.0"),
            Accept {
                jpeg: true,
                mp4: false
            }
        );
        assert_eq!(
            a("text/html"),
            Accept {
                jpeg: false,
                mp4: false
            }
        );
    }

    #[test]
    fn refusals() {
        let jpeg = Accept {
            jpeg: true,
            mp4: false,
        };
        let mp4 = Accept {
            jpeg: false,
            mp4: true,
        };
        assert!(refusal(Some(Codec::H264), jpeg).is_some());
        assert!(refusal(Some(Codec::H265), mp4).is_none());
        assert!(refusal(Some(Codec::Mjpeg), mp4).is_some());
        assert!(refusal(Some(Codec::Mjpeg), jpeg).is_none());
        assert!(refusal(Some(Codec::Vp8), Accept::ANY).is_some());
        assert!(refusal(None, Accept::ANY).is_some());
    }
}
