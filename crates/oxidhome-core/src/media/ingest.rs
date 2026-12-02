//! Parsing what a plugin writes into one pipe track, into
//! [`AccessUnit`]s.
//!
//! Each parser works on one write at a time and keeps only what a unit
//! split across writes needs. A malformed write is refused
//! ([`IngestError::Malformed`]) and dropped; the pipeline goes on.

use bytes::{BufMut, Bytes, BytesMut};

use super::hub::{AccessUnit, Codec, CodecParams};
use super::validate::{Framing, TrackPlan};

/// Why a write was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IngestError {
    /// The write doesn't parse as its track's framing; it was dropped.
    #[error("{0}")]
    Malformed(String),
    /// The call doesn't fit the track (`write` on a frame track, or the
    /// other way round).
    #[error("{0}")]
    WrongCall(&'static str),
}

fn malformed(msg: impl Into<String>) -> IngestError {
    IngestError::Malformed(msg.into())
}

/// The parser of one pipe track.
#[derive(Debug)]
pub struct TrackIngest {
    track: u8,
    plan: TrackPlan,
    params: CodecParams,
    /// `params` changed since [`Self::take_params`].
    params_changed: bool,
}

impl TrackIngest {
    /// A parser for track `track` of this plan.
    #[must_use]
    pub fn new(track: u8, plan: TrackPlan) -> Self {
        let params = CodecParams {
            codec: plan.codec,
            clock_rate: plan.clock_rate,
            sample_rate: plan.sample_rate,
            channels: plan.channels,
            parameter_sets: Vec::new(),
            dimensions: None,
        };
        Self {
            track,
            plan,
            params,
            params_changed: false,
        }
    }

    /// The parameters the track starts with.
    #[must_use]
    pub fn params(&self) -> &CodecParams {
        &self.params
    }

    /// The parameters, when they changed since the last call.
    pub fn take_params(&mut self) -> Option<CodecParams> {
        std::mem::take(&mut self.params_changed).then(|| self.params.clone())
    }

    /// `pipe-writer.write`: a chunk of an `rtp` or `mpeg-ts` track.
    ///
    /// # Errors
    ///
    /// [`IngestError`] when the chunk is refused.
    pub fn write(&mut self, data: &[u8], out: &mut Vec<AccessUnit>) -> Result<(), IngestError> {
        let _ = (data, out);
        match self.plan.framing {
            Framing::ElementaryStream => Err(IngestError::WrongCall(
                "an elementary-stream track takes write-frame",
            )),
            // Refused by validation until their parsers land.
            Framing::Rtp | Framing::MpegTs => {
                Err(IngestError::WrongCall("this host can't take this framing"))
            }
        }
    }

    /// `pipe-writer.write-frame`: one frame of an `elementary-stream`
    /// track.
    ///
    /// # Errors
    ///
    /// [`IngestError`] when the frame is refused.
    pub fn write_frame(
        &mut self,
        pts: u64,
        keyframe: bool,
        data: &[u8],
    ) -> Result<AccessUnit, IngestError> {
        if self.plan.framing != Framing::ElementaryStream {
            return Err(IngestError::WrongCall(
                "write-frame is for elementary-stream tracks",
            ));
        }
        if data.is_empty() {
            return Err(malformed("empty frame"));
        }
        let (keyframe, data) = match self.plan.codec {
            Codec::H264 | Codec::H265 => self.annex_b(data)?,
            Codec::Mjpeg => {
                if !data.starts_with(&[0xff, 0xd8]) {
                    return Err(malformed("a JPEG starts with FF D8"));
                }
                (true, Bytes::copy_from_slice(data))
            }
            Codec::PcmS16le | Codec::PcmMulaw | Codec::PcmAlaw => {
                let width = if self.plan.codec == Codec::PcmS16le {
                    2
                } else {
                    1
                };
                let frame = width * usize::from(self.plan.channels.unwrap_or(1));
                if !data.len().is_multiple_of(frame) {
                    return Err(malformed(format!(
                        "PCM data isn't a whole number of {frame}-byte sample frames"
                    )));
                }
                (true, Bytes::copy_from_slice(data))
            }
            // Validation serves no other codec on this framing.
            _ => (keyframe, Bytes::copy_from_slice(data)),
        };
        Ok(self.unit(pts, keyframe, data))
    }

    fn unit(&self, pts: u64, keyframe: bool, data: Bytes) -> AccessUnit {
        AccessUnit {
            track: self.track,
            codec: self.plan.codec,
            pts,
            keyframe,
            data,
        }
    }

    /// An H.264/H.265 access unit in Annex B, in the length-prefixed
    /// form; the parameter sets it carries update the track's.
    fn annex_b(&mut self, data: &[u8]) -> Result<(bool, Bytes), IngestError> {
        let nals = split_annex_b(data)
            .ok_or_else(|| malformed("not an Annex B access unit (no start code)"))?;
        let keyframe = self.nal_units(&nals)?;
        // Exactly what is kept: padding around the NAL units isn't, and
        // the hub charges units by length.
        let mut out = BytesMut::with_capacity(nals.iter().map(|n| 4 + n.len()).sum());
        for nal in nals {
            let len = u32::try_from(nal.len()).map_err(|_| malformed("NAL unit too long"))?;
            out.put_u32(len);
            out.put_slice(nal);
        }
        Ok((keyframe, out.freeze()))
    }

    /// Check NAL units, record their parameter sets, and say whether
    /// they make a keyframe.
    fn nal_units(&mut self, nals: &[&[u8]]) -> Result<bool, IngestError> {
        let h265 = self.plan.codec == Codec::H265;
        let mut keyframe = false;
        let mut sets: Vec<(u8, &[u8])> = Vec::new();
        for nal in nals {
            if nal[0] & 0x80 != 0 || (h265 && nal.len() < 2) {
                return Err(malformed("malformed NAL unit header"));
            }
            let ty = nal_type(nal[0], h265);
            if h265 {
                keyframe |= (16..=21).contains(&ty);
                if (32..=34).contains(&ty) {
                    sets.push((ty, nal));
                }
            } else {
                keyframe |= ty == 5;
                if ty == 7 || ty == 8 {
                    sets.push((ty, nal));
                }
            }
        }
        if !sets.is_empty() {
            self.parameter_sets(&sets, h265)?;
        }
        Ok(keyframe)
    }

    fn parameter_sets(&mut self, sets: &[(u8, &[u8])], h265: bool) -> Result<(), IngestError> {
        // Keep one of each kind, the latest, in VPS/SPS/PPS order.
        let mut current: Vec<(u8, Bytes)> = self
            .params
            .parameter_sets
            .iter()
            .map(|s| (nal_type(s[0], h265), s.clone()))
            .collect();
        // Nothing changes unless every set parses.
        let mut dimensions = self.params.dimensions;
        for &(ty, nal) in sets {
            if !h265 && ty == 7 {
                dimensions = Some(h264_dimensions(nal)?);
            }
            current.retain(|(t, _)| *t != ty);
            current.push((ty, Bytes::copy_from_slice(nal)));
        }
        current.sort_by_key(|(t, _)| *t);
        let next: Vec<Bytes> = current.into_iter().map(|(_, s)| s).collect();
        self.params.dimensions = dimensions;
        if next != self.params.parameter_sets {
            self.params.parameter_sets = next;
            self.params_changed = true;
        }
        Ok(())
    }
}

fn nal_type(header: u8, h265: bool) -> u8 {
    if h265 {
        (header >> 1) & 0x3f
    } else {
        header & 0x1f
    }
}

/// The frame size an H.264 SPS gives.
fn h264_dimensions(sps: &[u8]) -> Result<(u32, u32), IngestError> {
    use h264_reader::nal::sps::SeqParameterSet;
    use h264_reader::rbsp::{BitReader, decode_nal};
    let rbsp = decode_nal(sps).map_err(|e| malformed(format!("bad SPS: {e}")))?;
    let sps = SeqParameterSet::from_bits(BitReader::new(&*rbsp))
        .map_err(|e| malformed(format!("bad SPS: {e:?}")))?;
    let (width, height) = sps
        .pixel_dimensions()
        .map_err(|e| malformed(format!("bad SPS: {e:?}")))?;
    crate::native_policy::pipeline::validate_frame_size(width, height)
        .map_err(|e| malformed(format!("bad SPS: {e}")))?;
    Ok((width, height))
}

/// The NAL units of an Annex B byte stream: what lies between start
/// codes (`00 00 01`, or `00 00 00 01`), without trailing zero bytes.
/// `None` when it doesn't start with a start code or holds an empty
/// unit.
#[must_use]
pub fn split_annex_b(data: &[u8]) -> Option<Vec<&[u8]>> {
    let mut starts = Vec::new();
    let mut i = 0;
    while i + 3 <= data.len() {
        if data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 1 {
            starts.push((i, i + 3));
            i += 3;
        } else {
            i += 1;
        }
    }
    let &(first, _) = starts.first()?;
    if data[..first].iter().any(|&b| b != 0) {
        return None;
    }
    let mut nals = Vec::with_capacity(starts.len());
    for (k, &(_, begin)) in starts.iter().enumerate() {
        let end = starts.get(k + 1).map_or(data.len(), |&(at, _)| at);
        let mut nal = &data[begin..end];
        while let [rest @ .., 0] = nal {
            nal = rest;
        }
        if nal.is_empty() {
            return None;
        }
        nals.push(nal);
    }
    Some(nals)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The SPS (160x120, constrained baseline) and PPS of the
    /// `pipe-relay` example's clip.
    pub(crate) const SPS: &[u8] = &[
        0x67, 0x42, 0xc0, 0x0a, 0xda, 0x0a, 0x11, 0xf9, 0x70, 0x11, 0x00, 0x00, 0x03, 0x00, 0x01,
        0x00, 0x00, 0x03, 0x00, 0x14, 0x0f, 0x12, 0x26, 0xa0,
    ];
    pub(crate) const PPS: &[u8] = &[0x68, 0xce, 0x0f, 0xc8];

    fn es(codec: Codec) -> TrackIngest {
        TrackIngest::new(
            0,
            TrackPlan {
                framing: Framing::ElementaryStream,
                codec,
                clock_rate: 90_000,
                sample_rate: Some(8_000),
                channels: Some(1),
            },
        )
    }

    fn annex_b(nals: &[&[u8]]) -> Vec<u8> {
        nals.iter()
            .flat_map(|n| [&[0, 0, 0, 1][..], n].concat())
            .collect()
    }

    #[test]
    fn split_finds_three_and_four_byte_start_codes() {
        let data = [0, 0, 1, 0x67, 1, 0, 0, 0, 1, 0x68, 2, 0, 0, 1, 0x65, 3, 0];
        assert_eq!(
            split_annex_b(&data).unwrap(),
            [&[0x67, 1][..], &[0x68, 2], &[0x65, 3]]
        );
        assert!(split_annex_b(&[0x65, 1, 2]).is_none());
        assert!(split_annex_b(&[1, 0, 0, 1, 0x65]).is_none());
        assert!(split_annex_b(&[0, 0, 1, 0, 0, 1, 0x65]).is_none());
    }

    #[test]
    fn h264_frame_is_length_prefixed_with_its_parameter_sets() {
        let mut t = es(Codec::H264);
        let idr = [0x65, 0x88, 0x84];
        let au = t
            .write_frame(3000, false, &annex_b(&[SPS, PPS, &idr]))
            .unwrap();
        assert!(au.keyframe, "derived from the IDR NAL unit");
        assert_eq!(au.pts, 3000);
        let mut expected = Vec::new();
        for nal in [SPS, PPS, &idr] {
            expected.extend_from_slice(&u32::try_from(nal.len()).unwrap().to_be_bytes());
            expected.extend_from_slice(nal);
        }
        assert_eq!(&au.data[..], &expected[..]);
        let params = t.take_params().unwrap();
        assert_eq!(params.parameter_sets, [SPS, PPS]);
        assert_eq!(params.dimensions, Some((160, 120)));
        assert!(t.take_params().is_none());
        // The same sets again change nothing.
        let p = t
            .write_frame(6000, true, &annex_b(&[SPS, PPS, &[0x41, 1]]))
            .unwrap();
        assert!(!p.keyframe, "a non-IDR slice isn't a keyframe");
        assert!(t.take_params().is_none());
    }

    #[test]
    fn h265_keyframes_and_parameter_sets() {
        let mut t = es(Codec::H265);
        let vps = [0x40, 0x01, 0xaa];
        let sps = [0x42, 0x01, 0xbb];
        let pps = [0x44, 0x01, 0xcc];
        let idr = [0x26, 0x01, 0xdd]; // IDR_W_RADL (19)
        let au = t
            .write_frame(0, false, &annex_b(&[&pps, &sps, &vps, &idr]))
            .unwrap();
        assert!(au.keyframe);
        assert_eq!(
            t.take_params().unwrap().parameter_sets,
            [&vps[..], &sps, &pps]
        );
        let trail = [0x02, 0x01, 0xee]; // TRAIL_R (1)
        assert!(
            !t.write_frame(1, true, &annex_b(&[&trail]))
                .unwrap()
                .keyframe
        );
    }

    #[test]
    fn a_bad_parameter_set_changes_nothing() {
        let mut t = es(Codec::H264);
        t.write_frame(0, true, &annex_b(&[SPS, PPS, &[0x65, 0x88]]))
            .unwrap();
        let before = t.params().clone();
        // A valid 320x240 SPS, then a broken one.
        let other = [
            0x67, 0x42, 0xc0, 0x0b, 0xd9, 0x01, 0x41, 0xfb, 0x01, 0x10, 0x00, 0x00, 0x03, 0x00,
            0x10, 0x00, 0x00, 0x03, 0x01, 0x40, 0xf1, 0x42, 0xa4, 0x80,
        ];
        assert_eq!(h264_dimensions(&other).unwrap(), (320, 240));
        assert!(
            t.write_frame(1, true, &annex_b(&[&other, &[0x67, 0xff], &[0x65, 0x88]]))
                .is_err()
        );
        assert_eq!(t.params().dimensions, before.dimensions);
        assert_eq!(t.params().parameter_sets, before.parameter_sets);
    }

    #[test]
    fn malformed_frames_are_refused() {
        let mut t = es(Codec::H264);
        assert!(matches!(
            t.write_frame(0, true, &[0x65, 1]),
            Err(IngestError::Malformed(_))
        ));
        assert!(matches!(
            t.write_frame(0, true, &annex_b(&[&[0xe5, 1]])),
            Err(IngestError::Malformed(_))
        ));
        assert!(matches!(
            t.write_frame(0, true, &annex_b(&[&[0x67, 0xff]])),
            Err(IngestError::Malformed(_))
        ));
        assert!(matches!(
            t.write_frame(0, true, &[]),
            Err(IngestError::Malformed(_))
        ));
        let mut jpeg = es(Codec::Mjpeg);
        assert!(
            jpeg.write_frame(0, false, &[0xff, 0xd8, 0xff, 0xd9])
                .unwrap()
                .keyframe
        );
        assert!(jpeg.write_frame(0, false, b"GIF89a").is_err());
        let mut pcm = es(Codec::PcmS16le);
        assert!(pcm.write_frame(0, false, &[1, 2, 3, 4]).is_ok());
        assert!(pcm.write_frame(0, false, &[1, 2, 3]).is_err());
        let mut stereo = TrackIngest::new(
            0,
            TrackPlan {
                channels: Some(2),
                ..es(Codec::PcmS16le).plan
            },
        );
        assert!(stereo.write_frame(0, false, &[0; 8]).is_ok());
        assert!(
            stereo.write_frame(0, false, &[0; 6]).is_err(),
            "half a frame"
        );
        let mut stereo_mulaw = TrackIngest::new(
            0,
            TrackPlan {
                channels: Some(2),
                ..es(Codec::PcmMulaw).plan
            },
        );
        assert!(stereo_mulaw.write_frame(0, false, &[0; 3]).is_err());
        // Padding around the NAL units isn't kept.
        let mut padded = es(Codec::H264);
        let mut frame = vec![0; 4096];
        frame.extend_from_slice(&[0, 0, 1, 0x41, 0x9a]);
        let au = padded.write_frame(0, false, &frame).unwrap();
        assert_eq!(&au.data[..], &[0, 0, 0, 2, 0x41, 0x9a]);
        let mut h265 = es(Codec::H265);
        assert!(h265.write_frame(0, true, &annex_b(&[&[0x26]])).is_err());
        let mut mulaw = es(Codec::PcmMulaw);
        let au = mulaw.write_frame(160, false, &[0xff; 160]).unwrap();
        assert!(au.keyframe);
        assert_eq!(au.data.len(), 160);
        assert_eq!(
            mulaw.write(&[1], &mut Vec::new()),
            Err(IngestError::WrongCall(
                "an elementary-stream track takes write-frame"
            ))
        );
    }
}
