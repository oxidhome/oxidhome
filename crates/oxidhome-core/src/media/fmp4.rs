//! Fragmented MP4 (ISO-BMFF) for browsers' Media Source Extensions.
//!
//! A [`Muxer`] turns a pipeline's access units into an init segment
//! (`ftyp` + `moov`, no samples) and one fragment (`moof` + `mdat`) per
//! access unit. It only repackages: sample bytes are the hub's bytes
//! (H.264 / H.265 NAL units with 4-byte lengths, raw AAC frames, Opus
//! packets), never decoded or re-encoded.
//!
//! What goes in: the first video track if it is H.264 or H.265, and the
//! first AAC or Opus audio track. Browsers' MSE plays nothing else that
//! a camera sends (no G.711, no PCM, no G.722, no MJPEG), so the other
//! tracks are left out and listed in [`Muxer::dropped`]. A video track
//! in another codec makes the whole stream unavailable: video without
//! its picture isn't what a viewer asked for.
//!
//! Timing: a sample's duration is the gap to the next unit of its
//! track, so each unit goes out when the next one arrives (one frame of
//! latency). Each track's decode times are the running sum of its
//! durations from 0, so they never go backwards even if the source's
//! timestamps do; a gap that isn't positive takes the previous
//! duration. Tracks don't share a clock origin (RTP tracks start at
//! independent random timestamps, and RTCP isn't read), so every track
//! starts at 0 with its first unit; the hub's group cache starts all of
//! them at the same keyframe, so they start together. Units have no separate decode time (the hub carries one
//! timestamp), so B-frames aren't reordered: cameras don't send them.

use bytes::Bytes;
use mp4_atom as mp4;
use mp4_atom::Encode as _;

use super::hub::{AccessUnit, Codec, CodecParams};

/// `sample_depends_on = 2`: a sync sample.
const SYNC: u32 = 0x0200_0000;
/// `sample_depends_on = 1`, `sample_is_non_sync_sample`.
const NON_SYNC: u32 = 0x0101_0000;

/// Why the stream can't be muxed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MuxError {
    /// The video track's codec can't go over MSE (MJPEG, VP8, ...).
    #[error("{} video can't be streamed over MSE (only H.264 and H.265 pass through)", codec_name(*.0))]
    UnsupportedVideo(Codec),
    /// No track MSE can play.
    #[error("the pipeline has no track MSE can play (H.264, H.265, AAC, Opus)")]
    NoTracks,
    /// A track lacks what its sample entry needs.
    #[error("track {track}: {why}")]
    Incomplete {
        /// The hub track.
        track: u8,
        /// What is missing.
        why: &'static str,
    },
    /// Box encoding failed.
    #[error("fMP4 encoding failed: {0}")]
    Encode(String),
}

impl From<mp4::Error> for MuxError {
    fn from(e: mp4::Error) -> Self {
        Self::Encode(e.to_string())
    }
}

/// The WIT name of a codec (`pcm-mulaw`), for notes and errors.
#[must_use]
pub fn codec_name(codec: Codec) -> &'static str {
    match codec {
        Codec::H264 => "h264",
        Codec::H265 => "h265",
        Codec::Vp8 => "vp8",
        Codec::Vp9 => "vp9",
        Codec::Av1 => "av1",
        Codec::Mjpeg => "mjpeg",
        Codec::Aac => "aac",
        Codec::Opus => "opus",
        Codec::PcmS16le => "pcm-s16le",
        Codec::PcmMulaw => "pcm-mulaw",
        Codec::PcmAlaw => "pcm-alaw",
        Codec::G722 => "g722",
    }
}

/// The first video track of `params`, if its codec can't go over MSE.
#[must_use]
pub fn unsupported_video(params: &[CodecParams]) -> Option<Codec> {
    params
        .iter()
        .find(|p| p.codec.is_video())
        .map(|p| p.codec)
        .filter(|c| !matches!(c, Codec::H264 | Codec::H265))
}

/// One muxed track.
#[derive(Debug)]
struct Track {
    /// Index in the hub.
    source: u8,
    /// `track_ID` in the file (1-based).
    id: u32,
    params: CodecParams,
    /// The sample entry and the RFC 6381 codec string.
    entry: mp4::Codec,
    codec_string: String,
    dimensions: (u16, u16),
    /// Decode time of the held unit, in the track's clock.
    next_time: Option<u64>,
    /// The unit waiting for its successor (its duration).
    held: Option<AccessUnit>,
    last_duration: u32,
}

/// Muxes one stream. See the module docs.
#[derive(Debug)]
pub struct Muxer {
    tracks: Vec<Track>,
    dropped: Vec<(u8, Codec, &'static str)>,
    sequence: u32,
}

impl Muxer {
    /// A muxer for a pipeline whose tracks have `params`.
    ///
    /// # Errors
    ///
    /// [`MuxError`] when the video codec can't go over MSE, no track
    /// can, or a track lacks its parameter sets or audio format.
    pub fn new(params: &[CodecParams]) -> Result<Self, MuxError> {
        if let Some(codec) = unsupported_video(params) {
            return Err(MuxError::UnsupportedVideo(codec));
        }
        let mut tracks = Vec::new();
        let mut dropped = Vec::new();
        let (mut video, mut audio) = (false, false);
        for (i, p) in params.iter().enumerate() {
            let Ok(source) = u8::try_from(i) else { break };
            let skip = match p.codec {
                Codec::H264 | Codec::H265 if video => Some("only the first video track is sent"),
                Codec::Aac | Codec::Opus if audio => Some("only the first audio track is sent"),
                Codec::H264 | Codec::H265 | Codec::Aac | Codec::Opus => None,
                _ => Some("browsers' MSE can't play this codec (no transcoding)"),
            };
            if let Some(why) = skip {
                dropped.push((source, p.codec, why));
                continue;
            }
            let (entry, codec_string, dimensions) = match sample_entry(source, p) {
                Ok(e) => e,
                // Video without its picture isn't what a viewer asked
                // for; audio that can't be described is left out.
                Err(MuxError::Incomplete { why, .. }) if !p.codec.is_video() => {
                    dropped.push((source, p.codec, why));
                    continue;
                }
                Err(e) => return Err(e),
            };
            if p.codec.is_video() {
                video = true;
            } else {
                audio = true;
            }
            tracks.push(Track {
                source,
                id: u32::try_from(tracks.len()).unwrap_or(0) + 1,
                params: p.clone(),
                entry,
                codec_string,
                dimensions,
                next_time: None,
                held: None,
                last_duration: default_duration(p),
            });
        }
        if tracks.is_empty() {
            return Err(MuxError::NoTracks);
        }
        Ok(Self {
            tracks,
            dropped,
            sequence: 0,
        })
    }

    /// The tracks left out: `(hub track, codec, why)`.
    #[must_use]
    pub fn dropped(&self) -> &[(u8, Codec, &'static str)] {
        &self.dropped
    }

    /// The MIME type for `MediaSource.addSourceBuffer`, e.g.
    /// `video/mp4; codecs="avc1.42c01e,mp4a.40.2"`.
    #[must_use]
    pub fn mime(&self) -> String {
        let kind = if self.tracks.iter().any(|t| t.params.codec.is_video()) {
            "video"
        } else {
            "audio"
        };
        let codecs: Vec<&str> = self
            .tracks
            .iter()
            .map(|t| t.codec_string.as_str())
            .collect();
        format!("{kind}/mp4; codecs=\"{}\"", codecs.join(","))
    }

    /// Whether `params` (the hub's, now) still describe the muxed
    /// tracks. When they don't, the init segment is stale.
    #[must_use]
    pub fn matches(&self, params: &[CodecParams]) -> bool {
        self.tracks
            .iter()
            .all(|t| params.get(usize::from(t.source)) == Some(&t.params))
    }

    /// The init segment: `ftyp` + `moov`.
    ///
    /// # Errors
    ///
    /// [`MuxError::Encode`].
    pub fn init_segment(&self) -> Result<Vec<u8>, MuxError> {
        let mut buf = Vec::new();
        mp4::Ftyp {
            major_brand: b"iso5".into(),
            minor_version: 512,
            compatible_brands: vec![b"iso5".into(), b"iso6".into(), b"mp41".into()],
        }
        .encode(&mut buf)?;
        let moov = mp4::Moov {
            mvhd: mp4::Mvhd {
                rate: 1.into(),
                volume: 1.into(),
                next_track_id: u32::try_from(self.tracks.len()).unwrap_or(0) + 1,
                ..Default::default()
            },
            mvex: Some(mp4::Mvex {
                mehd: None,
                trex: self
                    .tracks
                    .iter()
                    .map(|t| mp4::Trex {
                        track_id: t.id,
                        default_sample_description_index: 1,
                        ..Default::default()
                    })
                    .collect(),
            }),
            trak: self.tracks.iter().map(trak).collect(),
            ..Default::default()
        };
        moov.encode(&mut buf)?;
        Ok(buf)
    }

    /// Take the next unit. Returns the fragment of the unit it held
    /// before on the same track, now that its duration is known. Units
    /// of tracks that aren't muxed are ignored.
    ///
    /// # Errors
    ///
    /// [`MuxError::Encode`].
    pub fn push(&mut self, unit: AccessUnit) -> Result<Option<Vec<u8>>, MuxError> {
        let Some(t) = self.tracks.iter().position(|t| t.source == unit.track) else {
            return Ok(None);
        };
        let track = &mut self.tracks[t];
        let Some(held) = track.held.replace(unit) else {
            // The track's first unit starts its decode time at 0.
            track.next_time = Some(0);
            return Ok(None);
        };
        let next_pts = track.held.as_ref().map_or(held.pts, |u| u.pts);
        // A gap that isn't positive, or is longer than MAX_GAP (a new
        // RTP source, units dropped for a slow viewer), takes the
        // previous duration: the timeline stays continuous and in step
        // with the other track.
        let max = u64::from(track.params.clock_rate.max(1)) * MAX_GAP_SECS;
        let duration = match next_pts.checked_sub(held.pts) {
            Some(d) if d > 0 && d <= max => {
                let d = u32::try_from(d).unwrap_or(u32::MAX);
                track.last_duration = d;
                d
            }
            _ => track.last_duration,
        };
        let time = track.next_time.unwrap_or(0);
        track.next_time = Some(time.saturating_add(u64::from(duration)));
        let id = track.id;
        self.sequence = self.sequence.wrapping_add(1);
        fragment(self.sequence, id, time, duration, &held).map(Some)
    }
}

/// `unit`, a video keyframe of a pipeline whose tracks have `params`, as
/// a whole one-frame fMP4: the init segment of its track alone and one
/// fragment carrying it. A snapshot a browser decodes, with no decoding
/// here.
///
/// # Errors
///
/// [`MuxError`] as for [`Muxer::new`], and [`MuxError::NoTracks`] when
/// `unit`'s track isn't the one video track the muxer takes.
pub fn keyframe(params: &[CodecParams], unit: &AccessUnit) -> Result<Vec<u8>, MuxError> {
    let mut muxer = Muxer::new(params)?;
    muxer
        .tracks
        .retain(|t| t.source == unit.track && t.params.codec.is_video());
    let Some(track) = muxer.tracks.first_mut() else {
        return Err(MuxError::NoTracks);
    };
    track.id = 1;
    let duration = track.last_duration;
    let mut out = muxer.init_segment()?;
    out.extend(fragment(1, 1, 0, duration, unit)?);
    Ok(out)
}

/// Longest gap between two units of a track taken as a duration.
const MAX_GAP_SECS: u64 = 5;

/// A first guess at a sample's duration, before two units gave one:
/// 30 fps video, a 1024-sample AAC frame, a 20 ms Opus packet (in the
/// track's clock, which for AAC needn't be its sample rate).
fn default_duration(p: &CodecParams) -> u32 {
    match p.codec {
        Codec::Aac => {
            let rate = u64::from(p.sample_rate.unwrap_or(p.clock_rate).max(1));
            let d = u64::from(p.clock_rate) * 1024 / rate;
            u32::try_from(d).unwrap_or(u32::MAX).max(1)
        }
        _ if p.codec.is_video() => (p.clock_rate / 30).max(1),
        _ => (p.clock_rate / 50).max(1),
    }
}

/// One `moof` + `mdat` carrying `unit` as one sample.
fn fragment(
    sequence: u32,
    track_id: u32,
    time: u64,
    duration: u32,
    unit: &AccessUnit,
) -> Result<Vec<u8>, MuxError> {
    let size = u32::try_from(unit.data.len())
        .map_err(|_| MuxError::Encode("access unit over 4 GiB".into()))?;
    let flags = if unit.keyframe { SYNC } else { NON_SYNC };
    let moof = |data_offset: i32| mp4::Moof {
        mfhd: mp4::Mfhd {
            sequence_number: sequence,
        },
        traf: vec![mp4::Traf {
            tfhd: mp4::Tfhd {
                track_id,
                default_base_is_moof: true,
                ..Default::default()
            },
            tfdt: Some(mp4::Tfdt {
                base_media_decode_time: time,
            }),
            trun: vec![mp4::Trun {
                data_offset: Some(data_offset),
                samples: mp4::TrunSamples::Explicit(vec![mp4::TrunEntry {
                    duration: Some(duration),
                    size: Some(size),
                    flags: Some(flags),
                    cts: None,
                }]),
            }],
            ..Default::default()
        }],
    };
    // The sample starts right after the `mdat` header; the offset is
    // from the start of the `moof`, whose size doesn't depend on it.
    let mut probe = Vec::new();
    moof(0).encode(&mut probe)?;
    let offset =
        i32::try_from(probe.len() + 8).map_err(|_| MuxError::Encode("moof over 2 GiB".into()))?;
    let mut buf = Vec::with_capacity(probe.len() + 8 + unit.data.len());
    moof(offset).encode(&mut buf)?;
    let mdat_size = u32::try_from(unit.data.len() + 8)
        .map_err(|_| MuxError::Encode("access unit over 4 GiB".into()))?;
    buf.extend_from_slice(&mdat_size.to_be_bytes());
    buf.extend_from_slice(b"mdat");
    buf.extend_from_slice(&unit.data);
    Ok(buf)
}

fn trak(t: &Track) -> mp4::Trak {
    let video = t.params.codec.is_video();
    let (width, height) = t.dimensions;
    mp4::Trak {
        tkhd: mp4::Tkhd {
            track_id: t.id,
            enabled: true,
            in_movie: true,
            volume: if video { 0.into() } else { 1.into() },
            width: width.into(),
            height: height.into(),
            ..Default::default()
        },
        mdia: mp4::Mdia {
            mdhd: mp4::Mdhd {
                timescale: t.params.clock_rate.max(1),
                language: "und".into(),
                ..Default::default()
            },
            hdlr: mp4::Hdlr {
                handler: if video { b"vide" } else { b"soun" }.into(),
                name: String::new(),
            },
            minf: mp4::Minf {
                vmhd: video.then(mp4::Vmhd::default),
                smhd: (!video).then(mp4::Smhd::default),
                dinf: mp4::Dinf {
                    dref: mp4::Dref {
                        entries: vec![mp4::Url::default().into()],
                    },
                },
                stbl: mp4::Stbl {
                    stsd: mp4::Stsd {
                        codecs: vec![t.entry.clone()],
                    },
                    stco: Some(mp4::Stco::default()),
                    ..Default::default()
                },
                ..Default::default()
            },
        },
        ..Default::default()
    }
}

/// A sample entry, its RFC 6381 codec string and the frame size.
type Entry = (mp4::Codec, String, (u16, u16));

/// The sample entry of track `source`.
fn sample_entry(source: u8, p: &CodecParams) -> Result<Entry, MuxError> {
    let incomplete = |why| MuxError::Incomplete { track: source, why };
    // `avcC` / `hvcC` store a parameter set's length in 16 bits.
    if p.parameter_sets
        .iter()
        .any(|s| s.len() > usize::from(u16::MAX))
    {
        return Err(incomplete("parameter set over 64 KiB"));
    }
    match p.codec {
        Codec::H264 => avc(p, incomplete),
        Codec::H265 => hevc(p, incomplete),
        Codec::Aac => aac(p, incomplete),
        Codec::Opus => opus(p, incomplete),
        _ => Err(incomplete("codec can't be muxed")),
    }
}

/// An H.264 track's sample entry.
fn avc(p: &CodecParams, incomplete: impl Fn(&'static str) -> MuxError) -> Result<Entry, MuxError> {
    let of = |ty: u8| -> Vec<Vec<u8>> {
        p.parameter_sets
            .iter()
            .filter(|s| s.first().map(|b| b & 0x1f) == Some(ty))
            .map(|s| s.to_vec())
            .collect()
    };
    let (sps, pps) = (of(7), of(8));
    let first = sps
        .first()
        .filter(|s| s.len() >= 4)
        .ok_or_else(|| incomplete("no H.264 sequence parameter set yet"))?;
    if pps.is_empty() {
        return Err(incomplete("no H.264 picture parameter set yet"));
    }
    let codec_string = format!("avc1.{:02x}{:02x}{:02x}", first[1], first[2], first[3]);
    let (w, h) = dims(p.dimensions);
    let avcc = mp4::Avcc {
        configuration_version: 1,
        avc_profile_indication: first[1],
        profile_compatibility: first[2],
        avc_level_indication: first[3],
        length_size: 4,
        sequence_parameter_sets: sps,
        picture_parameter_sets: pps,
        ext: None,
    };
    let entry = mp4::Avc1 {
        visual: visual(w, h),
        avcc,
        ..Default::default()
    };
    Ok((entry.into(), codec_string, (w, h)))
}

/// An H.265 track's sample entry.
fn hevc(p: &CodecParams, incomplete: impl Fn(&'static str) -> MuxError) -> Result<Entry, MuxError> {
    let ty = |s: &Bytes| s.first().map(|b| (b >> 1) & 0x3f);
    let sps = p
        .parameter_sets
        .iter()
        .find(|s| ty(s) == Some(33))
        .ok_or_else(|| incomplete("no H.265 sequence parameter set yet"))?;
    for (t, what) in [
        (32, "no H.265 video parameter set yet"),
        (34, "no H.265 picture parameter set yet"),
    ] {
        if !p.parameter_sets.iter().any(|s| ty(s) == Some(t)) {
            return Err(incomplete(what));
        }
    }
    let info =
        h265_sps(sps).ok_or_else(|| incomplete("unreadable H.265 sequence parameter set"))?;
    let mut hvcc = mp4::Hvcc::new();
    hvcc.general_profile_space = info.profile_space;
    hvcc.general_tier_flag = info.tier;
    hvcc.general_profile_idc = info.profile_idc;
    hvcc.general_profile_compatibility_flags = info.compatibility.to_be_bytes();
    hvcc.general_constraint_indicator_flags = info.constraints;
    hvcc.general_level_idc = info.level_idc;
    hvcc.chroma_format_idc = info.chroma_format_idc;
    hvcc.bit_depth_luma_minus8 = info.bit_depth_luma_minus8;
    hvcc.bit_depth_chroma_minus8 = info.bit_depth_chroma_minus8;
    hvcc.num_temporal_layers = info.max_sub_layers;
    hvcc.temporal_id_nested = info.temporal_id_nesting;
    hvcc.length_size_minus_one = 3;
    for nal_unit_type in [32, 33, 34] {
        let nalus: Vec<Vec<u8>> = p
            .parameter_sets
            .iter()
            .filter(|s| ty(s) == Some(nal_unit_type))
            .map(|s| s.to_vec())
            .collect();
        if !nalus.is_empty() {
            hvcc.arrays.push(mp4::HvcCArray {
                completeness: true,
                nal_unit_type,
                nalus,
            });
        }
    }
    let (w, h) = dims(Some(info.dimensions));
    let entry = mp4::Hvc1 {
        visual: visual(w, h),
        hvcc,
        ..Default::default()
    };
    Ok((entry.into(), info.codec_string(), (w, h)))
}

/// An AAC track's sample entry.
fn aac(p: &CodecParams, incomplete: impl Fn(&'static str) -> MuxError) -> Result<Entry, MuxError> {
    let rate = p.sample_rate.unwrap_or(p.clock_rate);
    // An SDP `rtpmap` leaves the count out for mono (RFC 4566).
    let channels = p.channels.unwrap_or(1);
    // `channelConfiguration` (ISO 14496-3): 1-6 as is, 8 is 7; no code
    // for 7.
    let chan_conf = match channels {
        1..=6 => channels,
        8 => 7,
        _ => return Err(incomplete("AAC channel count has no channel configuration")),
    };
    let freq_index = AAC_RATES
        .iter()
        .position(|r| *r == rate)
        .and_then(|i| u8::try_from(i).ok());
    // An AudioSpecificConfig the source supplied (2 bytes at least)
    // wins; else one for AAC-LC (what cameras send) from the rate and
    // channels. The object type in the codec string is its first 5
    // bits (31 escapes to a longer one: say LC's 2 then).
    let (profile, raw) = match p.parameter_sets.first() {
        Some(asc) if asc.len() >= 2 && asc[0] >> 3 != 31 => (asc[0] >> 3, asc.to_vec()),
        _ => (2, Vec::new()),
    };
    if raw.is_empty() && freq_index.is_none() {
        return Err(incomplete("AAC sample rate isn't a standard one"));
    }
    let freq_index = freq_index.unwrap_or(0);
    let entry = mp4::Mp4a {
        audio: audio(channels, rate),
        esds: mp4::Esds {
            es_desc: mp4::esds::EsDescriptor {
                es_id: 1,
                depends_on_es_id: None,
                url: None,
                ocr_es_id: None,
                stream_priority: 0,
                dec_config: mp4::esds::DecoderConfig {
                    // MPEG-4 audio, audio stream.
                    object_type_indication: 0x40,
                    stream_type: 5,
                    up_stream: 0,
                    buffer_size_db: mp4::u24::default(),
                    max_bitrate: 0,
                    avg_bitrate: 0,
                    dec_specific: Some(mp4::esds::DecoderSpecific {
                        profile,
                        freq_index,
                        chan_conf,
                        raw,
                    }),
                },
                sl_config: mp4::esds::SLConfig::default(),
            },
        },
        btrt: None,
        taic: None,
    };
    Ok((entry.into(), format!("mp4a.40.{profile}"), (0, 0)))
}

/// An Opus track's sample entry.
fn opus(p: &CodecParams, incomplete: impl Fn(&'static str) -> MuxError) -> Result<Entry, MuxError> {
    let channels = p.channels.unwrap_or(2);
    if !(1..=2).contains(&channels) {
        return Err(incomplete("Opus needs one or two channels"));
    }
    let entry = mp4::Opus {
        audio: audio(channels, 48_000),
        dops: mp4::Dops {
            output_channel_count: channels,
            pre_skip: 0,
            input_sample_rate: p.sample_rate.unwrap_or(48_000),
            output_gain: 0,
            channel_mapping: None,
        },
        btrt: None,
    };
    Ok((entry.into(), "opus".to_owned(), (0, 0)))
}

/// The sampling frequencies of `samplingFrequencyIndex` (ISO 14496-3).
const AAC_RATES: [u32; 13] = [
    96_000, 88_200, 64_000, 48_000, 44_100, 32_000, 24_000, 22_050, 16_000, 12_000, 11_025, 8_000,
    7_350,
];

fn dims(d: Option<(u32, u32)>) -> (u16, u16) {
    let (w, h) = d.unwrap_or((0, 0));
    (
        u16::try_from(w).unwrap_or(u16::MAX),
        u16::try_from(h).unwrap_or(u16::MAX),
    )
}

fn visual(width: u16, height: u16) -> mp4::Visual {
    mp4::Visual {
        data_reference_index: 1,
        width,
        height,
        ..Default::default()
    }
}

fn audio(channels: u8, rate: u32) -> mp4::Audio {
    mp4::Audio {
        data_reference_index: 1,
        channel_count: u16::from(channels),
        sample_size: 16,
        // A 16.16 field: rates above 65535 Hz don't fit; the `mdhd`
        // timescale carries the real one.
        sample_rate: u16::try_from(rate).unwrap_or(0).into(),
    }
}

/// What the `hvcC` box and the codec string need from an H.265 SPS.
#[derive(Debug, Clone, PartialEq, Eq)]
struct H265Sps {
    profile_space: u8,
    tier: bool,
    profile_idc: u8,
    compatibility: u32,
    constraints: [u8; 6],
    level_idc: u8,
    max_sub_layers: u8,
    temporal_id_nesting: bool,
    chroma_format_idc: u8,
    bit_depth_luma_minus8: u8,
    bit_depth_chroma_minus8: u8,
    dimensions: (u32, u32),
}

impl H265Sps {
    /// RFC 6381 / ISO 14496-15 annex E: `hvc1.1.6.L93.B0`.
    fn codec_string(&self) -> String {
        use std::fmt::Write as _;
        let space = ["", "A", "B", "C"][usize::from(self.profile_space & 3)];
        let tier = if self.tier { 'H' } else { 'L' };
        let mut s = format!(
            "hvc1.{space}{}.{:x}.{tier}{}",
            self.profile_idc,
            self.compatibility.reverse_bits(),
            self.level_idc
        );
        let used = self
            .constraints
            .iter()
            .rposition(|b| *b != 0)
            // At least one byte (`.0`): stricter parsers need it.
            .map_or(1, |i| i + 1);
        for b in &self.constraints[..used] {
            let _ = write!(s, ".{b:x}");
        }
        s
    }
}

/// Read the fields [`H265Sps`] holds from `nal` (an SPS NAL unit with
/// its 2-byte header, no start code). `None` when it is malformed.
fn h265_sps(nal: &[u8]) -> Option<H265Sps> {
    use h264_reader::rbsp::{BitRead as _, BitReader, decode_nal};
    // `decode_nal` drops one header byte and the emulation prevention
    // bytes; start it on the second header byte.
    if nal.len() < 3 {
        return None;
    }
    let rbsp = decode_nal(&nal[1..]).ok()?;
    let mut r = BitReader::new(&*rbsp);
    let _vps_id: u8 = r.read::<4, u8>("vps_id").ok()?;
    let max_sub_layers_minus1: u8 = r.read::<3, u8>("max_sub_layers_minus1").ok()?;
    let temporal_id_nesting = r.read_bit("temporal_id_nesting").ok()?;
    // 0-6; `hvcC` has three bits for the layer count.
    if max_sub_layers_minus1 > 6 {
        return None;
    }
    let profile_space: u8 = r.read::<2, u8>("profile_space").ok()?;
    let tier = r.read_bit("tier").ok()?;
    let profile_idc: u8 = r.read::<5, u8>("profile_idc").ok()?;
    let compatibility: u32 = r.read::<32, u32>("compatibility").ok()?;
    let mut constraints = [0u8; 6];
    for b in &mut constraints {
        *b = r.read::<8, u8>("constraints").ok()?;
    }
    let level_idc: u8 = r.read::<8, u8>("level_idc").ok()?;
    let mut sub_layers = Vec::new();
    for _ in 0..max_sub_layers_minus1 {
        let profile = r.read_bit("sub_layer_profile_present").ok()?;
        let level = r.read_bit("sub_layer_level_present").ok()?;
        sub_layers.push((profile, level));
    }
    if max_sub_layers_minus1 > 0 {
        for _ in max_sub_layers_minus1..8 {
            r.read::<2, u8>("reserved_zero_2bits").ok()?;
        }
    }
    for (profile, level) in sub_layers {
        if profile {
            // 2 + 1 + 5 + 32 + 48 bits.
            r.read::<8, u8>("sub_layer_profile").ok()?;
            r.read::<32, u32>("sub_layer_compatibility").ok()?;
            r.read::<32, u32>("sub_layer_constraints").ok()?;
            r.read::<16, u16>("sub_layer_constraints").ok()?;
        }
        if level {
            r.read::<8, u8>("sub_layer_level").ok()?;
        }
    }
    let _sps_id = r.read_ue("sps_id").ok()?;
    let chroma_format_idc = r.read_ue("chroma_format_idc").ok()?;
    if chroma_format_idc == 3 {
        r.read_bit("separate_colour_plane").ok()?;
    }
    let width = r.read_ue("pic_width").ok()?;
    let height = r.read_ue("pic_height").ok()?;
    let (mut width, mut height) = (width, height);
    if r.read_bit("conformance_window").ok()? {
        let (sub_w, sub_h) = match chroma_format_idc {
            1 => (2, 2),
            2 => (2, 1),
            _ => (1, 1),
        };
        let left = r.read_ue("left").ok()?;
        let right = r.read_ue("right").ok()?;
        let top = r.read_ue("top").ok()?;
        let bottom = r.read_ue("bottom").ok()?;
        width = width.checked_sub(left.checked_add(right)?.checked_mul(sub_w)?)?;
        height = height.checked_sub(top.checked_add(bottom)?.checked_mul(sub_h)?)?;
    }
    let bit_depth_luma_minus8 = r.read_ue("bit_depth_luma").ok()?;
    let bit_depth_chroma_minus8 = r.read_ue("bit_depth_chroma").ok()?;
    // What `hvcC`'s bit fields can hold (2 and 3 bits).
    if chroma_format_idc > 3 || bit_depth_luma_minus8 > 7 || bit_depth_chroma_minus8 > 7 {
        return None;
    }
    Some(H265Sps {
        profile_space,
        tier,
        profile_idc,
        compatibility,
        constraints,
        level_idc,
        max_sub_layers: max_sub_layers_minus1 + 1,
        temporal_id_nesting,
        chroma_format_idc: u8::try_from(chroma_format_idc).ok()?,
        bit_depth_luma_minus8: u8::try_from(bit_depth_luma_minus8).ok()?,
        bit_depth_chroma_minus8: u8::try_from(bit_depth_chroma_minus8).ok()?,
        dimensions: (width, height),
    })
    .filter(|i| i.dimensions.0 > 0 && i.dimensions.1 > 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mp4_atom::Decode as _;

    /// The `pipe-relay` clip's SPS (160x120, constrained baseline) and PPS.
    const SPS: &[u8] = &[
        0x67, 0x42, 0xc0, 0x0a, 0xda, 0x0a, 0x11, 0xf9, 0x70, 0x11, 0x00, 0x00, 0x03, 0x00, 0x01,
        0x00, 0x00, 0x03, 0x00, 0x14, 0x0f, 0x12, 0x26, 0xa0,
    ];
    const PPS: &[u8] = &[0x68, 0xce, 0x0f, 0xc8];
    /// A 1920x1080 Main-profile, high-tier SPS (mp4-atom's `hevc.mp4`).
    const H265_SPS: &[u8] = &[
        66, 1, 1, 33, 96, 0, 0, 3, 0, 144, 0, 0, 3, 0, 0, 3, 0, 120, 160, 3, 192, 128, 16, 229,
        150, 86, 105, 36, 202, 240, 16, 16, 0, 0, 3, 0, 16, 0, 0, 3, 1, 224, 128,
    ];

    pub(crate) fn h264() -> CodecParams {
        CodecParams {
            codec: Codec::H264,
            clock_rate: 90_000,
            sample_rate: None,
            channels: None,
            parameter_sets: vec![Bytes::from_static(SPS), Bytes::from_static(PPS)],
            dimensions: Some((160, 120)),
        }
    }

    fn audio(codec: Codec, rate: u32) -> CodecParams {
        CodecParams {
            codec,
            clock_rate: rate,
            sample_rate: Some(rate),
            channels: Some(1),
            parameter_sets: Vec::new(),
            dimensions: None,
        }
    }

    fn unit(track: u8, pts: u64, keyframe: bool, data: &[u8]) -> AccessUnit {
        AccessUnit {
            track,
            codec: Codec::H264,
            pts,
            keyframe,
            data: Bytes::copy_from_slice(data),
        }
    }

    /// Every fragment of `bytes`: `(track, decode time, duration,
    /// flags, sample bytes)`, checked against the `moof` it came in.
    fn parse_fragments(mut bytes: &[u8]) -> Vec<(u32, u64, u32, u32, Vec<u8>)> {
        let mut out = Vec::new();
        while !bytes.is_empty() {
            let start = bytes;
            let moof = mp4::Moof::decode(&mut bytes).expect("moof");
            let moof_len = start.len() - bytes.len();
            let mdat = mp4::Mdat::decode(&mut bytes).expect("mdat");
            let traf = &moof.traf[0];
            assert!(traf.tfhd.default_base_is_moof);
            let trun = &traf.trun[0];
            assert_eq!(trun.data_offset, Some(i32::try_from(moof_len + 8).unwrap()));
            let entry = trun.samples.get(0).expect("one sample");
            assert_eq!(trun.samples.len(), 1);
            assert_eq!(entry.size, Some(u32::try_from(mdat.data.len()).unwrap()));
            out.push((
                traf.tfhd.track_id,
                traf.tfdt.as_ref().unwrap().base_media_decode_time,
                entry.duration.unwrap(),
                entry.flags.unwrap(),
                mdat.data,
            ));
        }
        out
    }

    #[test]
    fn init_segment_parses_back() {
        let m = Muxer::new(&[h264(), audio(Codec::Aac, 16_000)]).unwrap();
        let init = m.init_segment().unwrap();
        let buf = &mut &init[..];
        let ftyp = mp4::Ftyp::decode(buf).unwrap();
        assert_eq!(ftyp.major_brand, b"iso5".into());
        let moov = mp4::Moov::decode(buf).unwrap();
        assert_eq!(buf.len(), 0);
        assert_eq!(moov.trak.len(), 2);
        assert_eq!(moov.mvex.as_ref().unwrap().trex.len(), 2);
        let video = &moov.trak[0];
        assert_eq!(video.mdia.mdhd.timescale, 90_000);
        let mp4::Codec::Avc1(avc1) = &video.mdia.minf.stbl.stsd.codecs[0] else {
            panic!("not avc1");
        };
        assert_eq!(avc1.avcc.sequence_parameter_sets, [SPS.to_vec()]);
        assert_eq!(avc1.avcc.picture_parameter_sets, [PPS.to_vec()]);
        assert_eq!((avc1.visual.width, avc1.visual.height), (160, 120));
        let sound = &moov.trak[1];
        assert_eq!(sound.mdia.mdhd.timescale, 16_000);
        let mp4::Codec::Mp4a(mp4a) = &sound.mdia.minf.stbl.stsd.codecs[0] else {
            panic!("not mp4a");
        };
        let asc = mp4a.esds.es_desc.dec_config.dec_specific.as_ref().unwrap();
        // AAC-LC, 16 kHz (index 8), mono.
        assert_eq!((asc.profile, asc.freq_index, asc.chan_conf), (2, 8, 1));
        assert_eq!(m.mime(), "video/mp4; codecs=\"avc1.42c00a,mp4a.40.2\"");
    }

    #[test]
    fn fragments_carry_the_source_bytes() {
        let mut m = Muxer::new(&[h264(), audio(Codec::Opus, 48_000)]).unwrap();
        let units = [
            unit(0, 90_000, true, b"\0\0\0\x02\x65\x88"),
            unit(1, 48_000, true, b"opus-0"),
            unit(0, 93_000, false, b"\0\0\0\x02\x41\x9a"),
            unit(1, 48_960, true, b"opus-1"),
            unit(0, 96_000, false, b"\0\0\0\x01\x41"),
            unit(1, 49_920, true, b"opus-2"),
        ];
        let mut stream = Vec::new();
        for u in units.clone() {
            if let Some(f) = m.push(u).unwrap() {
                stream.extend(f);
            }
        }
        let frags = parse_fragments(&stream);
        // The last unit of each track waits for its successor.
        assert_eq!(
            frags,
            [
                (1, 0, 3000, SYNC, units[0].data.to_vec()),
                (2, 0, 960, SYNC, units[1].data.to_vec()),
                (1, 3000, 3000, NON_SYNC, units[2].data.to_vec()),
                (2, 960, 960, SYNC, units[3].data.to_vec()),
            ]
        );
    }

    #[test]
    fn decode_times_never_go_backwards() {
        let mut m = Muxer::new(&[h264()]).unwrap();
        let mut stream = Vec::new();
        for (pts, key) in [(1000, true), (4000, false), (2000, false), (5000, false)] {
            if let Some(f) = m.push(unit(0, pts, key, b"\0\0\0\x01\x41")).unwrap() {
                stream.extend(f);
            }
        }
        let times: Vec<(u64, u32)> = parse_fragments(&stream)
            .into_iter()
            .map(|f| (f.1, f.2))
            .collect();
        // A gap that isn't positive takes the previous duration.
        assert_eq!(times, [(0, 3000), (3000, 3000), (6000, 3000)]);
    }

    #[test]
    fn every_track_starts_at_zero() {
        let mut m = Muxer::new(&[h264(), audio(Codec::Aac, 8_000)]).unwrap();
        let mut stream = Vec::new();
        // RTP tracks start at unrelated timestamps.
        for u in [
            unit(0, 90_000, true, b"v0"),
            unit(1, 12_000, true, b"a0"),
            unit(1, 13_024, true, b"a1"),
        ] {
            if let Some(f) = m.push(u).unwrap() {
                stream.extend(f);
            }
        }
        let frags = parse_fragments(&stream);
        assert_eq!((frags[0].0, frags[0].1, frags[0].2), (2, 0, 1024));
    }

    #[test]
    fn g711_and_extra_tracks_are_dropped() {
        let m = Muxer::new(&[
            h264(),
            audio(Codec::PcmMulaw, 8_000),
            audio(Codec::Aac, 8_000),
            audio(Codec::Opus, 48_000),
        ])
        .unwrap();
        assert_eq!(
            m.dropped(),
            [
                (
                    1,
                    Codec::PcmMulaw,
                    "browsers' MSE can't play this codec (no transcoding)"
                ),
                (3, Codec::Opus, "only the first audio track is sent")
            ],
            "G.711 isn't playable, and only the first playable audio track goes"
        );
        assert_eq!(m.mime(), "video/mp4; codecs=\"avc1.42c00a,mp4a.40.2\"");
        // Units of a dropped track are ignored.
        let mut m = m;
        assert_eq!(m.push(unit(1, 0, true, b"ulaw")).unwrap(), None);
    }

    #[test]
    fn audio_only_and_refusals() {
        let m = Muxer::new(&[audio(Codec::Aac, 16_000)]).unwrap();
        assert_eq!(m.mime(), "audio/mp4; codecs=\"mp4a.40.2\"");
        let mjpeg = CodecParams {
            codec: Codec::Mjpeg,
            ..h264()
        };
        assert_eq!(
            Muxer::new(&[mjpeg, audio(Codec::Aac, 16_000)]).unwrap_err(),
            MuxError::UnsupportedVideo(Codec::Mjpeg)
        );
        assert_eq!(
            Muxer::new(&[audio(Codec::PcmAlaw, 8_000)]).unwrap_err(),
            MuxError::NoTracks
        );
        let bare = CodecParams {
            parameter_sets: Vec::new(),
            ..h264()
        };
        assert!(matches!(
            Muxer::new(&[bare]).unwrap_err(),
            MuxError::Incomplete { track: 0, .. }
        ));
        // Audio that can't be described is dropped, not the stream.
        let odd_rate = audio(Codec::Aac, 9_000);
        assert_eq!(
            Muxer::new(std::slice::from_ref(&odd_rate)).unwrap_err(),
            MuxError::NoTracks
        );
        let m = Muxer::new(&[h264(), odd_rate.clone()]).unwrap();
        assert_eq!(
            m.dropped(),
            [(1, Codec::Aac, "AAC sample rate isn't a standard one")]
        );
        // Then the next playable audio track is taken.
        let m = Muxer::new(&[h264(), odd_rate, audio(Codec::Opus, 48_000)]).unwrap();
        assert_eq!(m.mime(), "video/mp4; codecs=\"avc1.42c00a,opus\"");
        // A source's AudioSpecificConfig is used as is (HE-AAC, 9 kHz
        // explicit rate: no table index needed).
        let he = CodecParams {
            parameter_sets: vec![Bytes::from_static(&[0x2f, 0x80, 0x11, 0x94])],
            ..audio(Codec::Aac, 9_000)
        };
        assert_eq!(
            Muxer::new(&[he]).unwrap().mime(),
            "audio/mp4; codecs=\"mp4a.40.5\""
        );
        let seven = CodecParams {
            channels: Some(7),
            ..audio(Codec::Aac, 8_000)
        };
        assert_eq!(Muxer::new(&[seven]).unwrap_err(), MuxError::NoTracks);
        // H.265 needs its VPS, SPS and PPS.
        let no_pps = CodecParams {
            codec: Codec::H265,
            parameter_sets: vec![
                Bytes::from_static(&[0x40, 0x01, 0x0c]),
                Bytes::from_static(H265_SPS),
            ],
            ..h264()
        };
        assert!(matches!(
            Muxer::new(&[no_pps]).unwrap_err(),
            MuxError::Incomplete { track: 0, .. }
        ));
    }

    #[test]
    fn a_long_gap_keeps_the_previous_duration() {
        let mut m = Muxer::new(&[h264()]).unwrap();
        let mut stream = Vec::new();
        // A new source jumps the clock by an hour.
        for pts in [
            0,
            3000,
            6000,
            6000 + 90_000 * 3600,
            6000 + 90_000 * 3600 + 3000,
        ] {
            if let Some(f) = m.push(unit(0, pts, pts == 0, b"v")).unwrap() {
                stream.extend(f);
            }
        }
        let times: Vec<_> = parse_fragments(&stream)
            .iter()
            .map(|f| (f.1, f.2))
            .collect();
        assert_eq!(times, [(0, 3000), (3000, 3000), (6000, 3000), (9000, 3000)]);
        // AAC over a 90 kHz clock: a 1024-sample frame in that clock.
        let ts = CodecParams {
            clock_rate: 90_000,
            ..audio(Codec::Aac, 16_000)
        };
        assert_eq!(default_duration(&ts), 5760);
    }

    #[test]
    fn h265_codec_string_keeps_one_constraint_byte() {
        let mut info = h265_sps(H265_SPS).unwrap();
        info.constraints = [0; 6];
        assert!(
            info.codec_string().ends_with(".0"),
            "{}",
            info.codec_string()
        );
    }

    #[test]
    fn malformed_h265_sps_is_refused_not_panicked_on() {
        assert!(h265_sps(&[0x42]).is_none());
        assert!(h265_sps(&[0x42, 0x01]).is_none());
        // max_sub_layers_minus1 = 7.
        let mut seven = H265_SPS.to_vec();
        seven[2] = 0x0f;
        assert!(h265_sps(&seven).is_none());
    }

    #[test]
    fn h265_sample_entry_from_the_sps() {
        let info = h265_sps(H265_SPS).unwrap();
        assert_eq!(info.dimensions, (1920, 1080));
        assert_eq!(
            (info.profile_idc, info.tier, info.level_idc),
            (1, true, 120)
        );
        assert_eq!(info.codec_string(), "hvc1.1.6.H120.90");
        let p = CodecParams {
            codec: Codec::H265,
            clock_rate: 90_000,
            sample_rate: None,
            channels: None,
            parameter_sets: vec![
                Bytes::from_static(&[0x40, 0x01, 0x0c]),
                Bytes::from_static(H265_SPS),
                Bytes::from_static(&[0x44, 0x01, 0xc1]),
            ],
            dimensions: None,
        };
        let m = Muxer::new(&[p]).unwrap();
        let init = m.init_segment().unwrap();
        let buf = &mut &init[..];
        mp4::Ftyp::decode(buf).unwrap();
        let moov = mp4::Moov::decode(buf).unwrap();
        let mp4::Codec::Hvc1(hvc1) = &moov.trak[0].mdia.minf.stbl.stsd.codecs[0] else {
            panic!("not hvc1");
        };
        assert_eq!((hvc1.visual.width, hvc1.visual.height), (1920, 1080));
        assert_eq!(hvc1.hvcc.general_level_idc, 120);
        let types: Vec<u8> = hvc1.hvcc.arrays.iter().map(|a| a.nal_unit_type).collect();
        assert_eq!(types, [32, 33, 34]);
        assert_eq!(hvc1.hvcc.arrays[1].nalus, [H265_SPS.to_vec()]);
        assert!(h265_sps(&H265_SPS[..10]).is_none());
    }

    #[test]
    fn matches_follows_parameter_changes() {
        let params = [h264(), audio(Codec::PcmMulaw, 8_000)];
        let m = Muxer::new(&params).unwrap();
        assert!(m.matches(&params));
        let mut changed = params.clone();
        changed[0].dimensions = Some((320, 240));
        assert!(!m.matches(&changed));
        // A dropped track changing doesn't matter.
        let mut other = params.clone();
        other[1].channels = Some(2);
        assert!(m.matches(&other));
        assert!(!m.matches(&params[..0]));
    }

    #[test]
    fn a_keyframe_is_a_whole_one_frame_file() {
        let params = [audio(Codec::Aac, 16_000), h264()];
        let idr = unit(1, 90_000, true, b"\0\0\0\x02\x65\x88");
        let file = keyframe(&params, &idr).unwrap();
        let buf = &mut &file[..];
        mp4::Ftyp::decode(buf).unwrap();
        let moov = mp4::Moov::decode(buf).unwrap();
        assert_eq!(moov.trak.len(), 1, "the video track alone");
        assert_eq!(moov.trak[0].tkhd.track_id, 1);
        assert!(matches!(
            moov.trak[0].mdia.minf.stbl.stsd.codecs[0],
            mp4::Codec::Avc1(_)
        ));
        let fragments = parse_fragments(buf);
        assert_eq!(fragments.len(), 1);
        let (track, time, duration, flags, data) = &fragments[0];
        assert_eq!((*track, *time, *duration, *flags), (1, 0, 3000, SYNC));
        assert_eq!(&data[..], &idr.data[..]);
        // Not the video track: nothing to show.
        let other = AccessUnit {
            track: 0,
            codec: Codec::Aac,
            ..idr
        };
        assert_eq!(keyframe(&params, &other), Err(MuxError::NoTracks));
    }
}
