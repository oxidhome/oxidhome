//! RTP depacketization (RFC 3550) of one `rtp` pipe track, one packet
//! per write.
//!
//! Payload formats: H.264 (RFC 6184, non-interleaved mode: single NAL
//! unit, STAP-A, FU-A), H.265 (RFC 7798 without DONL: single NAL unit,
//! AP, FU), G.711, Opus (RFC 7587) and AAC (RFC 3640 `AAC-hbr`). The
//! payload type isn't checked (a pipe carries one track), and RTCP
//! packets multiplexed on the pipe (RFC 5761) are skipped.
//!
//! A video access unit is every packet with one timestamp, ending at the
//! marker (or at the next timestamp when a sender sets no marker). A
//! sequence gap, a new SSRC or a malformed packet loses the access unit
//! in progress and the rest of its timestamp, and video waits for the
//! next keyframe ([`Piece::Gap`]); a late or duplicate packet is just
//! dropped. A malformed header changes nothing: the packet it hid shows
//! as a gap.
//! What is held between writes is one access unit, bounded by
//! [`MAX_UNIT_BYTES`].

use bytes::Bytes;

use super::{IngestError, MAX_UNIT_BYTES, Piece, malformed, nal_type};
use crate::media::hub::Codec;

/// RTP's fixed header.
const HEADER_LEN: usize = 12;
/// Samples in one AAC frame (AAC-LC).
const AAC_FRAME_SAMPLES: u64 = 1024;
/// A packet at most this far behind the expected sequence number is
/// late or a duplicate and dropped; further behind, the sender
/// restarted its sequence (RFC 3550 appendix A.1's `MAX_MISORDER`).
const MAX_MISORDER: i16 = 100;

#[derive(Debug, Clone, Copy)]
enum Payload {
    H264,
    H265,
    /// G.711: whole samples of `channels` bytes.
    G711 {
        channels: usize,
    },
    Opus,
    /// `step`: clock ticks per AAC frame.
    Aac {
        step: u64,
    },
}

/// The depacketizer of one `rtp` pipe track.
#[derive(Debug)]
pub(super) struct Depacketizer {
    payload: Payload,
    /// The stream's SSRC and the sequence number expected next.
    stream: Option<(u32, u16)>,
    /// The latest RTP timestamp and its extended value.
    clock: Option<(u32, i64)>,
    /// Drop the video packets and AAC fragments of this timestamp: the
    /// unit they belong to lost some.
    skip: Option<u32>,
    /// The video access unit (length-prefixed NAL units) or fragmented
    /// AAC frame being put together, its RTP timestamp and extended one.
    pending: Vec<u8>,
    pending_ts: Option<(u32, u64)>,
    /// Video: where the length of the NAL unit being reassembled from
    /// fragments sits in `pending`. AAC: the size of the fragmented
    /// frame.
    fragment: Option<usize>,
}

/// The parts of a packet the depacketizer reads.
struct Packet<'a> {
    marker: bool,
    seq: u16,
    ts: u32,
    ssrc: u32,
    payload: &'a [u8],
}

impl Depacketizer {
    /// A depacketizer for `codec`, `None` for a codec it can't take.
    pub(super) fn new(
        codec: Codec,
        clock_rate: u32,
        sample_rate: Option<u32>,
        channels: Option<u8>,
    ) -> Option<Self> {
        let payload = match codec {
            Codec::H264 => Payload::H264,
            Codec::H265 => Payload::H265,
            Codec::PcmMulaw | Codec::PcmAlaw => Payload::G711 {
                channels: usize::from(channels.unwrap_or(1).max(1)),
            },
            Codec::Opus => Payload::Opus,
            Codec::Aac => Payload::Aac {
                step: aac_step(clock_rate, sample_rate?),
            },
            _ => return None,
        };
        Some(Self {
            payload,
            stream: None,
            clock: None,
            skip: None,
            pending: Vec::new(),
            pending_ts: None,
            fragment: None,
        })
    }

    /// Take one packet; finished units go to `out`.
    pub(super) fn push(&mut self, packet: &[u8], out: &mut Vec<Piece>) -> Result<(), IngestError> {
        let Some(p) = parse(packet)? else {
            return Ok(());
        };
        let fresh = self.stream.is_none();
        let Some(pts) = self.sequence(&p, out) else {
            return Ok(());
        };
        let r = match self.payload {
            // Video handles its own losses.
            Payload::H264 => return self.video(false, &p, pts, fresh, out),
            Payload::H265 => return self.video(true, &p, pts, fresh, out),
            Payload::G711 { channels } => {
                if p.payload.is_empty() || !p.payload.len().is_multiple_of(channels) {
                    Err(malformed(format!(
                        "G.711 payload isn't a whole number of {channels}-byte samples"
                    )))
                } else {
                    out.push(audio(pts, p.payload));
                    Ok(())
                }
            }
            Payload::Opus => {
                if p.payload.is_empty() {
                    Err(malformed("empty Opus payload"))
                } else {
                    out.push(audio(pts, p.payload));
                    Ok(())
                }
            }
            Payload::Aac { step } => self.aac(&p, pts, step, out),
        };
        if r.is_err() {
            self.lose(p.ts, out);
        }
        r
    }

    /// Follow the sequence and the clock: the extended timestamp of `p`,
    /// `None` for a late or duplicate packet (dropped).
    fn sequence(&mut self, p: &Packet<'_>, out: &mut Vec<Piece>) -> Option<u64> {
        let same_source = self.stream.is_some_and(|(ssrc, _)| ssrc == p.ssrc);
        if let Some((_, expected)) = self.stream
            && (!same_source || expected != p.seq)
        {
            let behind = p.seq.wrapping_sub(expected).cast_signed();
            if same_source && (-MAX_MISORDER..0).contains(&behind) {
                // Late (its loss was already seen) or a duplicate: drop
                // it, keeping what is in progress.
                return None;
            }
            self.lose(p.ts, out);
        }
        self.stream = Some((p.ssrc, p.seq.wrapping_add(1)));
        // Signed, so a step back past 0 doesn't shift what follows.
        let ext = match self.clock {
            Some((last, ext)) if same_source => {
                ext.saturating_add(i64::from(p.ts.wrapping_sub(last).cast_signed()))
            }
            _ => i64::from(p.ts),
        };
        self.clock = Some((p.ts, ext));
        Some(u64::try_from(ext).unwrap_or(0))
    }

    /// Something was lost: drop the unit in progress and the rest of
    /// timestamp `ts`.
    fn lose(&mut self, ts: u32, out: &mut Vec<Piece>) {
        self.pending.clear();
        self.pending_ts = None;
        self.fragment = None;
        self.skip = Some(ts);
        out.push(Piece::Gap);
    }

    fn video(
        &mut self,
        h265: bool,
        p: &Packet<'_>,
        pts: u64,
        fresh: bool,
        out: &mut Vec<Piece>,
    ) -> Result<(), IngestError> {
        if self.skip == Some(p.ts) {
            return Ok(());
        }
        self.skip = None;
        let mut previous = Ok(());
        if self.pending_ts.is_some_and(|(ts, _)| ts != p.ts) {
            if self.fragment.is_some() {
                // A broken unit doesn't keep this one from starting.
                self.pending.clear();
                self.fragment = None;
                out.push(Piece::Gap);
                previous = Err(malformed("a new timestamp inside a fragmented NAL unit"));
            } else {
                // The previous unit had no marker.
                self.flush(out);
            }
            self.pending_ts = None;
        }
        self.pending_ts = Some((p.ts, pts));
        if let Err(e) = self.video_payload(h265, p, fresh, out) {
            self.lose(p.ts, out);
            return previous.and(Err(e));
        }
        previous
    }

    fn video_payload(
        &mut self,
        h265: bool,
        p: &Packet<'_>,
        fresh: bool,
        out: &mut Vec<Piece>,
    ) -> Result<(), IngestError> {
        let data = p.payload;
        let header = if h265 { 2 } else { 1 };
        if data.len() < header {
            return Err(malformed("RTP payload shorter than a NAL unit header"));
        }
        if data[0] & 0x80 != 0 {
            return Err(malformed("RTP payload header with the forbidden bit set"));
        }
        match (h265, nal_type(data[0], h265)) {
            (false, 1..=23) | (true, 0..=47) => self.nal(data)?,
            (false, 24) | (true, 48) => {
                let mut rest = &data[header..];
                if rest.is_empty() {
                    return Err(malformed("empty aggregation packet"));
                }
                while !rest.is_empty() {
                    let [a, b, tail @ ..] = rest else {
                        return Err(malformed("aggregation packet cut inside a NAL unit size"));
                    };
                    let len = usize::from(u16::from_be_bytes([*a, *b]));
                    if len < header || len > tail.len() {
                        return Err(malformed(format!(
                            "aggregated NAL unit of {len} bytes in {} left",
                            tail.len()
                        )));
                    }
                    self.nal(&tail[..len])?;
                    rest = &tail[len..];
                }
            }
            (false, 28) | (true, 49) => {
                let &fu = data
                    .get(header)
                    .ok_or_else(|| malformed("fragmentation unit without its FU header"))?;
                let (start, end) = (fu & 0x80 != 0, fu & 0x40 != 0);
                let body = &data[header + 1..];
                if start && end {
                    return Err(malformed("a fragmentation unit can't both start and end"));
                }
                let nal_header = if h265 {
                    [(data[0] & 0x81) | ((fu & 0x3f) << 1), data[1]]
                } else {
                    [(data[0] & 0xe0) | (fu & 0x1f), 0]
                };
                let nal_header = &nal_header[..header];
                if start {
                    self.fragment_start(nal_header, body)?;
                } else if self.fragment.is_none() {
                    // Joined inside a fragmented NAL unit: skip its unit.
                    if fresh {
                        self.lose(p.ts, out);
                        return Ok(());
                    }
                    return Err(malformed("a fragmentation unit without its start"));
                } else {
                    self.fragment_more(nal_header, body, end)?;
                }
            }
            (_, ty) => {
                return Err(malformed(format!(
                    "RTP payload of NAL unit type {ty} isn't supported"
                )));
            }
        }
        if p.marker {
            if self.fragment.is_some() {
                return Err(malformed("marker inside a fragmented NAL unit"));
            }
            self.flush(out);
        }
        Ok(())
    }

    /// Refuse what would make the unit too big.
    fn room(&self, more: usize) -> Result<(), IngestError> {
        if self.pending.len() + more > MAX_UNIT_BYTES {
            return Err(malformed(format!(
                "access unit over {} MiB",
                MAX_UNIT_BYTES >> 20
            )));
        }
        Ok(())
    }

    /// Append a whole NAL unit.
    fn nal(&mut self, nal: &[u8]) -> Result<(), IngestError> {
        if self.fragment.is_some() {
            return Err(malformed("a NAL unit inside a fragmented one"));
        }
        self.media_nal(nal[0])?;
        self.room(4 + nal.len())?;
        let len = u32::try_from(nal.len()).map_err(|_| malformed("NAL unit too long"))?;
        self.pending.extend_from_slice(&len.to_be_bytes());
        self.pending.extend_from_slice(nal);
        Ok(())
    }

    /// Refuse a NAL unit type that only exists in RTP payloads (or is
    /// reserved for them) where a media NAL unit belongs.
    fn media_nal(&self, header: u8) -> Result<(), IngestError> {
        if header & 0x80 != 0 {
            return Err(malformed("NAL unit header with the forbidden bit set"));
        }
        let h265 = matches!(self.payload, Payload::H265);
        match (h265, nal_type(header, h265)) {
            (false, 1..=23) | (true, 0..=47) => Ok(()),
            (_, ty) => Err(malformed(format!(
                "NAL unit type {ty} can't be aggregated or fragmented"
            ))),
        }
    }

    fn fragment_start(&mut self, nal_header: &[u8], body: &[u8]) -> Result<(), IngestError> {
        if self.fragment.is_some() {
            return Err(malformed("a fragment start inside a fragmented NAL unit"));
        }
        self.media_nal(nal_header[0])?;
        self.room(4 + nal_header.len() + body.len())?;
        self.fragment = Some(self.pending.len());
        self.pending.extend_from_slice(&[0; 4]);
        self.pending.extend_from_slice(nal_header);
        self.pending.extend_from_slice(body);
        Ok(())
    }

    fn fragment_more(
        &mut self,
        nal_header: &[u8],
        body: &[u8],
        end: bool,
    ) -> Result<(), IngestError> {
        if let Some(at) = self.fragment
            && self.pending.get(at + 4..at + 4 + nal_header.len()) != Some(nal_header)
        {
            return Err(malformed(
                "a fragmentation unit changed its NAL unit header",
            ));
        }
        self.room(body.len())?;
        self.pending.extend_from_slice(body);
        if end && let Some(at) = self.fragment.take() {
            // Under MAX_UNIT_BYTES, so it fits.
            let len = u32::try_from(self.pending.len() - at - 4)
                .map_err(|_| malformed("NAL unit too long"))?;
            self.pending[at..at + 4].copy_from_slice(&len.to_be_bytes());
        }
        Ok(())
    }

    /// Hand on the access unit in progress, if any.
    fn flush(&mut self, out: &mut Vec<Piece>) {
        if let Some((_, pts)) = self.pending_ts.take()
            && !self.pending.is_empty()
        {
            // An exact copy: the buffer is reused, and the hub charges by
            // length.
            out.push(Piece::Video {
                pts,
                nals: self.pending.as_slice().to_vec(),
            });
        }
        self.pending.clear();
    }

    /// RFC 3640 `AAC-hbr`: 16-bit AU headers (13-bit size, 3-bit index),
    /// then the frames, or one fragment of a frame.
    fn aac(
        &mut self,
        p: &Packet<'_>,
        pts: u64,
        step: u64,
        out: &mut Vec<Piece>,
    ) -> Result<(), IngestError> {
        let [a, b, rest @ ..] = p.payload else {
            return Err(malformed("AAC payload without AU headers"));
        };
        let bits = usize::from(u16::from_be_bytes([*a, *b]));
        if bits == 0 || !bits.is_multiple_of(16) {
            return Err(malformed(format!(
                "AU-headers-length of {bits} bits isn't a whole number of AAC-hbr headers"
            )));
        }
        let (headers, frames) = rest
            .split_at_checked(bits / 8)
            .ok_or_else(|| malformed("AU headers run past the packet"))?;
        let mut sizes = Vec::with_capacity(headers.len() / 2);
        for h in headers.as_chunks::<2>().0 {
            let h = u16::from_be_bytes(*h);
            if h & 0x7 != 0 {
                return Err(malformed("interleaved AAC isn't supported"));
            }
            let size = usize::from(h >> 3);
            if size == 0 {
                return Err(malformed("empty AAC frame"));
            }
            sizes.push(size);
        }
        if frames.is_empty() {
            return Err(malformed("AAC payload without frames"));
        }
        if let [size] = sizes[..]
            && size > frames.len()
        {
            return self.aac_fragment(p, pts, size, frames, out);
        }
        if self.fragment.is_some() && self.pending_ts.is_some_and(|(ts, _)| ts == p.ts) {
            return Err(malformed("AAC fragments of one frame differ in size"));
        }
        // A whole frame ends a fragmented one that never finished.
        self.skip = None;
        self.fragment = None;
        self.pending.clear();
        self.pending_ts = None;
        if sizes.iter().sum::<usize>() != frames.len() {
            return Err(malformed("AAC frame sizes don't add up to the payload"));
        }
        let mut at = 0;
        let mut pts = pts;
        for size in sizes {
            out.push(audio(pts, &frames[at..at + size]));
            at += size;
            pts = pts.saturating_add(step);
        }
        Ok(())
    }

    fn aac_fragment(
        &mut self,
        p: &Packet<'_>,
        pts: u64,
        size: usize,
        body: &[u8],
        out: &mut Vec<Piece>,
    ) -> Result<(), IngestError> {
        if self.skip == Some(p.ts) {
            return Ok(());
        }
        self.skip = None;
        match (self.fragment, self.pending_ts) {
            (Some(s), Some((ts, _))) if ts == p.ts => {
                if s != size {
                    return Err(malformed("AAC fragments of one frame differ in size"));
                }
            }
            // A new frame (one that never finished is dropped).
            _ => {
                self.pending.clear();
                self.fragment = Some(size);
                self.pending_ts = Some((p.ts, pts));
            }
        }
        if self.pending.len() + body.len() > size {
            return Err(malformed("AAC fragments longer than their frame"));
        }
        self.pending.extend_from_slice(body);
        if self.pending.len() == size {
            let (_, pts) = self.pending_ts.take().unwrap_or((p.ts, pts));
            out.push(audio(pts, &self.pending));
            self.pending.clear();
            self.fragment = None;
        } else if p.marker {
            return Err(malformed("AAC frame shorter than its size"));
        }
        Ok(())
    }
}

fn audio(pts: u64, data: &[u8]) -> Piece {
    Piece::Audio {
        pts,
        data: Bytes::copy_from_slice(data),
    }
}

/// Clock ticks per AAC frame.
fn aac_step(clock_rate: u32, sample_rate: u32) -> u64 {
    AAC_FRAME_SAMPLES * u64::from(clock_rate) / u64::from(sample_rate.max(1))
}

/// The header of an RTP packet; `None` for an RTCP one (RFC 5761: the
/// second byte is 192–223).
fn parse(packet: &[u8]) -> Result<Option<Packet<'_>>, IngestError> {
    if let [first, second, _, _, ..] = packet
        && first >> 6 == 2
        && (192..=223).contains(second)
    {
        return Ok(None);
    }
    if packet.len() < HEADER_LEN {
        return Err(malformed("an RTP packet has a 12-byte header"));
    }
    if packet[0] >> 6 != 2 {
        return Err(malformed("not an RTP version 2 packet"));
    }
    let mut start = HEADER_LEN + 4 * usize::from(packet[0] & 0x0f);
    if packet[0] & 0x10 != 0 {
        let ext = packet
            .get(start..start + 4)
            .ok_or_else(|| malformed("RTP header extension past the packet"))?;
        start += 4 + 4 * usize::from(u16::from_be_bytes([ext[2], ext[3]]));
    }
    let mut end = packet.len();
    if start > end {
        return Err(malformed("RTP header longer than the packet"));
    }
    if packet[0] & 0x20 != 0 {
        let pad = usize::from(packet[end - 1]);
        if pad == 0 || pad > end - start {
            return Err(malformed("bad RTP padding"));
        }
        end -= pad;
    }
    Ok(Some(Packet {
        marker: packet[1] & 0x80 != 0,
        seq: u16::from_be_bytes([packet[2], packet[3]]),
        ts: u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]),
        ssrc: u32::from_be_bytes([packet[8], packet[9], packet[10], packet[11]]),
        payload: &packet[start..end],
    }))
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// An RTP packet: version 2, no padding, extension or CSRCs.
    pub(crate) fn rtp(pt: u8, seq: u16, ts: u32, marker: bool, payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0x80, if marker { 0x80 } else { 0 } | pt];
        p.extend_from_slice(&seq.to_be_bytes());
        p.extend_from_slice(&ts.to_be_bytes());
        p.extend_from_slice(&0xdead_beef_u32.to_be_bytes());
        p.extend_from_slice(payload);
        p
    }

    fn depacketizer(codec: Codec) -> Depacketizer {
        Depacketizer::new(codec, 90_000, Some(8_000), Some(1)).unwrap()
    }

    fn push_all(d: &mut Depacketizer, packets: &[Vec<u8>]) -> Vec<Piece> {
        let mut out = Vec::new();
        for p in packets {
            d.push(p, &mut out).unwrap();
        }
        out
    }

    fn lp(nals: &[&[u8]]) -> Vec<u8> {
        nals.iter()
            .flat_map(|n| [&u32::try_from(n.len()).unwrap().to_be_bytes()[..], n].concat())
            .collect()
    }

    /// The Kasa plugin's H.264 packetizer output for a three-NAL access
    /// unit at timestamp 9000, sequence starting at 0xfffe (oxidhome/plugins,
    /// `crates/kasa/src/protocol/rtp.rs`,
    /// `small_nals_are_single_packets_with_marker_on_the_last`).
    #[test]
    fn kasa_single_nal_packets() {
        let header = [
            0x80, 96, 0xff, 0xfe, 0, 0, 0x23, 0x28, 0xde, 0xad, 0xbe, 0xef,
        ];
        let first = [&header[..], &[0x67, 1, 2]].concat();
        assert_eq!(first, rtp(96, 0xfffe, 9000, false, &[0x67, 1, 2]));
        let packets = [
            first,
            rtp(96, 0xffff, 9000, false, &[0x68, 3]),
            // Sequence wrapped; the marker ends the unit (byte 1 = 0xe0).
            rtp(96, 0, 9000, true, &[0x65, 4, 5]),
        ];
        assert_eq!(packets[2][1], 0x80 | 0x60);
        let mut d = depacketizer(Codec::H264);
        assert_eq!(
            push_all(&mut d, &packets),
            [Piece::Video {
                pts: 9000,
                nals: lp(&[&[0x67, 1, 2], &[0x68, 3], &[0x65, 4, 5]]),
            }]
        );
    }

    /// The Kasa plugin's FU-A split of a 3001-byte IDR NAL unit into
    /// three packets of at most 1400 payload bytes (oxidhome/plugins,
    /// `crates/kasa/src/protocol/rtp.rs`, `large_nals_are_fu_a_fragmented`).
    #[test]
    fn kasa_fu_a_reassembles() {
        let mut nal = vec![0x65];
        nal.extend((0..3000u32).map(|i| u8::try_from(i % 251).unwrap()));
        let body = &nal[1..];
        let chunks: Vec<&[u8]> = body.chunks(1398).collect();
        assert_eq!(chunks.len(), 3);
        let packets: Vec<Vec<u8>> = chunks
            .iter()
            .enumerate()
            .map(|(i, c)| {
                let fu = match i {
                    0 => 0x85,
                    2 => 0x45,
                    _ => 0x05,
                };
                let seq = u16::try_from(i).unwrap();
                rtp(96, seq, 0, i == 2, &[&[0x7c, fu][..], c].concat())
            })
            .collect();
        let mut d = depacketizer(Codec::H264);
        assert_eq!(
            push_all(&mut d, &packets),
            [Piece::Video {
                pts: 0,
                nals: lp(&[&nal]),
            }]
        );
    }

    /// The Kasa plugin's G.711 packets: 400 bytes in 160/160/80-byte
    /// packets from timestamp `u32::MAX - 100`, so the clock wraps
    /// (oxidhome/plugins, `crates/kasa/src/protocol/rtp.rs`,
    /// `g711_advances_by_sample_count`).
    #[test]
    fn kasa_g711_across_the_wrap() {
        let start = u32::MAX - 100;
        let packets = [
            rtp(0, 10, start, false, &[0x55; 160]),
            rtp(0, 11, start.wrapping_add(160), false, &[0x55; 160]),
            rtp(0, 12, start.wrapping_add(320), false, &[0x55; 80]),
        ];
        let mut d = depacketizer(Codec::PcmMulaw);
        let out = push_all(&mut d, &packets);
        let base = u64::from(start);
        assert_eq!(
            out,
            [
                Piece::Audio {
                    pts: base,
                    data: Bytes::from_static(&[0x55; 160]),
                },
                Piece::Audio {
                    pts: base + 160,
                    data: Bytes::from_static(&[0x55; 160]),
                },
                Piece::Audio {
                    pts: base + 320,
                    data: Bytes::from_static(&[0x55; 80]),
                },
            ]
        );
    }

    #[test]
    fn stap_a_and_unit_without_marker() {
        let mut d = depacketizer(Codec::H264);
        let stap = [24, 0, 2, 0x67, 1, 0, 1, 0x68, 0, 3, 0x65, 7, 8];
        let out = push_all(
            &mut d,
            &[
                rtp(96, 1, 100, false, &stap),
                // A new timestamp ends the unit without a marker.
                rtp(96, 2, 200, true, &[0x41, 9]),
            ],
        );
        assert_eq!(
            out,
            [
                Piece::Video {
                    pts: 100,
                    nals: lp(&[&[0x67, 1], &[0x68], &[0x65, 7, 8]]),
                },
                Piece::Video {
                    pts: 200,
                    nals: lp(&[&[0x41, 9]]),
                },
            ]
        );
    }

    #[test]
    fn h265_single_ap_and_fu() {
        let mut d = depacketizer(Codec::H265);
        let vps = [0x40, 0x01, 0xaa];
        let sps = [0x42, 0x01, 0xbb];
        // AP (type 48): VPS and SPS.
        let ap = [&[0x60, 0x01, 0, 3][..], &vps, &[0, 3], &sps].concat();
        // FU (type 49) of an IDR_W_RADL (19) NAL unit: header 0x26 0x01.
        let fu1 = [0x62, 0x01, 0x80 | 0x13, 1, 2];
        let fu2 = [0x62, 0x01, 0x40 | 0x13, 3];
        let out = push_all(
            &mut d,
            &[
                rtp(96, 1, 0, false, &ap),
                rtp(96, 2, 0, false, &[0x44, 0x01, 0xcc]),
                rtp(96, 3, 0, false, &fu1),
                rtp(96, 4, 0, true, &fu2),
            ],
        );
        assert_eq!(
            out,
            [Piece::Video {
                pts: 0,
                nals: lp(&[&vps, &sps, &[0x44, 0x01, 0xcc], &[0x26, 0x01, 1, 2, 3]]),
            }]
        );
    }

    #[test]
    fn aac_hbr_frames_and_fragments() {
        // 16 kHz AAC on a 16 kHz clock: 1024 ticks per frame.
        let mut d = Depacketizer::new(Codec::Aac, 16_000, Some(16_000), Some(1)).unwrap();
        // Two frames of 3 and 2 bytes.
        let two = [0, 32, 0, 3 << 3, 0, 2 << 3, 1, 2, 3, 4, 5];
        // One 5-byte frame in two fragments.
        let frag1 = [0, 16, 0, 5 << 3, 6, 7, 8];
        let frag2 = [0, 16, 0, 5 << 3, 9, 10];
        let out = push_all(
            &mut d,
            &[
                rtp(97, 1, 1000, true, &two),
                rtp(97, 2, 3048, false, &frag1),
                rtp(97, 3, 3048, true, &frag2),
            ],
        );
        assert_eq!(
            out,
            [
                Piece::Audio {
                    pts: 1000,
                    data: Bytes::from_static(&[1, 2, 3]),
                },
                Piece::Audio {
                    pts: 2024,
                    data: Bytes::from_static(&[4, 5]),
                },
                Piece::Audio {
                    pts: 3048,
                    data: Bytes::from_static(&[6, 7, 8, 9, 10]),
                },
            ]
        );
    }

    #[test]
    fn opus_and_rtcp() {
        let mut d = depacketizer(Codec::Opus);
        let mut out = Vec::new();
        d.push(&rtp(111, 1, 960, true, &[0xfc, 1, 2]), &mut out)
            .unwrap();
        // An RTCP receiver report (8 bytes) and feedback are skipped.
        d.push(&[0x80, 201, 0, 1, 0, 0, 0, 1], &mut out).unwrap();
        d.push(&[0x81, 205, 0, 2, 0, 0, 0, 1, 0, 0, 0, 2], &mut out)
            .unwrap();
        assert_eq!(
            out,
            [Piece::Audio {
                pts: 960,
                data: Bytes::from_static(&[0xfc, 1, 2]),
            }]
        );
        assert!(d.push(&rtp(111, 2, 1920, true, &[]), &mut out).is_err());
    }

    #[test]
    fn header_fields_are_skipped() {
        let mut d = depacketizer(Codec::PcmAlaw);
        // Two CSRCs, a one-word extension, and 3 bytes of padding.
        let mut p = vec![0x80 | 0x20 | 0x10 | 2, 8, 0, 1, 0, 0, 0, 8, 0, 0, 0, 1];
        p.extend_from_slice(&[0; 8]);
        p.extend_from_slice(&[0xbe, 0xde, 0, 1, 1, 2, 3, 4]);
        p.extend_from_slice(&[0xd5, 0xd5]);
        p.extend_from_slice(&[0, 0, 3]);
        let mut out = Vec::new();
        d.push(&p, &mut out).unwrap();
        assert_eq!(
            out,
            [Piece::Audio {
                pts: 8,
                data: Bytes::from_static(&[0xd5, 0xd5]),
            }]
        );
    }

    /// A lost packet drops its unit and the rest of its timestamp; the
    /// next timestamp starts clean.
    #[test]
    fn loss_drops_the_unit() {
        let fu = |seq: u16, ts: u32, fu: u8, marker: bool| rtp(96, seq, ts, marker, &[0x7c, fu, 1]);
        let mut d = depacketizer(Codec::H264);
        let out = push_all(
            &mut d,
            &[
                fu(1, 0, 0x85, false),
                // seq 2 lost.
                fu(3, 0, 0x45, true),
                rtp(96, 4, 3000, true, &[0x41, 1]),
            ],
        );
        assert_eq!(
            out,
            [
                Piece::Gap,
                Piece::Video {
                    pts: 3000,
                    nals: lp(&[&[0x41, 1]]),
                },
            ]
        );
    }

    #[test]
    fn reorder_and_duplicate_are_gaps() {
        let mut d = depacketizer(Codec::H264);
        let out = push_all(
            &mut d,
            &[
                rtp(96, 1, 0, true, &[0x65, 1]),
                rtp(96, 3, 2, true, &[0x41, 3]),
                rtp(96, 2, 1, true, &[0x41, 2]),
                rtp(96, 2, 1, true, &[0x41, 2]),
                // Late packets don't move the sequence back: 4 is in order.
                rtp(96, 4, 3, true, &[0x41, 4]),
            ],
        );
        assert_eq!(
            out,
            [
                Piece::Video {
                    pts: 0,
                    nals: lp(&[&[0x65, 1]]),
                },
                Piece::Gap,
                Piece::Video {
                    pts: 3,
                    nals: lp(&[&[0x41, 4]]),
                },
            ]
        );
        // Far behind is a restarted sequence: a gap, then taken from
        // there.
        let out = push_all(
            &mut d,
            &[
                rtp(96, 60_000, 9, true, &[0x41, 5]),
                rtp(96, 60_001, 18, true, &[0x41, 6]),
            ],
        );
        assert_eq!(
            out,
            [
                Piece::Gap,
                Piece::Video {
                    pts: 18,
                    nals: lp(&[&[0x41, 6]]),
                },
            ]
        );
    }

    /// A late packet doesn't undo the skipping of the unit whose
    /// packet was lost, and a duplicate doesn't drop the unit in
    /// progress.
    #[test]
    fn late_packets_keep_the_skip() {
        let mut d = depacketizer(Codec::H264);
        let out = push_all(
            &mut d,
            &[
                rtp(96, 1, 0, true, &[0x65, 1]),
                // 2 (ts 1) and 3 (ts 2, first half) arrive late.
                rtp(96, 4, 2, true, &[0x41, 2]),
                rtp(96, 3, 2, false, &[0x41, 1]),
                rtp(96, 2, 1, true, &[0x41, 0]),
                rtp(96, 5, 3, false, &[0x41, 3]),
                rtp(96, 5, 3, false, &[0x41, 3]),
                rtp(96, 6, 3, true, &[0x41, 4]),
            ],
        );
        assert_eq!(
            out,
            [
                Piece::Video {
                    pts: 0,
                    nals: lp(&[&[0x65, 1]]),
                },
                Piece::Gap,
                Piece::Video {
                    pts: 3,
                    nals: lp(&[&[0x41, 3], &[0x41, 4]]),
                },
            ]
        );
    }

    /// A unit left inside a fragmented NAL unit is lost; the next one
    /// still starts.
    #[test]
    fn an_unfinished_fragment_spares_the_next_unit() {
        let mut d = depacketizer(Codec::H264);
        let mut out = Vec::new();
        d.push(&rtp(96, 1, 0, false, &[0x7c, 0x85, 1]), &mut out)
            .unwrap();
        assert!(matches!(
            d.push(&rtp(96, 2, 3000, true, &[0x65, 2]), &mut out),
            Err(IngestError::Malformed(_))
        ));
        assert_eq!(
            out,
            [
                Piece::Gap,
                Piece::Video {
                    pts: 3000,
                    nals: lp(&[&[0x65, 2]]),
                },
            ]
        );
    }

    #[test]
    fn a_new_ssrc_is_a_new_stream() {
        let mut d = depacketizer(Codec::H264);
        let other = |seq, ts, nal: &[u8]| {
            let mut p = rtp(96, seq, ts, true, nal);
            p[8..12].copy_from_slice(&7u32.to_be_bytes());
            p
        };
        let out = push_all(
            &mut d,
            &[
                rtp(96, 1, 90_000, true, &[0x65, 1]),
                other(500, 7, &[0x65, 2]),
                other(501, 8, &[0x65, 3]),
            ],
        );
        assert_eq!(
            out,
            [
                Piece::Video {
                    pts: 90_000,
                    nals: lp(&[&[0x65, 1]]),
                },
                Piece::Gap,
                // Its clock starts over too.
                Piece::Video {
                    pts: 8,
                    nals: lp(&[&[0x65, 3]]),
                },
            ]
        );
    }

    #[test]
    fn late_and_duplicate_audio_is_dropped() {
        let mut d = depacketizer(Codec::PcmMulaw);
        let out = push_all(
            &mut d,
            &[
                rtp(0, 1, 0, false, &[1]),
                rtp(0, 3, 320, false, &[3]),
                rtp(0, 2, 160, false, &[2]),
                rtp(0, 3, 320, false, &[3]),
                rtp(0, 4, 480, false, &[4]),
            ],
        );
        let audio = |pts, b: u8| Piece::Audio {
            pts,
            data: Bytes::copy_from_slice(&[b]),
        };
        assert_eq!(
            out,
            [audio(0, 1), Piece::Gap, audio(320, 3), audio(480, 4),]
        );
    }

    /// Joining a stream inside a fragmented NAL unit skips that unit
    /// quietly; later, a fragment without its start is refused.
    #[test]
    fn orphan_fragments() {
        let mut d = depacketizer(Codec::H264);
        let mut out = Vec::new();
        d.push(&rtp(96, 1, 0, false, &[0x7c, 0x05, 1]), &mut out)
            .unwrap();
        d.push(&rtp(96, 2, 0, true, &[0x7c, 0x45, 2]), &mut out)
            .unwrap();
        d.push(&rtp(96, 3, 9, true, &[0x41, 3]), &mut out).unwrap();
        assert_eq!(
            out,
            [
                Piece::Gap,
                Piece::Video {
                    pts: 9,
                    nals: lp(&[&[0x41, 3]]),
                },
            ]
        );
        assert!(matches!(
            d.push(&rtp(96, 4, 18, true, &[0x7c, 0x45, 2]), &mut out),
            Err(IngestError::Malformed(_))
        ));
    }

    #[test]
    fn the_clock_extends_past_the_wrap_and_back() {
        let mut d = depacketizer(Codec::Opus);
        let out = push_all(
            &mut d,
            &[
                rtp(111, 1, u32::MAX, true, &[1]),
                rtp(111, 2, 9, true, &[1]),
                rtp(111, 3, u32::MAX - 1, true, &[1]),
            ],
        );
        let pts: Vec<u64> = out
            .iter()
            .map(|p| match p {
                Piece::Audio { pts, .. } => *pts,
                _ => panic!("{p:?}"),
            })
            .collect();
        let max = u64::from(u32::MAX);
        assert_eq!(pts, [max, max + 10, max - 1]);
    }

    #[test]
    fn an_oversized_unit_is_refused() {
        let mut d = depacketizer(Codec::H264);
        let mut out = Vec::new();
        let chunk = vec![0x41; 60_000];
        let mut seq = 0;
        let mut refused = false;
        for _ in 0..(MAX_UNIT_BYTES / chunk.len() + 2) {
            seq += 1;
            if d.push(&rtp(96, seq, 0, false, &chunk), &mut out).is_err() {
                refused = true;
                break;
            }
        }
        assert!(refused);
        assert_eq!(d.pending, [] as [u8; 0]);
        assert_eq!(out, [Piece::Gap]);
    }

    #[test]
    fn a_fragment_changing_its_nal_header_is_refused() {
        let mut d = Depacketizer::new(Codec::H264, 90_000, None, None).unwrap();
        let mut out = Vec::new();
        d.push(&rtp(96, 1, 0, false, &[0x7c, 0x85, 1]), &mut out)
            .unwrap();
        assert!(matches!(
            d.push(&rtp(96, 2, 0, true, &[0x7c, 0x41, 2]), &mut out),
            Err(IngestError::Malformed(_))
        ));
        assert_eq!(out, [Piece::Gap]);
    }

    #[test]
    fn a_step_back_past_zero_does_not_shift_the_clock() {
        let mut d = Depacketizer::new(Codec::PcmMulaw, 8_000, Some(8_000), Some(1)).unwrap();
        let mut out = Vec::new();
        for (seq, ts) in [(1, 1_000), (2, u32::MAX - 1_999), (3, 4_000)] {
            d.push(&rtp(0, seq, ts, false, &[0]), &mut out).unwrap();
        }
        let pts: Vec<u64> = out
            .iter()
            .map(|p| match p {
                Piece::Audio { pts, .. } => *pts,
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(pts, [1_000, 0, 4_000]);
    }

    #[allow(clippy::too_many_lines)] // One table.
    #[test]
    fn malformed_packets_are_refused() {
        let bad: &[(&str, Codec, Vec<u8>)] = &[
            ("empty", Codec::H264, vec![]),
            ("short header", Codec::H264, vec![0x80, 96, 0, 1]),
            ("version 1", Codec::H264, {
                let mut p = rtp(96, 1, 0, true, &[0x41]);
                p[0] = 0x40;
                p
            }),
            ("csrc past the end", Codec::H264, {
                let mut p = rtp(96, 1, 0, true, &[0x41]);
                p[0] |= 0x0f;
                p
            }),
            ("extension past the end", Codec::H264, {
                let mut p = rtp(96, 1, 0, true, &[0, 0, 0xff, 0xff]);
                p[0] |= 0x10;
                p
            }),
            ("zero padding", Codec::H264, {
                let mut p = rtp(96, 1, 0, true, &[0x41, 0]);
                p[0] |= 0x20;
                p
            }),
            ("padding past the payload", Codec::H264, {
                let mut p = rtp(96, 1, 0, true, &[0x41, 9]);
                p[0] |= 0x20;
                p
            }),
            ("empty video", Codec::H264, rtp(96, 1, 0, true, &[])),
            ("h265 one byte", Codec::H265, rtp(96, 1, 0, true, &[0x26])),
            ("stap-b", Codec::H264, rtp(96, 1, 0, true, &[25, 0, 1, 1])),
            ("type 0", Codec::H264, rtp(96, 1, 0, true, &[0, 1])),
            ("paci", Codec::H265, rtp(96, 1, 0, true, &[100, 1, 1])),
            ("empty stap-a", Codec::H264, rtp(96, 1, 0, true, &[24])),
            (
                "stap-a cut size",
                Codec::H264,
                rtp(96, 1, 0, true, &[24, 0]),
            ),
            (
                "stap-a zero size",
                Codec::H264,
                rtp(96, 1, 0, true, &[24, 0, 0, 0x41]),
            ),
            (
                "stap-a size past the end",
                Codec::H264,
                rtp(96, 1, 0, true, &[24, 0, 9, 0x41]),
            ),
            ("fu-a no header", Codec::H264, rtp(96, 1, 0, true, &[28])),
            (
                "stap-a inside stap-a",
                Codec::H264,
                rtp(96, 1, 0, true, &[24, 0, 2, 24, 1]),
            ),
            (
                "fu-a of a fu-a",
                Codec::H264,
                rtp(96, 1, 0, false, &[28, 0x80 | 0x1c, 1]),
            ),
            (
                "ap inside ap",
                Codec::H265,
                rtp(96, 1, 0, true, &[0x60, 1, 0, 2, 0x60, 1]),
            ),
            ("truncated rtcp", Codec::H264, vec![0x80, 200]),
            (
                "forbidden bit on a stap-a",
                Codec::H264,
                rtp(96, 1, 0, true, &[0x80 | 0x18, 0, 1, 0x41]),
            ),
            (
                "forbidden bit inside a stap-a",
                Codec::H264,
                rtp(96, 1, 0, false, &[0x18, 0, 1, 0xc1]),
            ),
            (
                "one-byte nal in an ap",
                Codec::H265,
                rtp(96, 1, 0, false, &[0x60, 1, 0, 1, 0x26]),
            ),
            (
                "fu-a start and end",
                Codec::H264,
                rtp(96, 1, 0, true, &[28, 0xc5, 1]),
            ),
            (
                "fu-a marker mid-unit",
                Codec::H264,
                rtp(96, 1, 0, true, &[28, 0x85, 1]),
            ),
            ("g711 empty", Codec::PcmMulaw, rtp(0, 1, 0, true, &[])),
            ("aac no headers", Codec::Aac, rtp(97, 1, 0, true, &[0])),
            ("aac zero bits", Codec::Aac, rtp(97, 1, 0, true, &[0, 0, 1])),
            (
                "aac odd bits",
                Codec::Aac,
                rtp(97, 1, 0, true, &[0, 15, 0, 8]),
            ),
            (
                "aac headers past the end",
                Codec::Aac,
                rtp(97, 1, 0, true, &[0, 32, 0, 8]),
            ),
            (
                "aac interleaved",
                Codec::Aac,
                rtp(97, 1, 0, true, &[0, 16, 0, 9, 1]),
            ),
            (
                "aac empty frame",
                Codec::Aac,
                rtp(97, 1, 0, true, &[0, 16, 0, 0]),
            ),
            (
                "aac sizes short of the payload",
                Codec::Aac,
                rtp(97, 1, 0, true, &[0, 32, 0, 8, 0, 8, 1, 2, 3]),
            ),
            (
                "aac without frames",
                Codec::Aac,
                rtp(97, 1, 0, false, &[0, 16, 0, 8]),
            ),
            (
                "aac fragment cut by the marker",
                Codec::Aac,
                rtp(97, 1, 0, true, &[0, 16, 0, 5 << 3, 1]),
            ),
        ];
        // Fragments of one AAC frame that disagree on its size, or run
        // past it.
        for second in [
            &[0, 16, 0, 6 << 3, 2][..],
            &[0, 16, 0, 5 << 3, 2, 3, 4, 5, 6][..],
            &[0, 16, 0, 1 << 3, 2][..],
        ] {
            let mut d = Depacketizer::new(Codec::Aac, 8_000, Some(8_000), Some(1)).unwrap();
            let mut out = Vec::new();
            d.push(&rtp(97, 1, 0, false, &[0, 16, 0, 5 << 3, 1]), &mut out)
                .unwrap();
            assert!(
                matches!(
                    d.push(&rtp(97, 2, 0, true, second), &mut out),
                    Err(IngestError::Malformed(_))
                ),
                "{second:?}"
            );
            assert_eq!(out, [Piece::Gap]);
        }
        for (what, codec, packet) in bad {
            let mut d = Depacketizer::new(*codec, 8_000, Some(8_000), Some(1)).unwrap();
            assert!(
                matches!(
                    d.push(packet, &mut Vec::new()),
                    Err(IngestError::Malformed(_))
                ),
                "{what}"
            );
        }
        // Stereo G.711 takes whole two-byte samples.
        let mut d = Depacketizer::new(Codec::PcmAlaw, 8_000, None, Some(2)).unwrap();
        assert!(
            d.push(&rtp(8, 1, 0, true, &[1, 2, 3]), &mut Vec::new())
                .is_err()
        );
    }

    /// Random and mutated packets never panic, and every refusal is
    /// `Malformed`.
    #[test]
    fn fuzzed_packets_never_panic() {
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let samples: Vec<Vec<u8>> = vec![
            rtp(96, 1, 0, true, &[24, 0, 2, 0x67, 1, 0, 1, 0x68]),
            rtp(96, 2, 0, false, &[0x7c, 0x85, 1, 2, 3]),
            rtp(96, 3, 0, true, &[0x62, 0x01, 0x93, 1]),
            rtp(97, 4, 0, true, &[0, 32, 0, 8, 0, 8, 1, 2]),
        ];
        for codec in [
            Codec::H264,
            Codec::H265,
            Codec::Aac,
            Codec::Opus,
            Codec::PcmMulaw,
        ] {
            let mut d = Depacketizer::new(codec, 90_000, Some(48_000), Some(2)).unwrap();
            let mut out = Vec::new();
            for i in 0..20_000u32 {
                let r = next();
                let mut p = if i % 2 == 0 {
                    samples[(r % 4) as usize].clone()
                } else {
                    (0..(r % 64) as usize)
                        .map(|_| next().to_le_bytes()[0])
                        .collect()
                };
                if !p.is_empty() {
                    let at = usize::try_from(next() % p.len() as u64).unwrap();
                    p[at] = next().to_le_bytes()[0];
                    if r % 3 == 0 {
                        p.truncate(at);
                    }
                }
                if let Err(e) = d.push(&p, &mut out) {
                    assert!(matches!(e, IngestError::Malformed(_)), "{e:?}");
                }
                out.clear();
            }
        }
    }
}
