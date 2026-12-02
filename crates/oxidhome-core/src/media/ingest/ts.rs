//! MPEG transport stream demultiplexing (ISO/IEC 13818-1) of one
//! `mpeg-ts` pipe track: whole 188-byte packets, any number per write.
//!
//! The track follows the first program of the PAT, and in its PMT the
//! first elementary stream of the track's codec: H.264 (stream type
//! 0x1b), H.265 (0x24) or AAC in ADTS (0x0f). A PES packet becomes one
//! video access unit (its Annex B NAL units) or its ADTS frames. PSI
//! sections must fit in one packet and pass their CRC.
//!
//! A continuity-counter gap, a transport error, or a malformed packet or
//! PES packet loses the PES packet in progress, and video waits for the
//! next keyframe ([`Piece::Gap`]). The rest of the write is still read;
//! the write answers with the first problem. What is held between writes
//! is one PES packet, bounded by [`MAX_UNIT_BYTES`].
//!
//! The crate `mpeg2ts` was the plan, but it only reads from an owned
//! `std::io::Read` stream (no feeding packets as they come), refuses
//! packets of PIDs it hasn't seen in a PMT, and buffers PES packets of
//! unbounded length; the few fields needed here are simpler to read
//! directly.

use bytes::Bytes;

use super::{IngestError, MAX_UNIT_BYTES, Piece, length_prefixed, malformed, split_annex_b};
use crate::media::hub::Codec;

/// The size of a transport stream packet.
pub(super) const PACKET_LEN: usize = 188;
const SYNC: u8 = 0x47;
const PAT_PID: u16 = 0;
const NULL_PID: u16 = 0x1fff;
const PAT_TABLE: u8 = 0;
const PMT_TABLE: u8 = 2;
/// PES timestamps are 33 bits.
const PTS_WRAP: u64 = 1 << 33;
/// Samples in one AAC frame (AAC-LC).
const AAC_FRAME_SAMPLES: u64 = 1024;
/// The transport stream clock.
const CLOCK_HZ: u64 = 90_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stream {
    H264,
    H265,
    /// `step`: 90 kHz ticks per AAC frame.
    Aac {
        step: u64,
    },
}

impl Stream {
    fn stream_type(self) -> u8 {
        match self {
            Self::H264 => 0x1b,
            Self::H265 => 0x24,
            Self::Aac { .. } => 0x0f,
        }
    }
}

/// The demultiplexer of one `mpeg-ts` pipe track.
#[derive(Debug)]
pub(super) struct Demuxer {
    stream: Stream,
    /// The followed program's number and PMT PID.
    program: Option<(u16, u16)>,
    es_pid: Option<u16>,
    /// Continuity counter of the elementary stream's last packet.
    cc: Option<u8>,
    /// The PES packet in progress: its extended PTS (`Some` while one
    /// is open), the payload length it declares, and its payload.
    pes_pts: Option<u64>,
    pes_len: Option<usize>,
    pes: Vec<u8>,
    /// The latest PTS and its extended value.
    clock: Option<(u64, i64)>,
}

impl Demuxer {
    /// A demultiplexer for `codec`, `None` for a codec it can't take.
    pub(super) fn new(codec: Codec, sample_rate: Option<u32>) -> Option<Self> {
        let stream = match codec {
            Codec::H264 => Stream::H264,
            Codec::H265 => Stream::H265,
            Codec::Aac => Stream::Aac {
                step: AAC_FRAME_SAMPLES * CLOCK_HZ / u64::from(sample_rate?.max(1)),
            },
            _ => return None,
        };
        Some(Self {
            stream,
            program: None,
            es_pid: None,
            cc: None,
            pes_pts: None,
            pes_len: None,
            pes: Vec::new(),
            clock: None,
        })
    }

    /// Take whole packets; finished units go to `out`.
    pub(super) fn push(&mut self, data: &[u8], out: &mut Vec<Piece>) -> Result<(), IngestError> {
        if data.is_empty() || !data.len().is_multiple_of(PACKET_LEN) {
            return Err(malformed(format!(
                "an mpeg-ts write is whole {PACKET_LEN}-byte packets, not {} bytes",
                data.len()
            )));
        }
        let mut first = None;
        for packet in data.as_chunks::<PACKET_LEN>().0 {
            if let Err(e) = self.packet(packet, out) {
                first.get_or_insert(e);
            }
        }
        first.map_or(Ok(()), Err)
    }

    /// Drop the PES packet in progress.
    fn lose(&mut self, out: &mut Vec<Piece>) {
        self.pes.clear();
        self.pes_pts = None;
        self.pes_len = None;
        out.push(Piece::Gap);
    }

    /// A packet that can't be read: it may have been the stream's.
    fn unreadable(&mut self, out: &mut Vec<Piece>, why: &str) -> IngestError {
        self.lose(out);
        malformed(why)
    }

    fn packet(&mut self, p: &[u8], out: &mut Vec<Piece>) -> Result<(), IngestError> {
        if p[0] != SYNC {
            return Err(self.unreadable(out, "a transport stream packet starts with 0x47"));
        }
        let pid = u16::from_be_bytes([p[1] & 0x1f, p[2]]);
        if p[1] & 0x80 != 0 {
            // The sender flagged it as damaged.
            if Some(pid) == self.es_pid {
                self.lose(out);
            }
            return Ok(());
        }
        let start = p[1] & 0x40 != 0;
        let control = (p[3] >> 4) & 0x3;
        if control == 0 {
            return Err(self.unreadable(out, "reserved adaptation_field_control"));
        }
        let mut at = 4;
        let mut discontinuity = false;
        if control & 0x2 != 0 {
            let len = usize::from(p[4]);
            at = 5 + len;
            // With a payload, at least one byte of it.
            if at > PACKET_LEN || (control & 0x1 != 0 && at == PACKET_LEN) {
                return Err(self.unreadable(out, "adaptation field past the packet"));
            }
            discontinuity = len > 0 && p[5] & 0x80 != 0;
        }
        // Packets without payload don't advance the continuity counter,
        // but may announce a discontinuity of it.
        if pid == NULL_PID || control & 0x1 == 0 {
            if discontinuity && Some(pid) == self.es_pid {
                self.lose(out);
                self.cc = None;
            }
            return Ok(());
        }
        let payload = &p[at..];
        if pid == PAT_PID {
            if start {
                self.pat(payload, out)?;
            }
        } else if self.program.is_some_and(|(_, pmt)| pmt == pid) {
            if start {
                self.pmt(payload, out)?;
            }
        } else if Some(pid) == self.es_pid {
            if p[3] & 0xc0 != 0 {
                return Err(self.unreadable(out, "scrambled elementary stream"));
            }
            let cc = p[3] & 0x0f;
            if discontinuity {
                // What follows doesn't continue the open PES packet.
                self.lose(out);
            } else if let Some(last) = self.cc {
                if cc == last {
                    // A duplicate packet.
                    return Ok(());
                }
                if cc != (last + 1) & 0x0f {
                    self.lose(out);
                }
            }
            self.cc = Some(cc);
            self.es(payload, start, out)?;
        }
        Ok(())
    }

    fn pat(&mut self, payload: &[u8], out: &mut Vec<Piece>) -> Result<(), IngestError> {
        let Some((_, table)) = section(payload, PAT_TABLE)? else {
            return Ok(());
        };
        if !table.len().is_multiple_of(4) {
            return Err(malformed("PAT entries are 4 bytes"));
        }
        let program = table
            .as_chunks::<4>()
            .0
            .iter()
            .find(|e| e[0] != 0 || e[1] != 0)
            .map(|e| {
                (
                    u16::from_be_bytes([e[0], e[1]]),
                    u16::from_be_bytes([e[2] & 0x1f, e[3]]),
                )
            })
            .ok_or_else(|| malformed("the PAT lists no program"))?;
        if self.program != Some(program) {
            self.program = Some(program);
            self.set_es(None, out);
        }
        Ok(())
    }

    fn pmt(&mut self, payload: &[u8], out: &mut Vec<Piece>) -> Result<(), IngestError> {
        let Some((number, table)) = section(payload, PMT_TABLE)? else {
            return Ok(());
        };
        // Another program's map may share the PID.
        if self.program.is_none_or(|(followed, _)| followed != number) {
            return Ok(());
        }
        let [_, _, a, b, rest @ ..] = table else {
            return Err(malformed("PMT too short"));
        };
        let info = usize::from(u16::from_be_bytes([a & 0x0f, *b]));
        let mut streams = rest
            .get(info..)
            .ok_or_else(|| malformed("PMT program info past the section"))?;
        let mut found = None;
        while !streams.is_empty() {
            let [ty, p1, p2, l1, l2, tail @ ..] = streams else {
                return Err(malformed("PMT stream entry cut short"));
            };
            let len = usize::from(u16::from_be_bytes([l1 & 0x0f, *l2]));
            streams = tail
                .get(len..)
                .ok_or_else(|| malformed("PMT stream info past the section"))?;
            if found.is_none() && *ty == self.stream.stream_type() {
                found = Some(u16::from_be_bytes([p1 & 0x1f, *p2]));
            }
        }
        self.set_es(found, out);
        Ok(())
    }

    /// Follow elementary stream `pid` from now on.
    fn set_es(&mut self, pid: Option<u16>, out: &mut Vec<Piece>) {
        if self.es_pid != pid {
            if self.es_pid.is_some() {
                self.lose(out);
            }
            self.es_pid = pid;
            self.cc = None;
        }
    }

    fn es(&mut self, payload: &[u8], start: bool, out: &mut Vec<Piece>) -> Result<(), IngestError> {
        if start {
            // A PES packet of unknown length ends where the next starts;
            // a broken one doesn't keep the next from starting.
            let previous = self.close(out);
            let started = match pes_header(payload) {
                Ok((pts, len, data)) => {
                    self.pes_len = len;
                    // The clock moves only for a PES packet that starts.
                    self.append(data).map(|()| {
                        self.pes_pts = Some(self.extend(pts));
                    })
                }
                Err(e) => Err(e),
            };
            if let Err(e) = started {
                self.lose(out);
                return previous.and(Err(e));
            }
            let done = self.close_if_whole(out);
            return previous.and(done);
        }
        if self.pes_pts.is_none() {
            // Joined inside a PES packet: wait for the next.
            return Ok(());
        }
        if let Err(e) = self.append(payload) {
            self.lose(out);
            return Err(e);
        }
        self.close_if_whole(out)
    }

    /// Close a PES packet that has the length it declared.
    fn close_if_whole(&mut self, out: &mut Vec<Piece>) -> Result<(), IngestError> {
        if self.pes_len.is_some_and(|len| len == self.pes.len()) {
            return self.close(out);
        }
        Ok(())
    }

    /// End the PES packet in progress, if any: hand it on, or lose it
    /// when it's short of its declared length or malformed.
    fn close(&mut self, out: &mut Vec<Piece>) -> Result<(), IngestError> {
        if self.pes_pts.is_some() && self.pes_len.is_some_and(|len| len != self.pes.len()) {
            self.lose(out);
            return Err(malformed("PES packet shorter than its declared length"));
        }
        let r = self.finish(out);
        if r.is_err() {
            out.push(Piece::Gap);
        }
        r
    }

    fn append(&mut self, data: &[u8]) -> Result<(), IngestError> {
        let total = self.pes.len() + data.len();
        if total > MAX_UNIT_BYTES {
            return Err(malformed(format!(
                "PES packet over {} MiB",
                MAX_UNIT_BYTES >> 20
            )));
        }
        if self.pes_len.is_some_and(|len| total > len) {
            return Err(malformed("PES packet longer than its declared length"));
        }
        self.pes.extend_from_slice(data);
        Ok(())
    }

    /// The extended value of a 33-bit PTS.
    fn extend(&mut self, pts: u64) -> u64 {
        // Signed, so a step back past 0 doesn't shift what follows.
        let ext = match self.clock {
            Some((last, ext)) => {
                let delta = pts.wrapping_sub(last) & (PTS_WRAP - 1);
                if delta < PTS_WRAP / 2 {
                    ext.saturating_add(delta.cast_signed())
                } else {
                    ext.saturating_sub((PTS_WRAP - delta).cast_signed())
                }
            }
            None => pts.cast_signed(),
        };
        self.clock = Some((pts, ext));
        u64::try_from(ext).unwrap_or(0)
    }

    /// Hand on the PES packet in progress, if any.
    fn finish(&mut self, out: &mut Vec<Piece>) -> Result<(), IngestError> {
        let Some(pts) = self.pes_pts.take() else {
            return Ok(());
        };
        self.pes_len = None;
        let r = match self.stream {
            Stream::H264 | Stream::H265 => split_annex_b(&self.pes)
                .ok_or_else(|| malformed("PES payload isn't Annex B NAL units"))
                .and_then(|nals| length_prefixed(&nals))
                .map(|nals| out.push(Piece::Video { pts, nals })),
            Stream::Aac { step } => adts(&self.pes, pts, step, out),
        };
        self.pes.clear();
        r
    }
}

/// The ADTS frames of a PES payload, as raw AAC frames; none when one is
/// malformed.
fn adts(mut data: &[u8], pts: u64, step: u64, out: &mut Vec<Piece>) -> Result<(), IngestError> {
    if data.is_empty() {
        return Err(malformed("empty AAC PES packet"));
    }
    let mut frames = Vec::new();
    let mut pts = pts;
    while !data.is_empty() {
        let [s0, s1, _, s3, s4, s5, s6, ..] = *data else {
            return Err(malformed("ADTS header cut short"));
        };
        // Sync word, and layer 0.
        if s0 != 0xff || s1 & 0xf6 != 0xf0 {
            return Err(malformed("not an ADTS frame"));
        }
        if s6 & 0x3 != 0 {
            return Err(malformed(
                "ADTS frames of several raw data blocks aren't supported",
            ));
        }
        let header = if s1 & 0x1 != 0 { 7 } else { 9 };
        let len = (usize::from(s3 & 0x3) << 11) | (usize::from(s4) << 3) | usize::from(s5 >> 5);
        if len <= header || len > data.len() {
            return Err(malformed(format!("bad ADTS frame length {len}")));
        }
        frames.push(Piece::Audio {
            pts,
            data: Bytes::copy_from_slice(&data[header..len]),
        });
        pts = pts.saturating_add(step);
        data = &data[len..];
    }
    out.extend(frames);
    Ok(())
}

/// A PES header: the PTS, the payload length it declares (`None`:
/// unbounded), and the payload in this packet.
fn pes_header(p: &[u8]) -> Result<(u64, Option<usize>, &[u8]), IngestError> {
    let [0, 0, 1, _, l1, l2, f1, f2, header_len, rest @ ..] = p else {
        return Err(malformed("a PES packet starts with 00 00 01"));
    };
    if f1 & 0xc0 != 0x80 {
        return Err(malformed("PES packet without its optional header"));
    }
    if f1 & 0x30 != 0 {
        return Err(malformed("scrambled PES packet"));
    }
    if f2 & 0x80 == 0 {
        return Err(malformed("PES packet without a PTS"));
    }
    let header_len = usize::from(*header_len);
    // A PTS, and maybe a DTS after it.
    if header_len < if f2 & 0x40 != 0 { 10 } else { 5 } {
        return Err(malformed("PES header too short for its timestamps"));
    }
    let data = rest
        .get(header_len..)
        .ok_or_else(|| malformed("PES header past the packet"))?;
    let t = &rest[..5];
    let pts = (u64::from(t[0] & 0x0e) << 29)
        | (u64::from(t[1]) << 22)
        | (u64::from(t[2] & 0xfe) << 14)
        | (u64::from(t[3]) << 7)
        | (u64::from(t[4]) >> 1);
    let declared = usize::from(u16::from_be_bytes([*l1, *l2]));
    let len = match declared {
        0 => None,
        n => Some(
            n.checked_sub(3 + header_len)
                .ok_or_else(|| malformed("PES length shorter than its header"))?,
        ),
    };
    Ok((pts, len, data))
}

/// The table id extension and table data of a PSI section that starts in
/// `payload`; `None` when the section isn't current yet or isn't the
/// table's first (only the first is read).
fn section(payload: &[u8], table: u8) -> Result<Option<(u16, &[u8])>, IngestError> {
    let (&pointer, rest) = payload
        .split_first()
        .ok_or_else(|| malformed("PSI packet without a pointer field"))?;
    let s = rest
        .get(usize::from(pointer)..)
        .ok_or_else(|| malformed("PSI pointer past the packet"))?;
    let [id, l1, l2, ..] = *s else {
        return Err(malformed("PSI section header cut short"));
    };
    if id != table {
        return Err(malformed(format!("expected PSI table {table}, got {id}")));
    }
    if l1 & 0xc0 != 0x80 {
        return Err(malformed("PSI section without the long syntax"));
    }
    let len = usize::from(u16::from_be_bytes([l1 & 0x0f, l2]));
    // Table id extension, version, section numbers, CRC.
    if len < 9 {
        return Err(malformed("PSI section too short"));
    }
    let s = s
        .get(..3 + len)
        .ok_or_else(|| malformed("PSI sections spanning packets aren't supported"))?;
    if crc32_mpeg2(s) != 0 {
        return Err(malformed("PSI section CRC mismatch"));
    }
    if s[5] & 0x1 == 0 || s[6] != 0 {
        return Ok(None);
    }
    Ok(Some((u16::from_be_bytes([s[3], s[4]]), &s[8..s.len() - 4])))
}

/// CRC-32/MPEG-2; over a section with its CRC, 0.
fn crc32_mpeg2(data: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for &byte in data {
        crc ^= u32::from(byte) << 24;
        for _ in 0..8 {
            crc = if crc & 0x8000_0000 != 0 {
                (crc << 1) ^ 0x04c1_1db7
            } else {
                crc << 1
            };
        }
    }
    crc
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    const PMT_PID: u16 = 0x1000;
    pub(crate) const VIDEO_PID: u16 = 0x100;
    const AUDIO_PID: u16 = 0x101;

    fn packet(pid: u16, start: bool, cc: u8, payload: &[u8]) -> Vec<u8> {
        assert!(payload.len() <= PACKET_LEN - 4);
        let mut p = vec![
            SYNC,
            (if start { 0x40 } else { 0 }) | u8::try_from(pid >> 8).unwrap(),
            u8::try_from(pid & 0xff).unwrap(),
        ];
        let stuffing = PACKET_LEN - 4 - payload.len();
        if stuffing == 0 {
            p.push(0x10 | cc);
        } else {
            // An adaptation field of stuffing.
            p.push(0x30 | cc);
            p.push(u8::try_from(stuffing - 1).unwrap());
            if stuffing > 1 {
                p.push(0);
                p.extend(std::iter::repeat_n(0xff, stuffing - 2));
            }
        }
        p.extend_from_slice(payload);
        p
    }

    fn psi(pid: u16, table: u8, body: &[u8]) -> Vec<u8> {
        let len = u16::try_from(5 + body.len() + 4).unwrap();
        let mut s = vec![table, 0xb0 | u8::try_from(len >> 8).unwrap()];
        s.push(u8::try_from(len & 0xff).unwrap());
        s.extend_from_slice(&[0, 1, 0xc1, 0, 0]);
        s.extend_from_slice(body);
        let crc = crc32_mpeg2(&s);
        s.extend_from_slice(&crc.to_be_bytes());
        let mut payload = vec![0];
        payload.extend_from_slice(&s);
        packet(pid, true, 0, &payload)
    }

    /// PAT and PMT of one program with H.264 video, H.265 video and
    /// ADTS AAC streams.
    pub(crate) fn tables() -> Vec<u8> {
        let mut out = psi(PAT_PID, PAT_TABLE, &[0, 1, 0xe0 | 0x10, 0]);
        let mut pmt = vec![0xe1, 0x00, 0xf0, 0];
        for (ty, pid) in [(0x1b, VIDEO_PID), (0x24, 0x102), (0x0f, AUDIO_PID)] {
            pmt.push(ty);
            pmt.extend_from_slice(&(0xe000 | pid).to_be_bytes());
            pmt.extend_from_slice(&[0xf0, 0]);
        }
        out.extend(psi(PMT_PID, PMT_TABLE, &pmt));
        out
    }

    fn pes_bytes(pts: u64, payload: &[u8], bounded: bool) -> Vec<u8> {
        let len = if bounded {
            u16::try_from(3 + 5 + payload.len()).unwrap()
        } else {
            0
        };
        let mut p = vec![0, 0, 1, 0xe0];
        p.extend_from_slice(&len.to_be_bytes());
        p.extend_from_slice(&[0x80, 0x80, 5]);
        p.extend_from_slice(&[
            0x21 | u8::try_from((pts >> 29) & 0x0e).unwrap(),
            u8::try_from((pts >> 22) & 0xff).unwrap(),
            0x01 | u8::try_from((pts >> 14) & 0xfe).unwrap(),
            u8::try_from((pts >> 7) & 0xff).unwrap(),
            0x01 | u8::try_from((pts << 1) & 0xfe).unwrap(),
        ]);
        p.extend_from_slice(payload);
        p
    }

    /// A PES packet split into TS packets from continuity counter `cc`.
    pub(crate) fn pes(pid: u16, cc: &mut u8, pts: u64, payload: &[u8], bounded: bool) -> Vec<u8> {
        let bytes = pes_bytes(pts, payload, bounded);
        let mut out = Vec::new();
        for (i, chunk) in bytes.chunks(PACKET_LEN - 4).enumerate() {
            out.extend(packet(pid, i == 0, *cc, chunk));
            *cc = (*cc + 1) & 0x0f;
        }
        out
    }

    fn lp(nals: &[&[u8]]) -> Vec<u8> {
        length_prefixed(nals).unwrap()
    }

    #[test]
    fn crc_known_answer() {
        assert_eq!(crc32_mpeg2(b"123456789"), 0x0376_e6e7);
    }

    #[test]
    fn h264_access_units() {
        let mut d = Demuxer::new(Codec::H264, None).unwrap();
        let mut out = Vec::new();
        let idr = [
            &[0, 0, 0, 1, 0x67, 1, 0, 0, 1, 0x68, 2, 0, 0, 1, 0x65][..],
            &[7; 400],
        ]
        .concat();
        let mut cc = 0;
        let mut data = tables();
        data.extend(pes(VIDEO_PID, &mut cc, 3_000, &idr, false));
        // Another stream's packets are skipped.
        data.extend(pes(AUDIO_PID, &mut 0, 3_000, &[0xff, 0xf1], false));
        data.extend(pes(VIDEO_PID, &mut cc, 6_000, &[0, 0, 1, 0x41, 9], false));
        d.push(&data, &mut out).unwrap();
        // The first unit ends where the second starts; the second waits.
        let nal = [&[0x65][..], &[7; 400]].concat();
        assert_eq!(
            out,
            [Piece::Video {
                pts: 3_000,
                nals: lp(&[&[0x67, 1], &[0x68, 2], &nal]),
            }]
        );
        out.clear();
        d.push(
            &pes(VIDEO_PID, &mut cc, 9_000, &[0, 0, 1, 0x41, 10], false),
            &mut out,
        )
        .unwrap();
        assert_eq!(
            out,
            [Piece::Video {
                pts: 6_000,
                nals: lp(&[&[0x41, 9]]),
            }]
        );
    }

    #[test]
    fn h265_follows_its_stream_type() {
        let mut d = Demuxer::new(Codec::H265, None).unwrap();
        let mut out = Vec::new();
        let mut data = tables();
        let mut cc = 0;
        // A bounded PES packet ends at its length.
        data.extend(pes(0x102, &mut cc, 0, &[0, 0, 1, 0x26, 0x01, 5], true));
        d.push(&data, &mut out).unwrap();
        assert_eq!(
            out,
            [Piece::Video {
                pts: 0,
                nals: lp(&[&[0x26, 0x01, 5]]),
            }]
        );
    }

    fn adts_frame(body: &[u8]) -> Vec<u8> {
        let len = 7 + body.len();
        let mut f = vec![
            0xff,
            0xf1,
            0x50,
            0x80 | u8::try_from(len >> 11).unwrap(),
            u8::try_from((len >> 3) & 0xff).unwrap(),
            u8::try_from((len & 0x7) << 5).unwrap() | 0x1f,
            0xfc,
        ];
        f.extend_from_slice(body);
        f
    }

    #[test]
    fn adts_frames_of_a_pes_packet() {
        // 48 kHz: 1920 ticks of 90 kHz per frame.
        let mut d = Demuxer::new(Codec::Aac, Some(48_000)).unwrap();
        let mut out = Vec::new();
        let mut data = tables();
        let frames = [adts_frame(&[1, 2, 3]), adts_frame(&[4, 5])].concat();
        data.extend(pes(AUDIO_PID, &mut 0, 90_000, &frames, true));
        d.push(&data, &mut out).unwrap();
        assert_eq!(
            out,
            [
                Piece::Audio {
                    pts: 90_000,
                    data: Bytes::from_static(&[1, 2, 3]),
                },
                Piece::Audio {
                    pts: 91_920,
                    data: Bytes::from_static(&[4, 5]),
                },
            ]
        );
    }

    #[test]
    fn a_continuity_gap_loses_the_pes_packet() {
        let mut d = Demuxer::new(Codec::H264, None).unwrap();
        let mut out = Vec::new();
        let mut cc = 0;
        let big = [&[0, 0, 1, 0x65][..], &[1; 600]].concat();
        let mut data = tables();
        let first = pes(VIDEO_PID, &mut cc, 0, &big, false);
        // Drop its second packet.
        data.extend_from_slice(&first[..PACKET_LEN]);
        data.extend_from_slice(&first[2 * PACKET_LEN..]);
        data.extend(pes(VIDEO_PID, &mut cc, 3_000, &[0, 0, 1, 0x41, 1], false));
        // A duplicate packet is skipped.
        let next = pes(VIDEO_PID, &mut cc, 6_000, &[0, 0, 1, 0x41, 2], false);
        data.extend_from_slice(&next);
        data.extend_from_slice(&next);
        d.push(&data, &mut out).unwrap();
        assert_eq!(
            out,
            [
                Piece::Gap,
                Piece::Video {
                    pts: 3_000,
                    nals: lp(&[&[0x41, 1]]),
                },
            ]
        );
    }

    /// A broken PES packet is lost without taking the next one with it.
    #[test]
    fn a_broken_pes_packet_spares_the_next() {
        let mut d = Demuxer::new(Codec::H264, None).unwrap();
        let mut out = Vec::new();
        let mut cc = 0;
        let mut data = tables();
        // A bounded PES packet cut short by the next start.
        let short = pes(
            VIDEO_PID,
            &mut cc,
            0,
            &[&[0, 0, 1, 0x65][..], &[1; 400]].concat(),
            true,
        );
        data.extend_from_slice(&short[..PACKET_LEN]);
        cc = 1;
        // An unbounded one that isn't Annex B, ended by a good one.
        data.extend(pes(VIDEO_PID, &mut cc, 3_000, &[0x65, 1], false));
        data.extend(pes(VIDEO_PID, &mut cc, 6_000, &[0, 0, 1, 0x65, 2], true));
        assert!(matches!(
            d.push(&data, &mut out),
            Err(IngestError::Malformed(_))
        ));
        assert_eq!(
            out,
            [
                Piece::Gap,
                Piece::Gap,
                Piece::Video {
                    pts: 6_000,
                    nals: lp(&[&[0x65, 2]]),
                },
            ]
        );
    }

    #[test]
    fn a_discontinuity_inside_a_pes_packet_loses_it() {
        let mut d = Demuxer::new(Codec::H264, None).unwrap();
        let mut out = Vec::new();
        let mut data = tables();
        data.extend(pes(VIDEO_PID, &mut 0, 0, &[0, 0, 1, 0x65, 1], false));
        // Payload with the discontinuity indicator, not a PES start.
        let mut p = packet(VIDEO_PID, false, 9, &[7; 10]);
        p[5] = 0x80;
        data.extend(p);
        data.extend(pes(VIDEO_PID, &mut 10, 3_000, &[0, 0, 1, 0x41, 1], false));
        d.push(&data, &mut out).unwrap();
        assert_eq!(out, [Piece::Gap]);
    }

    #[test]
    fn an_adaptation_field_discontinuity_loses_the_pes_packet() {
        let mut d = Demuxer::new(Codec::H264, None).unwrap();
        let mut out = Vec::new();
        let mut data = tables();
        data.extend(pes(VIDEO_PID, &mut 0, 0, &[0, 0, 1, 0x65, 1], false));
        // Adaptation field only, with the discontinuity indicator.
        let mut p = vec![SYNC, 0x01, 0x00, 0x20 | 5, 183, 0x80];
        p.resize(PACKET_LEN, 0xff);
        data.extend(p);
        data.extend(pes(VIDEO_PID, &mut 3, 3_000, &[0, 0, 1, 0x41, 1], false));
        d.push(&data, &mut out).unwrap();
        assert_eq!(out, [Piece::Gap]);
    }

    #[test]
    fn a_discontinuity_on_a_pes_start_loses_the_open_one() {
        let mut d = Demuxer::new(Codec::H264, None).unwrap();
        let mut out = Vec::new();
        let mut data = tables();
        data.extend(pes(VIDEO_PID, &mut 0, 0, &[0, 0, 1, 0x65, 1], false));
        let mut p = pes(VIDEO_PID, &mut 9, 3_000, &[0, 0, 1, 0x41, 2], false);
        p[5] = 0x80;
        data.extend(p);
        d.push(&data, &mut out).unwrap();
        assert_eq!(out, [Piece::Gap]);
    }

    /// ADTS with a CRC (9-byte header); one bad frame loses them all.
    #[test]
    fn adts_with_crc_and_all_or_nothing() {
        let crc_frame = |body: &[u8]| {
            let mut f = adts_frame(body);
            f[1] = 0xf0;
            let len = f.len() + 2;
            f[3] = 0x80 | u8::try_from(len >> 11).unwrap();
            f[4] = u8::try_from((len >> 3) & 0xff).unwrap();
            f[5] = u8::try_from((len & 0x7) << 5).unwrap() | 0x1f;
            f.splice(7..7, [0xab, 0xcd]);
            f
        };
        let mut d = Demuxer::new(Codec::Aac, Some(48_000)).unwrap();
        let mut out = Vec::new();
        let data = [
            tables(),
            pes(AUDIO_PID, &mut 0, 0, &crc_frame(&[1, 2]), true),
        ]
        .concat();
        d.push(&data, &mut out).unwrap();
        assert_eq!(
            out,
            [Piece::Audio {
                pts: 0,
                data: Bytes::from_static(&[1, 2]),
            }]
        );
        out.clear();
        let frames = [crc_frame(&[1, 2]), vec![0xff, 0xf1, 0]].concat();
        let data = pes(AUDIO_PID, &mut 1, 1_920, &frames, true);
        assert!(d.push(&data, &mut out).is_err());
        assert_eq!(out, [Piece::Gap]);
    }

    #[test]
    fn pts_with_dts_and_transport_errors() {
        let mut d = Demuxer::new(Codec::H264, None).unwrap();
        let mut out = Vec::new();
        // PTS and DTS: a 10-byte optional header.
        let mut bytes = vec![0, 0, 1, 0xe0, 0, 18, 0x80, 0xc0, 10];
        bytes.extend_from_slice(&pes_bytes(4_500, &[], false)[9..14]);
        bytes.extend_from_slice(&[0x11, 0, 1, 0, 1]);
        bytes.extend_from_slice(&[0, 0, 1, 0x65, 1]);
        let mut data = tables();
        data.extend(packet(VIDEO_PID, true, 0, &bytes));
        // A damaged packet of the stream is a gap.
        let mut damaged = pes(VIDEO_PID, &mut 1, 9_000, &[0, 0, 1, 0x41, 1], true);
        damaged[1] |= 0x80;
        data.extend(damaged);
        d.push(&data, &mut out).unwrap();
        assert_eq!(
            out,
            [
                Piece::Video {
                    pts: 4_500,
                    nals: lp(&[&[0x65, 1]]),
                },
                Piece::Gap,
            ]
        );
    }

    /// The map of another program on the same PID, and later sections
    /// of a table, are ignored.
    #[test]
    fn other_programs_and_sections_are_ignored() {
        let mut d = Demuxer::new(Codec::H264, None).unwrap();
        let mut out = Vec::new();
        let mut data = tables();
        data.extend(pes(VIDEO_PID, &mut 0, 0, &[0, 0, 1, 0x65, 1], false));
        // A map without H.264, its section (the packet's last 16 bytes)
        // changed at `at` and its CRC recomputed.
        let changed = |at: usize, byte: u8| {
            let mut p = psi(PMT_PID, PMT_TABLE, &[0xe1, 0, 0xf0, 0]);
            p[PACKET_LEN - 16 + at] = byte;
            let crc = crc32_mpeg2(&p[PACKET_LEN - 16..PACKET_LEN - 4]);
            p[PACKET_LEN - 4..].copy_from_slice(&crc.to_be_bytes());
            p
        };
        // Program 2's, on the same PID.
        data.extend(changed(4, 2));
        // Section 1 of program 1's.
        data.extend(changed(6, 1));
        data.extend(pes(VIDEO_PID, &mut 1, 3_000, &[0, 0, 1, 0x41, 1], false));
        d.push(&data, &mut out).unwrap();
        assert_eq!(
            out,
            [Piece::Video {
                pts: 0,
                nals: lp(&[&[0x65, 1]]),
            }]
        );
    }

    #[test]
    fn a_step_back_past_zero_does_not_shift_the_clock() {
        let mut d = Demuxer::new(Codec::H264, None).unwrap();
        let pts: Vec<u64> = [1_000, PTS_WRAP - 2_000, 4_000]
            .into_iter()
            .map(|pts| d.extend(pts))
            .collect();
        assert_eq!(pts, [1_000, 0, 4_000]);
    }

    #[test]
    fn the_pts_extends_past_the_wrap() {
        let mut d = Demuxer::new(Codec::H264, None).unwrap();
        assert_eq!(d.extend(PTS_WRAP - 10), PTS_WRAP - 10);
        assert_eq!(d.extend(5), PTS_WRAP + 5);
        assert_eq!(d.extend(PTS_WRAP - 1), PTS_WRAP - 1);
    }

    #[allow(clippy::too_many_lines)] // One table.
    #[test]
    fn malformed_writes_are_refused() {
        let good = tables();
        let mut bad_crc = good.clone();
        // Inside the PAT's table data.
        bad_crc[PACKET_LEN - 6] ^= 1;
        let mut bad_sync = good.clone();
        bad_sync[0] = 0x48;
        let mut reserved_afc = good.clone();
        reserved_afc[3] &= 0xcf;
        let mut long_af = packet(VIDEO_PID, false, 0, &[1, 2]);
        long_af[4] = 200;
        let mut pts_dts = pes_bytes(0, &[0, 0, 1, 0x65], true);
        pts_dts[7] = 0xc0;
        let mut longer = pes_bytes(0, &[0, 0, 1, 0x65, 1], true);
        longer[5] -= 1;
        let mut scrambled = pes(VIDEO_PID, &mut 0, 0, &[0, 0, 1, 0x65], true);
        scrambled[3] |= 0x80;
        // The PAT section is the packet's last 16 bytes; recompute its CRC.
        let mut short_syntax = psi(PAT_PID, PAT_TABLE, &[0, 1, 0xf0, 0]);
        short_syntax[PACKET_LEN - 15] &= 0x7f;
        let crc = crc32_mpeg2(&short_syntax[PACKET_LEN - 16..PACKET_LEN - 4]);
        short_syntax[PACKET_LEN - 4..].copy_from_slice(&crc.to_be_bytes());
        let mut pes_scrambled = pes_bytes(0, &[0, 0, 1, 0x65], true);
        pes_scrambled[6] |= 0x10;
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("empty", Vec::new()),
            (
                "pes scrambled",
                [good.clone(), packet(VIDEO_PID, true, 0, &pes_scrambled)].concat(),
            ),
            (
                "pts and dts in 5 bytes",
                [good.clone(), packet(VIDEO_PID, true, 0, &pts_dts)].concat(),
            ),
            (
                "pes longer than declared",
                [good.clone(), packet(VIDEO_PID, true, 0, &longer)].concat(),
            ),
            ("scrambled", [good.clone(), scrambled].concat()),
            ("short psi syntax", short_syntax),
            ("partial packet", good[..100].to_vec()),
            ("bad crc", bad_crc),
            ("bad sync", bad_sync),
            ("reserved afc", reserved_afc),
            ("af past the packet", [good.clone(), long_af].concat()),
            ("af leaving no payload", {
                let mut p = vec![SYNC, 0x01, 0x00, 0x30, 183, 0];
                p.resize(PACKET_LEN, 0xff);
                [good.clone(), p].concat()
            }),
            ("pat table id", psi(PAT_PID, PMT_TABLE, &[0, 1, 0xf0, 0])),
            (
                "pat no program",
                psi(PAT_PID, PAT_TABLE, &[0, 0, 0xe0, 0x10]),
            ),
            ("pat odd entries", psi(PAT_PID, PAT_TABLE, &[0, 1, 0xf0])),
            ("pat no pointer", packet(PAT_PID, true, 0, &[])),
            (
                "pmt info past the section",
                [
                    psi(PAT_PID, PAT_TABLE, &[0, 1, 0xf0, 0]),
                    psi(PMT_PID, PMT_TABLE, &[0xe1, 0, 0xf0, 9]),
                ]
                .concat(),
            ),
            (
                "pes no start code",
                [
                    good.clone(),
                    packet(VIDEO_PID, true, 0, &[0, 0, 2, 0xe0, 0, 0, 0x80, 0x80, 5]),
                ]
                .concat(),
            ),
            (
                "pes no pts",
                [
                    good.clone(),
                    packet(VIDEO_PID, true, 0, &[0, 0, 1, 0xe0, 0, 0, 0x80, 0, 0]),
                ]
                .concat(),
            ),
            (
                "pes header past the packet",
                [
                    good.clone(),
                    packet(VIDEO_PID, true, 0, &[0, 0, 1, 0xe0, 0, 0, 0x80, 0x80, 200]),
                ]
                .concat(),
            ),
            ("pes length shorter than its header", {
                let mut pes = pes_bytes(0, &[], false);
                pes[5] = 2;
                [good.clone(), packet(VIDEO_PID, true, 0, &pes)].concat()
            }),
            (
                "pes not annex b",
                [good.clone(), pes(VIDEO_PID, &mut 0, 0, &[0x65, 1], true)].concat(),
            ),
        ];
        for (what, data) in cases {
            let mut d = Demuxer::new(Codec::H264, None).unwrap();
            assert!(
                matches!(
                    d.push(&data, &mut Vec::new()),
                    Err(IngestError::Malformed(_))
                ),
                "{what}"
            );
        }
        let mut two_blocks = adts_frame(&[1]);
        two_blocks[6] |= 1;
        let mut layer_1 = adts_frame(&[1]);
        layer_1[1] |= 0x06;
        for frames in [
            Vec::new(),
            vec![0xff, 0xf1, 0x50],
            two_blocks,
            layer_1,
            vec![0; 9],
            {
                let mut f = adts_frame(&[1]);
                f[4] = 0xff;
                f
            },
        ] {
            let mut aac = Demuxer::new(Codec::Aac, Some(8_000)).unwrap();
            let data = [tables(), pes(AUDIO_PID, &mut 0, 0, &frames, true)].concat();
            assert!(aac.push(&data, &mut Vec::new()).is_err());
        }
    }

    #[test]
    fn an_oversized_pes_packet_is_refused() {
        let mut d = Demuxer::new(Codec::H264, None).unwrap();
        let mut out = Vec::new();
        d.push(&tables(), &mut out).unwrap();
        let mut cc = 0;
        let first = pes(VIDEO_PID, &mut cc, 0, &[0, 0, 1, 0x65], false);
        d.push(&first, &mut out).unwrap();
        let chunk = [7u8; PACKET_LEN - 4];
        let mut refused = false;
        for _ in 0..=(MAX_UNIT_BYTES / chunk.len()) {
            let p = packet(VIDEO_PID, false, cc, &chunk);
            cc = (cc + 1) & 0x0f;
            if d.push(&p, &mut out).is_err() {
                refused = true;
                break;
            }
        }
        assert!(refused);
        assert_eq!(d.pes, [] as [u8; 0]);
        assert_eq!(out, [Piece::Gap]);
    }

    #[test]
    fn fuzzed_packets_never_panic() {
        let mut seed = 0x2545_f491_4f6c_dd1d_u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut cc = 0;
        let stream = [
            tables(),
            pes(VIDEO_PID, &mut cc, 0, &[0, 0, 1, 0x65, 1, 2, 3], false),
            pes(AUDIO_PID, &mut 0, 0, &adts_frame(&[1, 2]), true),
        ]
        .concat();
        for codec in [Codec::H264, Codec::H265, Codec::Aac] {
            let mut d = Demuxer::new(codec, Some(44_100)).unwrap();
            let mut out = Vec::new();
            for _ in 0..5_000 {
                let mut data = stream.clone();
                for _ in 0..(next() % 8) {
                    let at = usize::try_from(next() % data.len() as u64).unwrap();
                    data[at] = next().to_le_bytes()[0];
                }
                if let Err(e) = d.push(&data, &mut out) {
                    assert!(matches!(e, IngestError::Malformed(_)), "{e:?}");
                }
                out.clear();
            }
        }
    }
}
