//! The access-unit hub of one pipeline: what its source publishes and
//! its consumers read.
//!
//! Every consumer has its own queue of [`AccessUnit`]s, bounded by bytes
//! ([`CONSUMER_QUEUE_BYTES`], each unit charged [`UNIT_OVERHEAD`] on top
//! of its payload, so tiny units can't pile up). The units' payloads are shared
//! ([`Bytes`]), so a unit queued for eight consumers is stored once. A
//! consumer that falls that far behind loses its queue and skips ahead
//! to the next keyframe; the source never waits for it.
//!
//! The hub also keeps the current group of pictures (from the last video
//! keyframe on, every track) so a new consumer starts at a keyframe
//! instead of waiting for the next one, and the latest codec parameters
//! of every track.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard};

use bytes::Bytes;
use tokio::sync::{Notify, watch};

/// Most consumers attached to one pipeline at once.
pub const MAX_CONSUMERS: usize = 8;
/// Most bytes in the group-of-pictures cache, every track together. A
/// group that grows past it is dropped, and the cache restarts at the
/// next keyframe. Below [`CONSUMER_QUEUE_BYTES`], so a new consumer's
/// queue starts with room to spare.
pub const GOP_CACHE_BYTES: usize = 8 << 20;
/// Most bytes queued for one consumer before it is dropped back to the
/// next keyframe.
pub const CONSUMER_QUEUE_BYTES: usize = 16 << 20;
/// What a unit costs in the cache and the queues besides its payload:
/// its slot and the payload's shared allocation.
pub const UNIT_OVERHEAD: usize = 64;

/// What `unit` counts against the byte bounds.
fn cost(unit: &AccessUnit) -> usize {
    unit.data.len() + UNIT_OVERHEAD
}

/// The codecs the host pipeline knows: the WIT `video-codec` and
/// `audio-codec` enums.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(missing_docs)]
pub enum Codec {
    H264,
    H265,
    Vp8,
    Vp9,
    Av1,
    Mjpeg,
    Aac,
    Opus,
    PcmS16le,
    PcmMulaw,
    PcmAlaw,
    G722,
}

impl Codec {
    /// A video codec.
    #[must_use]
    pub fn is_video(self) -> bool {
        matches!(
            self,
            Self::H264 | Self::H265 | Self::Vp8 | Self::Vp9 | Self::Av1 | Self::Mjpeg
        )
    }
}

/// One access unit: a whole video frame or audio frame of one track.
///
/// `data` is, for H.264 and H.265, the frame's NAL units, each preceded
/// by its length as a 4-byte big-endian number (the MP4 sample format);
/// parameter sets stay in band. For MJPEG it is one JPEG, and for audio
/// the codec's frame (G.711 or PCM samples, an Opus packet, a raw AAC
/// frame without ADTS header).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessUnit {
    /// Index of the track in the source (`plugin-pipe-config.tracks`).
    pub track: u8,
    pub codec: Codec,
    /// Presentation time in the track's clock units
    /// ([`CodecParams::clock_rate`]).
    pub pts: u64,
    /// Decodable on its own: an IDR (H.264) or IRAP (H.265) access unit,
    /// and every JPEG and audio frame.
    pub keyframe: bool,
    pub data: Bytes,
}

/// What a consumer needs to know about one track to decode or mux it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodecParams {
    pub codec: Codec,
    /// Hz of [`AccessUnit::pts`].
    pub clock_rate: u32,
    pub sample_rate: Option<u32>,
    pub channels: Option<u8>,
    /// The latest parameter sets seen: SPS and PPS for H.264, VPS, SPS
    /// and PPS for H.265, each without start code or length.
    pub parameter_sets: Vec<Bytes>,
    /// Frame size in pixels, once a parameter set gave it.
    pub dimensions: Option<(u32, u32)>,
}

/// Why a consumer can't attach.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SubscribeError {
    #[error("the pipeline already has {MAX_CONSUMERS} consumers")]
    TooManyConsumers,
    #[error("the pipeline has stopped")]
    Closed,
}

#[derive(Debug, Default)]
struct Queue {
    units: VecDeque<AccessUnit>,
    bytes: usize,
    /// Dropped behind: skip units until the next lead keyframe.
    resync: bool,
    closed: bool,
}

#[derive(Debug, Default)]
struct ConsumerSlot {
    queue: Mutex<Queue>,
    ready: Notify,
}

impl ConsumerSlot {
    fn lock(&self) -> MutexGuard<'_, Queue> {
        self.queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[derive(Debug)]
struct HubInner {
    params: Vec<CodecParams>,
    /// The video track, whose keyframes start a group of pictures. With
    /// none, every keyframe of any track does.
    lead: Option<u8>,
    /// The current group of pictures, in arrival order.
    gop: VecDeque<AccessUnit>,
    gop_bytes: usize,
    consumers: Vec<Arc<ConsumerSlot>>,
    /// Whether any unit was published.
    started: bool,
    /// The source isn't wanted (no consumer, `on-demand`): what is
    /// published is dropped, so a later viewer gets fresh frames.
    idle: bool,
    closed: bool,
}

/// The hub of one pipeline. See the module docs.
#[derive(Debug)]
pub struct Hub {
    inner: Mutex<HubInner>,
    /// How many consumers are attached: the pipeline's demand.
    demand: watch::Sender<usize>,
}

impl Hub {
    /// A hub for tracks with these parameters.
    #[must_use]
    pub fn new(params: Vec<CodecParams>) -> Self {
        Self {
            inner: Mutex::new(HubInner {
                lead: lead(&params),
                params,
                gop: VecDeque::new(),
                gop_bytes: 0,
                consumers: Vec::new(),
                started: false,
                idle: false,
                closed: false,
            }),
            demand: watch::Sender::new(0),
        }
    }

    fn lock(&self) -> MutexGuard<'_, HubInner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Hand a unit to every consumer and the group cache.
    pub fn publish(&self, unit: &AccessUnit) {
        let len = cost(unit);
        let mut inner = self.lock();
        if inner.closed || inner.idle {
            return;
        }
        let starts_group = unit.keyframe && inner.lead.is_none_or(|lead| lead == unit.track);
        inner.started = true;
        if starts_group {
            inner.gop.clear();
            inner.gop_bytes = 0;
        }
        if starts_group || !inner.gop.is_empty() {
            if inner.gop_bytes + len > GOP_CACHE_BYTES {
                inner.gop = VecDeque::new();
                inner.gop_bytes = 0;
            } else {
                inner.gop_bytes += len;
                inner.gop.push_back(unit.clone());
            }
        }
        for slot in &inner.consumers {
            let mut queue = slot.lock();
            if queue.resync {
                if !starts_group {
                    continue;
                }
                queue.resync = false;
            }
            if queue.bytes + len > CONSUMER_QUEUE_BYTES {
                queue.units = VecDeque::new();
                queue.bytes = 0;
                queue.resync = !starts_group;
                if !starts_group {
                    continue;
                }
            }
            queue.bytes += len;
            queue.units.push_back(unit.clone());
            drop(queue);
            slot.ready.notify_one();
        }
    }

    /// Replace one track's parameters (new parameter sets, a known frame
    /// size).
    pub fn set_params(&self, track: u8, params: CodecParams) {
        if let Some(p) = self.lock().params.get_mut(usize::from(track)) {
            *p = params;
        }
    }

    /// Replace every track: a network source learns its tracks when it
    /// connects, and may get other ones when it connects again. The
    /// cached group of pictures belonged to the old ones and is dropped.
    pub fn set_tracks(&self, params: Vec<CodecParams>) {
        let mut inner = self.lock();
        inner.lead = lead(&params);
        inner.params = params;
        inner.gop = VecDeque::new();
        inner.gop_bytes = 0;
    }

    /// The parameters of every track.
    #[must_use]
    pub fn params(&self) -> Vec<CodecParams> {
        self.lock().params.clone()
    }

    /// Whether any unit was published.
    #[must_use]
    pub fn started(&self) -> bool {
        self.lock().started
    }

    /// Attach a consumer. It first gets the cached group of pictures,
    /// then every unit published after.
    ///
    /// # Errors
    ///
    /// [`SubscribeError`] when the hub is full or closed.
    pub fn subscribe(self: &Arc<Self>) -> Result<Consumer, SubscribeError> {
        let mut inner = self.lock();
        if inner.closed {
            return Err(SubscribeError::Closed);
        }
        if inner.consumers.len() >= MAX_CONSUMERS {
            return Err(SubscribeError::TooManyConsumers);
        }
        let slot = Arc::new(ConsumerSlot::default());
        {
            let mut queue = slot.lock();
            queue.units.extend(inner.gop.iter().cloned());
            queue.bytes = inner.gop_bytes;
            // With no group cached, wait for one to start.
            queue.resync = queue.units.is_empty();
        }
        inner.consumers.push(Arc::clone(&slot));
        // Under the lock, so concurrent changes land in order.
        self.demand.send_replace(inner.consumers.len());
        drop(inner);
        Ok(Consumer {
            hub: Arc::clone(self),
            slot,
        })
    }

    fn unsubscribe(&self, slot: &Arc<ConsumerSlot>) {
        let mut inner = self.lock();
        inner.consumers.retain(|s| !Arc::ptr_eq(s, slot));
        self.demand.send_replace(inner.consumers.len());
        drop(inner);
    }

    /// Go idle if no consumer is attached: forget the cached group and
    /// that anything was published, and drop what is published until
    /// [`Self::set_active`]. Whether it went idle.
    pub fn try_reset_idle(&self) -> bool {
        let mut inner = self.lock();
        if !inner.consumers.is_empty() {
            return false;
        }
        inner.gop = VecDeque::new();
        inner.gop_bytes = 0;
        inner.started = false;
        inner.idle = true;
        true
    }

    /// The source is wanted again: take what is published.
    pub fn set_active(&self) {
        self.lock().idle = false;
    }

    /// How many consumers are attached, as it changes.
    #[must_use]
    pub fn demand(&self) -> watch::Receiver<usize> {
        self.demand.subscribe()
    }

    /// End the stream: consumers get what is queued, then `None`.
    pub fn close(&self) {
        let mut inner = self.lock();
        inner.closed = true;
        inner.gop = VecDeque::new();
        inner.gop_bytes = 0;
        for slot in &inner.consumers {
            slot.lock().closed = true;
            slot.ready.notify_one();
        }
    }
}

/// The first video track of `params`.
fn lead(params: &[CodecParams]) -> Option<u8> {
    params
        .iter()
        .position(|p| p.codec.is_video())
        .and_then(|i| u8::try_from(i).ok())
}

/// One consumer of a [`Hub`]. Dropping it detaches it.
#[derive(Debug)]
pub struct Consumer {
    hub: Arc<Hub>,
    slot: Arc<ConsumerSlot>,
}

impl Consumer {
    /// The next unit, without waiting. `None` when nothing is queued.
    pub fn try_recv(&mut self) -> Option<AccessUnit> {
        let mut queue = self.slot.lock();
        let unit = queue.units.pop_front()?;
        queue.bytes -= cost(&unit);
        Some(unit)
    }

    /// The next unit. `None` once the pipeline stopped and the queue is
    /// empty.
    pub async fn recv(&mut self) -> Option<AccessUnit> {
        loop {
            let notified = self.slot.ready.notified();
            {
                let mut queue = self.slot.lock();
                if let Some(unit) = queue.units.pop_front() {
                    queue.bytes -= cost(&unit);
                    return Some(unit);
                }
                if queue.closed {
                    return None;
                }
            }
            notified.await;
        }
    }

    /// The parameters of every track of the pipeline.
    #[must_use]
    pub fn params(&self) -> Vec<CodecParams> {
        self.hub.params()
    }
}

impl Drop for Consumer {
    fn drop(&mut self) {
        self.hub.unsubscribe(&self.slot);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(codec: Codec) -> CodecParams {
        CodecParams {
            codec,
            clock_rate: 90_000,
            sample_rate: None,
            channels: None,
            parameter_sets: Vec::new(),
            dimensions: None,
        }
    }

    fn unit(track: u8, pts: u64, keyframe: bool, len: usize) -> AccessUnit {
        AccessUnit {
            track,
            codec: if track == 0 {
                Codec::H264
            } else {
                Codec::PcmMulaw
            },
            pts,
            keyframe,
            data: Bytes::from(vec![0; len]),
        }
    }

    fn av_hub() -> Arc<Hub> {
        Arc::new(Hub::new(vec![params(Codec::H264), params(Codec::PcmMulaw)]))
    }

    fn drain(consumer: &mut Consumer) -> Vec<(u8, u64)> {
        std::iter::from_fn(|| consumer.try_recv())
            .map(|u| (u.track, u.pts))
            .collect()
    }

    #[test]
    fn new_consumer_starts_at_the_cached_keyframe() {
        let hub = av_hub();
        hub.publish(&unit(1, 0, true, 10)); // before any keyframe: not cached
        hub.publish(&unit(0, 1, false, 10));
        hub.publish(&unit(0, 2, true, 10));
        hub.publish(&unit(1, 3, true, 10));
        hub.publish(&unit(0, 4, false, 10));
        let mut c = hub.subscribe().unwrap();
        assert_eq!(drain(&mut c), [(0, 2), (1, 3), (0, 4)]);
        hub.publish(&unit(0, 5, false, 10));
        assert_eq!(drain(&mut c), [(0, 5)]);
    }

    #[test]
    fn a_consumer_without_cache_waits_for_a_keyframe() {
        let hub = av_hub();
        hub.publish(&unit(0, 1, false, 10));
        let mut c = hub.subscribe().unwrap();
        hub.publish(&unit(1, 2, true, 10));
        hub.publish(&unit(0, 3, false, 10));
        hub.publish(&unit(0, 4, true, 10));
        hub.publish(&unit(1, 5, true, 10));
        assert_eq!(drain(&mut c), [(0, 4), (1, 5)]);
    }

    #[test]
    fn audio_only_cache_holds_the_last_unit() {
        let hub = Arc::new(Hub::new(vec![params(Codec::PcmMulaw)]));
        for pts in 0..5 {
            hub.publish(&AccessUnit {
                track: 0,
                codec: Codec::PcmMulaw,
                pts,
                keyframe: true,
                data: Bytes::from_static(b"x"),
            });
        }
        let mut c = hub.subscribe().unwrap();
        assert_eq!(drain(&mut c), [(0, 4)]);
    }

    #[test]
    fn gop_cache_is_bounded() {
        let hub = av_hub();
        hub.publish(&unit(0, 0, true, GOP_CACHE_BYTES - 3 * UNIT_OVERHEAD - 110));
        hub.publish(&unit(1, 1, true, 100)); // other tracks count too
        hub.publish(&unit(0, 2, false, 10));
        assert_eq!(drain(&mut hub.subscribe().unwrap()).len(), 3);
        hub.publish(&unit(0, 3, false, 0)); // its overhead is over
        assert_eq!(drain(&mut hub.subscribe().unwrap()), []);
        // Restarts at the next keyframe.
        hub.publish(&unit(0, 4, false, 1));
        hub.publish(&unit(0, 5, true, 1));
        assert_eq!(drain(&mut hub.subscribe().unwrap()), [(0, 5)]);
    }

    #[test]
    fn slow_consumer_drops_back_to_the_next_keyframe() {
        let hub = av_hub();
        let mut slow = hub.subscribe().unwrap();
        let mut fast = hub.subscribe().unwrap();
        let chunk = CONSUMER_QUEUE_BYTES / 4 - UNIT_OVERHEAD;
        hub.publish(&unit(0, 0, true, chunk));
        for pts in 1..4 {
            hub.publish(&unit(0, pts, false, chunk));
            drain(&mut fast);
        }
        // Overflows `slow`: its queue goes, and so does audio until the
        // next video keyframe.
        hub.publish(&unit(0, 4, false, chunk));
        hub.publish(&unit(1, 5, true, 1));
        hub.publish(&unit(0, 6, false, 1));
        hub.publish(&unit(0, 7, true, 1));
        hub.publish(&unit(1, 8, true, 1));
        assert_eq!(drain(&mut slow), [(0, 7), (1, 8)]);
        assert_eq!(drain(&mut fast), [(0, 4), (1, 5), (0, 6), (0, 7), (1, 8)]);
    }

    #[test]
    fn consumers_are_capped_and_counted_as_demand() {
        let hub = av_hub();
        let demand = hub.demand();
        let mut all: Vec<_> = (0..MAX_CONSUMERS)
            .map(|_| hub.subscribe().unwrap())
            .collect();
        assert_eq!(*demand.borrow(), MAX_CONSUMERS);
        assert_eq!(
            hub.subscribe().unwrap_err(),
            SubscribeError::TooManyConsumers
        );
        all.pop();
        assert_eq!(*demand.borrow(), MAX_CONSUMERS - 1);
        assert!(hub.subscribe().is_ok());
    }

    #[test]
    fn an_idle_hub_drops_late_units() {
        let hub = av_hub();
        hub.publish(&unit(0, 0, true, 1));
        assert!(hub.try_reset_idle());
        assert!(!hub.started());
        // A late write after the source was released.
        hub.publish(&unit(0, 1, true, 1));
        assert!(!hub.started());
        let mut c = hub.subscribe().unwrap();
        assert_eq!(drain(&mut c), []);
        // Dropped until the source is wanted again.
        hub.publish(&unit(0, 2, true, 1));
        hub.set_active();
        hub.publish(&unit(0, 3, true, 1));
        assert_eq!(drain(&mut c), [(0, 3)]);
        // Not while someone watches.
        assert!(!hub.try_reset_idle());
        hub.publish(&unit(0, 4, false, 1));
        assert_eq!(drain(&mut c), [(0, 4)]);
    }

    #[tokio::test]
    async fn close_ends_consumers_after_their_queue() {
        let hub = av_hub();
        let mut c = hub.subscribe().unwrap();
        hub.publish(&unit(0, 0, true, 1));
        hub.close();
        hub.publish(&unit(0, 1, true, 1));
        assert_eq!(c.recv().await.map(|u| u.pts), Some(0));
        assert_eq!(c.recv().await, None);
        assert_eq!(hub.subscribe().unwrap_err(), SubscribeError::Closed);
    }
}
