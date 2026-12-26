//! Running pipelines: one per device, owned by the plugin instance that
//! started it, so they stop with it.
//!
//! Each pipeline has a [`Hub`] and either the parsers of its pipe tracks
//! or a network source (`super::source`). The plugin is told when a
//! pipe source is needed (`on-demand-change`): an `always` one at its
//! start, an `on-demand` one by a tokio task that follows its consumers
//! (the demand counter). A network source runs in that task while it is
//! needed: always, or while an `on-demand` pipeline has consumers (and
//! [`DEMAND_LINGER`] after); it fails the pipeline when it stops. The
//! task and every parse run behind `catch_unwind`: a panic fails that
//! pipeline only, never the daemon (it relies on the release profile's
//! `panic = "unwind"`).
//!
//! Fixed ceilings (ADR-0006 style, no knobs): [`MAX_PIPELINES_PER_INSTANCE`],
//! [`MAX_PIPELINES_PER_HOST`], the hub's consumer and cache bounds, and
//! [`PIPE_RATE_BYTES_PER_SEC`] per pipe. Breaking one fails the pipeline,
//! never the instance.

use std::collections::{HashMap, VecDeque};
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::Duration;

use futures_util::FutureExt;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, watch};

use crate::clock::Clock;
use crate::host_impl::streaming_plugin::oxidhome::plugin::media as wit;
use crate::rate_bucket::Bucket;

use super::hub::{AccessUnit, CodecParams, Consumer, Hub, SubscribeError};
use super::ingest::{IngestError, TrackIngest};
use super::source::NetworkSource;
use super::validate::Plan;

/// Most pipelines one instance runs at once.
pub const MAX_PIPELINES_PER_INSTANCE: usize = 16;
/// Most pipelines the host runs at once.
pub const MAX_PIPELINES_PER_HOST: usize = 64;
/// Bytes per second one pipe may take, averaged; also its burst.
pub const PIPE_RATE_BYTES_PER_SEC: usize = 8 << 20;
/// How long an `on-demand` source stays active after its last consumer
/// left.
pub const DEMAND_LINGER: Duration = Duration::from_secs(10);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Why the engine can't hand out a consumer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MediaError {
    #[error("device {0} has no running pipeline")]
    NoPipeline(String),
    #[error(transparent)]
    Subscribe(#[from] SubscribeError),
}

/// A pipeline as the engine shows it.
#[derive(Debug, Clone)]
pub struct PipelineView {
    /// What the plugin asked for.
    pub description: wit::MediaPipeline,
    pub status: wit::PipelineStatus,
    /// Its tracks, as far as they are known (a network source learns
    /// them when it connects).
    pub params: Vec<CodecParams>,
}

/// Engine-wide: the host ceiling, and the running pipelines by device
/// for consumers.
#[derive(Debug)]
pub struct MediaRegistry {
    permits: Arc<Semaphore>,
    by_device: Mutex<HashMap<String, Weak<Pipeline>>>,
    next_id: AtomicU64,
}

impl Default for MediaRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl MediaRegistry {
    /// An empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self {
            permits: Arc::new(Semaphore::new(MAX_PIPELINES_PER_HOST)),
            by_device: Mutex::default(),
            next_id: AtomicU64::new(1),
        }
    }

    pub(super) fn get(&self, device: &str) -> Option<Arc<Pipeline>> {
        lock(&self.by_device).get(device).and_then(Weak::upgrade)
    }

    /// Attach a consumer to `device`'s pipeline.
    ///
    /// # Errors
    ///
    /// [`MediaError`] when the device has no pipeline, or it can't take
    /// another consumer.
    pub fn subscribe(&self, device: &str) -> Result<Consumer, MediaError> {
        let pipeline = self
            .get(device)
            .ok_or_else(|| MediaError::NoPipeline(device.to_owned()))?;
        Ok(pipeline.hub.subscribe()?)
    }

    /// `device`'s pipeline, if one runs.
    #[must_use]
    pub fn pipeline(&self, device: &str) -> Option<PipelineView> {
        self.get(device).map(|p| PipelineView {
            description: p.description.clone(),
            status: p.status(),
            params: p.hub.params(),
        })
    }

    /// How many pipelines run on the host.
    #[must_use]
    pub fn running(&self) -> usize {
        MAX_PIPELINES_PER_HOST - self.permits.available_permits()
    }
}

/// The host side of a WIT `pipeline-handle`: it names the device, whose
/// current pipeline it reaches.
#[derive(Debug)]
pub struct PipelineHandle {
    pub(crate) device: String,
}

/// The host side of a WIT `pipe-writer`: one track of one pipeline (a
/// restarted pipeline is a new one, so the writer then fails). It doesn't
/// keep a stopped pipeline alive.
#[derive(Debug)]
pub struct PipeWriter {
    pub(crate) pipeline: Weak<Pipeline>,
    pub(crate) track: u8,
    /// Not closed yet: it holds the track.
    pub(crate) open: bool,
}

impl Drop for PipeWriter {
    fn drop(&mut self) {
        if self.open
            && let Some(pipeline) = self.pipeline.upgrade()
        {
            pipeline.release(self.track);
        }
    }
}

/// The host side of a WIT `talkback-reader`. This host has no talkback,
/// so none is ever created.
#[derive(Debug)]
pub struct TalkbackReader {
    _never: (),
}

/// How a pipeline ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum End {
    Failed(String),
    Stopped,
}

/// The parser of one pipe track, its rate bucket, and whether a writer
/// holds it.
#[derive(Debug)]
struct Track {
    ingest: TrackIngest,
    bucket: Option<Bucket>,
    writer: bool,
}

/// One running pipeline, shared by its owner, its pipe writers and its
/// task.
#[derive(Debug)]
pub struct Pipeline {
    id: u64,
    device: String,
    pub(super) description: wit::MediaPipeline,
    plan: Plan,
    pub(super) hub: Arc<Hub>,
    tracks: Vec<Mutex<Track>>,
    end: Mutex<Option<End>>,
    /// Set once the pipeline ended: stops its task.
    done: watch::Sender<bool>,
    /// The source is wanted (for a pipe source, `on-demand-change(true)`
    /// sent last).
    active: AtomicBool,
    /// The source the host opens, run by the pipeline's task.
    source: Option<NetworkSource>,
    /// The camera's own snapshot URL (`snapshot-source::http` /
    /// `https`), fetched per snapshot read, at most
    /// [`MAX_CONSUMERS`](super::hub::MAX_CONSUMERS) at once.
    pub(super) snapshot: Option<Arc<(NetworkSource, Semaphore)>>,
    clock: Clock,
}

impl Pipeline {
    /// The pipeline's status.
    #[must_use]
    pub fn status(&self) -> wit::PipelineStatus {
        match &*lock(&self.end) {
            Some(End::Failed(why)) => wit::PipelineStatus::Failed(why.clone()),
            Some(End::Stopped) => wit::PipelineStatus::Stopped,
            None if self.plan.on_demand && !self.active.load(Ordering::Acquire) => {
                wit::PipelineStatus::Idle
            }
            None if !self.hub.started() => wit::PipelineStatus::Starting,
            None => wit::PipelineStatus::Running,
        }
    }

    pub(crate) fn ended(&self) -> Option<End> {
        lock(&self.end).clone()
    }

    /// End the pipeline: consumers get what is queued, writers fail.
    fn finish(&self, end: End) {
        let mut slot = lock(&self.end);
        if slot.is_some() {
            return;
        }
        if let End::Failed(why) = &end {
            tracing::warn!(device = %self.device, reason = %why, "media pipeline failed");
        }
        *slot = Some(end);
        drop(slot);
        self.done.send_replace(true);
        self.hub.close();
    }

    /// Fail the pipeline (a broken ceiling, a panic).
    pub(crate) fn fail(&self, why: impl Into<String>) {
        self.finish(End::Failed(why.into()));
    }

    /// Claim track `track`'s writer.
    ///
    /// # Errors
    ///
    /// A message when the track doesn't exist or has a writer.
    pub(crate) fn claim(&self, track: u8) -> Result<(), String> {
        if self.source.is_some() {
            return Err("the host opens this pipeline's source; it takes no pipe writers".into());
        }
        let slot = self
            .tracks
            .get(usize::from(track))
            .ok_or_else(|| format!("the source has no track {track}"))?;
        let mut t = lock(slot);
        if t.writer {
            return Err(format!("track {track} already has a writer"));
        }
        t.writer = true;
        Ok(())
    }

    /// Release track `track`'s writer.
    pub(crate) fn release(&self, track: u8) {
        if let Some(slot) = self.tracks.get(usize::from(track)) {
            let mut t = lock(slot);
            t.writer = false;
            // The next writer's packets start a new stream.
            t.ingest.reset();
        }
    }

    /// Feed one `write` (`frame: None`) or `write-frame` into track
    /// `track` and publish what it yields.
    ///
    /// # Errors
    ///
    /// [`WriteError`] when the write is refused or the pipeline is over.
    pub(crate) fn feed(
        &self,
        track: u8,
        frame: Option<(u64, bool)>,
        data: &[u8],
    ) -> Result<(), WriteError> {
        if let Some(end) = self.ended() {
            return Err(WriteError::Ended(end_message(&end)));
        }
        let slot = self
            .tracks
            .get(usize::from(track))
            .ok_or(WriteError::Ended("no such track".into()))?;
        let mut t = lock(slot);
        let now = self.clock.std_instant();
        #[allow(clippy::cast_precision_loss)]
        let rate = PIPE_RATE_BYTES_PER_SEC as f64;
        let bucket = t.bucket.get_or_insert_with(|| Bucket::full(rate, now));
        bucket.refill(now, rate, rate);
        #[allow(clippy::cast_precision_loss)]
        let len = data.len() as f64;
        if bucket.tokens < len {
            drop(t);
            self.fail(format!(
                "pipe {track} went over {} MiB/s",
                PIPE_RATE_BYTES_PER_SEC >> 20
            ));
            return Err(WriteError::Ended(end_message(
                &self.ended().unwrap_or(End::Stopped),
            )));
        }
        bucket.tokens -= len;
        // Parsers are plain Rust over plugin bytes: contain a panic to
        // this pipeline.
        let parsed = std::panic::catch_unwind(AssertUnwindSafe(|| {
            let mut out: Vec<AccessUnit> = Vec::new();
            let r = match frame {
                Some((pts, keyframe)) => t
                    .ingest
                    .write_frame(pts, keyframe, data)
                    .map(|u| out.push(u)),
                None => t.ingest.write(data, &mut out),
            };
            (r, out, t.ingest.take_params())
        }));
        drop(t);
        let Ok((result, units, params)) = parsed else {
            self.fail(format!("parsing pipe {track} panicked"));
            return Err(WriteError::Ended("the pipeline failed".into()));
        };
        if let Some(params) = params {
            self.hub.set_params(track, params);
        }
        for unit in units {
            self.hub.publish(&unit);
        }
        result.map_err(WriteError::Refused)
    }
}

fn end_message(end: &End) -> String {
    match end {
        End::Failed(why) => format!("the pipeline failed: {why}"),
        End::Stopped => "the pipeline stopped".into(),
    }
}

/// Why a pipe write was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum WriteError {
    /// The write was malformed or the wrong call; the pipeline goes on.
    #[error(transparent)]
    Refused(IngestError),
    /// The pipeline is over (stopped, failed, replaced).
    #[error("{0}")]
    Ended(String),
}

/// A call the host owes the plugin's `streaming` export, made by the
/// supervisor between other calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MediaCall {
    /// `setup-pipeline` for a device registered with a stream.
    Setup(String),
    /// `on-demand-change` for pipeline `id`.
    Demand {
        device: String,
        id: u64,
        active: bool,
    },
}

/// The calls owed, and the wake that gets them made.
#[derive(Debug)]
pub(crate) struct MediaCalls {
    queue: Mutex<VecDeque<MediaCall>>,
    wake: Arc<Notify>,
}

impl MediaCalls {
    fn push(&self, call: MediaCall) {
        let mut queue = lock(&self.queue);
        // At most one call per device is pending: a newer demand
        // replaces an older one, and a setup is asked once.
        match &call {
            MediaCall::Setup(device) => {
                if queue
                    .iter()
                    .any(|c| matches!(c, MediaCall::Setup(d) if d == device))
                {
                    return;
                }
            }
            MediaCall::Demand { device, .. } => {
                queue.retain(|c| !matches!(c, MediaCall::Demand { device: d, .. } if d == device));
            }
        }
        queue.push_back(call);
        drop(queue);
        self.wake.notify_one();
    }

    pub(crate) fn pop(&self) -> Option<MediaCall> {
        lock(&self.queue).pop_front()
    }

    /// Drop the calls owed for `device`.
    fn cancel(&self, device: &str) {
        lock(&self.queue).retain(|c| match c {
            MediaCall::Setup(d) | MediaCall::Demand { device: d, .. } => d != device,
        });
    }

    /// How many calls are owed.
    pub(crate) fn len(&self) -> usize {
        lock(&self.queue).len()
    }

    /// Get the supervisor to come back for what is owed.
    pub(crate) fn wake(&self) {
        self.wake.notify_one();
    }
}

/// A pipeline the instance runs: dropping it stops the pipeline, its
/// task, and frees its place under the ceilings.
#[derive(Debug)]
struct Running {
    pipeline: Arc<Pipeline>,
    /// The `on-demand` task.
    task: Option<tokio::task::JoinHandle<()>>,
    /// Its place under the host ceiling; a restart moves it on.
    permit: Option<OwnedSemaphorePermit>,
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
        self.pipeline.finish(End::Stopped);
    }
}

/// One instance's pipelines, by device.
#[derive(Debug)]
pub(crate) struct MediaState {
    registry: Arc<MediaRegistry>,
    running: HashMap<String, Running>,
    calls: Arc<MediaCalls>,
}

/// Why a pipeline can't start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StartError {
    /// A ceiling is reached.
    Full(String),
}

impl MediaState {
    pub(crate) fn new(registry: Arc<MediaRegistry>, wake: Arc<Notify>) -> Self {
        Self {
            registry,
            running: HashMap::new(),
            calls: Arc::new(MediaCalls {
                queue: Mutex::default(),
                wake,
            }),
        }
    }

    pub(crate) fn calls(&self) -> &MediaCalls {
        &self.calls
    }

    /// `device`'s pipeline.
    pub(crate) fn get(&self, device: &str) -> Option<&Arc<Pipeline>> {
        self.running.get(device).map(|r| &r.pipeline)
    }

    /// Whether pipeline `id` is still `device`'s, and runs.
    pub(crate) fn is_current(&self, device: &str, id: u64) -> bool {
        self.get(device)
            .is_some_and(|p| p.id == id && p.ended().is_none())
    }

    /// Ask the supervisor for `setup-pipeline(device)` when the device
    /// has no pipeline.
    pub(crate) fn request_setup(&self, device: &str) {
        if !self.running.contains_key(device) {
            self.calls.push(MediaCall::Setup(device.to_owned()));
        }
    }

    /// Stop `device`'s pipeline, and drop the calls owed for it.
    /// Whether it had one.
    pub(crate) fn stop(&mut self, device: &str) -> bool {
        self.calls.cancel(device);
        let Some(stopped) = self.running.remove(device) else {
            return false;
        };
        let mut by_device = lock(&self.registry.by_device);
        if by_device
            .get(device)
            .is_some_and(|w| w.as_ptr() == Arc::as_ptr(&stopped.pipeline))
        {
            by_device.remove(device);
        }
        true
    }

    /// Start `device`'s pipeline under `plan`, replacing (restarting)
    /// the one it has. `source` is the network source `plan` names, and
    /// `snapshot` its snapshot URL.
    ///
    /// # Errors
    ///
    /// [`StartError::Full`] when a ceiling is reached; nothing changed.
    pub(crate) fn start(
        &mut self,
        device: &str,
        description: wit::MediaPipeline,
        plan: Plan,
        mut source: Option<NetworkSource>,
        snapshot: Option<NetworkSource>,
        clock: Clock,
    ) -> Result<(), StartError> {
        // A restart keeps its place under the ceilings, and waits out the
        // sessions its source left: once the old task is gone, they are
        // all in the group.
        let mut previous_task = None;
        let permit = if let Some(mut previous) = self.running.remove(device) {
            if let (Some(new), Some(old)) = (&mut source, &previous.pipeline.source) {
                new.inherit(old);
                previous_task = previous.task.take();
                if let Some(task) = &previous_task {
                    task.abort();
                }
            }
            previous.permit.take()
        } else {
            if self.running.len() >= MAX_PIPELINES_PER_INSTANCE {
                return Err(StartError::Full(format!(
                    "this instance already runs {MAX_PIPELINES_PER_INSTANCE} pipelines"
                )));
            }
            Some(
                Arc::clone(&self.registry.permits)
                    .try_acquire_owned()
                    .map_err(|_| {
                        StartError::Full(format!(
                            "the host already runs {MAX_PIPELINES_PER_HOST} pipelines"
                        ))
                    })?,
            )
        };
        let tracks: Vec<TrackIngest> = plan
            .tracks
            .iter()
            .enumerate()
            .map(|(i, t)| TrackIngest::new(u8::try_from(i).unwrap_or(u8::MAX), t.clone()))
            .collect();
        let hub = Arc::new(Hub::new(
            tracks.iter().map(|t| t.params().clone()).collect(),
        ));
        if plan.on_demand {
            // Nobody watches yet.
            hub.try_reset_idle();
        }
        let pipeline = Arc::new(Pipeline {
            id: self.registry.next_id.fetch_add(1, Ordering::Relaxed),
            device: device.to_owned(),
            description,
            hub,
            tracks: tracks
                .into_iter()
                .map(|ingest| {
                    Mutex::new(Track {
                        ingest,
                        bucket: None,
                        writer: false,
                    })
                })
                .collect(),
            plan,
            end: Mutex::new(None),
            done: watch::Sender::new(false),
            active: AtomicBool::new(false),
            source,
            snapshot: snapshot
                .map(|source| Arc::new((source, Semaphore::new(super::hub::MAX_CONSUMERS)))),
            clock: clock.clone(),
        });
        // An `always` source is wanted from the start; an `on-demand`
        // one follows its consumers. A network source runs in the task.
        let task = if pipeline.plan.on_demand || pipeline.source.is_some() {
            Some(spawn_task(
                Arc::clone(&pipeline),
                Arc::clone(&self.calls),
                clock,
                previous_task,
            ))
        } else {
            tell(&pipeline, &self.calls, true);
            None
        };
        lock(&self.registry.by_device).insert(device.to_owned(), Arc::downgrade(&pipeline));
        self.running.insert(
            device.to_owned(),
            Running {
                pipeline,
                task,
                permit,
            },
        );
        Ok(())
    }
}

impl Drop for MediaState {
    fn drop(&mut self) {
        let devices: Vec<String> = self.running.keys().cloned().collect();
        for device in devices {
            self.stop(&device);
        }
    }
}

/// Mark the source wanted (`active`) or not, and tell the plugin when it
/// is a pipe source.
fn tell(pipeline: &Pipeline, calls: &MediaCalls, active: bool) {
    pipeline.active.store(active, Ordering::Release);
    if active {
        pipeline.hub.set_active();
    }
    if pipeline.source.is_none() {
        calls.push(MediaCall::Demand {
            device: pipeline.device.clone(),
            id: pipeline.id,
            active,
        });
    }
}

/// The task of an `on-demand` pipeline or one with a network source,
/// under `catch_unwind`.
/// `previous` is the (aborted) task of the pipeline this one replaces:
/// it runs once that one is gone.
fn spawn_task(
    pipeline: Arc<Pipeline>,
    calls: Arc<MediaCalls>,
    clock: Clock,
    previous: Option<tokio::task::JoinHandle<()>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut done = pipeline.done.subscribe();
        let run = AssertUnwindSafe(async {
            if let Some(previous) = previous {
                let _ = previous.await;
            }
            drive(&pipeline, &calls, &clock).await;
        })
        .catch_unwind();
        tokio::select! {
            r = run => if r.is_err() {
                pipeline.fail("the pipeline task panicked");
            },
            // Failed or stopped: nothing more to tell.
            _ = done.wait_for(|d| *d) => {}
        }
    })
}

/// Run the source while it is wanted: an `always` one until it fails;
/// an `on-demand` one from the first consumer until [`DEMAND_LINGER`]
/// after the last one left, again for the next. A pipe source runs in
/// the plugin, which is told.
async fn drive(pipeline: &Pipeline, calls: &MediaCalls, clock: &Clock) {
    if !pipeline.plan.on_demand {
        let why = run_source(pipeline).await;
        pipeline.fail(why);
        return;
    }
    let mut demand = pipeline.hub.demand();
    loop {
        if demand.wait_for(|n| *n > 0).await.is_err() {
            return;
        }
        tell(pipeline, calls, true);
        tokio::select! {
            idle = linger(pipeline, calls, &mut demand, clock) => if !idle {
                return;
            },
            why = run_source(pipeline) => {
                pipeline.fail(why);
                return;
            }
        }
    }
}

/// Wait until the pipeline went idle, [`DEMAND_LINGER`] after its last
/// consumer left, and say so. `false` when the hub closed first.
async fn linger(
    pipeline: &Pipeline,
    calls: &MediaCalls,
    demand: &mut watch::Receiver<usize>,
    clock: &Clock,
) -> bool {
    loop {
        if demand.wait_for(|n| *n == 0).await.is_err() {
            return false;
        }
        let linger = clock.sleep_until(clock.instant() + DEMAND_LINGER);
        tokio::pin!(linger);
        tokio::select! {
            () = &mut linger => {
                // A viewer may have come as it fired: then it stays.
                // Idle drops the cache, so a later viewer gets fresh
                // frames. Told before the fired sleep is dropped, so
                // a virtual clock settles only after it.
                if pipeline.hub.try_reset_idle() {
                    tell(pipeline, calls, false);
                    return true;
                }
            }
            back = demand.wait_for(|n| *n > 0) => if back.is_err() { return false },
        }
    }
}

/// Run the network source until it fails; why. A pipe source never ends
/// here.
async fn run_source(pipeline: &Pipeline) -> String {
    match &pipeline.source {
        Some(source) => source.run(&pipeline.hub).await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::media::validate::validate_pipeline;
    use wit::{
        ActivationPolicy, AudioCodec, MediaCodec, MediaPipeline, MediaSource, PipeFormat,
        PipeTrack, PluginPipeConfig,
    };

    fn description(activation: ActivationPolicy) -> MediaPipeline {
        MediaPipeline {
            source: MediaSource::PluginPipe(PluginPipeConfig {
                tracks: vec![PipeTrack {
                    format: PipeFormat::ElementaryStream,
                    codec: MediaCodec::Audio(AudioCodec::PcmMulaw),
                    clock_rate: None,
                    sample_rate: None,
                    channels: None,
                }],
            }),
            steps: Vec::new(),
            sinks: Vec::new(),
            activation,
            snapshot: None,
        }
    }

    fn state(registry: &Arc<MediaRegistry>) -> MediaState {
        MediaState::new(Arc::clone(registry), Arc::new(Notify::new()))
    }

    fn start(
        state: &mut MediaState,
        device: &str,
        activation: ActivationPolicy,
    ) -> Result<(), StartError> {
        start_on(state, device, activation, Clock::system())
    }

    fn start_on(
        state: &mut MediaState,
        device: &str,
        activation: ActivationPolicy,
        clock: Clock,
    ) -> Result<(), StartError> {
        let d = description(activation);
        let plan = validate_pipeline(&d).unwrap();
        state.start(device, d, plan, None, None, clock)
    }

    /// Let spawned tasks run.
    async fn settle() {
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn ceilings_per_instance_and_host() {
        let registry = Arc::new(MediaRegistry::new());
        let mut a = state(&registry);
        for i in 0..MAX_PIPELINES_PER_INSTANCE {
            start(&mut a, &format!("a{i}"), ActivationPolicy::Always).unwrap();
        }
        assert!(matches!(
            start(&mut a, "one-more", ActivationPolicy::Always),
            Err(StartError::Full(_))
        ));
        // A restart keeps its place.
        start(&mut a, "a0", ActivationPolicy::Always).unwrap();
        let mut others: Vec<MediaState> = (0..3).map(|_| state(&registry)).collect();
        for (k, s) in others.iter_mut().enumerate() {
            for i in 0..MAX_PIPELINES_PER_INSTANCE {
                start(s, &format!("{k}-{i}"), ActivationPolicy::Always).unwrap();
            }
        }
        assert_eq!(registry.running(), MAX_PIPELINES_PER_HOST);
        let mut late = state(&registry);
        assert!(matches!(
            start(&mut late, "late", ActivationPolicy::Always),
            Err(StartError::Full(msg)) if msg.contains("host")
        ));
        // An instance going away frees its places.
        drop(a);
        assert_eq!(
            registry.running(),
            MAX_PIPELINES_PER_HOST - MAX_PIPELINES_PER_INSTANCE
        );
        start(&mut late, "late", ActivationPolicy::Always).unwrap();
    }

    #[tokio::test]
    async fn stop_ends_consumers_and_writers() {
        let registry = Arc::new(MediaRegistry::new());
        let mut s = state(&registry);
        start(&mut s, "cam", ActivationPolicy::Always).unwrap();
        let pipeline = Arc::clone(s.get("cam").unwrap());
        let mut consumer = registry.subscribe("cam").unwrap();
        pipeline.feed(0, Some((0, true)), &[1, 2]).unwrap();
        assert!(s.stop("cam"));
        assert!(!s.stop("cam"));
        assert_eq!(consumer.recv().await.map(|u| u.pts), Some(0));
        assert_eq!(consumer.recv().await, None);
        assert_eq!(
            pipeline.feed(0, Some((1, true)), &[1]),
            Err(WriteError::Ended("the pipeline stopped".into()))
        );
        assert!(matches!(pipeline.status(), wit::PipelineStatus::Stopped));
        assert!(matches!(
            registry.subscribe("cam"),
            Err(MediaError::NoPipeline(_))
        ));
        assert!(registry.pipeline("cam").is_none());
    }

    #[tokio::test]
    async fn pipe_rate_breach_fails_the_pipeline() {
        let registry = Arc::new(MediaRegistry::new());
        let mut s = state(&registry);
        start(&mut s, "cam", ActivationPolicy::Always).unwrap();
        let pipeline = Arc::clone(s.get("cam").unwrap());
        let chunk = vec![0u8; 1 << 20];
        for pts in 0..8 {
            pipeline.feed(0, Some((pts, true)), &chunk).unwrap();
        }
        assert!(matches!(
            pipeline.feed(0, Some((9, true)), &chunk),
            Err(WriteError::Ended(msg)) if msg.contains("MiB/s")
        ));
        assert!(matches!(pipeline.status(), wit::PipelineStatus::Failed(_)));
    }

    #[tokio::test]
    async fn writers_are_one_per_track() {
        let registry = Arc::new(MediaRegistry::new());
        let mut s = state(&registry);
        start(&mut s, "cam", ActivationPolicy::Always).unwrap();
        let p = s.get("cam").unwrap();
        p.claim(0).unwrap();
        assert!(p.claim(0).is_err());
        assert!(p.claim(1).is_err());
        p.release(0);
        p.claim(0).unwrap();
    }

    #[tokio::test]
    async fn on_demand_follows_consumers_with_linger() {
        let vc = crate::clock::VirtualClock::new();
        let registry = Arc::new(MediaRegistry::new());
        let mut s = state(&registry);
        start_on(&mut s, "cam", ActivationPolicy::OnDemand, vc.clone().into()).unwrap();
        let p = Arc::clone(s.get("cam").unwrap());
        settle().await;
        assert!(matches!(p.status(), wit::PipelineStatus::Idle));
        assert_eq!(s.calls().pop(), None);
        let c = registry.subscribe("cam").unwrap();
        settle().await;
        assert!(matches!(
            s.calls().pop(),
            Some(MediaCall::Demand { active: true, .. })
        ));
        assert!(matches!(p.status(), wit::PipelineStatus::Starting));
        p.feed(0, Some((0, true)), &[1]).unwrap();
        assert!(matches!(p.status(), wit::PipelineStatus::Running));
        drop(c);
        settle().await;
        vc.advance(DEMAND_LINGER / 2);
        settle().await;
        // Back within the linger: nothing to tell.
        let c = registry.subscribe("cam").unwrap();
        settle().await;
        vc.advance(DEMAND_LINGER);
        settle().await;
        assert_eq!(s.calls().pop(), None);
        drop(c);
        settle().await;
        vc.advance(Duration::from_millis(9_999));
        settle().await;
        assert_eq!(s.calls().pop(), None);
        vc.advance(Duration::from_millis(1));
        settle().await;
        assert!(matches!(
            s.calls().pop(),
            Some(MediaCall::Demand { active: false, .. })
        ));
        assert!(matches!(p.status(), wit::PipelineStatus::Idle));
        // Idle drops the cache: the next viewer waits for fresh frames.
        let mut c = registry.subscribe("cam").unwrap();
        assert!(c.try_recv().is_none());
    }

    #[tokio::test]
    async fn a_failed_pipeline_tells_nothing_more_and_restarts_in_place() {
        let vc = crate::clock::VirtualClock::new();
        let registry = Arc::new(MediaRegistry::new());
        let mut s = state(&registry);
        start_on(&mut s, "cam", ActivationPolicy::OnDemand, vc.clone().into()).unwrap();
        let p = Arc::clone(s.get("cam").unwrap());
        let c = registry.subscribe("cam").unwrap();
        settle().await;
        let Some(MediaCall::Demand { id, .. }) = s.calls().pop() else {
            panic!("no demand");
        };
        p.fail("test");
        assert!(!s.is_current("cam", id), "a failed pipeline gets no calls");
        drop(c);
        settle().await;
        vc.advance(DEMAND_LINGER * 2);
        settle().await;
        assert_eq!(s.calls().pop(), None);
        assert_eq!(vc.pending_timers(), 0, "the task ended");
        assert!(matches!(p.status(), wit::PipelineStatus::Failed(_)));
        // Restarting keeps its one place under the ceilings.
        assert_eq!(registry.running(), 1);
        start_on(&mut s, "cam", ActivationPolicy::OnDemand, vc.clone().into()).unwrap();
        assert_eq!(registry.running(), 1);
        assert!(matches!(
            s.get("cam").unwrap().status(),
            wit::PipelineStatus::Idle
        ));
    }

    #[tokio::test]
    async fn always_is_active_at_once() {
        let registry = Arc::new(MediaRegistry::new());
        let mut s = state(&registry);
        start(&mut s, "cam", ActivationPolicy::Always).unwrap();
        tokio::task::yield_now().await;
        let id = s.get("cam").unwrap().id;
        assert_eq!(
            s.calls().pop(),
            Some(MediaCall::Demand {
                device: "cam".into(),
                id,
                active: true
            })
        );
        assert!(s.is_current("cam", id));
        start(&mut s, "cam", ActivationPolicy::Always).unwrap();
        assert!(!s.is_current("cam", id));
    }

    #[test]
    fn calls_coalesce_per_device() {
        let calls = MediaCalls {
            queue: Mutex::default(),
            wake: Arc::new(Notify::new()),
        };
        calls.push(MediaCall::Setup("a".into()));
        calls.push(MediaCall::Setup("a".into()));
        let demand = |active| MediaCall::Demand {
            device: "a".into(),
            id: 1,
            active,
        };
        calls.push(demand(true));
        calls.push(demand(false));
        assert_eq!(calls.pop(), Some(MediaCall::Setup("a".into())));
        assert_eq!(calls.pop(), Some(demand(false)));
        assert_eq!(calls.pop(), None);
    }
}
