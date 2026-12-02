//! Phase 9: media pipelines of `streaming-plugin` instances.
//!
//! `examples/pipe-relay` registers a camera, describes a two-track
//! `plugin-pipe` pipeline from `setup-pipeline`, and writes a bundled
//! H.264 clip and G.711 audio into it while the host says the source is
//! wanted. These tests read the stream back as a consumer would.

#[path = "support.rs"]
mod support;

use std::time::Duration;

use oxidhome_core::media::{AccessUnit, Codec, Consumer};
use oxidhome_test_host::wit::media::{ActivationPolicy, MediaSource, PipelineStatus};
use oxidhome_test_host::{LoadOptions, TestHost, TestPluginInstance};
use support::{PIPE_RELAY, stage_unchanged};

const LINGER: Duration = Duration::from_secs(10);

async fn relay(host: &TestHost, always: bool) -> (TestPluginInstance, String) {
    let dir = stage_unchanged(PIPE_RELAY);
    let mut overrides = toml::Table::new();
    overrides.insert("always".into(), toml::Value::Boolean(always));
    let mut instance = host
        .load_with(
            dir.path(),
            LoadOptions::new().config(toml::Value::Table(overrides)),
        )
        .await
        .expect("load pipe-relay");
    // The staged directory only has to outlive loading.
    drop(dir);
    instance.init().await.expect("init");
    let camera = instance.devices()[0].id.clone();
    (instance, camera)
}

fn drain(consumer: &mut Consumer) -> Vec<AccessUnit> {
    std::iter::from_fn(|| consumer.try_recv()).collect()
}

/// Wait (real time) until the pipeline reaches a status.
async fn until_status(
    instance: &TestPluginInstance,
    camera: &str,
    want: fn(&PipelineStatus) -> bool,
) {
    for _ in 0..10_000 {
        if want(&instance.pipeline(camera).expect("pipeline").status) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    panic!(
        "status stayed {:?}",
        instance.pipeline(camera).map(|p| p.status)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn on_demand_pipe_streams_while_watched() {
    let host = TestHost::with_virtual_clock().unwrap();
    let (mut instance, camera) = relay(&host, false).await;

    // `init` registered the camera; the host asked for its pipeline.
    let view = instance
        .pipeline(&camera)
        .expect("setup-pipeline started one");
    assert!(matches!(
        view.description.source,
        MediaSource::PluginPipe(_)
    ));
    assert!(matches!(
        view.description.activation,
        ActivationPolicy::OnDemand
    ));
    assert!(matches!(view.status, PipelineStatus::Idle));
    // Nobody watches: the plugin writes nothing.
    instance.tick().await.unwrap();

    let mut sink = instance.media_sink(&camera).expect("subscribe");
    until_status(&instance, &camera, |s| {
        matches!(s, PipelineStatus::Starting)
    })
    .await;
    // The supervisor would run this on the wake; here the test does.
    instance.deliver_pending_events().await.unwrap();
    for _ in 0..12 {
        instance.tick().await.unwrap();
    }
    assert!(matches!(
        instance.pipeline(&camera).unwrap().status,
        PipelineStatus::Running
    ));

    let units = drain(&mut sink);
    let video: Vec<_> = units.iter().filter(|u| u.track == 0).collect();
    let audio: Vec<_> = units.iter().filter(|u| u.track == 1).collect();
    assert_eq!(video.len(), 12);
    assert_eq!(audio.len(), 12 * 5);
    // Frames in order, timestamped by the plugin, starting at the clip's
    // IDR; the next IDR is frame 10 (`keyframe` comes from the NALs).
    assert_eq!(
        video.iter().map(|u| u.pts).collect::<Vec<_>>(),
        (0..12).map(|i| i * 9_000).collect::<Vec<_>>()
    );
    let keyframes: Vec<usize> = (0..12).filter(|&i| video[i].keyframe).collect();
    assert_eq!(keyframes, [0, 10]);
    // Length-prefixed NAL units: the AUD first, then SPS and PPS.
    for u in &video {
        assert_eq!(u.codec, Codec::H264);
        assert_eq!(&u.data[..5], &[0, 0, 0, 2, 0x09]);
    }
    assert_eq!(audio[1].pts, 160);
    assert!(
        audio
            .iter()
            .all(|u| u.codec == Codec::PcmMulaw && u.data.len() == 160)
    );
    let params = sink.params();
    assert_eq!(params[0].dimensions, Some((160, 120)));
    assert_eq!(params[0].parameter_sets.len(), 2, "SPS and PPS");
    assert_eq!(params[1].clock_rate, 8_000);

    // A late viewer starts at the cached keyframe (frame 10).
    let mut late = instance.media_sink(&camera).unwrap();
    let first = late.try_recv().expect("cached group");
    assert_eq!((first.track, first.pts, first.keyframe), (0, 90_000, true));

    // The last viewer leaves; ten seconds on, the source is released.
    let clock = host.virtual_clock().unwrap();
    let linger = clock.elapsed() + LINGER;
    drop(sink);
    drop(late);
    // Let the demand task start the linger timer.
    let timers = clock.pending_timers();
    for _ in 0..10_000 {
        if clock.pending_timers() > timers {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert!(clock.next_deadline().is_some_and(|d| d >= linger), "linger armed");
    host.advance(Duration::from_millis(9_999)).await.unwrap();
    assert!(matches!(
        instance.pipeline(&camera).unwrap().status,
        PipelineStatus::Running
    ));
    host.advance(Duration::from_millis(1)).await.unwrap();
    until_status(&instance, &camera, |s| matches!(s, PipelineStatus::Idle)).await;
    instance.deliver_pending_events().await.unwrap();
    let mut sink = instance.media_sink(&camera).unwrap();
    let before = drain(&mut sink).len();
    instance.tick().await.unwrap();
    assert_eq!(
        drain(&mut sink).len(),
        0,
        "no writes after release ({before} cached)"
    );

    // Stopping the instance stops its pipeline.
    drop(instance);
    assert!(host.engine().media().pipeline(&camera).is_none());
    assert_eq!(sink.recv().await.map(|u| u.pts), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn always_pipe_streams_from_the_start() {
    let host = TestHost::new().unwrap();
    let (mut instance, camera) = relay(&host, true).await;
    // Active at once: `init` already handed the plugin its writers.
    instance.tick().await.unwrap();
    let mut sink = instance.media_sink(&camera).unwrap();
    let first = sink.try_recv().expect("the first frame is cached");
    assert_eq!((first.track, first.pts, first.keyframe), (0, 0, true));
    assert!(matches!(
        instance.pipeline(&camera).unwrap().status,
        PipelineStatus::Running
    ));
}

/// The daemon's path: the supervisor makes the `streaming` calls.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn supervised_relay_sets_up_its_pipeline() {
    let host = TestHost::new().unwrap();
    let dir = stage_unchanged(PIPE_RELAY);
    let instance = host.start(dir.path()).await.expect("start pipe-relay");
    instance.wait_for_running().await.unwrap();
    let camera = instance.devices()[0].id.clone();
    let media = host.engine().media();
    let mut pipeline = None;
    for _ in 0..200 {
        pipeline = media.pipeline(&camera);
        if pipeline.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(pipeline.is_some(), "setup-pipeline ran");
    let mut sink = media.subscribe(&camera).unwrap();
    let unit = tokio::time::timeout(Duration::from_secs(10), sink.recv())
        .await
        .expect("frames within the timeout")
        .expect("a frame");
    assert_eq!((unit.track, unit.keyframe), (0, true));
    instance.stop().await.unwrap();
    assert!(media.pipeline(&camera).is_none());
}
