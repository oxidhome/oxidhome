//! Phase 3 plugin-side event-dispatch test.
//!
//! Confirms `PluginInstance::drain_events()` actually delivers
//! bus events to a plugin's `on-event` export — the "host calls
//! `on-event` on the subscriber" half of Phase 3.
//!
//! Two plugins:
//!
//! - `simulated-switch` registers a `switch` device, takes a
//!   `switch::toggle` command, and publishes a `state-changed`
//!   event on every transition.
//! - `event-recorder` subscribes to every bus event during `init`
//!   and logs the topic + device id from `on-event`.
//!
//! The test wires them through one shared [`Engine`] (so they share
//! a [`DeviceRegistry`] + [`EventBus`]), drives a toggle on the
//! switch, calls `drain_events()` on the recorder, and asserts the
//! recorder emitted a log line that names the `switch` topic.

#[path = "support.rs"]
mod support;

use std::cell::RefCell;
use std::sync::{Arc, Mutex, Once};

use oxidhome_core::host_impl::plugin::oxidhome::plugin::devices::Command as WitCommand;
use oxidhome_core::{Engine, PluginInstance};
use tracing_subscriber::layer::SubscriberExt as _;

thread_local! {
    static CAPTURE: RefCell<Option<Arc<Mutex<Vec<u8>>>>> = const { RefCell::new(None) };
}

/// Appends to the calling thread's capture buffer, if it has one.
struct ThreadCapture;

impl std::io::Write for ThreadCapture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        // `try_with`: an event during thread teardown is dropped, not a panic.
        let _ = CAPTURE.try_with(|c| {
            if let Some(c) = &*c.borrow() {
                c.lock().expect("capture lock").extend_from_slice(buf);
            }
        });
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Install the global subscriber that routes each log line to its
/// thread's capture buffer. Every test here calls it first.
///
/// A `set_default` subscriber can't be used: while it is the only
/// dispatcher registered, tracing computes a callsite's cached
/// interest against whatever dispatcher is current on the thread that
/// first hits it, so a parallel test reaching the host's `log`
/// callsite first (with no subscriber) disables it for every thread.
/// The same goes for a callsite first hit while the global one is
/// being installed, hence the call at the start of every test.
fn init_logs() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .with_writer(|| ThreadCapture)
                .with_ansi(false)
                .with_target(false)
                .without_time(),
        );
        tracing::subscriber::set_global_default(subscriber).expect("global subscriber");
    });
}

/// Capture the log lines this thread emits from now on.
fn capture_logs() -> Arc<Mutex<Vec<u8>>> {
    init_logs();
    let buf = Arc::<Mutex<Vec<u8>>>::default();
    CAPTURE.set(Some(Arc::clone(&buf)));
    buf
}

#[tokio::test(flavor = "current_thread")]
async fn drain_events_dispatches_to_plugin_on_event() {
    let captured = capture_logs();

    let _switch_wasm = support::build_example("simulated-switch", "simulated_switch.wasm");
    let _recorder_wasm = support::build_example("event-recorder", "event_recorder.wasm");
    let switch_dir = support::workspace_root()
        .join("examples")
        .join("simulated-switch");
    let recorder_dir = support::workspace_root()
        .join("examples")
        .join("event-recorder");

    let engine = Engine::new().expect("engine");

    let mut switch = PluginInstance::load(&engine, &switch_dir, "simulated_switch")
        .await
        .expect("load simulated-switch");
    let mut recorder = PluginInstance::load(&engine, &recorder_dir, "event_recorder")
        .await
        .expect("load event-recorder");

    // `init` order matters: the recorder has to subscribe before the
    // switch publishes, otherwise broadcast::Receiver misses the
    // event. (The bus has no replay; that's Phase 5d's history
    // store.)
    recorder.init().await.expect("recorder init");
    switch.init().await.expect("switch init");

    let registry = engine.devices();
    let device_id = registry
        .list()
        .into_iter()
        .find(|m| m.owner_instance == switch.instance_id())
        .expect("switch registered a device")
        .id
        .clone();

    // Toggle the switch — fires a state-changed event on the bus.
    switch
        .execute_command(
            device_id.clone(),
            WitCommand {
                id: String::new(),
                capability: "switch".into(),
                action: "toggle".into(),
                args: Vec::new(),
            },
        )
        .await
        .expect("execute toggle");

    // Drain the recorder's pending subscription events. With the
    // switch already published, this should call recorder's
    // `on-event` exactly once.
    let delivered = recorder.drain_events().await.expect("drain recorder");
    assert_eq!(
        delivered, 1,
        "expected exactly one event delivered to recorder, got {delivered}"
    );

    // The recorder's `on_event` body logs `event-recorder received
    // event topic=… device=…`. Capture-buffer-side assertion: the
    // line for the switch toggle must be there.
    let output = String::from_utf8(captured.lock().unwrap().clone()).expect("utf-8 capture");
    assert!(
        output.contains("event-recorder received event"),
        "expected recorder log line, got:\n{output}"
    );
    // tracing's `%` (Display) formatter renders fields without
    // quotes; `?` (Debug) would quote them. Match the format we
    // actually emit.
    assert!(
        output.contains("topic=switch"),
        "expected `topic=switch` in recorder log line, got:\n{output}"
    );
    assert!(
        output.contains(&format!("device={device_id}")),
        "expected `device={device_id}` in recorder log line, got:\n{output}"
    );

    // Recorder should have nothing left to drain — calling again
    // returns 0.
    let delivered_again = recorder.drain_events().await.expect("drain recorder again");
    assert_eq!(delivered_again, 0, "no events expected on second drain");

    switch.shutdown().await.expect("switch shutdown");
    recorder.shutdown().await.expect("recorder shutdown");
}

/// A stop requested while a drain is delivering stops it before the
/// next `on-event`, not only before the next drain.
#[tokio::test(flavor = "current_thread")]
async fn a_stop_ends_a_drain_between_deliveries() {
    init_logs();
    let _switch_wasm = support::build_example("simulated-switch", "simulated_switch.wasm");
    let _recorder_wasm = support::build_example("event-recorder", "event_recorder.wasm");
    let examples = support::workspace_root().join("examples");
    let engine = Engine::new().expect("engine");
    let mut switch = PluginInstance::load(&engine, &examples.join("simulated-switch"), "switch")
        .await
        .expect("load simulated-switch");
    let mut recorder = PluginInstance::load(&engine, &examples.join("event-recorder"), "recorder")
        .await
        .expect("load event-recorder");
    recorder.init().await.expect("recorder init");
    switch.init().await.expect("switch init");
    let device_id = engine
        .devices()
        .list()
        .into_iter()
        .find(|m| m.owner_instance == switch.instance_id())
        .expect("switch registered a device")
        .id
        .clone();
    for _ in 0..3 {
        switch
            .execute_command(
                device_id.clone(),
                WitCommand {
                    id: String::new(),
                    capability: "switch".into(),
                    action: "toggle".into(),
                    args: Vec::new(),
                },
            )
            .await
            .expect("execute toggle");
    }
    // The stop arrives during the first delivery.
    let checks = std::cell::Cell::new(0);
    let delivered = recorder
        .drain_events_until(|| {
            checks.set(checks.get() + 1);
            checks.get() > 1
        })
        .await
        .expect("drain recorder");
    assert_eq!(delivered, 1, "the drain went on after the stop");
}
