//! The `streaming-plugin` world: network access for plugins that talk to
//! devices and services directly.
//!
//! Enable it by depending on the SDK with
//! `default-features = false, features = ["streaming-plugin"]`, set
//! `world = "streaming-plugin"` in the manifest, implement
//! [`StreamingPlugin`] on top of [`Plugin`](crate::Plugin), and export the
//! type with [`streaming_plugin!`](crate::streaming_plugin).
//!
//! # Sockets
//!
//! Use [`std::net`] as on any other target: `TcpStream`, `UdpSocket`,
//! and name resolution through `ToSocketAddrs` all run over the WASI
//! sockets the world imports. Use non-blocking mode (or a read timeout)
//! for sockets drained from [`Plugin::tick`](crate::Plugin::tick): a
//! blocking read waits inside the host, where the liveness watchdog
//! doesn't reach, so the instance is stuck until data arrives or it is
//! stopped.
//!
//! # Readiness wakeups
//!
//! When the manifest sets `tick_interval_ms`, the host also calls
//! [`Plugin::tick`](crate::Plugin::tick) early when a socket the plugin
//! keeps open between calls becomes readable: a connected `TcpStream`, or
//! a `UdpSocket` that has connected, sent, or tried a receive (a
//! non-blocking `recv_from` that answered `WouldBlock` counts), a
//! [`discovery::DiscoverySocket`], the body of an HTTP response the
//! plugin is reading ([`http::BodyReader`], or a `wasi:http`
//! `incoming-body` stream), or a `wasi:http` response it is waiting for
//! (a `future-incoming-response` it hasn't taken with `get`). The
//! cadence can then be a slow fallback rather than a polling rate.
//! Wakeups are coalesced (one tick however much arrived) and start at
//! least 100 ms after the previous tick returned. Read what a tick finds,
//! up to a bound per tick so a busy peer can't hold the call, and drop
//! sockets and bodies that reached their end: one left readable (data
//! still queued, or at its end) wakes the plugin again after each gap. Without `tick_interval_ms` the plugin is never ticked.
//!
//! # Discovery
//!
//! [`discovery`] has a UDP socket that may send to broadcast and
//! multicast destinations and join multicast groups, and
//! [`discovery::local_networks`], the host's interface networks the
//! grant covers, for sweeping the LAN without configuration.
//!
//! # HTTP
//!
//! [`http::Request`] is a client over `wasi:http/outgoing-handler` with
//! body limits, timeouts and redirect handling, which reads the response
//! whole or as a stream; the raw bindings are in [`wasi::http`]. `http://` and
//! `https://` are served. The host itself never follows redirects: a 3xx
//! response comes back to the plugin, and following it (as
//! [`http::Request::send`] does) is a new request that the host checks
//! again.
//!
//! For `https://` the host runs TLS (1.3 or 1.2) and verifies the server
//! against the operating system's root certificates, for the name in the
//! URL. A server at a private, link-local or loopback address with a
//! self-signed certificate (a LAN device) that is otherwise valid (for
//! the name too, unless the URL names an IP address) is trusted on first
//! use: the host pins the certificate it sees first for that instance,
//! host and port (or for the device key the request names with
//! [`http::Request::tls_pin_key`], at any address), and refuses any other
//! (`TLS-certificate-error`, audited) until the operator resets the pin
//! with `oxidhome tls-pin reset`. Public servers get no trust on first use, and any other
//! certificate fault (expired, issued for another host name) is refused.
//!
//! # What the host allows
//!
//! Every TCP connect, UDP send, name lookup and HTTP request is checked
//! against the instance's granted `[capabilities] network` rules, on the
//! resolved IP address:
//!
//! - A refused socket call fails with `PermissionDenied`
//!   ([`std::io::ErrorKind`]); a refused HTTP request fails with
//!   `HTTP-request-denied`. The host records the refusal in its audit log.
//! - A name rule (`tcp://mqtt.example.com:1883`, `tcp://*.example.com:*`)
//!   covers the **public** addresses the host resolved that name to. Name
//!   lookups for names no rule mentions are refused.
//! - A name rule under `.local`, `.lan`, `.home.arpa` or `.internal`
//!   (`tcp://mqtt.lan:1883`) also covers the **private** addresses its
//!   names resolve to.
//! - Other private addresses, and every loopback and link-local one, need
//!   an IP or CIDR rule inside that range (`tcp://127.0.0.1:1883`,
//!   `udp://192.168.0.0/16:9999`).
//! - Broadcast and multicast need a [`discovery::DiscoverySocket`]. The
//!   limited broadcast and multicast groups need a `udp` rule naming the
//!   address (`udp://255.255.255.255:9999`, `udp://224.0.0.251:5353`); a
//!   subnet-directed broadcast needs a `udp` (or `any`) rule covering the
//!   whole local network (`udp://192.168.1.0/24:9999`). `std::net`
//!   sockets can't reach them.
//! - Sockets may bind only to the unspecified address (`0.0.0.0:0` and
//!   the like, any port); listening is refused.
//! - Datagrams from senders the rules don't cover are dropped.
//!
//! The host also caps each instance at 64 live sockets (discovery
//! sockets included), 4 concurrent name lookups and 16 concurrent HTTP
//! requests.

/// Raw WASI bindings of the `streaming-plugin` world's imports, for what
/// [`std`] doesn't cover (`wasi:http`), and the `wasi:io` streams and
/// pollables it uses.
pub mod wasi {
    pub use crate::bindings::wasi::{clocks, http, io, sockets};
}

pub mod discovery;
pub mod http;
pub mod media;

/// What a `streaming-plugin` world plugin implements on top of
/// [`Plugin`](crate::Plugin).
///
/// Network access needs nothing here: sockets and HTTP are imports, used
/// from any [`Plugin`](crate::Plugin) method. The trait carries the
/// world's media exports (see [`media`]).
pub trait StreamingPlugin: crate::Plugin {
    /// Describe the media pipeline for `device`, one of this plugin's
    /// devices with `video-stream` or `audio-stream`. The host calls it
    /// after the device is registered (or updated) without a pipeline,
    /// once the registering call returned, and starts what it returns.
    /// The default returns an error: no pipeline.
    ///
    /// # Errors
    ///
    /// A message saying why no pipeline can be set up for `device`.
    fn setup_pipeline(&mut self, _device: String) -> Result<media::MediaPipeline, String> {
        Err("setup-pipeline is not implemented by this plugin".into())
    }

    /// The pipe source of `device`'s pipeline is wanted (`active`) or
    /// no longer is. An `always` pipeline is active from its start; an
    /// `on-demand` one when its first consumer comes, and inactive 10
    /// seconds after its last one left. Get the pipe writers with
    /// [`media::pipeline`] and write while active. The default does
    /// nothing.
    fn on_demand_change(&mut self, _device: String, _active: bool) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct NoPipeline;

    impl crate::Plugin for NoPipeline {
        fn init(&mut self) -> Result<(), String> {
            Ok(())
        }
        fn shutdown(&mut self) {}
    }

    impl StreamingPlugin for NoPipeline {}

    #[test]
    fn default_setup_pipeline_is_an_error() {
        let err = NoPipeline.setup_pipeline("d-1".into()).unwrap_err();
        assert!(err.contains("not implemented"), "{err}");
    }
}
