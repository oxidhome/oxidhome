//! `media-source::rtsp`: RTSP over TCP with retina.
//!
//! The host checks the endpoint's addresses ([`super`]) and hands retina
//! a request URL naming the checked IP, so retina connects to exactly
//! that address. Then:
//!
//! - **Transport.** Interleaved RTP on the RTSP connection only, never
//!   UDP: an SDP could otherwise steer RTP to arbitrary ports and
//!   addresses.
//! - **Messages.** At most [`MAX_MESSAGE_BYTES`] per RTSP message.
//! - **Redirects.** None are followed (retina follows none).
//! - **Auth.** Basic or digest, as the server asks, with the credentials
//!   read at connect time; retina never prints the password.
//! - **Tracks.** The first video stream the host depacketizes (H.264,
//!   H.265) and the first audio one (G.711, Opus, AAC-hbr), video first.
//!   Their RTP packets go through the host's own depacketizer, as on an
//!   `rtp` pipe, and the parameter sets the SDP carries seed the video
//!   track's. Other streams aren't set up.
//! - **Teardown.** Each source has a retina `SessionGroup`: a dropped
//!   session gets one `TEARDOWN` on its own connection, and the next
//!   connect waits out sessions the server may still run (the live555
//!   stale-session bug). A server that announces a live555 version with
//!   that bug is described again with no teardown at all: retina would
//!   retry its `TEARDOWN` on fresh connections to the URL the server
//!   named, which the policy never checked.

use std::sync::Arc;

use futures_util::StreamExt as _;
use retina::client::{
    InitialTimestampPolicy, PacketItem, PlayOptions, Session, SessionOptions, SetupOptions,
    TcpTransportOptions, TeardownPolicy, Transport,
};
use retina::codec::{ParametersRef, VideoParametersCodec};

use super::{CONNECT_TIMEOUT, FRAME_TIMEOUT, NetworkSource};
use crate::media::hub::{Codec, Hub};
use crate::media::ingest::TrackIngest;
use crate::media::validate::{CLOCK_RATE_RANGE, Framing, TrackPlan};
use crate::runtime::network::{Use, checked_addresses};

/// Most bytes of one RTSP message (a response, or one interleaved
/// packet).
pub const MAX_MESSAGE_BYTES: usize = 1 << 20;
/// The RTSP port when the endpoint names none.
const DEFAULT_PORT: u16 = 554;

/// One stream the source set up: retina's index for it, and its track.
struct Track {
    stream: usize,
    index: u8,
    ingest: TrackIngest,
}

/// Connect and feed `hub`; why the source stopped.
pub(super) async fn run(source: &NetworkSource, hub: &Hub) -> String {
    match stream(source, hub).await {
        Err(why) => why,
        Ok(never) => match never {},
    }
}

async fn stream(source: &NetworkSource, hub: &Hub) -> Result<std::convert::Infallible, String> {
    // Sessions a previous connect left on the server end by their
    // expiry at the latest.
    let stale = source.group.stale_sessions();
    if let Some(expires) = stale.max_expires {
        let _ = tokio::time::timeout_at(expires, source.group.await_stale_sessions(&stale)).await;
    }
    let started = tokio::time::Instant::now();
    let (mut session, mut tracks) = tokio::time::timeout(CONNECT_TIMEOUT, connect(source))
        .await
        .map_err(|_| format!("rtsp: no go-ahead within {CONNECT_TIMEOUT:?}"))??;
    hub.set_tracks(tracks.iter().map(|t| t.ingest.params().clone()).collect());
    let mut deadline = started + FRAME_TIMEOUT;
    let mut units = Vec::new();
    loop {
        let item = tokio::time::timeout_at(deadline, session.next())
            .await
            .map_err(|_| format!("rtsp: no media for {FRAME_TIMEOUT:?}"))?;
        let packet = match item {
            None => return Err("rtsp: the server ended the session".into()),
            Some(Err(e)) => return Err(format!("rtsp: {e}")),
            Some(Ok(PacketItem::Rtp(packet))) => packet,
            Some(Ok(_)) => continue,
        };
        let Some(track) = tracks.iter_mut().find(|t| t.stream == packet.stream_id()) else {
            continue;
        };
        // A malformed packet is dropped, as on a pipe; the stream goes on.
        let _ = track.ingest.write(packet.raw(), &mut units);
        if let Some(params) = track.ingest.take_params() {
            hub.set_params(track.index, params);
        }
        if !units.is_empty() {
            deadline = tokio::time::Instant::now() + FRAME_TIMEOUT;
        }
        for unit in units.drain(..) {
            hub.publish(&unit);
        }
    }
}

/// Check the endpoint's addresses, then describe, set up and play the
/// stream at the first one that answers.
async fn connect(
    source: &NetworkSource,
) -> Result<(Session<retina::client::Playing>, Vec<Track>), String> {
    let endpoint = &source.plan.endpoint;
    let port = endpoint.port.unwrap_or(DEFAULT_PORT);
    let target = if endpoint.host.contains(':') {
        format!("rtsp://[{}]:{port}", endpoint.host)
    } else {
        format!("rtsp://{}:{port}", endpoint.host)
    };
    let addrs = checked_addresses(
        &source.env.policy,
        Use::Tcp,
        "media",
        &target,
        &endpoint.host,
        port,
    )
    .await
    .map_err(|e| format!("{target}: {e}"))?;
    let creds = source
        .credentials()?
        .map(|(username, password)| retina::client::Credentials { username, password });
    let mut last = String::new();
    for addr in addrs {
        // Built from the checked address and the validated path: retina
        // connects to the URL's host, and there is no name to look up.
        let url = url::Url::parse(&format!("rtsp://{addr}{}", endpoint.path))
            .map_err(|e| format!("rtsp: bad path: {e}"))?;
        match play(source, url, creds.clone()).await {
            Ok(playing) => return Ok(playing),
            Err(e) => last = format!("rtsp: {e}"),
        }
    }
    Err(last)
}

async fn play(
    source: &NetworkSource,
    url: url::Url,
    creds: Option<retina::client::Credentials>,
) -> Result<(Session<retina::client::Playing>, Vec<Track>), String> {
    let options = |teardown| {
        SessionOptions::default()
            .creds(creds.clone())
            .session_group(Arc::clone(&source.group))
            .teardown(teardown)
            .max_message_size(MAX_MESSAGE_BYTES)
    };
    let text = |e: retina::Error| e.to_string();
    let mut session = Session::describe(url.clone(), options(TeardownPolicy::Auto))
        .await
        .map_err(text)?;
    if session
        .tool()
        .is_some_and(retina::client::Tool::has_live555_tcp_bug)
    {
        // No session id yet, so dropping it sends nothing.
        drop(session);
        session = Session::describe(url, options(TeardownPolicy::Never))
            .await
            .map_err(text)?;
    }
    let tracks = tracks(session.streams());
    if tracks.is_empty() {
        let offered: Vec<String> = session
            .streams()
            .iter()
            .map(|s| format!("{}/{}", s.media(), s.encoding_name()))
            .collect();
        return Err(format!(
            "the server offers no stream this host takes ({})",
            offered.join(", ")
        ));
    }
    for track in &tracks {
        session
            .setup(
                track.stream,
                SetupOptions::default().transport(Transport::Tcp(TcpTransportOptions::default())),
            )
            .await
            .map_err(text)?;
    }
    // The host times the packets itself: the server's `RTP-Info` isn't
    // needed.
    let session = session
        .play(PlayOptions::default().initial_timestamp(InitialTimestampPolicy::Ignore))
        .await
        .map_err(text)?;
    Ok((session, tracks))
}

/// The streams to set up: the first video and the first audio stream the
/// host depacketizes, video first.
fn tracks(streams: &[retina::client::Stream]) -> Vec<Track> {
    let mut picked: Vec<(usize, TrackPlan)> = Vec::new();
    for (i, stream) in streams.iter().enumerate() {
        if let Some(plan) = track_plan(stream)
            && !picked
                .iter()
                .any(|(_, p)| p.codec.is_video() == plan.codec.is_video())
        {
            picked.push((i, plan));
        }
    }
    picked.sort_by_key(|(_, p)| !p.codec.is_video());
    picked
        .into_iter()
        .zip(0u8..)
        .map(|((stream, plan), index)| {
            let mut ingest = TrackIngest::new(index, plan);
            if let Some(ParametersRef::Video(video)) = streams[stream].parameters() {
                match video.codec_params() {
                    VideoParametersCodec::H264 { sps, pps } => {
                        ingest.seed_parameter_sets(&[&sps[..], &pps[..]]);
                    }
                    VideoParametersCodec::H265 { vps, sps, pps } => {
                        ingest.seed_parameter_sets(&[&vps[..], &sps[..], &pps[..]]);
                    }
                    _ => {}
                }
            }
            Track {
                stream,
                index,
                ingest,
            }
        })
        .collect()
}

/// How the host takes `stream`, if it does: as an `rtp` pipe track of the
/// codec its SDP names.
fn track_plan(stream: &retina::client::Stream) -> Option<TrackPlan> {
    let codec = match (stream.media(), stream.encoding_name()) {
        ("video", "h264") => Codec::H264,
        ("video", "h265") => Codec::H265,
        ("audio", "pcmu") => Codec::PcmMulaw,
        ("audio", "pcma") => Codec::PcmAlaw,
        ("audio", "opus") => Codec::Opus,
        // retina's own parser accepts only `AAC-hbr` with 13-bit sizes
        // and a sampling rate equal to the clock: what the host's
        // depacketizer reads.
        ("audio", "mpeg4-generic")
            if matches!(stream.parameters(), Some(ParametersRef::Audio(_))) =>
        {
            Codec::Aac
        }
        _ => return None,
    };
    let clock_rate = stream.clock_rate_hz();
    if !CLOCK_RATE_RANGE.contains(&clock_rate) {
        return None;
    }
    let audio = !codec.is_video();
    let channels = match stream.channels() {
        None => None,
        Some(n) => Some(u8::try_from(n.get()).ok().filter(|n| (1..=8).contains(n))?),
    };
    Some(TrackPlan {
        framing: Framing::Rtp,
        codec,
        clock_rate,
        sample_rate: audio.then_some(clock_rate),
        channels: if audio { channels } else { None },
    })
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::sync::Arc;

    use oxidhome_manifest::{ConfigValue, InstanceConfig, NetworkRule, SecretString};

    use super::super::test_rtsp::{AUDIO, Mode, Server, access_units, capture_logs};
    use super::super::{NetworkSource, SourceEnv};
    use super::*;
    use crate::host_impl::streaming_plugin::oxidhome::plugin::media as wit;
    use crate::media::hub::{AccessUnit, CodecParams};
    use crate::media::validate::{NetworkPlan, Scheme};
    use crate::runtime::network::{DnsOverrides, NetworkPolicy};

    const PASSWORD: &str = "s3cret-Passw0rd";

    fn source(rules: &[String], host: &str, port: u16, dns: &[(&str, &str)]) -> NetworkSource {
        let rules: Vec<NetworkRule> = rules.iter().map(|r| r.parse().expect("rule")).collect();
        let dns = DnsOverrides::new(
            dns.iter()
                .map(|(n, ip)| ((*n).to_owned(), vec![ip.parse::<IpAddr>().unwrap()])),
        );
        let policy = NetworkPolicy::new("inst-1", &rules, None, crate::clock::Clock::system())
            .with_dns(Some(Arc::new(dns)));
        let mut config = InstanceConfig::new();
        config.insert("user".into(), ConfigValue::String("admin".into()));
        config.insert(
            "password".into(),
            ConfigValue::Secret(SecretString::new(PASSWORD)),
        );
        NetworkSource::new(
            NetworkPlan {
                scheme: Scheme::Rtsp,
                endpoint: wit::NetworkEndpoint {
                    host: host.into(),
                    port: Some(port),
                    path: "/clip?x=1".into(),
                    credential: Some(wit::CredentialRef {
                        username_key: "user".into(),
                        password_key: "password".into(),
                    }),
                },
            },
            SourceEnv {
                policy: Arc::new(policy),
                config: Arc::new(config),
            },
        )
    }

    fn loopback(server: &Server) -> NetworkSource {
        let port = server.addr.port();
        source(&[format!("tcp://127.0.0.1:{port}")], "127.0.0.1", port, &[])
    }

    /// Run `source` until `n` units arrived or it stopped.
    async fn take(
        source: &NetworkSource,
        n: usize,
    ) -> Result<(Vec<AccessUnit>, Vec<CodecParams>), String> {
        let hub = Arc::new(Hub::new(Vec::new()));
        let mut consumer = hub.subscribe().unwrap();
        let collect = async {
            let mut units = Vec::new();
            while units.len() < n {
                units.push(consumer.recv().await.expect("unit"));
            }
            units
        };
        tokio::select! {
            why = source.run(&hub) => Err(why),
            units = collect => Ok((units, hub.params())),
        }
    }

    #[tokio::test]
    async fn serves_the_clip_as_access_units() {
        let server = Server::start(Mode::Clip).await;
        let clip = access_units();
        let audio = AUDIO.len() / 160;
        let (units, params) = take(&loopback(&server), clip.len() + audio).await.unwrap();
        // Video first, then the metadata stream isn't set up.
        assert_eq!(params.len(), 2);
        assert_eq!(params[0].codec, Codec::H264);
        assert_eq!(params[0].dimensions, Some((160, 120)));
        assert_eq!(params[0].parameter_sets.len(), 2);
        assert_eq!(
            (params[1].codec, params[1].clock_rate),
            (Codec::PcmMulaw, 8_000)
        );
        let video: Vec<_> = units.iter().filter(|u| u.track == 0).collect();
        let sound: Vec<_> = units.iter().filter(|u| u.track == 1).collect();
        assert_eq!(video.len(), clip.len());
        assert_eq!(sound.len(), audio);
        assert!(video[0].keyframe);
        assert_eq!(video[1].pts - video[0].pts, 9_000);
        // Each unit carries the clip's NAL units, length-prefixed.
        for (unit, nals) in video.iter().zip(&clip) {
            let mut expect = Vec::new();
            for nal in nals {
                expect.extend_from_slice(&u32::try_from(nal.len()).unwrap().to_be_bytes());
                expect.extend_from_slice(nal);
            }
            assert_eq!(&unit.data[..], &expect[..]);
        }
        assert_eq!(&sound[1].data[..], &AUDIO[160..320]);
        let requests = server.requests();
        let methods: Vec<&str> = requests
            .iter()
            .map(|r| r.split_whitespace().next().unwrap())
            .collect();
        assert_eq!(methods[..4], ["DESCRIBE", "SETUP", "SETUP", "PLAY"]);
        // Interleaved TCP only, to the checked address.
        assert!(
            requests[1].contains("RTP/AVP/TCP") && !requests[1].contains("client_port"),
            "{}",
            requests[1]
        );
        assert!(requests[0].starts_with(&format!("DESCRIBE rtsp://{}/clip?x=1 ", server.addr)));
    }

    #[tokio::test]
    async fn digest_auth_round_trip_never_shows_the_password() {
        let server = Server::start(Mode::Digest {
            user: "admin",
            password: PASSWORD,
        })
        .await;
        let (logs, _guard) = capture_logs();
        let ok = loopback(&server);
        let (units, _) = take(&ok, 1).await.unwrap();
        assert!(units[0].keyframe);
        // A wrong password fails the source with the server's answer.
        let port = server.addr.port();
        let mut wrong = source(&[format!("tcp://127.0.0.1:{port}")], "127.0.0.1", port, &[]);
        let mut config = (*wrong.env.config).clone();
        config.insert(
            "password".into(),
            ConfigValue::Secret(SecretString::new("not-the-password")),
        );
        wrong.env.config = Arc::new(config);
        let why = take(&wrong, 1).await.unwrap_err();
        assert!(why.contains("401"), "{why}");
        let requests = server.requests().join("\n");
        assert!(requests.contains("Authorization: Digest"), "{requests}");
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        for text in [&requests, &logs, &why, &format!("{ok:?}")] {
            assert!(!text.contains(PASSWORD), "{text}");
            assert!(!text.contains("not-the-password"), "{text}");
        }
    }

    #[tokio::test]
    async fn a_name_rule_doesnt_reach_a_private_address() {
        let server = Server::start(Mode::Clip).await;
        let port = server.addr.port();
        // A public name rule covers public addresses only.
        let refused = source(
            &[format!("tcp://camera.example.com:{port}")],
            "camera.example.com",
            port,
            &[("camera.example.com", "127.0.0.1")],
        );
        let why = take(&refused, 1).await.unwrap_err();
        assert!(why.contains("no network rule allows"), "{why}");
        let private = source(
            &["tcp://camera.example.com:554".into()],
            "camera.example.com",
            554,
            &[("camera.example.com", "192.168.1.20")],
        );
        let why = take(&private, 1).await.unwrap_err();
        assert!(why.contains("no network rule allows"), "{why}");
        // No rule for the name at all.
        let unnamed = source(&[format!("tcp://127.0.0.1:{port}")], "cam.lan", port, &[]);
        let why = take(&unnamed, 1).await.unwrap_err();
        assert!(why.contains("no network rule names"), "{why}");
        assert!(server.requests().is_empty(), "nothing connected");
        // A local name rule covers the LAN address the name resolves to.
        let lan = source(
            &[format!("tcp://cam.lan:{port}")],
            "cam.lan",
            port,
            &[("cam.lan", "127.0.0.1")],
        );
        let why = take(&lan, 1).await.unwrap_err();
        assert!(
            why.contains("no network rule allows"),
            "loopback needs an IP rule: {why}"
        );
    }

    #[tokio::test]
    async fn redirects_are_not_followed() {
        let server = Server::start(Mode::Redirect("rtsp://10.9.9.9:554/elsewhere".into())).await;
        let why = take(&loopback(&server), 1).await.unwrap_err();
        assert!(why.contains("302"), "{why}");
        assert_eq!(server.requests().len(), 1);
    }

    #[tokio::test]
    async fn an_oversized_message_fails_the_source() {
        let server = Server::start(Mode::Oversized(MAX_MESSAGE_BYTES + 1)).await;
        let why = take(&loopback(&server), 1).await.unwrap_err();
        assert!(why.contains("max_message_size"), "{why}");
        assert!(why.len() <= 512);
        // Just under the cap is read, and refused as SDP.
        let server = Server::start(Mode::Oversized(MAX_MESSAGE_BYTES - 1024)).await;
        let why = take(&loopback(&server), 1).await.unwrap_err();
        assert!(!why.contains("max_message_size"), "{why}");
    }

    #[tokio::test]
    async fn a_refused_connection_fails_the_source() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let why = take(
            &source(&[format!("tcp://127.0.0.1:{port}")], "127.0.0.1", port, &[]),
            1,
        )
        .await
        .unwrap_err();
        assert!(why.starts_with("rtsp: "), "{why}");
    }
}
