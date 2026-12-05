//! Phase 9.4: `GET /api/v1/devices/{id}/snapshot`, one still image of a
//! camera's pipeline ([`crate::media::snapshot`]), and the read the MCP
//! `devices.snapshot` tool shares.
//!
//! `Accept` picks the type: `image/jpeg` (the camera's snapshot URL, or
//! an MJPEG pipeline's last JPEG) or `video/mp4` (a one-frame fMP4 of an
//! H.264 / H.265 pipeline's last keyframe). No `Accept` takes either,
//! preferring a JPEG. Answers: `200` with the still; `403`; `404` (no
//! running pipeline); `406` (no still of an acceptable type, e.g. a JPEG
//! of H.264); `502` (the camera's snapshot URL failed); `503` (no
//! keyframe within the wait, or the pipeline's consumer cap).
//!
//! **Authorization.** The same as the MSE stream: `blob.read` on the
//! device with the `camera` sensitive category, through
//! [`crate::auth::authorize()`]. Each snapshot read writes a `warn`
//! AUTHZ audit row before its bytes go out; when that row can't be
//! written, the read is refused.

use axum::Extension;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};

use super::authz::Forbidden;
use super::server::ApiState;
use crate::Engine;
use crate::auth::{Action, InvocationContext, Resource};
use crate::media::snapshot::{Accept, SnapshotError, Still};

/// Why a snapshot read was refused.
#[derive(Debug)]
pub(crate) enum Refusal {
    /// `authorize` said no; the refused action's audit label.
    Denied(&'static str),
    /// No still.
    Snapshot(SnapshotError),
    /// The audit row couldn't be written.
    Audit,
}

/// Take a snapshot of `device` for `ctx`: authorize it as a camera read,
/// take it, and write its `warn` audit row.
pub(crate) async fn read(
    engine: &Engine,
    ctx: &InvocationContext,
    device: &str,
    accept: Accept,
) -> Result<Still, Refusal> {
    let class = engine.devices().class_of(device).with_camera_bytes();
    let decision = crate::auth::authorize(ctx, Action::BlobRead, &Resource::device(device, class));
    if let Err(required) = decision.clone().into_result() {
        return Err(Refusal::Denied(required));
    }
    let still = engine
        .media()
        .snapshot(device, accept)
        .await
        .map_err(Refusal::Snapshot)?;
    let (audit, ctx, target) = (engine.audit_log(), ctx.clone(), device.to_owned());
    let written = tokio::task::spawn_blocking(move || {
        crate::auth::sensitive::record(&audit, &ctx, Action::BlobRead, &target, &decision)
    })
    .await;
    if !matches!(written, Ok(Ok(_))) {
        tracing::error!(target: "auth.sensitive", "recording a snapshot read failed; refused");
        return Err(Refusal::Audit);
    }
    Ok(still)
}

/// `GET /api/v1/devices/{device_id}/snapshot`. See the module docs.
pub(super) async fn get_snapshot(
    Extension(ctx): Extension<InvocationContext>,
    State(state): State<ApiState>,
    Path(device): Path<String>,
    headers: HeaderMap,
) -> Response {
    let values: Vec<&str> = headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    let joined = (!values.is_empty()).then(|| values.join(","));
    let accept = Accept::from_header(joined.as_deref());
    let mut response = match read(&state.engine, &ctx, &device, accept).await {
        Ok(still) => (
            [(header::CONTENT_TYPE, still.mime())],
            still.bytes().clone(),
        )
            .into_response(),
        Err(Refusal::Denied(required)) => return Forbidden { required }.into_response(),
        Err(Refusal::Snapshot(e)) => {
            let status = match &e {
                SnapshotError::NoPipeline => StatusCode::NOT_FOUND,
                SnapshotError::NotAcceptable(_) => StatusCode::NOT_ACCEPTABLE,
                SnapshotError::Source(_) => StatusCode::BAD_GATEWAY,
                SnapshotError::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            };
            (status, e.to_string()).into_response()
        }
        Err(Refusal::Audit) => {
            (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response()
        }
    };
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::VARY, HeaderValue::from_static("accept"));
    response
}

#[cfg(test)]
pub(crate) mod tests {
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;

    use mp4_atom::Decode as _;
    use oxidhome_manifest::{InstanceConfig, NetworkRule};

    use crate::Engine;
    use crate::clock::Clock;
    use crate::host_impl::streaming_plugin::oxidhome::plugin::media::{
        ActivationPolicy, MediaCodec, MediaPipeline, MediaSource, NetworkEndpoint, PipeFormat,
        PipeTrack, PluginPipeConfig, SnapshotSource, VideoCodec,
    };
    use crate::media::pipeline::MediaState;
    use crate::media::source::test_http::{Reply, Server, jpeg};
    use crate::media::source::{NetworkSource, SourceEnv};
    use crate::media::validate::validate_pipeline;
    use crate::runtime::network::{NetworkPolicy, TlsClient};
    use crate::state::{AuditEntry, AuditQuery};

    const SPS: &[u8] = &[
        0x67, 0x42, 0xc0, 0x0a, 0xda, 0x0a, 0x11, 0xf9, 0x70, 0x11, 0x00, 0x00, 0x03, 0x00, 0x01,
        0x00, 0x00, 0x03, 0x00, 0x14, 0x0f, 0x12, 0x26, 0xa0,
    ];
    const PPS: &[u8] = &[0x68, 0xce, 0x0f, 0xc8];
    const IDR: &[u8] = &[0x65, 0x88, 0x84, 0x21];
    const P: &[u8] = &[0x41, 0x9a, 0x02];

    fn annex_b(nals: &[&[u8]]) -> Vec<u8> {
        nals.iter()
            .flat_map(|n| [&[0, 0, 0, 1][..], n].concat())
            .collect()
    }

    /// A camera's pipeline served by the API: `cam`, one video track
    /// over a plugin pipe, maybe with a snapshot URL.
    pub(crate) struct Fixture {
        pub(crate) engine: Engine,
        pub(crate) media: MediaState,
        addr: SocketAddr,
    }

    impl Fixture {
        pub(crate) async fn new(video: VideoCodec, snapshot: Option<NetworkSource>) -> Self {
            Self::with(video, snapshot, ActivationPolicy::Always).await
        }

        async fn with(
            video: VideoCodec,
            snapshot: Option<NetworkSource>,
            activation: ActivationPolicy,
        ) -> Self {
            let engine = Engine::new().expect("engine");
            let mut media = MediaState::new(engine.media(), Arc::new(tokio::sync::Notify::new()));
            let description = MediaPipeline {
                source: MediaSource::PluginPipe(PluginPipeConfig {
                    tracks: vec![PipeTrack {
                        format: PipeFormat::ElementaryStream,
                        codec: MediaCodec::Video(video),
                        clock_rate: None,
                        sample_rate: None,
                        channels: None,
                    }],
                }),
                steps: Vec::new(),
                sinks: Vec::new(),
                activation,
                snapshot: snapshot
                    .is_some()
                    .then(|| SnapshotSource::Http(endpoint(1)))
                    .or(Some(SnapshotSource::FromStream)),
            };
            let plan = validate_pipeline(&description).expect("valid");
            media
                .start("cam", description, plan, None, snapshot, Clock::system())
                .expect("started");
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let router = super::super::build_router(engine.clone());
            tokio::spawn(async move { axum::serve(listener, router).await });
            Self {
                engine,
                media,
                addr,
            }
        }

        pub(crate) fn token(&self, roles: &[&str]) -> String {
            self.engine
                .auth_tokens()
                .create("t", roles)
                .expect("token")
                .plaintext
        }

        pub(crate) fn feed(&self, pts: u64, key: bool, data: &[u8]) {
            self.media
                .get("cam")
                .unwrap()
                .feed(0, Some((pts, key)), data)
                .expect("fed");
        }

        /// `GET /api/v1/devices/cam/snapshot`: status, content type, body.
        async fn get(&self, bearer: &str, accept: Option<&str>) -> (u16, String, Vec<u8>) {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            let mut s = tokio::net::TcpStream::connect(self.addr).await.unwrap();
            let accept = accept.map_or_else(String::new, |a| format!("accept: {a}\r\n"));
            let req = format!(
                "GET /api/v1/devices/cam/snapshot HTTP/1.1\r\nhost: x\r\nauthorization: Bearer {bearer}\r\n{accept}connection: close\r\n\r\n"
            );
            s.write_all(req.as_bytes()).await.unwrap();
            let mut out = Vec::new();
            s.read_to_end(&mut out).await.unwrap();
            let split = out.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
            let head = String::from_utf8_lossy(&out[..split]).to_ascii_lowercase();
            let status = head[9..12].parse().unwrap();
            let mime = head
                .lines()
                .find_map(|l| l.strip_prefix("content-type: "))
                .unwrap_or("")
                .to_owned();
            (status, mime, out[split + 4..].to_vec())
        }

        pub(crate) fn warn_rows(&self) -> Vec<AuditEntry> {
            self.engine
                .audit_log()
                .query(
                    &AuditQuery {
                        level: Some("warn".into()),
                        ..Default::default()
                    },
                    100,
                )
                .unwrap()
        }

        /// The warn rows, once `n` were written (written off the
        /// request's task).
        async fn wait_rows(&self, n: usize) -> Vec<AuditEntry> {
            for _ in 0..250 {
                let rows = self.warn_rows();
                if rows.len() >= n {
                    return rows;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            self.warn_rows()
        }
    }

    fn endpoint(port: u16) -> NetworkEndpoint {
        NetworkEndpoint {
            host: "127.0.0.1".into(),
            port: Some(port),
            path: "/snap.jpg".into(),
            credential: None,
        }
    }

    /// The snapshot URL of `server`, allowed by a rule or not.
    pub(crate) fn url_source(server: &Server, allowed: bool) -> NetworkSource {
        let port = server.addr.port();
        let rules: Vec<NetworkRule> = if allowed {
            vec![format!("tcp://127.0.0.1:{port}").parse().unwrap()]
        } else {
            Vec::new()
        };
        let policy = NetworkPolicy::new("inst-1", &rules, None, Clock::system());
        NetworkSource::new(
            crate::media::validate::NetworkPlan {
                scheme: crate::media::validate::Scheme::Http,
                endpoint: endpoint(port),
            },
            SourceEnv {
                policy: Arc::new(policy),
                tls: Arc::new(TlsClient::new(Arc::new(
                    crate::state::TlsPinStore::detached(),
                ))),
                config: Arc::new(InstanceConfig::new()),
                device: "cam".into(),
            },
        )
    }

    pub(crate) fn jpeg_reply(body: &[u8]) -> Reply {
        let mut bytes = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: image/jpeg\r\ncontent-length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        bytes.extend_from_slice(body);
        Reply::closed(bytes)
    }

    #[tokio::test]
    async fn a_jpeg_from_the_snapshot_url_is_audited() {
        let server = Server::start(|_| jpeg_reply(&jpeg(7))).await;
        let f = Fixture::new(VideoCodec::H264, Some(url_source(&server, true))).await;
        let member = f.token(&["member"]);
        let (status, mime, body) = f.get(&member, Some("image/jpeg")).await;
        assert_eq!((status, mime.as_str()), (200, "image/jpeg"));
        assert_eq!(body, jpeg(7));
        let head = &server.requests()[0];
        assert!(head.starts_with("GET /snap.jpg "), "{head}");
        assert!(head.to_ascii_lowercase().contains("accept: image/jpeg"));
        let rows = f.wait_rows(1).await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].path, "authz.blob.read:cam");
        assert_eq!(rows[0].decision, "allow");
    }

    #[tokio::test]
    async fn the_network_policy_refuses_the_snapshot_url() {
        let server = Server::start(|_| jpeg_reply(&jpeg(7))).await;
        let f = Fixture::new(VideoCodec::H264, Some(url_source(&server, false))).await;
        let member = f.token(&["member"]);
        let (status, _, _) = f.get(&member, Some("image/jpeg")).await;
        assert_eq!(status, 502);
        assert_eq!(server.requests().len(), 0, "nothing reached the camera");
        assert_eq!(f.warn_rows().len(), 0, "no snapshot, no read row");
    }

    #[tokio::test]
    async fn snapshot_url_fetches_are_bounded() {
        use crate::media::hub::MAX_CONSUMERS;
        use crate::media::snapshot::{Accept, SnapshotError};
        // A camera that answers the head, then never the body.
        let server = Server::start(|_| {
            Reply::open(b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\n".to_vec())
        })
        .await;
        let f = Fixture::new(VideoCodec::H264, Some(url_source(&server, true))).await;
        let media = f.engine.media();
        let held: Vec<_> = (0..MAX_CONSUMERS)
            .map(|_| {
                let media = Arc::clone(&media);
                tokio::spawn(async move { media.snapshot("cam", Accept::ANY).await })
            })
            .collect();
        tokio::time::timeout(Duration::from_secs(5), async {
            while server.requests().len() < MAX_CONSUMERS {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("every fetch reached the camera");
        let refused = media.snapshot("cam", Accept::ANY).await;
        assert!(
            matches!(refused, Err(SnapshotError::Unavailable(_))),
            "{refused:?}"
        );
        for task in held {
            task.abort();
        }
    }

    #[tokio::test]
    async fn mjpeg_answers_its_last_jpeg() {
        let f = Fixture::new(VideoCodec::Mjpeg, None).await;
        f.feed(0, true, &jpeg(1));
        f.feed(3000, true, &jpeg(2));
        let member = f.token(&["member"]);
        let (status, mime, body) = f.get(&member, None).await;
        assert_eq!((status, mime.as_str()), (200, "image/jpeg"));
        assert_eq!(body, jpeg(2));
        let (status, _, _) = f.get(&member, Some("video/mp4")).await;
        assert_eq!(status, 406);
    }

    #[tokio::test]
    async fn h264_answers_a_one_frame_mp4_and_no_jpeg() {
        let f = Fixture::new(VideoCodec::H264, None).await;
        f.feed(0, true, &annex_b(&[SPS, PPS, IDR]));
        f.feed(3000, false, &annex_b(&[P]));
        let member = f.token(&["member"]);
        let (status, _, _) = f.get(&member, Some("image/jpeg")).await;
        assert_eq!(status, 406);
        let (status, mime, body) = f.get(&member, Some("image/*;q=0.9, video/mp4")).await;
        assert_eq!((status, mime.as_str()), (200, "video/mp4"));
        let buf = &mut &body[..];
        mp4_atom::Ftyp::decode(buf).unwrap();
        let moov = mp4_atom::Moov::decode(buf).unwrap();
        assert_eq!(moov.trak.len(), 1);
        let mp4_atom::Codec::Avc1(avc1) = &moov.trak[0].mdia.minf.stbl.stsd.codecs[0] else {
            panic!("not avc1");
        };
        assert_eq!(avc1.avcc.sequence_parameter_sets, [SPS.to_vec()]);
        mp4_atom::Moof::decode(buf).unwrap();
        let mdat = mp4_atom::Mdat::decode(buf).unwrap();
        assert_eq!(buf.len(), 0, "one frame");
        // The IDR (with its in-band parameter sets), length-prefixed.
        assert!(mdat.data.ends_with(&[&[0, 0, 0, 4][..], IDR].concat()));
        assert_eq!(f.wait_rows(1).await.len(), 1, "only the served read");
    }

    #[tokio::test]
    async fn an_on_demand_pipeline_starts_for_a_snapshot() {
        use crate::host_impl::streaming_plugin::oxidhome::plugin::media::PipelineStatus;
        let f = Fixture::with(VideoCodec::Mjpeg, None, ActivationPolicy::OnDemand).await;
        let member = f.token(&["member"]);
        let status = || f.engine.media().pipeline("cam").unwrap().status;
        assert!(matches!(status(), PipelineStatus::Idle));
        let feed = async {
            while matches!(status(), PipelineStatus::Idle) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            f.feed(0, true, &jpeg(5));
        };
        let ((code, mime, body), ()) = tokio::join!(f.get(&member, None), feed);
        assert_eq!((code, mime.as_str()), (200, "image/jpeg"));
        assert_eq!(body, jpeg(5));
    }

    #[tokio::test]
    async fn needs_a_camera_grant() {
        let f = Fixture::new(VideoCodec::Mjpeg, None).await;
        f.feed(0, true, &jpeg(1));
        for role in ["guest", "agent"] {
            let (status, _, _) = f.get(&f.token(&[role]), None).await;
            assert_eq!(status, 403, "{role}");
        }
        assert_eq!(f.warn_rows().len(), 0);
    }

    #[tokio::test]
    async fn no_pipeline_is_not_found() {
        let mut f = Fixture::new(VideoCodec::Mjpeg, None).await;
        f.media.stop("cam");
        let (status, _, _) = f.get(&f.token(&["member"]), None).await;
        assert_eq!(status, 404);
    }
}
