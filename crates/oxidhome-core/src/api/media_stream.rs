//! Phase 9.3: a camera's live stream for browsers, as fMP4 over a
//! WebSocket for Media Source Extensions.
//!
//! `GET /api/v1/devices/{id}/stream/mse` upgrades to a WebSocket that
//! sends, in order:
//!
//! 1. one text frame, `{"mime": "video/mp4; codecs=\"avc1.42c01e,mp4a.40.2\"",
//!    "dropped": [{"track": 1, "codec": "pcm-mulaw", "reason": "..."}]}`:
//!    the type for `MediaSource.addSourceBuffer`, and the tracks left out
//!    (G.711 and other codecs browsers' MSE can't play, extra tracks);
//! 2. one binary frame, the init segment (`ftyp` + `moov`);
//! 3. one binary frame per access unit (`moof` + `mdat`), starting at
//!    the pipeline's cached keyframe ([`crate::media::fmp4`]).
//!
//! The server closes the socket with `1000` when the pipeline stops,
//! `1008` when the caller's access is revoked, `1012` when the stream's
//! parameters change (reconnect for a new init segment), and `1003` /
//! `1011` when its tracks can't be muxed.
//!
//! **Authentication.** A bearer header, or, for browsers (which can't
//! set headers on a WebSocket upgrade), `?tk=` with a stream ticket from
//! `POST /api/v1/devices/{id}/stream/session` (the C6 ticket format,
//! see [`super::ui_ticket`]), good for one stream within 5 minutes.
//!
//! **Authorization.** A stream is a camera read: `blob.read` on the
//! device with the `camera` sensitive category, through
//! [`crate::auth::authorize()`], the same decision as a camera's bytes in
//! state. Checked before the upgrade, then every [`RECHECK`] and on every
//! token revocation or role change ([`TokenStore::policy_changes`])
//! against the token's current roles; a refusal ends the stream. An
//! allowed stream writes a `warn` AUTHZ audit row when it starts and
//! one with its duration when it stops.
//!
//! **Ceilings.** Each stream is one consumer of the pipeline's hub, so
//! the hub's [`MAX_CONSUMERS`](crate::media::hub::MAX_CONSUMERS) per
//! pipeline applies (`503` beyond it), and an `on-demand` pipeline
//! starts with the first stream and stops after its linger once the
//! last one leaves. A slow client loses its queue back to the next
//! keyframe (the hub's byte bound), never buffering without limit.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use axum::Json;
use axum::extract::ws::{CloseFrame, Message, WebSocket, close_code};
use axum::extract::{Path, Request, State, WebSocketUpgrade};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::{Extension, extract::FromRequestParts as _};
use serde::Serialize;
use tokio::sync::watch;

use super::auth::{AuthState, actor_from_record, extract_bearer, require_token};
use super::authz::Forbidden;
use super::server::ApiState;
use super::ui_ticket;
use crate::auth::{Action, Decision, InvocationContext, Principal, Resource, Transport};
use crate::media::fmp4::{MuxError, Muxer, codec_name, unsupported_video};
use crate::media::{Codec, Consumer, MediaError, PipelineView, SubscribeError};
use crate::state::{AuditLog, DeviceRegistry, TokenStore};

/// How often a running stream re-authorizes its caller.
const RECHECK: Duration = Duration::from_mins(1);
/// Longest a frame may take to go out before the stream is ended.
const SEND_TIMEOUT: Duration = Duration::from_secs(15);
/// Longest the close frame may take to go out.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
/// Largest message a client may send: it has nothing to say beyond
/// control frames (at most 125 bytes).
const MAX_CLIENT_MESSAGE: usize = 4 << 10;

/// Why a stream can't start.
#[derive(Debug)]
pub(super) enum StreamError {
    Denied(Forbidden),
    /// No such device pipeline.
    NoPipeline,
    /// The pipeline's video can't go over MSE.
    Unsupported(String),
    /// The pipeline already has its most consumers.
    Full,
    TicketBad,
    TicketExpired,
    /// Not a WebSocket upgrade.
    Upgrade(axum::extract::ws::rejection::WebSocketUpgradeRejection),
    Internal,
}

impl From<Forbidden> for StreamError {
    fn from(f: Forbidden) -> Self {
        Self::Denied(f)
    }
}

impl IntoResponse for StreamError {
    fn into_response(self) -> Response {
        let mut response = match self {
            Self::Denied(f) => return f.into_response(),
            Self::NoPipeline => {
                (StatusCode::NOT_FOUND, "the device has no running media pipeline").into_response()
            }
            Self::Unsupported(why) => (StatusCode::UNSUPPORTED_MEDIA_TYPE, why).into_response(),
            Self::Full => (
                StatusCode::SERVICE_UNAVAILABLE,
                [(header::RETRY_AFTER, "5")],
                "the pipeline already has its most consumers",
            )
                .into_response(),
            Self::TicketBad => (
                StatusCode::BAD_REQUEST,
                "invalid, used or missing `tk`: POST /api/v1/devices/{device_id}/stream/session for a fresh ticket",
            )
                .into_response(),
            Self::TicketExpired => (
                StatusCode::UNAUTHORIZED,
                "ticket expired: POST /api/v1/devices/{device_id}/stream/session for a fresh one",
            )
                .into_response(),
            Self::Upgrade(r) => r.into_response(),
            Self::Internal => (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response(),
        };
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        response
    }
}

/// Authorize a stream of `device` for `ctx`: `blob.read` with the
/// `camera` category, whatever the device's display category (a media
/// stream is camera bytes).
fn decide(ctx: &InvocationContext, devices: &DeviceRegistry, device: &str) -> Decision {
    let class = devices.class_of(device).with_camera_bytes();
    crate::auth::authorize(ctx, Action::BlobRead, &Resource::device(device, class))
}

/// Why `view`'s pipeline can't be streamed over MSE, if it can't. Known
/// before the upgrade from its declared tracks; a network source's
/// tracks are known only once it connected, so its codecs are checked
/// again when the stream starts.
fn refusal(view: &PipelineView) -> Option<String> {
    use crate::host_impl::streaming_plugin::oxidhome::plugin::media::MediaSource;
    let codec = match &view.description.source {
        // `http` / `https` sources are multipart JPEG streams.
        MediaSource::Http(_) | MediaSource::Https(_) => Some(Codec::Mjpeg),
        _ => unsupported_video(&view.params),
    };
    if let Some(c) = codec {
        return Some(MuxError::UnsupportedVideo(c).to_string());
    }
    // No track the muxer would take (G.711 only, audio it can't
    // describe). Video still waiting for its parameter sets isn't
    // refused.
    (!view.params.is_empty() && matches!(Muxer::new(&view.params), Err(MuxError::NoTracks)))
        .then(|| MuxError::NoTracks.to_string())
}

/// The pipeline of `device`, if it can be streamed.
fn streamable(state: &ApiState, device: &str) -> Result<(), StreamError> {
    let view = state
        .engine
        .media()
        .pipeline(device)
        .ok_or(StreamError::NoPipeline)?;
    // A pipeline that ended (failed, or stopped and not yet removed)
    // has nothing to stream.
    if matches!(
        view.status,
        crate::host_impl::streaming_plugin::oxidhome::plugin::media::PipelineStatus::Failed(_)
            | crate::host_impl::streaming_plugin::oxidhome::plugin::media::PipelineStatus::Stopped
    ) {
        return Err(StreamError::NoPipeline);
    }
    match refusal(&view) {
        Some(why) => Err(StreamError::Unsupported(why)),
        None => Ok(()),
    }
}

/// `POST /api/v1/devices/{device_id}/stream/session`: mint a stream
/// ticket for a browser. Bearer-gated, and refused like the stream
/// itself would be (`403`, `404`, `415`), so a browser learns why
/// before it opens the socket. Body: `{"url": ".../stream/mse?tk=…",
/// "expires_ms": …}`; the ticket opens one stream.
pub(super) async fn post_stream_session(
    Extension(ctx): Extension<InvocationContext>,
    State(state): State<ApiState>,
    Path(device): Path<String>,
) -> Result<Response, StreamError> {
    let devices = state.engine.devices();
    decide(&ctx, &devices, &device)
        .into_result()
        .map_err(|required| Forbidden { required })?;
    streamable(&state, &device)?;
    // REST authorities are tokens; the stream re-authorizes against it.
    let token_id = ctx
        .root()
        .authority()
        .token_id()
        .ok_or(StreamError::Internal)?
        .to_owned();
    let now = SystemTime::now();
    let ticket = ui_ticket::issue_stream(&state.engine.ui_ticket_secret(), &token_id, &device, now);
    let url = format!(
        "/api/v1/devices/{}/stream/mse?tk={}",
        super::server::percent_encode_path_segment(&device),
        super::server::percent_encode_query_value(&ticket),
    );
    let expires_ms = now
        .checked_add(ui_ticket::TICKET_TTL)
        .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0);
    let mut response = Json(SessionBody { url, expires_ms }).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

#[derive(Serialize)]
struct SessionBody {
    /// The WebSocket URL, ticket included.
    url: String,
    /// When the ticket expires, ms since the Unix epoch.
    expires_ms: u64,
}

/// The `tk` of a stream request's query, read without decoding (a
/// ticket is plain ASCII) and refused when the query is longer than a
/// ticket can be, before anything is allocated for it.
fn ticket_of(query: Option<&str>) -> Result<Option<&str>, StreamError> {
    let query = query.unwrap_or("");
    if query.len() > ui_ticket::MAX_TICKET_LEN + "tk=".len() {
        return Err(StreamError::TicketBad);
    }
    Ok(query.split('&').find_map(|p| p.strip_prefix("tk=")))
}

/// Route layer of the stream: a request with a bearer header (or with
/// no ticket) goes through [`require_token`] like any authenticated
/// route; one with `?tk=` and no bearer reaches the handler, which
/// verifies the ticket.
pub(super) async fn bearer_or_ticket(
    State(auth): State<AuthState>,
    req: Request,
    next: Next,
) -> Response {
    let ticket = req
        .uri()
        .query()
        .is_some_and(|q| q.split('&').any(|p| p.starts_with("tk=")));
    if ticket && extract_bearer(&req).is_none() {
        next.run(req).await
    } else {
        require_token(State(auth), req, next).await
    }
}

/// `GET /api/v1/devices/{device_id}/stream/mse`: see the module docs.
pub(super) async fn get_stream_mse(
    State(state): State<ApiState>,
    Path(device): Path<String>,
    req: Request,
) -> Result<Response, StreamError> {
    let (mut parts, _) = req.into_parts();
    // A request that isn't a WebSocket handshake is refused first
    // (axum's 4xx), as on the event tail, and doesn't spend a ticket.
    let upgrade = WebSocketUpgrade::from_request_parts(&mut parts, &())
        .await
        .map_err(StreamError::Upgrade)?
        // Clients send nothing but control frames.
        .max_message_size(MAX_CLIENT_MESSAGE)
        .max_frame_size(MAX_CLIENT_MESSAGE);
    // Subscribed before the caller's roles are read, so a change after
    // that read is seen by the stream.
    let mut policy = state.engine.auth_tokens().policy_changes();
    policy.borrow_and_update();
    let bearer_ctx = parts.extensions.get::<InvocationContext>().cloned();
    let (ctx, token_id) = match bearer_ctx {
        Some(ctx) => {
            let token_id = ctx
                .root()
                .authority()
                .token_id()
                .ok_or(StreamError::Internal)?
                .to_owned();
            (ctx, token_id)
        }
        None => ticket_ctx(&state, &device, ticket_of(parts.uri.query())?).await?,
    };
    let engine = &state.engine;
    let devices = engine.devices();
    let decision = decide(&ctx, &devices, &device);
    if !decision.allow {
        return Err(StreamError::Denied(Forbidden {
            required: decision.reason.audit_label().unwrap_or("no-permit"),
        }));
    }
    streamable(&state, &device)?;
    let consumer = match engine.media().subscribe(&device) {
        Ok(c) => c,
        Err(MediaError::Subscribe(SubscribeError::TooManyConsumers)) => {
            return Err(StreamError::Full);
        }
        Err(_) => return Err(StreamError::NoPipeline),
    };
    let session = Session {
        tokens: engine.auth_tokens(),
        devices,
        audit: engine.audit_log(),
        ctx,
        token_id,
        device,
    };
    Ok(upgrade.on_upgrade(move |socket| session.run(socket, consumer, decision, policy)))
}

/// Verify a stream ticket for `device`, spend it, and build the
/// invocation of the token that minted it.
async fn ticket_ctx(
    state: &ApiState,
    device: &str,
    raw: Option<&str>,
) -> Result<(InvocationContext, String), StreamError> {
    let raw = raw.ok_or(StreamError::TicketBad)?;
    let now = SystemTime::now();
    let ticket = match ui_ticket::verify_stream(&state.engine.ui_ticket_secret(), raw, now) {
        Ok(t) => t,
        Err(ui_ticket::TicketError::Bad) => return Err(StreamError::TicketBad),
        Err(ui_ticket::TicketError::Expired) => return Err(StreamError::TicketExpired),
    };
    if ticket.device != device || !state.spent_tickets.spend(raw, ticket.expiry_ms, now) {
        return Err(StreamError::TicketBad);
    }
    let tokens = state.engine.auth_tokens();
    let token_id = ticket.token_id;
    let id = token_id.clone();
    let ctx = tokio::task::spawn_blocking(move || current_ctx(&tokens, &id))
        .await
        .map_err(|_| StreamError::Internal)?
        // A token revoked since it minted the ticket.
        .ok_or(StreamError::TicketBad)?;
    Ok((ctx, token_id))
}

/// The invocation of token `token_id` as it stands now: its current
/// roles, `None` once it is revoked or gone. Blocks on the database.
fn current_ctx(tokens: &TokenStore, token_id: &str) -> Option<InvocationContext> {
    let rec = tokens.get(token_id).ok().flatten()?;
    if rec.revoked_ms.is_some() {
        return None;
    }
    let actor = actor_from_record(&rec, tokens);
    Some(InvocationContext::external(Principal::token(
        actor.kind(),
        &actor,
        Transport::Rest,
    )))
}

/// Write a stream's start row (`decision`) or end row (`ended`), off
/// the async workers, best-effort like every camera byte release.
async fn record(
    audit: &Arc<AuditLog>,
    ctx: &InvocationContext,
    device: &str,
    decision: Option<&Decision>,
    ended: Option<(Duration, &'static str)>,
) {
    let (audit, ctx, device) = (Arc::clone(audit), ctx.clone(), device.to_owned());
    let decision = decision.cloned();
    let written = tokio::task::spawn_blocking(move || match (decision, ended) {
        (Some(d), _) => {
            crate::auth::sensitive::record(&audit, &ctx, Action::BlobRead, &device, &d).map(drop)
        }
        (None, Some((duration, why))) => {
            crate::auth::sensitive::record_stream_end(&audit, &ctx, &device, duration, why)
                .map(drop)
        }
        (None, None) => Ok(()),
    })
    .await;
    if !matches!(written, Ok(Ok(()))) {
        tracing::error!(
            target: "auth.sensitive",
            "recording a camera stream's audit row failed"
        );
    }
}

/// A running stream.
struct Session {
    tokens: Arc<TokenStore>,
    devices: Arc<DeviceRegistry>,
    audit: Arc<AuditLog>,
    /// The invocation the audit rows carry.
    ctx: InvocationContext,
    /// What the stream re-authorizes against.
    token_id: String,
    device: String,
}

/// How a stream ended: the close frame and the audit row's reason.
struct End {
    code: u16,
    reason: &'static str,
}

impl End {
    const CLIENT: Self = Self {
        code: close_code::NORMAL,
        reason: "client closed",
    };
    const STOPPED: Self = Self {
        code: close_code::NORMAL,
        reason: "pipeline stopped",
    };
    const REVOKED: Self = Self {
        code: close_code::POLICY,
        reason: "access revoked",
    };
    const CHANGED: Self = Self {
        code: close_code::RESTART,
        reason: "stream parameters changed; reconnect",
    };
    const SEND: Self = Self {
        code: close_code::ERROR,
        reason: "send failed or timed out",
    };
}

impl Session {
    async fn run(
        self,
        mut socket: WebSocket,
        mut consumer: Consumer,
        decision: Decision,
        policy: watch::Receiver<u64>,
    ) {
        record(&self.audit, &self.ctx, &self.device, Some(&decision), None).await;
        let started = Instant::now();
        let (end, detail) = self.stream(&mut socket, &mut consumer, policy).await;
        // Detach before the close handshake: a lingering client
        // mustn't keep the pipeline wanted.
        drop(consumer);
        // A client that stopped reading gets no close frame; one that
        // closed gets its close echoed (queued by the socket, flushed
        // here); others get one. Never waited on for long.
        if end.reason == End::CLIENT.reason {
            let _ = tokio::time::timeout(CLOSE_TIMEOUT, futures_util::SinkExt::close(&mut socket))
                .await;
        } else if end.reason != End::SEND.reason {
            let reason = detail.unwrap_or_else(|| end.reason.to_owned());
            let close = socket.send(Message::Close(Some(CloseFrame {
                code: end.code,
                reason: truncate(&reason, 120).into(),
            })));
            let _ = tokio::time::timeout(CLOSE_TIMEOUT, close).await;
        }
        record(
            &self.audit,
            &self.ctx,
            &self.device,
            None,
            Some((started.elapsed(), end.reason)),
        )
        .await;
    }

    /// Whether the token may still stream the device.
    async fn allowed(&self) -> bool {
        let (tokens, id) = (Arc::clone(&self.tokens), self.token_id.clone());
        let Ok(Some(ctx)) = tokio::task::spawn_blocking(move || current_ctx(&tokens, &id)).await
        else {
            return false;
        };
        decide(&ctx, &self.devices, &self.device).allow
    }

    /// Stream until it ends; how, with a detail for the close frame.
    async fn stream(
        &self,
        socket: &mut WebSocket,
        consumer: &mut Consumer,
        mut policy: watch::Receiver<u64>,
    ) -> (End, Option<String>) {
        let mut recheck = tokio::time::interval_at(tokio::time::Instant::now() + RECHECK, RECHECK);
        // Ticks missed during a slow send don't pile up into a burst
        // of database reads.
        recheck.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Checked once more as the stream starts: a revocation between
        // the upgrade's check and here would otherwise wait for the
        // next tick (a bearer's roles were read before the watch was).
        policy.borrow_and_update();
        if !self.allowed().await {
            return (End::REVOKED, None);
        }
        let mut muxer: Option<Muxer> = None;
        loop {
            tokio::select! {
                unit = consumer.recv() => {
                    let Some(unit) = unit else { return (End::STOPPED, None) };
                    let mut out = Vec::new();
                    if muxer.is_none() {
                        // The first unit, a keyframe, set the tracks'
                        // parameter sets.
                        match start(&consumer.params()) {
                            Ok((m, hello, init)) => {
                                out.push(Message::Text(hello.into()));
                                out.push(Message::Binary(init.into()));
                                muxer = Some(m);
                            }
                            Err(e) => {
                                let code = match e {
                                    MuxError::UnsupportedVideo(_) | MuxError::NoTracks => {
                                        close_code::UNSUPPORTED
                                    }
                                    _ => close_code::ERROR,
                                };
                                return (End { code, reason: "can't mux the stream" }, Some(e.to_string()));
                            }
                        }
                    } else if unit.keyframe
                        && muxer.as_ref().is_some_and(|m| !m.matches(&consumer.params()))
                    {
                        return (End::CHANGED, None);
                    }
                    let Some(m) = muxer.as_mut() else { continue };
                    match m.push(unit) {
                        Ok(Some(fragment)) => out.push(Message::Binary(fragment.into())),
                        Ok(None) => {}
                        Err(e) => {
                            return (
                                End { code: close_code::ERROR, reason: "can't mux the stream" },
                                Some(e.to_string()),
                            );
                        }
                    }
                    for msg in out {
                        // A client that stops reading mustn't hold the
                        // pipeline (and skip re-checks) forever.
                        let sent = tokio::time::timeout(SEND_TIMEOUT, socket.send(msg)).await;
                        if !matches!(sent, Ok(Ok(()))) {
                            return (End::SEND, None);
                        }
                    }
                }
                _ = recheck.tick() => {
                    if !self.allowed().await {
                        return (End::REVOKED, None);
                    }
                }
                Ok(()) = policy.changed() => {
                    if !self.allowed().await {
                        return (End::REVOKED, None);
                    }
                }
                msg = socket.recv() => match msg {
                    None | Some(Err(_) | Ok(Message::Close(_))) => return (End::CLIENT, None),
                    // Pings are answered by axum; anything else is ignored.
                    Some(Ok(_)) => {}
                },
            }
        }
    }
}

/// The muxer for `params`, the first text frame and the init segment.
fn start(params: &[crate::media::CodecParams]) -> Result<(Muxer, String, Vec<u8>), MuxError> {
    let muxer = Muxer::new(params)?;
    let init = muxer.init_segment()?;
    let dropped: Vec<Dropped> = muxer
        .dropped()
        .iter()
        .map(|&(track, codec, reason)| Dropped {
            track,
            codec: codec_name(codec),
            reason,
        })
        .collect();
    let hello = serde_json::to_string(&Hello {
        mime: muxer.mime(),
        dropped,
    })
    .unwrap_or_default();
    Ok((muxer, hello, init))
}

/// The first text frame.
#[derive(Serialize)]
struct Hello {
    mime: String,
    dropped: Vec<Dropped>,
}

#[derive(Serialize)]
struct Dropped {
    track: u8,
    codec: &'static str,
    reason: &'static str,
}

/// At most `max` bytes of `s`, on a char boundary (close reasons are
/// limited to 123 bytes).
fn truncate(s: &str, max: usize) -> String {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Engine;
    use crate::clock::Clock;
    use crate::host_impl::streaming_plugin::oxidhome::plugin::media::{
        ActivationPolicy, AudioCodec, MediaCodec, MediaPipeline, MediaSource, PipeFormat,
        PipeTrack, PluginPipeConfig, VideoCodec,
    };
    use crate::media::hub::MAX_CONSUMERS;
    use crate::media::pipeline::MediaState;
    use crate::media::validate::validate_pipeline;
    use crate::state::AuditQuery;
    use futures_util::StreamExt as _;
    use mp4_atom::Decode as _;
    use std::net::SocketAddr;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
    use tokio_tungstenite::tungstenite::{self, Message as WsMessage};

    type Ws = tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >;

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

    /// How the hub stores `nals`: each preceded by its 4-byte length.
    fn length_prefixed(nals: &[&[u8]]) -> Vec<u8> {
        nals.iter()
            .flat_map(|n| [&u32::try_from(n.len()).unwrap().to_be_bytes()[..], n].concat())
            .collect()
    }

    fn track(codec: MediaCodec) -> PipeTrack {
        PipeTrack {
            format: PipeFormat::ElementaryStream,
            codec,
            clock_rate: None,
            sample_rate: None,
            channels: None,
        }
    }

    struct Fixture {
        engine: Engine,
        addr: SocketAddr,
        media: MediaState,
    }

    impl Fixture {
        async fn new(video: VideoCodec, activation: ActivationPolicy) -> Self {
            let engine = Engine::new().expect("engine");
            let mut media = MediaState::new(engine.media(), Arc::new(tokio::sync::Notify::new()));
            let description = MediaPipeline {
                source: MediaSource::PluginPipe(PluginPipeConfig {
                    tracks: vec![
                        track(MediaCodec::Video(video)),
                        track(MediaCodec::Audio(AudioCodec::PcmMulaw)),
                    ],
                }),
                steps: Vec::new(),
                sinks: Vec::new(),
                activation,
                snapshot: None,
            };
            let plan = validate_pipeline(&description).expect("valid");
            media
                .start("cam", description, plan, None, None, Clock::system())
                .expect("started");
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let router = super::super::build_router(engine.clone());
            tokio::spawn(async move { axum::serve(listener, router).await });
            Self {
                engine,
                addr,
                media,
            }
        }

        fn token(&self, roles: &[&str]) -> crate::state::IssuedToken {
            self.engine.auth_tokens().create("t", roles).expect("token")
        }

        fn feed(&self, track: u8, pts: u64, key: bool, data: &[u8]) {
            self.media
                .get("cam")
                .unwrap()
                .feed(track, Some((pts, key)), data)
                .expect("fed");
        }

        /// The cached group: an IDR and a P frame, plus a G.711 frame.
        fn feed_gop(&self) {
            self.feed(0, 0, true, &annex_b(&[SPS, PPS, IDR]));
            self.feed(1, 0, true, &[0xff; 160]);
            self.feed(0, 3000, false, &annex_b(&[P]));
        }

        async fn ws(&self, query: &str, bearer: Option<&str>) -> Result<Ws, tungstenite::Error> {
            let mut req = format!("ws://{}/api/v1/devices/cam/stream/mse{query}", self.addr)
                .into_client_request()
                .unwrap();
            if let Some(b) = bearer {
                req.headers_mut()
                    .insert("authorization", format!("Bearer {b}").parse().unwrap());
            }
            tokio_tungstenite::connect_async(req)
                .await
                .map(|(ws, _)| ws)
        }

        async fn session(&self, bearer: &str) -> (u16, serde_json::Value) {
            post(self.addr, "/api/v1/devices/cam/stream/session", bearer).await
        }

        fn warn_rows(&self) -> Vec<crate::state::AuditEntry> {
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
    }

    /// A bare HTTP/1.1 POST: status and JSON body (or `null`).
    async fn post(addr: SocketAddr, path: &str, bearer: &str) -> (u16, serde_json::Value) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "POST {path} HTTP/1.1\r\nhost: x\r\nauthorization: Bearer {bearer}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        let text = String::from_utf8_lossy(&out);
        let status = text[9..12].parse().unwrap();
        let body = text.split("\r\n\r\n").nth(1).unwrap_or("");
        (
            status,
            serde_json::from_str(body).unwrap_or(serde_json::Value::Null),
        )
    }

    fn status(err: tungstenite::Error) -> u16 {
        match err {
            tungstenite::Error::Http(resp) => resp.status().as_u16(),
            other => panic!("not an HTTP refusal: {other}"),
        }
    }

    async fn next(ws: &mut Ws) -> WsMessage {
        tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("a frame in time")
            .expect("open")
            .expect("frame")
    }

    async fn close_code(ws: &mut Ws) -> u16 {
        loop {
            match next(ws).await {
                WsMessage::Close(Some(f)) => return f.code.into(),
                WsMessage::Close(None) => return 1005,
                _ => {}
            }
        }
    }

    #[tokio::test]
    async fn streams_from_the_cached_keyframe_without_g711() {
        let f = Fixture::new(VideoCodec::H264, ActivationPolicy::Always).await;
        f.feed_gop();
        let member = f.token(&["member"]);
        let mut ws = f.ws("", Some(&member.plaintext)).await.expect("upgraded");

        let WsMessage::Text(hello) = next(&mut ws).await else {
            panic!("first frame isn't text");
        };
        let hello: serde_json::Value = serde_json::from_str(&hello).unwrap();
        assert_eq!(hello["mime"], "video/mp4; codecs=\"avc1.42c00a\"");
        assert_eq!(hello["dropped"][0]["track"], 1);
        assert_eq!(hello["dropped"][0]["codec"], "pcm-mulaw");
        assert!(
            hello["dropped"][0]["reason"]
                .as_str()
                .unwrap()
                .contains("MSE")
        );

        let WsMessage::Binary(init) = next(&mut ws).await else {
            panic!("no init segment");
        };
        let buf = &mut &init[..];
        mp4_atom::Ftyp::decode(buf).unwrap();
        let moov = mp4_atom::Moov::decode(buf).unwrap();
        assert_eq!(moov.trak.len(), 1);

        // The cached IDR went out once the cached P frame gave its
        // duration: fast start, no wait for the next keyframe.
        let WsMessage::Binary(frag) = next(&mut ws).await else {
            panic!("no fragment");
        };
        let buf = &mut &frag[..];
        let header = mp4_atom::Moof::decode(buf).unwrap();
        let mdat = mp4_atom::Mdat::decode(buf).unwrap();
        assert_eq!(mdat.data, length_prefixed(&[SPS, PPS, IDR]));
        assert_eq!(
            header.traf[0].trun[0].samples.get(0).unwrap().duration,
            Some(3000)
        );
        // Live units follow.
        f.feed(0, 6000, false, &annex_b(&[P]));
        let WsMessage::Binary(frag) = next(&mut ws).await else {
            panic!("no fragment");
        };
        let buf = &mut &frag[..];
        mp4_atom::Moof::decode(buf).unwrap();
        assert_eq!(
            mp4_atom::Mdat::decode(buf).unwrap().data,
            length_prefixed(&[P])
        );

        ws.close(None).await.unwrap();
        // One warn row at the start, one with the duration at the end.
        let rows = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let rows = f.warn_rows();
                if rows.len() >= 2 {
                    return rows;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("two warn rows");
        assert!(rows.iter().all(|r| r.path == "authz.blob.read:cam"));
        assert!(
            rows.iter()
                .any(|r| r.required_scope.as_deref() == Some("sensitive:camera"))
        );
        assert!(rows.iter().any(|r| {
            r.execution_outcome
                .as_deref()
                .is_some_and(|o| o.starts_with("ended after") && o.ends_with("client closed"))
        }));
        assert_eq!(rows[0].call_id, rows[1].call_id);
    }

    #[tokio::test]
    async fn needs_a_camera_grant() {
        let f = Fixture::new(VideoCodec::H264, ActivationPolicy::Always).await;
        // `guest` can't read blobs at all; a role that can, without the
        // camera category, can't read camera ones.
        let guest = f.token(&["guest"]);
        f.engine
            .auth_tokens()
            .create_role("viewer", br#"[{"actions":["blob.read"]}]"#)
            .unwrap();
        let viewer = f.token(&["viewer"]);
        for t in [&guest, &viewer] {
            assert_eq!(status(f.ws("", Some(&t.plaintext)).await.unwrap_err()), 403);
            assert_eq!(f.session(&t.plaintext).await.0, 403);
        }
        f.engine
            .auth_tokens()
            .create_role(
                "camera",
                br#"[{"actions":["blob.read"],"category":["camera"]}]"#,
            )
            .unwrap();
        let camera = f.token(&["camera"]);
        assert!(f.ws("", Some(&camera.plaintext)).await.is_ok());
        let admin = f.token(&["admin"]);
        assert!(f.ws("", Some(&admin.plaintext)).await.is_ok());
        // No credential at all.
        assert_eq!(status(f.ws("", None).await.unwrap_err()), 401);
    }

    #[tokio::test]
    async fn a_ticket_opens_one_stream() {
        let f = Fixture::new(VideoCodec::H264, ActivationPolicy::Always).await;
        f.feed_gop();
        let member = f.token(&["member"]);
        let (code, body) = f.session(&member.plaintext).await;
        assert_eq!(code, 200);
        let url = body["url"].as_str().unwrap();
        let query = &url[url.find('?').unwrap()..];
        let mut ws = f.ws(query, None).await.expect("ticket accepted");
        assert!(matches!(next(&mut ws).await, WsMessage::Text(_)));
        // Used.
        assert_eq!(status(f.ws(query, None).await.unwrap_err()), 400);
        // Expired, and for another device.
        let secret = f.engine.ui_ticket_secret();
        let old = SystemTime::now() - ui_ticket::TICKET_TTL - Duration::from_secs(1);
        let expired = ui_ticket::issue_stream(&secret, &member.id, "cam", old);
        assert_eq!(
            status(f.ws(&format!("?tk={expired}"), None).await.unwrap_err()),
            401
        );
        let other = ui_ticket::issue_stream(&secret, &member.id, "other", SystemTime::now());
        assert_eq!(
            status(f.ws(&format!("?tk={other}"), None).await.unwrap_err()),
            400
        );
        // A plugin-UI ticket isn't a stream ticket.
        let ui = ui_ticket::issue(&secret, &member.id, "cam", SystemTime::now());
        assert_eq!(
            status(f.ws(&format!("?tk={ui}"), None).await.unwrap_err()),
            400
        );
        // A ticket of a token revoked since is refused.
        let (_, body) = f.session(&member.plaintext).await;
        let url = body["url"].as_str().unwrap().to_owned();
        f.engine.auth_tokens().revoke(&member.id).unwrap();
        let query = &url[url.find('?').unwrap()..];
        assert_eq!(status(f.ws(query, None).await.unwrap_err()), 400);
        // The open stream ends with the revocation.
        assert_eq!(close_code(&mut ws).await, close_code::POLICY);
    }

    #[tokio::test]
    async fn losing_the_camera_grant_ends_the_stream() {
        let f = Fixture::new(VideoCodec::H264, ActivationPolicy::Always).await;
        f.feed_gop();
        let tokens = f.engine.auth_tokens();
        tokens
            .create_role(
                "cam",
                br#"[{"actions":["blob.read"],"category":["camera"]}]"#,
            )
            .unwrap();
        let t = f.token(&["cam"]);
        let mut ws = f.ws("", Some(&t.plaintext)).await.unwrap();
        assert!(matches!(next(&mut ws).await, WsMessage::Text(_)));
        let (_, body) = f.session(&t.plaintext).await;
        let url = body["url"].as_str().unwrap().to_owned();
        tokens
            .update_role("cam", br#"[{"actions":["blob.read"]}]"#)
            .unwrap();
        assert_eq!(close_code(&mut ws).await, close_code::POLICY);
        // A ticket minted before is checked against the roles now.
        let query = &url[url.find('?').unwrap()..];
        assert_eq!(status(f.ws(query, None).await.unwrap_err()), 403);
        tokio::time::timeout(Duration::from_secs(5), async {
            while !f.warn_rows().iter().any(|r| {
                r.execution_outcome
                    .as_deref()
                    .is_some_and(|o| o.ends_with("access revoked"))
            }) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("an end row");
    }

    #[tokio::test]
    async fn the_consumer_cap_holds() {
        let f = Fixture::new(VideoCodec::H264, ActivationPolicy::Always).await;
        let member = f.token(&["member"]);
        let held: Vec<_> = (0..MAX_CONSUMERS)
            .map(|_| f.engine.media().subscribe("cam").unwrap())
            .collect();
        assert_eq!(
            status(f.ws("", Some(&member.plaintext)).await.unwrap_err()),
            503
        );
        drop(held);
        assert!(f.ws("", Some(&member.plaintext)).await.is_ok());
    }

    #[tokio::test]
    async fn mjpeg_is_refused_before_the_upgrade() {
        let f = Fixture::new(VideoCodec::Mjpeg, ActivationPolicy::Always).await;
        let member = f.token(&["member"]);
        assert_eq!(
            status(f.ws("", Some(&member.plaintext)).await.unwrap_err()),
            415
        );
        assert_eq!(f.session(&member.plaintext).await.0, 415);
    }

    #[tokio::test]
    async fn an_unplayable_pipeline_is_refused_before_the_upgrade() {
        let engine = Engine::new().expect("engine");
        let mut media = MediaState::new(engine.media(), Arc::new(tokio::sync::Notify::new()));
        let description = MediaPipeline {
            source: MediaSource::PluginPipe(PluginPipeConfig {
                tracks: vec![track(MediaCodec::Audio(AudioCodec::PcmAlaw))],
            }),
            steps: Vec::new(),
            sinks: Vec::new(),
            activation: ActivationPolicy::Always,
            snapshot: None,
        };
        let plan = validate_pipeline(&description).unwrap();
        media
            .start("cam", description, plan, None, None, Clock::system())
            .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = super::super::build_router(engine.clone());
        tokio::spawn(async move { axum::serve(listener, router).await });
        let member = engine.auth_tokens().create("t", &["member"]).unwrap();
        assert_eq!(
            post(
                addr,
                "/api/v1/devices/cam/stream/session",
                &member.plaintext
            )
            .await
            .0,
            415
        );
    }

    #[tokio::test]
    async fn audio_the_muxer_cant_describe_is_refused_before_the_upgrade() {
        let engine = Engine::new().expect("engine");
        let mut media = MediaState::new(engine.media(), Arc::new(tokio::sync::Notify::new()));
        let description = MediaPipeline {
            source: MediaSource::PluginPipe(PluginPipeConfig {
                tracks: vec![PipeTrack {
                    // No AAC channel configuration for 7.
                    format: PipeFormat::Rtp,
                    clock_rate: Some(16_000),
                    sample_rate: Some(16_000),
                    channels: Some(7),
                    ..track(MediaCodec::Audio(AudioCodec::Aac))
                }],
            }),
            steps: Vec::new(),
            sinks: Vec::new(),
            activation: ActivationPolicy::Always,
            snapshot: None,
        };
        let plan = validate_pipeline(&description).unwrap();
        media
            .start("cam", description, plan, None, None, Clock::system())
            .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = super::super::build_router(engine.clone());
        tokio::spawn(async move { axum::serve(listener, router).await });
        let member = engine.auth_tokens().create("t", &["member"]).unwrap();
        assert_eq!(
            post(
                addr,
                "/api/v1/devices/cam/stream/session",
                &member.plaintext
            )
            .await
            .0,
            415
        );
    }

    #[tokio::test]
    async fn the_first_viewer_starts_an_on_demand_pipeline() {
        use crate::host_impl::streaming_plugin::oxidhome::plugin::media::PipelineStatus;
        let f = Fixture::new(VideoCodec::H264, ActivationPolicy::OnDemand).await;
        let member = f.token(&["member"]);
        let status = || f.engine.media().pipeline("cam").unwrap().status;
        assert!(matches!(status(), PipelineStatus::Idle));
        let ws = f.ws("", Some(&member.plaintext)).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while matches!(status(), PipelineStatus::Idle) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("woken");
        drop(ws);
    }

    #[tokio::test]
    async fn new_parameters_and_a_stop_close_the_stream() {
        let mut f = Fixture::new(VideoCodec::H264, ActivationPolicy::Always).await;
        f.feed_gop();
        let member = f.token(&["member"]);
        let mut ws = f.ws("", Some(&member.plaintext)).await.unwrap();
        assert!(matches!(next(&mut ws).await, WsMessage::Text(_)));
        // A 320x240 SPS: the init segment is stale.
        let other: &[u8] = &[
            0x67, 0x42, 0xc0, 0x0b, 0xd9, 0x01, 0x41, 0xfb, 0x01, 0x10, 0x00, 0x00, 0x03, 0x00,
            0x10, 0x00, 0x00, 0x03, 0x01, 0x40, 0xf1, 0x42, 0xa4, 0x80,
        ];
        f.feed(0, 9000, true, &annex_b(&[other, PPS, IDR]));
        assert_eq!(close_code(&mut ws).await, close_code::RESTART);

        let mut ws = f.ws("", Some(&member.plaintext)).await.unwrap();
        assert!(matches!(next(&mut ws).await, WsMessage::Text(_)));
        assert!(f.media.stop("cam"));
        assert_eq!(close_code(&mut ws).await, close_code::NORMAL);
        // An ended pipeline mints no ticket and opens no stream.
        assert_eq!(f.session(&member.plaintext).await.0, 404);
        assert_eq!(
            status(f.ws("", Some(&member.plaintext)).await.unwrap_err()),
            404
        );
    }

    #[tokio::test]
    async fn a_plain_request_is_refused_without_spending_the_ticket() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let f = Fixture::new(VideoCodec::H264, ActivationPolicy::Always).await;
        let member = f.token(&["member"]);
        let (_, body) = f.session(&member.plaintext).await;
        let url = body["url"].as_str().unwrap().to_owned();
        let mut s = tokio::net::TcpStream::connect(f.addr).await.unwrap();
        s.write_all(
            format!("GET {url} HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        let head = String::from_utf8_lossy(&out);
        assert!(head.starts_with("HTTP/1.1 400"), "{head}");
        let query = &url[url.find('?').unwrap()..];
        assert!(f.ws(query, None).await.is_ok());
        // A query longer than any ticket is refused outright.
        let long = format!("?tk={}", "a".repeat(ui_ticket::MAX_TICKET_LEN + 1));
        assert_eq!(status(f.ws(&long, None).await.unwrap_err()), 400);
    }

    #[tokio::test]
    async fn a_client_close_is_echoed() {
        let f = Fixture::new(VideoCodec::H264, ActivationPolicy::Always).await;
        f.feed_gop();
        let member = f.token(&["member"]);
        let mut ws = f.ws("", Some(&member.plaintext)).await.unwrap();
        assert!(matches!(next(&mut ws).await, WsMessage::Text(_)));
        ws.close(None).await.unwrap();
        assert_eq!(close_code(&mut ws).await, 1005);
    }

    #[tokio::test]
    async fn an_upgrade_is_audited_as_allowed() {
        let f = Fixture::new(VideoCodec::H264, ActivationPolicy::Always).await;
        let member = f.token(&["member"]);
        let _ws = f.ws("", Some(&member.plaintext)).await.unwrap();
        let rows = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let rows = f
                    .engine
                    .audit_log()
                    .query(
                        &AuditQuery {
                            path: Some("/api/v1/devices/cam/stream/mse".into()),
                            ..Default::default()
                        },
                        10,
                    )
                    .unwrap();
                if rows.iter().any(|r| r.decision != "pending") {
                    return rows;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("a finalized row");
        assert!(
            rows.iter()
                .any(|r| r.status == 101 && r.decision == "allow")
        );
    }

    #[tokio::test]
    async fn no_pipeline_is_not_found() {
        let f = Fixture::new(VideoCodec::H264, ActivationPolicy::Always).await;
        let member = f.token(&["member"]);
        let req = format!("ws://{}/api/v1/devices/nope/stream/mse", f.addr);
        let mut req = req.into_client_request().unwrap();
        req.headers_mut().insert(
            "authorization",
            format!("Bearer {}", member.plaintext).parse().unwrap(),
        );
        let err = tokio_tungstenite::connect_async(req).await.unwrap_err();
        assert_eq!(status(err), 404);
    }
}
