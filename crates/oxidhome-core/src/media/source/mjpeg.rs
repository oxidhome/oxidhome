//! `media-source::http` / `https`: MJPEG, a `multipart/x-mixed-replace`
//! stream of JPEGs, over HTTP/1.1.
//!
//! - **Connections.** Each request takes the `wasi:http` client's
//!   connect path ([`crate::runtime::network::open_http`]): the host
//!   checks the addresses ([`super`]), connects to the checked IP and, for
//!   `https`, verifies the certificate as for `wasi:http`. A LAN device's
//!   self-signed certificate is trusted on first use and pinned by the
//!   device id (`key:<device-id>`), so the pin follows the camera to any
//!   address.
//! - **Redirects.** At most [`MAX_REDIRECTS`](crate::native_policy::endpoint::MAX_REDIRECTS), each a new request whose
//!   addresses are checked again; never from `https` to `http`, to
//!   another scheme, or to a URL with userinfo. The credentials and the
//!   device's pin go to the endpoint's own origin only.
//! - **Auth.** Challenge-driven: no request carries credentials at
//!   first. A `401` from the endpoint's origin, when the endpoint names
//!   credentials (read at connect time), is answered once with basic or
//!   digest as its `WWW-Authenticate` asks (digest when it offers both);
//!   a second `401` fails the pipeline. Once a redirect left the origin,
//!   no request carries them again.
//! - **Parts.** Each part's body is at most [`MAX_PART_BYTES`] (by its
//!   `Content-Length` or, without one, up to the next boundary, so such
//!   a part is published when the next one starts), and its
//!   header block at most [`MAX_PART_HEAD_BYTES`]; more fails the
//!   pipeline, as do a malformed boundary line or part header and the
//!   closing boundary. A part that isn't a JPEG is dropped and the stream
//!   goes on.
//! - **Timing.** Each JPEG is stamped with its arrival time on a 90 kHz
//!   clock, counted from the start of the connect.

use std::convert::Infallible;
use std::pin::{Pin, pin};

use bytes::{Buf as _, Bytes, BytesMut};
use http::header::{
    ACCEPT, AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, HOST, LOCATION, WWW_AUTHENTICATE,
};
use http::{HeaderMap, HeaderValue, StatusCode};
use http_body_util::{BodyExt as _, Empty};
use tokio::time::Instant;

use super::{CONNECT_TIMEOUT, NetworkSource};
use crate::media::hub::{Codec, Hub};
use crate::media::ingest::TrackIngest;
use crate::media::validate::{Framing, Scheme, TrackPlan, VIDEO_CLOCK_HZ};
use crate::native_policy::endpoint::{check_redirect, validate_endpoint};
use crate::runtime::network::{
    Http1Connection, Use, check_response_head, checked_addresses, hyper_error, open_http,
};
use crate::state::tls_pins::PinKey;

/// Most bytes of one part's body (one JPEG).
pub const MAX_PART_BYTES: usize = 8 << 20;
/// Most bytes of a snapshot from the camera's own URL (Kasa's limit).
pub const MAX_SNAPSHOT_BYTES: usize = 4 << 20;
/// Most bytes of one part's header block.
pub const MAX_PART_HEAD_BYTES: usize = 8 * 1024;
/// Longest multipart boundary (RFC 2046).
const MAX_BOUNDARY_LEN: usize = 70;
/// Most bytes after a boundary on its line (RFC 2046 transport padding).
const MAX_BOUNDARY_PADDING: usize = 256;

/// One request's connection and response.
struct Exchange {
    /// Kept while the body streams.
    _sender: hyper::client::conn::http1::SendRequest<Empty<Bytes>>,
    /// Driven while the body streams; `None` once it ended.
    conn: Option<Pin<Box<Http1Connection<Empty<Bytes>>>>>,
    response: http::Response<hyper::body::Incoming>,
}

/// Where a request goes.
#[derive(Debug, Clone)]
struct Target {
    tls: bool,
    /// A DNS name or an IP literal, IPv6 without brackets.
    host: String,
    port: u16,
    /// Path and query.
    path: String,
}

impl Target {
    fn scheme(&self) -> &'static str {
        if self.tls { "https" } else { "http" }
    }

    /// `host[:port]` as the `Host` header names it.
    fn authority(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let default = if self.tls { 443 } else { 80 };
        if self.port == default {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }

    /// `scheme://authority`: what audit rows and reasons name (never the
    /// path, which may carry a token).
    fn origin(&self) -> String {
        format!("{}://{}", self.scheme(), self.authority())
    }

    fn same_origin(&self, other: &Self) -> bool {
        self.tls == other.tls
            && self.port == other.port
            && self.host.eq_ignore_ascii_case(&other.host)
    }
}

/// Connect and feed `hub`; why the source stopped.
pub(super) async fn run(source: &NetworkSource, hub: &Hub) -> String {
    match stream(source, hub).await {
        Err(why) => why,
        Ok(never) => match never {},
    }
}

/// `GET` the camera's own snapshot URL (`source`'s endpoint, under the
/// same addresses, redirects, auth and pins as a stream): one JPEG of
/// at most [`MAX_SNAPSHOT_BYTES`], the head within [`CONNECT_TIMEOUT`]
/// and the whole of it within the source's frame timeout.
pub(super) async fn fetch_jpeg(source: &NetworkSource) -> Result<Bytes, String> {
    let started = Instant::now();
    let deadline = started + source.frame_timeout;
    let head = (started + CONNECT_TIMEOUT).min(deadline);
    let (exchange, target) = tokio::time::timeout_at(head, connect(source, head, "image/jpeg"))
        .await
        .map_err(|_| format!("snapshot: no answer within {:?}", head - started))??;
    let origin = target.origin();
    let too_big = || format!("{origin}: the snapshot is over {MAX_SNAPSHOT_BYTES} bytes");
    let Exchange {
        _sender,
        mut conn,
        response,
    } = exchange;
    let declared = response
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok());
    if declared.is_some_and(|len| len > MAX_SNAPSHOT_BYTES as u64) {
        return Err(too_big());
    }
    let mut body = response.into_body();
    let mut jpeg = BytesMut::new();
    loop {
        let frame = tokio::select! {
            biased;
            frame = tokio::time::timeout_at(deadline, body.frame()) => frame
                .map_err(|_| format!("{origin}: no whole snapshot within {:?}", source.frame_timeout))?,
            ended = async {
                match conn.as_mut() {
                    Some(conn) => conn.await,
                    None => std::future::pending().await,
                }
            } => {
                // The body reads what the connection left; it then ends.
                conn = None;
                ended.map_err(|e| format!("{origin}: {}", hyper_error(e)))?;
                continue;
            }
        };
        match frame {
            None => break,
            Some(Err(e)) => return Err(format!("{origin}: {}", hyper_error(e))),
            Some(Ok(frame)) => {
                if let Ok(data) = frame.into_data() {
                    if jpeg.len() + data.len() > MAX_SNAPSHOT_BYTES {
                        return Err(too_big());
                    }
                    jpeg.extend_from_slice(&data);
                }
            }
        }
    }
    if !jpeg.starts_with(&[0xFF, 0xD8]) {
        return Err(format!("{origin}: the snapshot isn't a JPEG"));
    }
    Ok(jpeg.freeze())
}

async fn stream(source: &NetworkSource, hub: &Hub) -> Result<Infallible, String> {
    let scheme = if source.plan.scheme == Scheme::Https {
        "https"
    } else {
        "http"
    };
    let started = Instant::now();
    let (exchange, target) = tokio::time::timeout(
        CONNECT_TIMEOUT,
        connect(source, started + CONNECT_TIMEOUT, MULTIPART),
    )
    .await
    .map_err(|_| format!("{scheme}: no answer within {CONNECT_TIMEOUT:?}"))??;
    let boundary =
        boundary(exchange.response.headers()).map_err(|e| format!("{}: {e}", target.origin()))?;
    let Exchange {
        _sender,
        mut conn,
        response,
    } = exchange;
    let mut body = response.into_body();
    let mut ingest = TrackIngest::new(
        0,
        TrackPlan {
            framing: Framing::ElementaryStream,
            codec: Codec::Mjpeg,
            clock_rate: VIDEO_CLOCK_HZ,
            sample_rate: None,
            channels: None,
        },
    );
    hub.set_tracks(vec![ingest.params().clone()]);
    let mut parts = Parts::new(&boundary);
    let frame_timeout = source.frame_timeout;
    let stalled = || format!("{scheme}: no frame for {frame_timeout:?}");
    let mut deadline = started + frame_timeout;
    loop {
        while let Some(part) = parts.next().map_err(|e| format!("{scheme}: {e}"))? {
            let ticks = started.elapsed().as_micros() * u128::from(VIDEO_CLOCK_HZ) / 1_000_000;
            let pts = u64::try_from(ticks).unwrap_or(u64::MAX);
            // A part that isn't a JPEG is dropped, as on a pipe.
            if let Ok(unit) = ingest.write_frame(pts, true, &part) {
                hub.publish(&unit);
                deadline = Instant::now() + frame_timeout;
            }
        }
        // Checked before each read too: a server that keeps sending
        // bytes that never make a JPEG keeps the body ready.
        if Instant::now() >= deadline {
            return Err(stalled());
        }
        let frame = tokio::select! {
            biased;
            frame = tokio::time::timeout_at(deadline, body.frame()) => frame.map_err(|_| stalled())?,
            ended = async {
                match conn.as_mut() {
                    Some(conn) => conn.await,
                    None => std::future::pending().await,
                }
            } => {
                // The body reads what the connection left; it then ends.
                conn = None;
                ended.map_err(|e| format!("{scheme}: {}", hyper_error(e)))?;
                continue;
            }
        };
        match frame {
            None => return Err(format!("{scheme}: the server ended the stream")),
            Some(Err(e)) => return Err(format!("{scheme}: {}", hyper_error(e))),
            Some(Ok(frame)) => {
                if let Ok(data) = frame.into_data() {
                    parts.push(&data);
                }
            }
        }
    }
}

/// What a stream request accepts.
const MULTIPART: &str = "multipart/x-mixed-replace, image/jpeg";

/// Request the endpoint (accepting `accept`), following redirects,
/// until a successful answer; it and where it came from.
async fn connect(
    source: &NetworkSource,
    deadline: Instant,
    accept: &'static str,
) -> Result<(Exchange, Target), String> {
    let endpoint = &source.plan.endpoint;
    let tls = source.plan.scheme == Scheme::Https;
    // An IP literal as the URL parser writes it, so a redirect back to
    // it is the same origin.
    let host = endpoint
        .host
        .parse::<std::net::IpAddr>()
        .map_or_else(|_| endpoint.host.clone(), |ip| ip.to_string());
    let home = Target {
        tls,
        host,
        port: endpoint.port.unwrap_or(if tls { 443 } else { 80 }),
        path: endpoint.path.clone(),
    };
    let mut credentials = source.credentials()?;
    let pin = if tls {
        Some(
            PinKey::keyed(source.env.policy.instance_id(), &source.env.device)
                .ok_or_else(|| "https: the device id can't key a TLS pin".to_owned())?,
        )
    } else {
        None
    };
    let mut target = home.clone();
    let mut followed = 0;
    loop {
        let at_home = target.same_origin(&home);
        // Once a redirect left the origin, never again: a server there
        // could send the request back to any path of the camera.
        if !at_home {
            credentials = None;
        }
        let hop_pin = pin.clone().filter(|_| at_home);
        let mut exchange =
            request(source, &target, accept, None, hop_pin.clone(), deadline).await?;
        // A challenge from the origin is answered once; a second `401`
        // fails below.
        if let (StatusCode::UNAUTHORIZED, Some((user, password))) =
            (exchange.response.status(), &credentials)
        {
            let auth = answer(&target, exchange.response.headers(), user, password)?;
            drop(exchange);
            exchange = request(source, &target, accept, Some(&auth), hop_pin, deadline).await?;
        }
        let status = exchange.response.status();
        let location = exchange.response.headers().get(LOCATION);
        if let (true, Some(location)) = (is_redirect(status), location) {
            let next = redirect(&target, location)?;
            check_redirect(followed, target.tls, next.tls)
                .map_err(|e| format!("{}: {e}", target.origin()))?;
            followed += 1;
            target = next;
            continue;
        }
        if !status.is_success() {
            return Err(format!("{}: the server answered {status}", target.origin()));
        }
        return Ok((exchange, target));
    }
}

/// The `Authorization` answering the `401` challenge in `headers` to a
/// `GET` of `target`: digest when offered, else basic.
fn answer(
    target: &Target,
    headers: &HeaderMap,
    user: &str,
    password: &str,
) -> Result<HeaderValue, String> {
    // Never the challenge's own text: the server picks it.
    let fail = || {
        format!(
            "{}: the server answered 401 without a basic or digest challenge the host can answer",
            target.origin()
        )
    };
    let mut client = headers
        .get_all(WWW_AUTHENTICATE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .fold(
            http_auth::PasswordClient::builder(),
            http_auth::PasswordClientBuilder::challenges,
        )
        .build()
        .map_err(|_| fail())?;
    let answer = client
        .respond(&http_auth::PasswordParams {
            username: user,
            password,
            uri: &target.path,
            method: "GET",
            // No body: `qop=auth`. http-auth 0.1.10 hashes `auth-int`
            // wrong (the body, not its hash), so it's never picked.
            body: None,
        })
        .map_err(|_| fail())?;
    let mut value = HeaderValue::try_from(answer)
        .map_err(|_| "the credentials don't fit an Authorization header".to_owned())?;
    value.set_sensitive(true);
    Ok(value)
}

/// A redirect the host follows: what the SDK's HTTP client follows.
fn is_redirect(status: StatusCode) -> bool {
    matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308)
}

/// Send `GET` for `target` accepting `accept` (with `auth`, and checking TLS against `pin`
/// when it names one) and wait for the response head, by `deadline`.
async fn request(
    source: &NetworkSource,
    target: &Target,
    accept: &'static str,
    auth: Option<&HeaderValue>,
    pin: Option<PinKey>,
    deadline: Instant,
) -> Result<Exchange, String> {
    let policy = &source.env.policy;
    let origin = target.origin();
    let fail = |e: &dyn std::fmt::Display| format!("{origin}: {e}");
    let using = if target.tls { Use::Https } else { Use::Http };
    let addrs = checked_addresses(policy, using, "media", &origin, &target.host, target.port)
        .await
        .map_err(|e| fail(&e))?;
    let tls = target.tls.then_some((&*source.env.tls, pin));
    let (mut sender, conn) = open_http::<Empty<Bytes>>(
        policy,
        tls,
        addrs,
        &origin,
        &target.host,
        target.port,
        deadline,
    )
    .await
    .map_err(|e| fail(&e))?;
    let mut request = http::Request::get(target.path.as_str())
        .header(HOST, target.authority())
        .header(ACCEPT, accept);
    if let Some(auth) = auth {
        request = request.header(AUTHORIZATION, auth.clone());
    }
    let request = request.body(Empty::new()).map_err(|e| fail(&e))?;
    let mut conn = Box::pin(conn);
    let mut ended = false;
    let response = {
        let mut send = pin!(sender.send_request(request));
        loop {
            tokio::select! {
                biased;
                response = &mut send => break response,
                // Driven until the response head; when it ends first,
                // the send says why.
                _ = &mut conn, if !ended => ended = true,
            }
        }
    }
    .map_err(|e| fail(&hyper_error(e)))?;
    check_response_head(response.headers()).map_err(|e| fail(&e))?;
    Ok(Exchange {
        _sender: sender,
        conn: (!ended).then_some(conn),
        response,
    })
}

/// Where the redirect from `from` to `location` goes.
fn redirect(from: &Target, location: &HeaderValue) -> Result<Target, String> {
    let fail = |why: &str| format!("{}: refusing a redirect: {why}", from.origin());
    let location = location
        .to_str()
        .map_err(|_| fail("the location isn't ASCII"))?;
    let base = url::Url::parse(&format!("{}{}", from.origin(), from.path))
        .map_err(|_| fail("the request URL doesn't parse"))?;
    let next = base
        .join(location)
        .map_err(|_| fail("the location isn't a URL"))?;
    let tls = match next.scheme() {
        "https" => true,
        "http" => false,
        _ => return Err(fail("to another scheme")),
    };
    if !next.username().is_empty() || next.password().is_some() {
        return Err(fail("the location carries userinfo"));
    }
    let host = match next.host() {
        Some(url::Host::Domain(name)) => name.to_owned(),
        Some(url::Host::Ipv4(ip)) => ip.to_string(),
        Some(url::Host::Ipv6(ip)) => ip.to_string(),
        None => return Err(fail("the location names no host")),
    };
    let port = next
        .port_or_known_default()
        .ok_or_else(|| fail("the location names no port"))?;
    let mut path = next.path().to_owned();
    if let Some(query) = next.query() {
        path.push('?');
        path.push_str(query);
    }
    validate_endpoint(&host, Some(port), &path).map_err(|e| fail(&e.to_string()))?;
    Ok(Target {
        tls,
        host,
        port,
        path,
    })
}

/// The boundary of a `multipart/x-mixed-replace` response.
fn boundary(headers: &HeaderMap) -> Result<String, String> {
    let wrong = || "the response isn't multipart/x-mixed-replace with a boundary".to_owned();
    let value = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(wrong)?;
    let mut params = value.split(';');
    let mime = params.next().unwrap_or_default().trim();
    if !mime.eq_ignore_ascii_case("multipart/x-mixed-replace") {
        return Err(wrong());
    }
    let boundary = params
        .filter_map(|p| p.split_once('='))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("boundary"))
        .map(|(_, value)| {
            let value = value.trim();
            value
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .unwrap_or(value)
        })
        .ok_or_else(wrong)?;
    let valid = !boundary.is_empty()
        && boundary.len() <= MAX_BOUNDARY_LEN
        && !boundary.ends_with(' ')
        && boundary
            .bytes()
            .all(|b| (b.is_ascii_graphic() && b != b'"') || b == b' ');
    if !valid {
        return Err("the response's multipart boundary is malformed".into());
    }
    Ok(boundary.to_owned())
}

/// Where a [`Parts`] is in the body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Before a boundary line.
    Boundary,
    /// In a part's header block, which named this body length so far.
    Head { length: Option<usize> },
    /// In a part's body, of this length when its header named one.
    Body { length: Option<usize> },
}

/// Splits a `multipart/x-mixed-replace` body into its parts' bodies,
/// within [`MAX_PART_BYTES`] and [`MAX_PART_HEAD_BYTES`].
#[derive(Debug)]
struct Parts {
    /// `--` and the boundary, or the boundary alone when it starts with
    /// `--` (a camera quirk: its delimiter lines repeat the declared
    /// value). Such a delimiter also matches the standard line, whose
    /// extra `--` is then skipped as a preamble or line end.
    delimiter: Vec<u8>,
    /// The delimiter is the declared boundary, which starts with `--`.
    dashed: bool,
    buf: BytesMut,
    state: State,
    /// Where the next search for a delimiter starts: none starts before.
    from: usize,
    /// Header bytes of the part so far.
    head: usize,
}

impl Parts {
    fn new(boundary: &str) -> Self {
        // Not all dashes: `--` and such a boundary would match it at the
        // line start, not after the standard `--`.
        let dashed = boundary.starts_with("--") && boundary.bytes().any(|b| b != b'-');
        let delimiter = if dashed {
            boundary.as_bytes().to_vec()
        } else {
            [b"--", boundary.as_bytes()].concat()
        };
        Self {
            delimiter,
            dashed,
            buf: BytesMut::new(),
            state: State::Boundary,
            from: 0,
            head: 0,
        }
    }

    fn push(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    /// The next whole part's body; `None` until more bytes come.
    ///
    /// # Errors
    ///
    /// The stream breaks a cap, is malformed, or closed.
    fn next(&mut self) -> Result<Option<Bytes>, String> {
        let too_big = || format!("a part is over {MAX_PART_BYTES} bytes");
        loop {
            match self.state {
                State::Boundary => {
                    if !self.boundary_line()? {
                        return Ok(None);
                    }
                }
                State::Head { length } => {
                    if !self.head_line(length)? {
                        return Ok(None);
                    }
                }
                State::Body {
                    length: Some(length),
                } => {
                    if self.buf.len() < length {
                        return Ok(None);
                    }
                    self.state = State::Boundary;
                    self.from = 0;
                    return Ok(Some(self.buf.split_to(length).freeze()));
                }
                State::Body { length: None } => {
                    let Some(at) = self.body_end() else {
                        // `\r\n--` and the delimiter may follow the body.
                        if self.buf.len() > MAX_PART_BYTES + self.delimiter.len() + 4 {
                            return Err(too_big());
                        }
                        return Ok(None);
                    };
                    let end = if at > 0 && self.buf[at - 1] == b'\r' {
                        at - 1
                    } else {
                        at
                    };
                    if end > MAX_PART_BYTES {
                        return Err(too_big());
                    }
                    self.state = State::Boundary;
                    self.from = 0;
                    return Ok(Some(self.buf.split_to(end).freeze()));
                }
            }
        }
    }

    /// Where the line end before the next delimiter line is (with a
    /// dashed delimiter, also before a standard `--` and the delimiter).
    fn body_end(&mut self) -> Option<usize> {
        loop {
            let at = find(&self.buf, &mut self.from, &self.delimiter)?;
            let before = &self.buf[..at];
            let before = if self.dashed {
                before.strip_suffix(b"--").unwrap_or(before)
            } else {
                before
            };
            if before.ends_with(b"\n") {
                return Some(before.len() - 1);
            }
            self.from = at + 1;
        }
    }

    /// Read up to and past the next boundary line; `false` until it is
    /// all here. What comes before it (a preamble, the line end after a
    /// body) is skipped.
    fn boundary_line(&mut self) -> Result<bool, String> {
        let Some(at) = find(&self.buf, &mut self.from, &self.delimiter) else {
            if self.buf.len() > MAX_PART_BYTES {
                return Err(format!("no multipart boundary in {MAX_PART_BYTES} bytes"));
            }
            return Ok(false);
        };
        let line = at + self.delimiter.len();
        let end = self.buf[line..].iter().position(|&b| b == b'\n');
        if end.unwrap_or(self.buf.len() - line) > MAX_BOUNDARY_PADDING {
            return Err("a malformed multipart boundary line".into());
        }
        let Some(end) = end else {
            // Found again from here once the line end comes.
            self.from = at;
            return Ok(false);
        };
        let rest = &self.buf[line..line + end];
        if rest.starts_with(b"--") {
            return Err("the server closed the multipart stream".into());
        }
        let rest = rest.strip_suffix(b"\r").unwrap_or(rest);
        if !rest.iter().all(|b| matches!(b, b' ' | b'\t')) {
            return Err("a malformed multipart boundary line".into());
        }
        self.buf.advance(line + end + 1);
        self.from = 0;
        self.head = 0;
        self.state = State::Head { length: None };
        Ok(true)
    }

    /// Read one line of a part's header block (whose `Content-Length`
    /// said `length` so far); `false` until it is all here.
    fn head_line(&mut self, length: Option<usize>) -> Result<bool, String> {
        let too_long = || format!("a part's headers are over {MAX_PART_HEAD_BYTES} bytes");
        let Some(end) = self.buf.iter().position(|&b| b == b'\n') else {
            if self.head + self.buf.len() > MAX_PART_HEAD_BYTES {
                return Err(too_long());
            }
            return Ok(false);
        };
        self.head += end + 1;
        if self.head > MAX_PART_HEAD_BYTES {
            return Err(too_long());
        }
        let line = self.buf.split_to(end + 1);
        let line = line.strip_suffix(b"\n").unwrap_or(&line);
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            self.state = State::Body { length };
            return Ok(true);
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            return Err("a malformed part header".into());
        };
        let (name, value) = (&line[..colon], &line[colon + 1..]);
        if name.is_empty() || !name.iter().all(u8::is_ascii_graphic) {
            return Err("a malformed part header".into());
        }
        if name.eq_ignore_ascii_case(b"content-length") {
            let malformed = || "a malformed part Content-Length".to_owned();
            let value = std::str::from_utf8(value).map_err(|_| malformed())?.trim();
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(malformed());
            }
            let length = value.parse::<usize>().map_err(|_| malformed())?;
            if matches!(self.state, State::Head { length: Some(seen) } if seen != length) {
                return Err("a part names two lengths".into());
            }
            if length > MAX_PART_BYTES {
                return Err(format!("a part is over {MAX_PART_BYTES} bytes"));
            }
            self.state = State::Head {
                length: Some(length),
            };
        }
        Ok(true)
    }
}

/// Where `needle` first starts in `buf`, searching from `*from`, which
/// then moves past every position that can't start one.
fn find(buf: &[u8], from: &mut usize, needle: &[u8]) -> Option<usize> {
    let start = (*from).min(buf.len());
    let found = buf[start..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|i| start + i);
    if found.is_none() {
        *from = buf.len().saturating_sub(needle.len() - 1);
    }
    found
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::sync::Arc;
    use std::time::Duration;

    use base64::Engine as _;
    use oxidhome_manifest::{ConfigValue, InstanceConfig, NetworkRule, SecretString};

    use super::super::test_http::{Reply, Server, jpeg, mjpeg_head, part, self_signed};
    use super::super::test_rtsp::capture_logs;
    use super::super::{NetworkSource, SourceEnv};
    use super::*;
    use crate::host_impl::streaming_plugin::oxidhome::plugin::media as wit;
    use crate::media::hub::AccessUnit;
    use crate::media::validate::NetworkPlan;
    use crate::runtime::network::{DnsOverrides, NetworkPolicy, TlsClient};

    const PASSWORD: &str = "s3cret-Passw0rd";
    const DEVICE: &str = "dev-0123456789abcdef";
    const B: &str = "frame";

    struct Options<'a> {
        scheme: Scheme,
        rules: Vec<String>,
        host: &'a str,
        port: u16,
        dns: &'a [(&'a str, &'a str)],
        credential: bool,
    }

    fn source(o: &Options<'_>) -> NetworkSource {
        let rules: Vec<NetworkRule> = o.rules.iter().map(|r| r.parse().expect("rule")).collect();
        let dns = DnsOverrides::new(
            o.dns
                .iter()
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
                scheme: o.scheme,
                endpoint: wit::NetworkEndpoint {
                    host: o.host.into(),
                    port: Some(o.port),
                    path: "/video.cgi?x=1".into(),
                    credential: o.credential.then(|| wit::CredentialRef {
                        username_key: "user".into(),
                        password_key: "password".into(),
                    }),
                },
            },
            SourceEnv {
                policy: Arc::new(policy),
                tls: Arc::new(TlsClient::new(Arc::new(
                    crate::state::TlsPinStore::detached(),
                ))),
                config: Arc::new(config),
                device: DEVICE.into(),
            },
        )
    }

    /// An `http` source for a loopback server, allowed by an IP rule.
    fn loopback(server: &Server) -> NetworkSource {
        let port = server.addr.port();
        source(&Options {
            scheme: Scheme::Http,
            rules: vec![format!("tcp://127.0.0.1:{port}")],
            host: "127.0.0.1",
            port,
            dns: &[],
            credential: false,
        })
    }

    /// Run `source` until `n` units arrived or it stopped.
    async fn take(source: &NetworkSource, n: usize) -> Result<Vec<AccessUnit>, String> {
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
            units = collect => {
                assert_eq!(hub.params()[0].codec, Codec::Mjpeg);
                Ok(units)
            }
        }
    }

    /// A stream of `frames` JPEGs, each part with or without a length.
    /// Without lengths, a part ends at the next boundary: one follows
    /// the last part.
    fn stream(frames: u8, lengths: bool) -> Vec<u8> {
        let mut body = mjpeg_head(B);
        for n in 0..frames {
            body.extend(part(B, &jpeg(n), lengths));
        }
        if !lengths {
            body.extend(format!("--{B}\r\n").into_bytes());
        }
        body
    }

    #[tokio::test]
    async fn serves_jpegs_as_access_units() {
        for lengths in [true, false] {
            let server = Server::start(move |_| Reply::open(stream(3, lengths))).await;
            let units = take(&loopback(&server), 3).await.unwrap();
            for (n, unit) in (0..).zip(&units) {
                assert_eq!(&unit.data[..], &jpeg(n)[..], "lengths: {lengths}");
                assert!(unit.keyframe);
                assert_eq!((unit.track, unit.codec), (0, Codec::Mjpeg));
            }
            let request = &server.requests()[0];
            assert!(
                request.starts_with("GET /video.cgi?x=1 HTTP/1.1\r\n"),
                "{request}"
            );
            assert!(
                request.contains(&format!("host: 127.0.0.1:{}\r\n", server.addr.port())),
                "{request}"
            );
            assert!(!request.contains("authorization"), "{request}");
        }
    }

    #[tokio::test]
    async fn a_part_that_isnt_a_jpeg_is_dropped() {
        let server = Server::start(|_| {
            let mut body = mjpeg_head(B);
            body.extend(part(B, b"GIF89a", true));
            body.extend(part(B, &jpeg(7), true));
            Reply::open(body)
        })
        .await;
        let units = take(&loopback(&server), 1).await.unwrap();
        assert_eq!(&units[0].data[..], &jpeg(7)[..]);
    }

    #[tokio::test]
    async fn an_over_cap_part_fails_the_source() {
        // Said by the part's length: refused before its bytes come.
        let server = Server::start(|_| {
            let mut body = mjpeg_head(B);
            body.extend(
                format!(
                    "--{B}\r\nContent-Type: image/jpeg\r\nContent-Length: {}\r\n\r\n",
                    MAX_PART_BYTES + 1
                )
                .into_bytes(),
            );
            Reply::open(body)
        })
        .await;
        let why = take(&loopback(&server), 1).await.unwrap_err();
        assert!(why.contains("over 8388608 bytes"), "{why}");
        // Without a length: refused once the bytes pass the cap.
        let server = Server::start(|_| {
            let mut body = mjpeg_head(B);
            body.extend(format!("--{B}\r\nContent-Type: image/jpeg\r\n\r\n").into_bytes());
            let mut big = jpeg(0);
            big.resize(MAX_PART_BYTES + 64, 0);
            body.extend(big);
            Reply::open(body)
        })
        .await;
        let why = take(&loopback(&server), 1).await.unwrap_err();
        assert!(why.contains("over 8388608 bytes"), "{why}");
        // Exactly the cap is served.
        let server = Server::start(|_| {
            let mut body = mjpeg_head(B);
            let mut big = jpeg(0);
            big.resize(MAX_PART_BYTES, 0);
            body.extend(part(B, &big, true));
            Reply::open(body)
        })
        .await;
        let units = take(&loopback(&server), 1).await.unwrap();
        assert_eq!(units[0].data.len(), MAX_PART_BYTES);
    }

    #[tokio::test]
    async fn redirects_are_followed_and_checked_again() {
        let target = Server::start(|_| Reply::open(stream(1, true))).await;
        let to = format!("http://127.0.0.1:{}/live", target.addr.port());
        let hop = Server::start(move |_| Reply::redirect(&to)).await;
        // The first server's rule doesn't cover the second.
        let why = take(&loopback(&hop), 1).await.unwrap_err();
        assert!(why.contains("no network rule"), "{why}");
        assert_eq!(target.requests().len(), 0, "nothing connected");
        // With a rule for both, the stream comes from the second.
        let mut both = loopback(&hop);
        let rules: Vec<NetworkRule> = ["tcp://127.0.0.1:*".parse().unwrap()].into();
        both.env.policy = Arc::new(NetworkPolicy::new(
            "inst-1",
            &rules,
            None,
            crate::clock::Clock::system(),
        ));
        let units = take(&both, 1).await.unwrap();
        assert_eq!(&units[0].data[..], &jpeg(0)[..]);
        assert!(target.requests()[0].starts_with("GET /live HTTP/1.1"));
    }

    #[tokio::test]
    async fn a_redirect_to_a_refused_host_fails_the_source() {
        let server = Server::start(|_| Reply::redirect("http://10.9.9.9:8080/elsewhere")).await;
        let why = take(&loopback(&server), 1).await.unwrap_err();
        assert!(why.contains("http://10.9.9.9:8080"), "{why}");
        assert!(why.contains("no network rule"), "{why}");
        // And to another scheme.
        let server = Server::start(|_| Reply::redirect("rtsp://127.0.0.1/x")).await;
        let why = take(&loopback(&server), 1).await.unwrap_err();
        assert!(why.contains("another scheme"), "{why}");
    }

    #[tokio::test]
    async fn more_than_five_redirects_fail_the_source() {
        let server = Server::start(|request| {
            let hop: u32 = request
                .split_whitespace()
                .nth(1)
                .and_then(|p| p.strip_prefix("/hop"))
                .and_then(|n| n.parse().ok())
                .unwrap_or(0);
            Reply::redirect(&format!("/hop{}", hop + 1))
        })
        .await;
        let why = take(&loopback(&server), 1).await.unwrap_err();
        assert!(why.contains("more than 5 redirects"), "{why}");
        assert_eq!(server.requests().len(), 6);
    }

    fn https(server: &Server, credential: bool) -> NetworkSource {
        let port = server.addr.port();
        source(&Options {
            scheme: Scheme::Https,
            rules: vec![format!("https://127.0.0.1:{port}")],
            host: "127.0.0.1",
            port,
            dns: &[],
            credential,
        })
    }

    #[tokio::test]
    async fn https_pins_the_device_and_never_goes_to_http() {
        let cert = self_signed();
        let server = Server::start_tls(&cert, |_| Reply::open(stream(1, true))).await;
        let source = https(&server, false);
        let units = take(&source, 1).await.unwrap();
        assert_eq!(&units[0].data[..], &jpeg(0)[..]);
        // Pinned on first use, under the device id, not the address.
        let pins = source.env.tls.pins();
        let uuid = source.env.policy.installation_uuid();
        let keyed = PinKey::keyed("inst-1", DEVICE).unwrap();
        assert_eq!(keyed.target(), format!("key:{DEVICE}"));
        assert!(pins.pinned(&keyed, uuid).is_some());
        let by_address = PinKey {
            instance_id: "inst-1".into(),
            host: "127.0.0.1".into(),
            port: server.addr.port(),
        };
        assert!(pins.pinned(&by_address, uuid).is_none());
        // Another certificate for the device is refused.
        let other = Server::start_tls(&self_signed(), |_| Reply::open(stream(1, true))).await;
        let mut moved = https(&other, false);
        moved.env.tls = Arc::clone(&source.env.tls);
        let why = take(&moved, 1).await.unwrap_err();
        assert!(why.contains("TLS certificate error"), "{why}");

        // A redirect from https to http is refused, even to an allowed
        // address.
        let plain = Server::start(|_| Reply::open(stream(1, true))).await;
        let to = format!("http://127.0.0.1:{}/", plain.addr.port());
        let server = Server::start_tls(&cert, move |_| Reply::redirect(&to)).await;
        let mut down = https(&server, true);
        let rules: Vec<NetworkRule> = ["any://127.0.0.1:*".parse().unwrap()].into();
        down.env.policy = Arc::new(NetworkPolicy::new(
            "inst-1",
            &rules,
            None,
            crate::clock::Clock::system(),
        ));
        let why = take(&down, 1).await.unwrap_err();
        assert!(why.contains("redirect from TLS to plaintext"), "{why}");
        assert_eq!(plain.requests().len(), 0);
    }

    #[tokio::test]
    async fn a_name_rule_doesnt_reach_a_private_address() {
        let server = Server::start(|_| Reply::open(stream(1, true))).await;
        let port = server.addr.port();
        for (host, ip) in [
            ("camera.example.com", "127.0.0.1"),
            ("camera.example.com", "192.168.1.20"),
        ] {
            let refused = source(&Options {
                scheme: Scheme::Http,
                rules: vec![format!("tcp://{host}:{port}")],
                host,
                port,
                dns: &[(host, ip)],
                credential: false,
            });
            let why = take(&refused, 1).await.unwrap_err();
            assert!(why.contains("no network rule allows"), "{why}");
        }
        assert_eq!(server.requests().len(), 0, "nothing connected");
    }

    const BASIC: &str = "Basic realm=\"cam\"";
    const DIGEST: &str = "Digest realm=\"cam\", nonce=\"dcd98b7102dd2f0e\"";
    /// RFC 7616's example: `auth` and `auth-int` offered.
    const DIGEST_QOP: &str = "Digest realm=\"cam\", qop=\"auth, auth-int\", algorithm=SHA-256, \
         nonce=\"7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v\", \
         opaque=\"FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS\"";

    /// The `authorization` header of a request head.
    fn authorization(head: &str) -> Option<&str> {
        head.lines()
            .find_map(|l| l.strip_prefix("authorization: "))
            .map(str::trim)
    }

    /// Whether `head` carries the answer of `admin` / [`PASSWORD`] to
    /// `challenges` (with `qop=auth` when one is offered), as `http_auth`
    /// computes it with the request's `cnonce`.
    fn answers(head: &str, challenges: &[&str]) -> bool {
        let Some(auth) = authorization(head) else {
            return false;
        };
        let params = http_auth::PasswordParams {
            username: "admin",
            password: PASSWORD,
            uri: head.split_whitespace().nth(1).unwrap_or_default(),
            method: "GET",
            body: None,
        };
        let client = challenges
            .iter()
            .fold(http_auth::PasswordClient::builder(), |b, c| b.challenges(c))
            .build()
            .expect("challenge");
        let expected = match client {
            http_auth::PasswordClient::Digest(mut digest) => {
                let cnonce = auth
                    .split("cnonce=\"")
                    .nth(1)
                    .and_then(|v| v.split('"').next())
                    .unwrap_or_default();
                digest.respond_with_testing_cnonce(&params, cnonce)
            }
            mut other => other.respond(&params),
        };
        expected.is_ok_and(|e| e == auth)
    }

    /// Answers `serve` to a request that answers `challenges`, and the
    /// challenges to any other.
    fn guarded(
        challenges: &'static [&'static str],
        serve: impl Fn(&str) -> Reply + Send + Sync + 'static,
    ) -> impl Fn(&str) -> Reply + Send + Sync + 'static {
        move |head| {
            if answers(head, challenges) {
                serve(head)
            } else {
                Reply::challenge(challenges)
            }
        }
    }

    /// An `http` source with credentials for a loopback server, under a
    /// rule for any loopback port.
    fn with_credentials(server: &Server) -> NetworkSource {
        source(&Options {
            scheme: Scheme::Http,
            rules: vec!["tcp://127.0.0.1:*".into()],
            host: "127.0.0.1",
            port: server.addr.port(),
            dns: &[],
            credential: true,
        })
    }

    #[tokio::test]
    async fn auth_answers_the_challenge() {
        let cases: [(&'static [&'static str], &str); 5] = [
            (&[BASIC], "Basic "),
            (&[DIGEST], "Digest "),
            // Digest when both are offered, in either order.
            (&[BASIC, DIGEST], "Digest "),
            (&[DIGEST, BASIC], "Digest "),
            (&[DIGEST_QOP], "Digest "),
        ];
        for (challenges, scheme) in cases {
            let server = Server::start(guarded(challenges, |_| Reply::open(stream(1, true)))).await;
            let units = take(&with_credentials(&server), 1).await.unwrap();
            assert_eq!(&units[0].data[..], &jpeg(0)[..]);
            let requests = server.requests();
            assert_eq!(requests.len(), 2, "{requests:?}");
            // Nothing up front.
            assert_eq!(authorization(&requests[0]), None, "{requests:?}");
            let auth = authorization(&requests[1]).unwrap();
            assert!(auth.starts_with(scheme), "{challenges:?}: {auth}");
            if challenges == [DIGEST_QOP] {
                assert!(auth.contains("qop=auth,"), "{auth}");
            }
        }
    }

    #[tokio::test]
    async fn a_refused_answer_or_no_challenge_fails_the_source() {
        let (logs, _guard) = capture_logs();
        // Refused again; the second `401` echoes the request (credentials
        // and all) in its reason phrase.
        let server = Server::start(|head| {
            if authorization(head).is_none() {
                Reply::challenge(&[BASIC])
            } else {
                let line = head.replace("\r\n", " | ");
                Reply::open(
                    format!("HTTP/1.1 401 {line}\r\ncontent-length: 0\r\n\r\n").into_bytes(),
                )
            }
        })
        .await;
        let refused = with_credentials(&server);
        let why = take(&refused, 1).await.unwrap_err();
        assert!(why.contains("401"), "{why}");
        let requests = server.requests();
        assert_eq!(requests.len(), 2, "answered once: {requests:?}");
        let token = base64::engine::general_purpose::STANDARD.encode(format!("admin:{PASSWORD}"));
        assert_eq!(
            authorization(&requests[1]),
            Some(format!("Basic {token}").as_str())
        );
        // A digest answer, refused.
        let digest = Server::start(|_| Reply::challenge(&[DIGEST])).await;
        let why_digest = take(&with_credentials(&digest), 1).await.unwrap_err();
        assert!(why_digest.contains("401"), "{why_digest}");
        assert_eq!(digest.requests().len(), 2);
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        for text in [&why, &why_digest, &logs, &format!("{refused:?}")] {
            assert!(!text.contains(PASSWORD), "{text}");
            assert!(!text.contains(&token), "{text}");
        }
        // No supported challenge, or none at all: not answered.
        let cases: [&'static [&'static str]; 2] = [&["Negotiate"], &[]];
        for challenges in cases {
            let server = Server::start(|_| Reply::challenge(challenges)).await;
            let why = take(&with_credentials(&server), 1).await.unwrap_err();
            assert!(why.contains("without a basic or digest challenge"), "{why}");
            assert_eq!(server.requests().len(), 1);
        }
        // Without credentials, a `401` just fails.
        let server = Server::start(|_| Reply::challenge(&[BASIC])).await;
        let why = take(&loopback(&server), 1).await.unwrap_err();
        assert!(why.contains("401 Unauthorized"), "{why}");
        assert_eq!(server.requests().len(), 1);
    }

    #[tokio::test]
    async fn credentials_go_home_only() {
        // A redirect within the origin: each hop is challenged and
        // answered.
        let home = Server::start(guarded(&[DIGEST], |head| {
            if head.starts_with("GET /live ") {
                Reply::open(stream(1, true))
            } else {
                Reply::redirect("/live")
            }
        }))
        .await;
        take(&with_credentials(&home), 1).await.unwrap();
        let requests = home.requests();
        assert_eq!(requests.len(), 4, "{requests:?}");
        assert!(requests[2].starts_with("GET /live "), "{requests:?}");
        assert_eq!(authorization(&requests[2]), None, "{requests:?}");
        assert!(answers(&requests[3], &[DIGEST]), "{requests:?}");
        // A redirect to another origin (another port) drops them: its
        // challenge isn't answered.
        let target = Server::start(|_| Reply::challenge(&[BASIC])).await;
        let to = format!("http://127.0.0.1:{}/", target.addr.port());
        let hop = Server::start(guarded(&[BASIC], move |_| Reply::redirect(&to))).await;
        let why = take(&with_credentials(&hop), 1).await.unwrap_err();
        assert!(
            why.starts_with(&format!("http://127.0.0.1:{}: ", target.addr.port())),
            "{why}"
        );
        assert!(why.contains("401 Unauthorized"), "{why}");
        assert_eq!(hop.requests().len(), 2);
        let requests = target.requests();
        assert_eq!(requests.len(), 1, "{requests:?}");
        assert_eq!(authorization(&requests[0]), None, "{requests:?}");
        // Nor when the other origin sends it back.
        let away_to = Arc::new(std::sync::OnceLock::<String>::new());
        let to = Arc::clone(&away_to);
        let home = Server::start(guarded(&[BASIC], move |head| {
            if head.starts_with("GET /back ") {
                Reply::open(stream(1, true))
            } else {
                Reply::redirect(to.get().unwrap())
            }
        }))
        .await;
        let back = format!("http://127.0.0.1:{}/back", home.addr.port());
        let bounce = Server::start(move |_| Reply::redirect(&back)).await;
        away_to
            .set(format!("http://127.0.0.1:{}/", bounce.addr.port()))
            .unwrap();
        let why = take(&with_credentials(&home), 1).await.unwrap_err();
        assert!(why.contains("401 Unauthorized"), "{why}");
        let requests = home.requests();
        assert_eq!(requests.len(), 3, "{requests:?}");
        assert!(requests[2].starts_with("GET /back "), "{requests:?}");
        assert_eq!(authorization(&requests[2]), None, "{requests:?}");
    }

    #[tokio::test]
    async fn a_stalled_stream_fails_the_source() {
        // One frame, then nothing.
        let server = Server::start(|_| Reply::open(stream(1, true))).await;
        let mut stalled = loopback(&server);
        stalled.frame_timeout = Duration::from_millis(300);
        let hub = Arc::new(Hub::new(Vec::new()));
        let mut consumer = hub.subscribe().unwrap();
        let why = stalled.run(&hub).await;
        assert!(why.contains("no frame for 300ms"), "{why}");
        assert!(consumer.try_recv().is_some(), "the first frame came");
        // Nothing at all after the head.
        let server = Server::start(|_| Reply::open(mjpeg_head(B))).await;
        let mut silent = loopback(&server);
        silent.frame_timeout = Duration::from_millis(300);
        let why = take(&silent, 1).await.unwrap_err();
        assert!(why.contains("no frame for 300ms"), "{why}");
        // Bytes that never make a JPEG don't keep it alive.
        let server = Server::start(|_| {
            let mut reply = Reply::open(mjpeg_head(B));
            for _ in 0..40 {
                reply = reply.then(Duration::from_millis(20), part(B, b"not a jpeg", true));
            }
            reply
        })
        .await;
        let mut junk = loopback(&server);
        junk.frame_timeout = Duration::from_millis(300);
        let why = take(&junk, 1).await.unwrap_err();
        assert!(why.contains("no frame for 300ms"), "{why}");
    }

    #[tokio::test]
    async fn a_closed_or_wrong_stream_fails_the_source() {
        let cases: Vec<(Vec<u8>, &str)> =
            vec![
            (
                b"HTTP/1.1 200 OK\r\ncontent-type: image/jpeg\r\n\r\n".to_vec(),
                "isn't multipart/x-mixed-replace",
            ),
            (
                b"HTTP/1.1 200 OK\r\ncontent-type: multipart/x-mixed-replace\r\n\r\n".to_vec(),
                "isn't multipart/x-mixed-replace",
            ),
            (
                b"HTTP/1.1 200 OK\r\ncontent-type: multipart/x-mixed-replace;boundary=\"\"\r\n\r\n"
                    .to_vec(),
                "boundary is malformed",
            ),
            (b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n".to_vec(), "404"),
            (
                [mjpeg_head(B), format!("--{B}--\r\n").into_bytes()].concat(),
                "closed the multipart stream",
            ),
            (
                [mjpeg_head(B), format!("--{B}junk\r\n").into_bytes()].concat(),
                "malformed multipart boundary line",
            ),
            (
                [mjpeg_head(B), format!("--{B}\r\nno colon here\r\n\r\n").into_bytes()].concat(),
                "malformed part header",
            ),
            (
                [
                    mjpeg_head(B),
                    format!("--{B}\r\nContent-Length: twelve\r\n\r\n").into_bytes(),
                ]
                .concat(),
                "malformed part Content-Length",
            ),
            (
                [mjpeg_head(B), format!("--{B}\r\nContent-Length: +8\r\n\r\n").into_bytes()]
                    .concat(),
                "malformed part Content-Length",
            ),
            (
                [
                    mjpeg_head(B),
                    format!("--{B}\r\nContent-Length: 8\r\nContent-Length: 9\r\n\r\n")
                        .into_bytes(),
                ]
                .concat(),
                "names two lengths",
            ),
            (
                [mjpeg_head(B), format!("--{B}{}\r\n", " ".repeat(300)).into_bytes()].concat(),
                "malformed multipart boundary line",
            ),
            (
                [
                    mjpeg_head(B),
                    format!("--{B}\r\nX-Big: {}\r\n\r\n", "a".repeat(MAX_PART_HEAD_BYTES))
                        .into_bytes(),
                ]
                .concat(),
                "headers are over 8192 bytes",
            ),
        ];
        for (reply, expect) in cases {
            let server = Server::start(move |_| Reply::open(reply.clone())).await;
            let why = take(&loopback(&server), 1).await.unwrap_err();
            assert!(why.contains(expect), "{expect}: {why}");
            assert!(why.starts_with("http"), "{why}");
        }
        // The server closing the connection.
        let server = Server::start(|_| Reply::closed(stream(1, true))).await;
        let why = take(&loopback(&server), 2).await.unwrap_err();
        assert!(why.contains("ended the stream"), "{why}");
    }

    #[test]
    fn parts_split_across_any_chunking() {
        let mut body = b"preamble\r\n".to_vec();
        for n in 0..4 {
            body.extend(part(B, &jpeg(n), n % 2 == 1));
        }
        for size in [1, 2, 3, 7, 64, body.len()] {
            let mut parts = Parts::new(B);
            let mut got = Vec::new();
            for chunk in body.chunks(size) {
                parts.push(chunk);
                while let Some(p) = parts.next().unwrap() {
                    got.push(p);
                }
            }
            let want: Vec<Vec<u8>> = (0..4).map(jpeg).collect();
            assert_eq!(got, want, "chunks of {size}");
        }
    }

    #[test]
    fn a_declared_boundary_may_start_with_dashes() {
        // The quirk: the delimiter lines repeat the declared value; and
        // the standard form, `--` before it.
        for line in ["--myboundary", "----myboundary"] {
            let mut body = b"\r\n".to_vec();
            for n in 0..4 {
                // `part` writes `--` and its boundary.
                body.extend(part(&line[2..], &jpeg(n), n % 2 == 1));
            }
            body.extend(format!("{line}\r\n").into_bytes());
            for size in [1, 3, body.len()] {
                let mut parts = Parts::new("--myboundary");
                let mut got = Vec::new();
                for chunk in body.chunks(size) {
                    parts.push(chunk);
                    while let Some(p) = parts.next().unwrap() {
                        got.push(p);
                    }
                }
                let want: Vec<Vec<u8>> = (0..4).map(jpeg).collect();
                assert_eq!(got, want, "{line}, chunks of {size}");
            }
            let mut parts = Parts::new("--myboundary");
            parts.push(format!("{line}--\r\n").as_bytes());
            assert!(parts.next().unwrap_err().contains("closed"));
        }
        // All dashes is a standard boundary.
        assert_eq!(Parts::new("--").delimiter, b"----");
        let mut parts = Parts::new("---");
        parts.push(&part("---", &jpeg(0), true));
        parts.push(b"-----\r\n");
        assert_eq!(parts.next().unwrap().unwrap(), jpeg(0));
    }

    #[tokio::test]
    async fn a_dashed_boundary_is_served() {
        let server = Server::start(|_| {
            let mut body = mjpeg_head("--myboundary");
            for n in 0..2 {
                // Lines of `--myboundary`, without lengths.
                body.extend(part("myboundary", &jpeg(n), false));
            }
            body.extend(b"--myboundary\r\n");
            Reply::open(body)
        })
        .await;
        let units = take(&loopback(&server), 2).await.unwrap();
        assert_eq!(&units[1].data[..], &jpeg(1)[..]);
    }

    #[test]
    fn boundaries_are_read_from_the_content_type() {
        let parse = |v: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(CONTENT_TYPE, HeaderValue::from_bytes(v.as_bytes()).unwrap());
            boundary(&headers)
        };
        assert_eq!(
            parse("multipart/x-mixed-replace; boundary=frame").unwrap(),
            "frame"
        );
        assert_eq!(
            parse("Multipart/X-Mixed-Replace;Boundary=\"a b\"").unwrap(),
            "a b"
        );
        assert!(
            parse(&format!(
                "multipart/x-mixed-replace; boundary={}",
                "a".repeat(71)
            ))
            .is_err()
        );
        assert!(parse("multipart/x-mixed-replace; boundary=a\u{e9}").is_err());
        assert!(
            parse("multipart/x-mixed-replace; boundary=a ").is_ok(),
            "trimmed"
        );
        assert!(parse("multipart/x-mixed-replace; boundary=\"a \"").is_err());
        assert!(parse("multipart/mixed; boundary=frame").is_err());
        assert_eq!(
            parse("multipart/x-mixed-replace;boundary=\"--myboundary\"").unwrap(),
            "--myboundary"
        );
    }

    #[test]
    fn redirects_stay_on_http_urls() {
        let from = Target {
            tls: true,
            host: "cam.lan".into(),
            port: 443,
            path: "/a/b?x=1".into(),
        };
        let to = |l: &str| redirect(&from, &HeaderValue::from_str(l).unwrap());
        let next = to("c?y=2").unwrap();
        assert_eq!(
            (next.tls, next.host.as_str(), next.path.as_str()),
            (true, "cam.lan", "/a/c?y=2")
        );
        assert!(next.same_origin(&from));
        let next = to("http://[fd00::1]:8080/m").unwrap();
        assert_eq!(
            (next.tls, next.host.as_str(), next.port),
            (false, "fd00::1", 8080)
        );
        assert_eq!(next.authority(), "[fd00::1]:8080");
        assert!(!next.same_origin(&from));
        assert!(to("http://user:pw@cam.lan/").is_err());
        assert!(to("file:///etc/passwd").is_err());
        assert!(
            to("http://127.1/").is_ok(),
            "the URL parser reads it as an address"
        );
    }

    /// A `200` carrying `body`, with or without a `Content-Length`.
    fn still(body: &[u8], length: bool) -> Reply {
        let length = if length {
            format!("content-length: {}\r\n", body.len())
        } else {
            String::new()
        };
        let mut bytes =
            format!("HTTP/1.1 200 OK\r\ncontent-type: image/jpeg\r\n{length}\r\n").into_bytes();
        bytes.extend_from_slice(body);
        Reply::closed(bytes)
    }

    #[tokio::test]
    async fn a_snapshot_is_one_jpeg() {
        for length in [true, false] {
            let server = Server::start(move |_| still(&jpeg(3), length)).await;
            let got = loopback(&server).snapshot().await.unwrap();
            assert_eq!(&got[..], &jpeg(3)[..]);
            let head = server.requests()[0].to_ascii_lowercase();
            assert!(head.contains("accept: image/jpeg\r\n"), "{head}");
        }
    }

    #[tokio::test]
    async fn a_snapshot_must_be_a_jpeg_within_the_cap() {
        let server = Server::start(|_| still(b"<html>no</html>", true)).await;
        let why = loopback(&server).snapshot().await.unwrap_err();
        assert!(why.contains("isn't a JPEG"), "{why}");
        let mut big = jpeg(1);
        big.resize(MAX_SNAPSHOT_BYTES + 1, 0);
        for length in [true, false] {
            let body = big.clone();
            let server = Server::start(move |_| still(&body, length)).await;
            let why = loopback(&server).snapshot().await.unwrap_err();
            assert!(why.contains("over 4194304 bytes"), "{why}");
        }
    }

    #[tokio::test]
    async fn a_snapshot_is_refused_by_the_policy_and_times_out() {
        let server = Server::start(|_| still(&jpeg(1), true)).await;
        let port = server.addr.port();
        let refused = source(&Options {
            scheme: Scheme::Http,
            rules: Vec::new(),
            host: "127.0.0.1",
            port,
            dns: &[],
            credential: false,
        });
        let why = refused.snapshot().await.unwrap_err();
        assert!(why.contains("no network rule allows"), "{why}");
        assert_eq!(server.requests().len(), 0, "nothing connected");
        // A head and then nothing: the whole fetch is bounded.
        let server = Server::start(|_| {
            Reply::open(b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\n\xff\xd8".to_vec())
        })
        .await;
        let mut slow = loopback(&server);
        slow.frame_timeout = Duration::from_millis(300);
        let why = slow.snapshot().await.unwrap_err();
        assert!(why.contains("no whole snapshot within"), "{why}");
    }
}
