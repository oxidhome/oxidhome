//! A small RTSP server for tests: it serves the `pipe-relay` example's
//! clip (H.264 video and G.711 audio) over interleaved TCP, one RTP
//! packet per NAL unit and per 20 ms of audio, all at once after `PLAY`.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

use crate::media::ingest::split_annex_b;
use crate::media::ingest::test_packets::rtp;

/// The example's video: Annex B, each access unit led by an AUD.
pub(crate) const VIDEO: &[u8] =
    include_bytes!("../../../../../examples/pipe-relay/media/clip.h264");
/// The example's audio: 8 kHz µ-law.
pub(crate) const AUDIO: &[u8] =
    include_bytes!("../../../../../examples/pipe-relay/media/clip.ulaw");
/// The digest realm and nonce the server challenges with.
const REALM: &str = "oxidhome-test";
const NONCE: &str = "0123456789abcdef";

/// What the server does.
#[derive(Debug, Clone)]
pub(crate) enum Mode {
    /// Serve the clip.
    Clip,
    /// Serve the clip to a client that passes digest auth with these.
    Digest {
        user: &'static str,
        password: &'static str,
    },
    /// Answer `DESCRIBE` with a redirect here.
    Redirect(String),
    /// Answer `DESCRIBE` with a body of this many bytes.
    Oversized(usize),
    /// Ask for basic auth, then answer with the request (and the
    /// credentials it carries, decoded) as a reason phrase.
    Echo,
    /// Serve the clip as a live555 version with the TCP teardown bug,
    /// naming this `Content-Base`.
    Live555(String),
    /// Answer `DESCRIBE` with this SDP.
    Sdp(String),
}

/// A running server.
pub(crate) struct Server {
    pub(crate) addr: SocketAddr,
    /// The head of every request it got, in order.
    pub(crate) requests: Arc<Mutex<Vec<String>>>,
}

impl Server {
    /// Listen on a free loopback port.
    pub(crate) async fn start(mode: Mode) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&requests);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(serve(stream, mode.clone(), Arc::clone(&log)));
            }
        });
        Self { addr, requests }
    }

    /// The request heads so far.
    pub(crate) fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

/// The clip's access units, as NAL units.
pub(crate) fn access_units() -> Vec<Vec<&'static [u8]>> {
    let mut units: Vec<Vec<&[u8]>> = Vec::new();
    for nal in split_annex_b(VIDEO).expect("annex b") {
        if nal[0] & 0x1f == 9 || units.is_empty() {
            units.push(Vec::new());
        }
        units.last_mut().unwrap().push(nal);
    }
    units
}

fn sdp(addr: SocketAddr, tool: &str) -> String {
    let b64 = |nal: &[u8]| base64::engine::general_purpose::STANDARD.encode(nal);
    let first = &access_units()[0];
    let sps = first.iter().find(|n| n[0] & 0x1f == 7).expect("sps");
    let pps = first.iter().find(|n| n[0] & 0x1f == 8).expect("pps");
    format!(
        "v=0\r\no=- 0 0 IN IP4 {ip}\r\ns=clip\r\nt=0 0\r\n{tool}\
         m=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n\
         a=fmtp:96 packetization-mode=1;sprop-parameter-sets={},{}\r\na=control:trackID=0\r\n\
         m=audio 0 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=control:trackID=1\r\n\
         m=application 0 RTP/AVP 107\r\na=rtpmap:107 vnd.onvif.metadata/90000\r\n\
         a=control:trackID=2\r\n",
        b64(sps),
        b64(pps),
        ip = addr.ip(),
    )
}

/// Read one request head (requests carry no body here).
async fn read_head(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Option<String> {
    loop {
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..end]).into_owned();
            buf.drain(..end + 4);
            return Some(head);
        }
        let mut chunk = [0u8; 4096];
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|line| {
        let (n, v) = line.split_once(':')?;
        n.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

fn md5_hex(s: &str) -> String {
    use md5::Digest as _;
    md5::Md5::digest(s.as_bytes())
        .iter()
        .fold(String::new(), |mut hex, b| {
            let _ = std::fmt::Write::write_fmt(&mut hex, format_args!("{b:02x}"));
            hex
        })
}

/// Whether `head` carries a digest answer to the challenge for
/// `user` / `password` (RFC 2617 without `qop`).
fn authorized(head: &str, method: &str, user: &str, password: &str) -> bool {
    let Some(auth) = header(head, "Authorization").and_then(|a| a.strip_prefix("Digest ")) else {
        return false;
    };
    let param = |name: &str| {
        auth.split(',').find_map(|p| {
            let (k, v) = p.trim().split_once('=')?;
            (k == name).then(|| v.trim_matches('"').to_owned())
        })
    };
    let (Some(username), Some(uri), Some(response)) =
        (param("username"), param("uri"), param("response"))
    else {
        return false;
    };
    let ha1 = md5_hex(&format!("{user}:{REALM}:{password}"));
    let ha2 = md5_hex(&format!("{method}:{uri}"));
    username == user && response == md5_hex(&format!("{ha1}:{NONCE}:{ha2}"))
}

fn reply(cseq: &str, status: &str, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "RTSP/1.0 {status}\r\nCSeq: {cseq}\r\n{headers}Content-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

fn interleaved(channel: u8, packet: &[u8]) -> Vec<u8> {
    let mut out = vec![b'$', channel];
    out.extend_from_slice(&u16::try_from(packet.len()).unwrap().to_be_bytes());
    out.extend_from_slice(packet);
    out
}

/// The clip as interleaved RTP: video on channel 0, audio on channel 2.
fn media() -> Vec<u8> {
    let mut out = Vec::new();
    let mut seq = 0u16;
    for (i, unit) in access_units().iter().enumerate() {
        let ts = u32::try_from(i).unwrap() * 9_000;
        for (j, nal) in unit.iter().enumerate() {
            let packet = rtp(96, seq, ts, j + 1 == unit.len(), nal);
            out.extend(interleaved(0, &packet));
            seq = seq.wrapping_add(1);
        }
    }
    for (k, chunk) in AUDIO.chunks(160).enumerate() {
        let k = u16::try_from(k).unwrap();
        let packet = rtp(0, k, u32::from(k) * 160, false, chunk);
        out.extend(interleaved(2, &packet));
    }
    out
}

#[allow(clippy::too_many_lines)] // One answer per request and mode.
async fn serve(mut stream: TcpStream, mode: Mode, log: Arc<Mutex<Vec<String>>>) {
    let addr = stream.local_addr().expect("addr");
    let mut buf = Vec::new();
    while let Some(head) = read_head(&mut stream, &mut buf).await {
        log.lock().unwrap().push(head.clone());
        let mut words = head.split_whitespace();
        let method = words.next().unwrap_or_default().to_owned();
        let uri = words.next().unwrap_or_default().to_owned();
        let cseq = header(&head, "CSeq").unwrap_or("0").to_owned();
        let out = match (method.as_str(), &mode) {
            ("DESCRIBE", Mode::Redirect(location)) => reply(
                &cseq,
                "302 Moved Temporarily",
                &format!("Location: {location}\r\n"),
                b"",
            ),
            ("DESCRIBE", Mode::Oversized(len)) => reply(
                &cseq,
                "200 OK",
                "Content-Type: application/sdp\r\n",
                &vec![b'a'; *len],
            ),
            ("DESCRIBE", Mode::Echo) => match header(&head, "Authorization") {
                None => reply(
                    &cseq,
                    "401 Unauthorized",
                    "WWW-Authenticate: Basic realm=\"echo\"\r\n",
                    b"",
                ),
                Some(auth) => {
                    let token = auth.strip_prefix("Basic ").unwrap_or_default();
                    let decoded = base64::engine::general_purpose::STANDARD
                        .decode(token)
                        .unwrap_or_default();
                    // In the reason phrase of an unrelated answer: the
                    // first line of retina's error.
                    let echo = format!(
                        "200 {} {}",
                        head.replace("\r\n", " "),
                        String::from_utf8_lossy(&decoded)
                    );
                    reply("999", &echo, "", b"")
                }
            },
            ("DESCRIBE", Mode::Digest { user, password })
                if !authorized(&head, &method, user, password) =>
            {
                reply(
                    &cseq,
                    "401 Unauthorized",
                    &format!("WWW-Authenticate: Digest realm=\"{REALM}\", nonce=\"{NONCE}\"\r\n"),
                    b"",
                )
            }
            ("DESCRIBE", Mode::Sdp(body)) => reply(
                &cseq,
                "200 OK",
                "Content-Type: application/sdp\r\n",
                body.as_bytes(),
            ),
            ("DESCRIBE", Mode::Live555(base)) => reply(
                &cseq,
                "200 OK",
                &format!("Content-Type: application/sdp\r\nContent-Base: {base}\r\n"),
                sdp(addr, "a=tool:LIVE555 Streaming Media v2016.01.01\r\n").as_bytes(),
            ),
            ("DESCRIBE", _) => reply(
                &cseq,
                "200 OK",
                &format!("Content-Type: application/sdp\r\nContent-Base: rtsp://{addr}/clip/\r\n"),
                sdp(addr, "").as_bytes(),
            ),
            ("SETUP", _) => {
                let channel = if uri.ends_with("trackID=1") { 2 } else { 0 };
                reply(
                    &cseq,
                    "200 OK",
                    &format!(
                        "Transport: RTP/AVP/TCP;unicast;interleaved={channel}-{}\r\n\
                         Session: 12345678;timeout=60\r\n",
                        channel + 1
                    ),
                    b"",
                )
            }
            ("PLAY", _) => {
                let mut out = reply(&cseq, "200 OK", "Session: 12345678\r\n", b"");
                out.extend(media());
                out
            }
            ("TEARDOWN", _) => {
                let _ = stream.write_all(&reply(&cseq, "200 OK", "", b"")).await;
                return;
            }
            _ => reply(
                &cseq,
                "200 OK",
                "Public: OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN, GET_PARAMETER\r\n",
                b"",
            ),
        };
        if stream.write_all(&out).await.is_err() {
            return;
        }
    }
}

/// Everything `tracing` writes on this thread, at every level, until the
/// guard drops.
pub(crate) fn capture_logs() -> (Arc<Mutex<Vec<u8>>>, tracing::subscriber::DefaultGuard) {
    let logs = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer({
            let logs = Arc::clone(&logs);
            move || LogWriter(Arc::clone(&logs))
        })
        .finish();
    (logs, tracing::subscriber::set_default(subscriber))
}

struct LogWriter(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
