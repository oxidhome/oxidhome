//! A small HTTP(S) server for tests: it answers each request with the
//! bytes a closure picks, written in timed pieces, and then holds the
//! connection open (or closes it).

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpListener;

/// What the server writes for one request.
pub(crate) struct Reply {
    /// Each piece, written after its pause.
    pieces: Vec<(Duration, Vec<u8>)>,
    /// Close the connection after the last piece (else hold it open).
    close: bool,
}

impl Reply {
    /// Write `bytes`, then hold the connection open.
    pub(crate) fn open(bytes: Vec<u8>) -> Self {
        Self {
            pieces: vec![(Duration::ZERO, bytes)],
            close: false,
        }
    }

    /// Write `bytes`, then close the connection.
    pub(crate) fn closed(bytes: Vec<u8>) -> Self {
        Self {
            close: true,
            ..Self::open(bytes)
        }
    }

    /// A `302` to `location`.
    pub(crate) fn redirect(location: &str) -> Self {
        Self::open(
            format!("HTTP/1.1 302 Found\r\nlocation: {location}\r\ncontent-length: 0\r\n\r\n")
                .into_bytes(),
        )
    }

    /// A `401` with one `WWW-Authenticate` per challenge.
    pub(crate) fn challenge(challenges: &[&str]) -> Self {
        let mut head = b"HTTP/1.1 401 Unauthorized\r\n".to_vec();
        for c in challenges {
            head.extend(format!("www-authenticate: {c}\r\n").into_bytes());
        }
        head.extend(b"content-length: 0\r\n\r\n");
        Self::open(head)
    }

    /// Then write `bytes` after `pause`.
    pub(crate) fn then(mut self, pause: Duration, bytes: Vec<u8>) -> Self {
        self.pieces.push((pause, bytes));
        self
    }
}

/// A running server.
pub(crate) struct Server {
    pub(crate) addr: SocketAddr,
    /// The head of every request it got, in order.
    requests: Arc<Mutex<Vec<String>>>,
}

type Respond = Arc<dyn Fn(&str) -> Reply + Send + Sync>;

impl Server {
    /// Plain HTTP on a free loopback port.
    pub(crate) async fn start(respond: impl Fn(&str) -> Reply + Send + Sync + 'static) -> Self {
        Self::listen(None, Arc::new(respond)).await
    }

    /// HTTPS with `cert` on a free loopback port.
    pub(crate) async fn start_tls(
        cert: &Cert,
        respond: impl Fn(&str) -> Reply + Send + Sync + 'static,
    ) -> Self {
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            crate::runtime::network::tls::ring_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(cert.der.clone())],
            rustls::pki_types::PrivateKeyDer::Pkcs8(cert.key.clone().into()),
        )
        .expect("server config");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        Self::listen(Some(acceptor), Arc::new(respond)).await
    }

    async fn listen(tls: Option<tokio_rustls::TlsAcceptor>, respond: Respond) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&requests);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (respond, log, tls) = (Arc::clone(&respond), Arc::clone(&log), tls.clone());
                tokio::spawn(async move {
                    match tls {
                        None => serve(stream, &*respond, &log).await,
                        Some(tls) => {
                            if let Ok(stream) = tls.accept(stream).await {
                                serve(stream, &*respond, &log).await;
                            }
                        }
                    }
                });
            }
        });
        Self { addr, requests }
    }

    /// The request heads so far.
    pub(crate) fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    respond: &(dyn Fn(&str) -> Reply + Send + Sync),
    log: &Mutex<Vec<String>>,
) {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte).await {
            Ok(1) => head.push(byte[0]),
            _ => return,
        }
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    log.lock().unwrap().push(head.clone());
    let reply = respond(&head);
    for (pause, bytes) in reply.pieces {
        tokio::time::sleep(pause).await;
        if stream.write_all(&bytes).await.is_err() {
            return;
        }
    }
    let _ = stream.flush().await;
    if reply.close {
        let _ = stream.shutdown().await;
        return;
    }
    // Held open until the client goes.
    let mut sink = [0u8; 1024];
    while matches!(stream.read(&mut sink).await, Ok(n) if n > 0) {}
}

/// A small JPEG-shaped frame (`FF D8`, `n`, `FF D9`).
pub(crate) fn jpeg(n: u8) -> Vec<u8> {
    vec![0xff, 0xd8, 0xff, 0xe0, n, n, 0xff, 0xd9]
}

/// A `200` head for a `multipart/x-mixed-replace` stream.
pub(crate) fn mjpeg_head(boundary: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\ncontent-type: multipart/x-mixed-replace; boundary={boundary}\r\n\r\n"
    )
    .into_bytes()
}

/// One part carrying `body`, with a `Content-Length` when `length`.
pub(crate) fn part(boundary: &str, body: &[u8], length: bool) -> Vec<u8> {
    let mut part = format!("--{boundary}\r\nContent-Type: image/jpeg\r\n").into_bytes();
    if length {
        part.extend(format!("Content-Length: {}\r\n", body.len()).into_bytes());
    }
    part.extend(b"\r\n");
    part.extend(body);
    part.extend(b"\r\n");
    part
}

/// A certificate and its PKCS #8 key.
pub(crate) struct Cert {
    der: Vec<u8>,
    key: Vec<u8>,
}

/// A self-signed certificate for `camera.lan`.
pub(crate) fn self_signed() -> Cert {
    let key = rcgen::KeyPair::generate().expect("key");
    let cert = rcgen::CertificateParams::new(vec!["camera.lan".to_owned()])
        .expect("params")
        .self_signed(&key)
        .expect("cert");
    Cert {
        der: cert.der().to_vec(),
        key: key.serialize_der(),
    }
}
