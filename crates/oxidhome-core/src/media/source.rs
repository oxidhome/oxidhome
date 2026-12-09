//! Network sources: the host opens them itself, under the instance's
//! network policy, and feeds what they carry into the pipeline's hub.
//!
//! - **Addresses.** The host resolves the endpoint's host itself, checks
//!   every address against the instance's granted `[capabilities]
//!   network` rules (`tcp` / `any` for `rtsp` and `http`, `https` /
//!   `any` for `https`), and connects to the address it checked; a
//!   refusal is audited. The same rules and checks as a `wasi:sockets`
//!   connect or a `wasi:http` request ([`crate::runtime::network`]).
//! - **Credentials.** A `credential-ref` names two config keys; the host
//!   reads them when it connects and keeps them only in the source.
//! - **Ceilings.** [`CONNECT_TIMEOUT`] from the lookup to the server's
//!   go-ahead, and [`FRAME_TIMEOUT`] to each access unit (the first one
//!   counted from the start of the connect). Breaking one fails the
//!   pipeline; the source runs in the pipeline's task, under its
//!   `catch_unwind`.
//!
//! - [`rtsp`]: `media-source::rtsp`, RTSP over TCP (interleaved RTP) with
//!   retina; the RTP packets go through the host's own depacketizer
//!   ([`super::ingest`]), as on an `rtp` pipe.
//! - [`mjpeg`]: `media-source::http` / `https`, a
//!   `multipart/x-mixed-replace` JPEG stream over the `wasi:http`
//!   client's connections; each JPEG is a unit of one MJPEG track. The
//!   same path fetches a `snapshot-source::http` / `https` JPEG.

mod mjpeg;
mod rtsp;
#[cfg(test)]
pub(crate) mod test_http;
#[cfg(test)]
pub(crate) mod test_rtsp;

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;

use oxidhome_manifest::InstanceConfig;

use super::hub::Hub;
use super::validate::{NetworkPlan, Scheme};
use crate::host_impl::streaming_plugin::oxidhome::plugin::media as wit;
use crate::runtime::network::{NetworkPolicy, TlsClient};

/// Longest the host takes to connect a source: the name lookup, the TCP
/// connect, and the protocol exchange up to the server's go-ahead.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest a running source may go without an access unit, the first one
/// counted from the start of the connect.
pub const FRAME_TIMEOUT: Duration = Duration::from_secs(15);
/// Longest failure reason kept: a server-provided description can be
/// long.
const MAX_REASON_LEN: usize = 512;

/// What a network source needs from the instance that runs it.
pub(crate) struct SourceEnv {
    pub(crate) policy: Arc<NetworkPolicy>,
    /// The instance's TLS client, with its pins (`https`).
    pub(crate) tls: Arc<TlsClient>,
    /// The instance's configuration, where the credentials are read when
    /// the source connects.
    pub(crate) config: Arc<InstanceConfig>,
    /// The device the pipeline is for: an `https` source's TLS pin key.
    pub(crate) device: String,
}

/// A network source of one pipeline.
pub(crate) struct NetworkSource {
    plan: NetworkPlan,
    env: SourceEnv,
    /// RTSP sessions of this source the server may still run.
    group: Arc<retina::client::SessionGroup>,
    /// [`FRAME_TIMEOUT`], shorter in tests.
    frame_timeout: Duration,
}

impl std::fmt::Debug for NetworkSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Not the environment: the config holds secrets.
        f.debug_struct("NetworkSource")
            .field("scheme", &self.plan.scheme)
            .field("host", &self.plan.endpoint.host)
            .field("port", &self.plan.endpoint.port)
            .field("device", &self.env.device)
            .finish_non_exhaustive()
    }
}

impl NetworkSource {
    pub(crate) fn new(plan: NetworkPlan, env: SourceEnv) -> Self {
        Self {
            plan,
            env,
            group: Arc::default(),
            frame_timeout: FRAME_TIMEOUT,
        }
    }

    /// Take over the sessions `previous` (the source this one replaces)
    /// may have left on the server, so the first connect waits them out.
    pub(crate) fn inherit(&mut self, previous: &Self) {
        self.group = Arc::clone(&previous.group);
    }

    /// Connect and feed `hub` until the source fails; why it failed.
    pub(crate) async fn run(&self, hub: &Hub) -> String {
        let why = match self.plan.scheme {
            Scheme::Rtsp => rtsp::run(self, hub).await,
            Scheme::Http | Scheme::Https => mjpeg::run(self, hub).await,
        };
        self.scrub(&why)
    }

    /// Fetch one JPEG from the camera's snapshot URL (this source's
    /// `http` / `https` endpoint); why it failed, scrubbed like a
    /// failure reason.
    pub(crate) async fn snapshot(&self) -> Result<bytes::Bytes, String> {
        mjpeg::fetch_jpeg(self)
            .await
            .map_err(|why| self.scrub(&why))
    }

    /// `why` as a failure reason without this source's secrets.
    fn scrub(&self, why: &str) -> String {
        // Server text lands in the reason, and a server may echo what it
        // was sent: no secret, credential or `Basic` token of it stays.
        let creds = self.credentials().ok().flatten();
        let basic = creds.as_ref().map(|(user, password)| {
            base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
        });
        let mut secrets = crate::redact::config_secrets(&self.env.config);
        secrets.extend(creds.as_ref().map(|(_, password)| password.as_str()));
        secrets.extend(basic.as_deref());
        let why = crate::redact::scrub_secret_values(why, &secrets);
        reason(&crate::redact::scrub_text(&why))
    }

    /// The username and password the endpoint names, read now.
    fn credentials(&self) -> Result<Option<(String, String)>, String> {
        self.plan
            .endpoint
            .credential
            .as_ref()
            .map(|c| credentials(&self.env.config, c))
            .transpose()
    }
}

/// The username and password `cred` names in `config`.
///
/// # Errors
///
/// A message naming the key that isn't a string (or secret) field.
pub(crate) fn credentials(
    config: &InstanceConfig,
    cred: &wit::CredentialRef,
) -> Result<(String, String), String> {
    let text = |key: &str| {
        crate::runtime::config_text(config, key)
            .map(str::to_owned)
            .ok_or_else(|| format!("credential key `{key}` isn't a string field of the config"))
    };
    Ok((text(&cred.username_key)?, text(&cred.password_key)?))
}

/// `why` as a pipeline's failure reason: one line, at most
/// [`MAX_REASON_LEN`] bytes, since a server can put anything in it.
fn reason(why: &str) -> String {
    let line: String = why
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let mut cut = line.len().min(MAX_REASON_LEN);
    while !line.is_char_boundary(cut) {
        cut -= 1;
    }
    line[..cut].trim_end().to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reasons_are_one_bounded_line() {
        assert_eq!(reason("a\nb\tc "), "a b c");
        let long = "é".repeat(MAX_REASON_LEN);
        let r = reason(&long);
        assert!(r.len() <= MAX_REASON_LEN && r.len() >= MAX_REASON_LEN - 1);
    }

    #[test]
    fn credentials_are_string_or_secret_fields() {
        use oxidhome_manifest::ConfigValue;
        let mut config = InstanceConfig::new();
        config.insert("user".into(), ConfigValue::String("admin".into()));
        let mut cam = std::collections::BTreeMap::new();
        cam.insert(
            "password".into(),
            ConfigValue::Secret(oxidhome_manifest::SecretString::new("hunter22")),
        );
        cam.insert("port".into(), ConfigValue::Int(554));
        config.insert("cam".into(), ConfigValue::Nested(cam));
        let cred = |user: &str, password: &str| wit::CredentialRef {
            username_key: user.into(),
            password_key: password.into(),
        };
        assert_eq!(
            credentials(&config, &cred("user", "cam.password")),
            Ok(("admin".into(), "hunter22".into()))
        );
        for (user, password) in [
            ("user", "cam.port"),
            ("nope", "cam.password"),
            ("cam", "user"),
        ] {
            let err = credentials(&config, &cred(user, password)).unwrap_err();
            assert!(!err.contains("hunter22"));
        }
    }
}
