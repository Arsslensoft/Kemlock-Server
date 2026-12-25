//! Push, from the server's side: how a commit that nudges an owner wakes the owner's phones.
//!
//! The server sends the push itself, and the push is only its type, `sync` or `approval`:
//!
//! - iPhones: straight to Apple, signed with the operator's own key ([`ApnsSender`]);
//! - Android with UnifiedPush: straight to the endpoint the phone's distributor gave
//!   ([`UnifiedPushSender`]). The type travels only inside an encrypted body (RFC 8291), the same
//!   length for both.
//!
//! A push relay ([`RelayClient`]; see `docs/push-relay.md` for its small HTTP contract) is an
//! optional fallback for iPhones on a server that has no Apple key. There is none unless the
//! operator gives an address. An operator who opts in registers the server once and gets an installation id and key; from then on the server sends
//! the relay "sync now" for the tokens of those iPhones. The relay sees only those tokens, the
//! installation id and the nudge: no email, account id or item. It is off unless the operator
//! turns it on.

mod admin;
mod apns;
mod b64;
mod dispatch;
mod unifiedpush;
mod webpush;

pub use admin::{BuiltInPush, PushRelayAdmin};
pub use apns::{
    ApnsConfig, ApnsConfigError, ApnsKey, ApnsSender, DEFAULT_TOPIC, PRODUCTION_HOST, SANDBOX_HOST,
};
pub use dispatch::{DEFAULT_WINDOW, DirectSenders, PushDispatcher};
pub use unifiedpush::{UnifiedPushSender, is_public_ip};

use kemlock_app::ports::{SecretSeal, StoreError, Zeroizing};
use kemlock_app::push::{PURPOSE_PUSH_INSTALLATION_KEY, PushInstallation, PushKind, PushRepo};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

/// How long a name lookup may take.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(3);

/// What a failed request says, for an error or a log line, without its URL. The URL of a push
/// request carries a credential: a UnifiedPush endpoint's secret topic, an APNs device token, the
/// relay installation's id. `reqwest` puts it in the text of its errors, so the text is taken from
/// the error with the URL removed. The text is the whole chain of causes, which says why a request
/// failed (a refused connection, a name that doesn't resolve, a certificate that doesn't match):
/// the top error alone only says that sending failed. No cause of a failed request carries the URL,
/// only what the connection itself reports.
pub(crate) fn failure_text(error: reqwest::Error) -> String {
    let error = error.without_url();
    let mut text = error.to_string();
    let mut cause = std::error::Error::source(&error);
    while let Some(next) = cause {
        text.push_str(": ");
        text.push_str(&next.to_string());
        cause = next.source();
    }
    text
}

/// The most tokens one send carries; more go in further sends.
pub const MAX_TOKENS_PER_SEND: usize = 500;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RelayError {
    /// No relay address is set.
    #[error("no push relay address is set")]
    NotConfigured,
    /// The URL is not one the server may send credentials to.
    #[error("the relay URL must be https (or loopback http)")]
    BadUrl,
    /// The relay couldn't be reached or answered nonsense.
    #[error("couldn't reach the push relay: {0}")]
    Transport(String),
    /// The relay's name resolves to, or is, an address that isn't on the public internet.
    #[error("the push relay's address is not a public one")]
    NotPublic,
    /// The installation id or key was refused: register again.
    #[error("the push relay refused this installation")]
    Unauthorized,
    /// Too many sends; try again after this many seconds.
    #[error("the push relay asks to slow down ({0} s)")]
    SlowDown(u64),
    /// Any other answer.
    #[error("the push relay answered {0}")]
    Status(u16),
}

/// The server's registration with the relay. The key stays out of `Debug` output.
#[derive(Clone)]
pub struct Installation {
    pub id: String,
    pub key: Zeroizing<String>,
}

impl std::fmt::Debug for Installation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Installation")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// A device to wake.
#[derive(Clone, PartialEq, Eq)]
pub struct PushTarget {
    pub kind: PushKind,
    pub token: String,
}

impl std::fmt::Debug for PushTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PushTarget")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// What a send did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SendOutcome {
    /// How many tokens the push service (or the relay) took.
    pub accepted: usize,
    /// Tokens the push services no longer know: forget them.
    pub rejected: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Registered {
    installation_id: String,
    installation_key: String,
}

#[derive(Debug, Serialize)]
struct TokenBody<'a> {
    kind: &'static str,
    token: &'a str,
}

#[derive(Debug, Serialize)]
struct SendBody<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    tokens: Vec<TokenBody<'a>>,
}

#[derive(Debug, Deserialize)]
struct SendResponse {
    accepted: usize,
    #[serde(default)]
    rejected: Vec<String>,
}

/// The relay's HTTP client. Cheap to clone.
#[derive(Clone, Debug)]
pub struct RelayClient {
    http: reqwest::Client,
    /// Shared by every clone, so a new address reaches the dispatcher and the console at once.
    base: std::sync::Arc<std::sync::RwLock<String>>,
}

/// Whether `url` names `push.kemlock.app`, the address earlier releases defaulted to. The name was
/// never registered, so it is no relay: whoever registers it must get nothing.
pub fn is_retired_relay_url(url: &str) -> bool {
    url::Url::parse(url.trim()).is_ok_and(|url| {
        url.host_str()
            .is_some_and(|host| host.trim_end_matches('.') == "push.kemlock.app")
    })
}

/// `url` tidied, empty for no relay. The retired default counts as none.
fn relay_base(url: &str) -> Result<String, RelayError> {
    let base = url.trim().trim_end_matches('/');
    if base.is_empty() || is_retired_relay_url(base) {
        return Ok(String::new());
    }
    if !kemlock_app::push::is_relay_url(base) {
        return Err(RelayError::BadUrl);
    }
    Ok(base.to_owned())
}

impl RelayClient {
    /// A client for the relay at `base_url`. The installation key travels with every send, so
    /// the URL must be https; plain http is accepted only for the loopback address, for tests
    /// and for a relay behind a local proxy. An empty address is no relay: every request is
    /// refused before it is made.
    pub fn new(base_url: &str) -> Result<Self, RelayError> {
        let base = relay_base(base_url)?;
        let http = Self::builder()
            .build()
            .map_err(|e| RelayError::Transport(failure_text(e)))?;
        Ok(RelayClient {
            http,
            base: std::sync::Arc::new(std::sync::RwLock::new(base)),
        })
    }

    fn builder() -> reqwest::ClientBuilder {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .user_agent(concat!("kemlock-server/", env!("CARGO_PKG_VERSION")))
            // A redirect would carry the credentials somewhere the operator never chose.
            .redirect(reqwest::redirect::Policy::none())
            // A proxy from the environment would resolve the name itself, past the check in
            // `client`.
            .no_proxy()
    }

    /// The client to send one request to the relay with. The relay's name is looked up here and
    /// every address must be a public one, as for a UnifiedPush endpoint; the connection then goes
    /// to the addresses that were checked, not to a fresh lookup. The setting that holds the URL is
    /// checked as text only (and a saved name can resolve to anything), so this is the check that
    /// keeps a changed setting from pointing the server, and the installation key, at its own
    /// network. The loopback relay (plain `http`, for tests and a relay behind a local proxy) is
    /// the operator's own and is not held to it.
    async fn client(&self) -> Result<reqwest::Client, RelayError> {
        let base = self.address().ok_or(RelayError::NotConfigured)?;
        let url = url::Url::parse(&base).map_err(|_| RelayError::BadUrl)?;
        if url.scheme() != "https" {
            return Ok(self.http.clone());
        }
        let port = url.port_or_known_default().unwrap_or(443);
        match url.host() {
            None => Err(RelayError::BadUrl),
            Some(url::Host::Ipv4(ip)) => Self::public_literal(IpAddr::V4(ip)),
            Some(url::Host::Ipv6(ip)) => Self::public_literal(IpAddr::V6(ip)),
            Some(url::Host::Domain(name)) => {
                let found =
                    tokio::time::timeout(LOOKUP_TIMEOUT, tokio::net::lookup_host((name, port)))
                        .await;
                let addresses: Vec<SocketAddr> = match found {
                    Ok(Ok(found)) => found.collect(),
                    _ => return Err(RelayError::Transport("the name didn't resolve".to_owned())),
                };
                if addresses.is_empty() {
                    return Err(RelayError::Transport("the name didn't resolve".to_owned()));
                }
                if addresses.iter().any(|a| !is_public_ip(a.ip())) {
                    return Err(RelayError::NotPublic);
                }
                Self::builder()
                    .resolve_to_addrs(name, &addresses)
                    .build()
                    .map_err(|e| RelayError::Transport(failure_text(e)))
            }
        }
    }

    fn public_literal(ip: IpAddr) -> Result<reqwest::Client, RelayError> {
        if !is_public_ip(ip) {
            return Err(RelayError::NotPublic);
        }
        Self::builder()
            .build()
            .map_err(|e| RelayError::Transport(failure_text(e)))
    }

    /// The relay's address now, or none when no relay is set.
    pub fn address(&self) -> Option<String> {
        Some(self.base()).filter(|base| !base.is_empty())
    }

    /// The relay's address now; empty when no relay is set.
    pub fn base(&self) -> String {
        self.base
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Talks to the relay at `base_url` from now on, in every clone. The same checks as
    /// [`RelayClient::new`]; a bad address leaves the client as it was.
    pub fn set_base(&self, base_url: &str) -> Result<(), RelayError> {
        let base = relay_base(base_url)?;
        *self
            .base
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = base;
        Ok(())
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base())
    }

    fn failure(response: &reqwest::Response) -> RelayError {
        match response.status().as_u16() {
            401 | 403 => RelayError::Unauthorized,
            429 => {
                let seconds = response
                    .headers()
                    .get(reqwest::header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.trim().parse::<u64>().ok())
                    .unwrap_or(60);
                RelayError::SlowDown(seconds)
            }
            other => RelayError::Status(other),
        }
    }

    /// Registers this server with the relay: `POST /v1/installations`. Nothing is sent but the
    /// request itself, so the relay learns the server's address and the time, as any web service
    /// does.
    pub async fn register_installation(&self) -> Result<Installation, RelayError> {
        let http = self.client().await?;
        let response = http
            .post(self.url("/v1/installations"))
            .json(&serde_json::json!({}))
            .send()
            .await
            .map_err(|e| RelayError::Transport(failure_text(e)))?;
        if !response.status().is_success() {
            return Err(Self::failure(&response));
        }
        let registered: Registered = response
            .json()
            .await
            .map_err(|e| RelayError::Transport(failure_text(e)))?;
        Ok(Installation {
            id: registered.installation_id,
            key: Zeroizing::new(registered.installation_key),
        })
    }

    /// Sends "sync now" to these devices, which is all the relay's contract knows (a sign-in
    /// request goes as one too): `POST /v1/push`, in sends of at most
    /// [`MAX_TOKENS_PER_SEND`] tokens. Stops at the first failed send.
    pub async fn send_sync(
        &self,
        installation: &Installation,
        targets: &[PushTarget],
    ) -> Result<SendOutcome, RelayError> {
        let mut outcome = SendOutcome::default();
        if targets.is_empty() {
            return Ok(outcome);
        }
        let http = self.client().await?;
        for chunk in targets.chunks(MAX_TOKENS_PER_SEND) {
            let body = SendBody {
                kind: "sync",
                tokens: chunk
                    .iter()
                    .map(|t| TokenBody {
                        kind: t.kind.as_str(),
                        token: &t.token,
                    })
                    .collect(),
            };
            let response = http
                .post(self.url("/v1/push"))
                .basic_auth(&installation.id, Some(installation.key.as_str()))
                .json(&body)
                .send()
                .await
                .map_err(|e| RelayError::Transport(failure_text(e)))?;
            if !response.status().is_success() {
                return Err(Self::failure(&response));
            }
            let sent: SendResponse = response
                .json()
                .await
                .map_err(|e| RelayError::Transport(failure_text(e)))?;
            outcome.accepted += sent.accepted;
            outcome.rejected.extend(sent.rejected);
        }
        Ok(outcome)
    }

    /// Erases this installation at the relay: `DELETE /v1/installations/{id}`. Already gone
    /// counts as done.
    pub async fn delete_installation(&self, installation: &Installation) -> Result<(), RelayError> {
        let http = self.client().await?;
        let response = http
            .delete(self.url(&format!("/v1/installations/{}", installation.id)))
            .basic_auth(&installation.id, Some(installation.key.as_str()))
            .send()
            .await
            .map_err(|e| RelayError::Transport(failure_text(e)))?;
        match response.status().as_u16() {
            200..=299 | 404 => Ok(()),
            _ => Err(Self::failure(&response)),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum EnableError {
    #[error(transparent)]
    Relay(#[from] RelayError),
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Opts in to the relay: registers the server, seals the key under `server.key` and stores both.
/// Nothing is typed by the operator.
pub async fn enable_relay<R: PushRepo, S: SecretSeal>(
    repo: &R,
    seal: &S,
    client: &RelayClient,
) -> Result<String, EnableError> {
    let relay = client.base();
    let installation = client.register_installation().await?;
    let sealed_key = seal.seal(PURPOSE_PUSH_INSTALLATION_KEY, installation.key.as_bytes());
    // Before the installation: there is never one whose relay a later start could not know.
    repo.set_installation_relay(&relay).await?;
    repo.set_installation(&PushInstallation {
        id: installation.id.clone(),
        sealed_key,
    })
    .await?;
    Ok(installation.id)
}

/// Opts out: asks the relay to erase the installation, then forgets it here. The local copy goes
/// even when the relay can't be reached, so the operator is never stuck opted in.
pub async fn disable_relay<R: PushRepo, S: SecretSeal>(
    repo: &R,
    seal: &S,
    client: &RelayClient,
) -> Result<(), EnableError> {
    let outcome = match open_installation(repo, seal).await? {
        Some(installation) => client.delete_installation(&installation).await,
        None => Ok(()),
    };
    repo.clear_installation().await?;
    Ok(outcome?)
}

/// The stored installation with its key opened, or `None` when the server hasn't registered (or
/// the key can't be opened, which means `server.key` changed: register again).
pub(crate) async fn open_installation<R: PushRepo, S: SecretSeal>(
    repo: &R,
    seal: &S,
) -> Result<Option<Installation>, StoreError> {
    let Some(stored) = repo.installation().await? else {
        return Ok(None);
    };
    let Ok(bytes) = seal.open(PURPOSE_PUSH_INSTALLATION_KEY, &stored.sealed_key) else {
        tracing::warn!("the push installation key can't be opened; register with the relay again");
        return Ok(None);
    };
    let Ok(key) = std::str::from_utf8(&bytes) else {
        return Ok(None);
    };
    Ok(Some(Installation {
        id: stored.id,
        key: Zeroizing::new(key.to_owned()),
    }))
}

#[cfg(test)]
mod tests;
