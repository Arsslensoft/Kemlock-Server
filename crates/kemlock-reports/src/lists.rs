//! The breach, 2FA and passkey lists, as the report routes serve them.
//!
//! The upstream addresses are written here and nowhere else; a request names a list, never an
//! address. When an admin lets the server fetch ([`ReportLists::list`] with `fetch`), each list is
//! fetched at most once an hour, with no redirects, a timeout, a cap of 8 MiB on the body and a
//! check of its shape. A list that fails any of it is dropped, and the copy bundled in the release
//! (or the last good fetch, for a day) is served instead.

use crate::bundled;
use kemlock_app::notices::BoxFuture;
use kemlock_app::reports::{ListBody, ReportList, ReportLists};
use kemlock_crypto::hash;
use serde_json::Value;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Where each list comes from.
const BREACHES_URL: &str = "https://haveibeenpwned.com/api/v3/breaches";
const TWO_FACTOR_URL: &str = "https://api.2fa.directory/v4/totp.json";
const PASSKEYS_URL: &str = "https://passkeys-api.2fa.directory/v1/supported.json";

/// How long a fetch may take.
const TIMEOUT: Duration = Duration::from_secs(15);

/// The most bytes of a list that are read.
const MAX_BODY: usize = 8 << 20;

/// How soon a list may be fetched again, whether the last fetch worked or not.
const REFETCH_AFTER: Duration = Duration::from_secs(3600);

/// How long the last good fetch is served when the next one fails.
const KEEP_FOR: Duration = Duration::from_secs(24 * 3600);

/// The upstream address of `list`.
fn url_of(list: ReportList) -> &'static str {
    match list {
        ReportList::Breaches => BREACHES_URL,
        ReportList::TwoFactor => TWO_FACTOR_URL,
        ReportList::Passkeys => PASSKEYS_URL,
    }
}

fn index(list: ReportList) -> usize {
    match list {
        ReportList::Breaches => 0,
        ReportList::TwoFactor => 1,
        ReportList::Passkeys => 2,
    }
}

/// A strong validator of `bytes`: the start of its SHA-256, quoted.
pub(crate) fn etag_of(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = hash::sha256(bytes);
    let mut out = String::with_capacity(34);
    out.push('"');
    for byte in &digest[..16] {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out.push('"');
    out
}

/// What one list holds between fetches.
#[derive(Default)]
struct Cached {
    /// The last good fetch and when it was made.
    good: Option<(Instant, ListBody)>,
    /// When a fetch was last begun.
    last_try: Option<Instant>,
}

struct Slot {
    cached: Mutex<Cached>,
    /// Held while a fetch runs, so one is in flight at a time and the others don't wait for it.
    fetching: tokio::sync::Mutex<()>,
}

impl Slot {
    fn new() -> Slot {
        Slot {
            cached: Mutex::new(Cached::default()),
            fetching: tokio::sync::Mutex::new(()),
        }
    }
}

/// The lists. Cheap to clone: the cache is shared.
#[derive(Clone)]
pub struct Lists {
    http: reqwest::Client,
    urls: [String; 3],
    slots: Arc<[Slot; 3]>,
}

impl std::fmt::Debug for Lists {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Lists").finish_non_exhaustive()
    }
}

impl Lists {
    /// Lists fetched from their sources.
    pub fn new() -> Result<Lists, String> {
        Lists::build(
            [
                url_of(ReportList::Breaches).to_owned(),
                url_of(ReportList::TwoFactor).to_owned(),
                url_of(ReportList::Passkeys).to_owned(),
            ],
            TIMEOUT,
        )
    }

    /// Lists fetched from other addresses, for the tests, which play the sources on a local port.
    /// Nothing in the server calls it: an address is never a setting.
    #[doc(hidden)]
    pub fn with_urls(urls: [String; 3]) -> Result<Lists, String> {
        Lists::build(urls, TIMEOUT)
    }

    fn build(urls: [String; 3], timeout: Duration) -> Result<Lists, String> {
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .user_agent(concat!("Kemlock-Server/", env!("CARGO_PKG_VERSION")))
            // No redirects: the address is the one written here, not wherever a source points.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| "the HTTP client for the report lists could not be built".to_owned())?;
        Ok(Lists {
            http,
            urls,
            slots: Arc::new([Slot::new(), Slot::new(), Slot::new()]),
        })
    }

    /// What is served now without a fetch: the last good fetch while it is fresh enough, else the
    /// bundled copy.
    fn current(&self, list: ReportList) -> ListBody {
        let cached = self.slots[index(list)]
            .cached
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match &cached.good {
            Some((at, body)) if at.elapsed() < KEEP_FOR => body.clone(),
            _ => bundled::body(list),
        }
    }

    /// Whether a fetch of `list` is too soon.
    fn too_soon(&self, list: ReportList) -> bool {
        let cached = self.slots[index(list)]
            .cached
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        cached
            .last_try
            .is_some_and(|at| at.elapsed() < REFETCH_AFTER)
    }

    async fn serve(&self, list: ReportList, fetch: bool) -> ListBody {
        if !fetch || self.too_soon(list) {
            return if fetch {
                self.current(list)
            } else {
                bundled::body(list)
            };
        }
        let slot = &self.slots[index(list)];
        // Another task is fetching it: serve what there is, don't queue behind it.
        let Ok(_fetching) = slot.fetching.try_lock() else {
            return self.current(list);
        };
        if self.too_soon(list) {
            return self.current(list);
        }
        // Counted before the fetch, so a fetch that fails or is cut off still waits out the hour.
        slot.cached
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .last_try = Some(Instant::now());
        match self.fetch(list).await {
            Some(body) => {
                slot.cached
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .good = Some((Instant::now(), body.clone()));
                body
            }
            None => self.current(list),
        }
    }

    /// `list` from its source, when the answer is a 200 of at most [`MAX_BODY`] bytes and the
    /// right shape. Nothing about a failure is logged but the list's name.
    async fn fetch(&self, list: ReportList) -> Option<ListBody> {
        let url = &self.urls[index(list)];
        let mut response = match self
            .http
            .get(url)
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
        {
            Ok(response) => response,
            Err(_) => {
                tracing::warn!(list = list.as_str(), "a report list could not be fetched");
                return None;
            }
        };
        if !response.status().is_success()
            || response
                .content_length()
                .is_some_and(|n| n > MAX_BODY as u64)
        {
            tracing::warn!(
                list = list.as_str(),
                status = response.status().as_u16(),
                "a report list's source didn't give it"
            );
            return None;
        }
        let mut body = Vec::new();
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    if body.len() + chunk.len() > MAX_BODY {
                        tracing::warn!(list = list.as_str(), "a report list is too large");
                        return None;
                    }
                    body.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(_) => {
                    tracing::warn!(list = list.as_str(), "a report list could not be read");
                    return None;
                }
            }
        }
        if !acceptable(list, &body, bundled::entries(list)) {
            tracing::warn!(list = list.as_str(), "a fetched report list was refused");
            return None;
        }
        Some(ListBody {
            etag: etag_of(&body),
            bytes: Arc::from(body),
            fetched: true,
        })
    }
}

impl ReportLists for Lists {
    fn list(&self, list: ReportList, fetch: bool) -> BoxFuture<'_, ListBody> {
        Box::pin(self.serve(list, fetch))
    }
}

/// Whether a fetched list is believed: it parses, it has the shape its source gives, and it has at
/// least half as many entries as the bundled copy (`bundled_entries`). The URL fields are left to
/// the client, which accepts `https://` only (docs/security-reports.md).
///
/// - breaches: a JSON array of objects, each with a text `Name`;
/// - two-factor and passkeys: a JSON array of `[domain, {…}]` pairs, or an object of domain to
///   `{…}`.
fn acceptable(list: ReportList, body: &[u8], bundled_entries: usize) -> bool {
    let Ok(value) = serde_json::from_slice::<Value>(body) else {
        return false;
    };
    let count = match (list, &value) {
        (ReportList::Breaches, Value::Array(rows)) => {
            let named = |row: &Value| row["Name"].as_str().is_some_and(|n| !n.is_empty());
            if !rows.iter().all(named) {
                return false;
            }
            rows.len()
        }
        (ReportList::TwoFactor | ReportList::Passkeys, Value::Array(pairs)) => {
            let pair = |p: &Value| {
                p.as_array()
                    .is_some_and(|a| a.len() == 2 && a[0].is_string() && a[1].is_object())
            };
            if !pairs.iter().all(pair) {
                return false;
            }
            pairs.len()
        }
        (ReportList::TwoFactor | ReportList::Passkeys, Value::Object(sites)) => {
            if !sites.values().all(Value::is_object) {
                return false;
            }
            sites.len()
        }
        _ => return false,
    };
    count > 0 && count * 2 >= bundled_entries
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::http::{StatusCode, header};
    use axum::response::IntoResponse;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A source on a local port that answers `status` and `body` and counts the calls.
    async fn source(status: StatusCode, body: String) -> (String, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let counted = calls.clone();
        let app = Router::new().fallback(move || {
            let counted = counted.clone();
            let body = body.clone();
            async move {
                counted.fetch_add(1, Ordering::SeqCst);
                (status, [(header::CONTENT_TYPE, "application/json")], body).into_response()
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a local port");
        let url = format!("http://{}/list", listener.local_addr().expect("an address"));
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (url, calls)
    }

    /// A breaches list with `n` entries.
    fn breaches(n: usize) -> String {
        let rows: Vec<String> = (0..n)
            .map(|i| format!(r#"{{"Name":"B{i}","Title":"B{i}","Domain":"b{i}.example"}}"#))
            .collect();
        format!("[{}]", rows.join(","))
    }

    fn lists_at(urls: [String; 3]) -> Lists {
        Lists::with_urls(urls).expect("lists")
    }

    fn same(url: &str) -> [String; 3] {
        [url.to_owned(), url.to_owned(), url.to_owned()]
    }

    #[tokio::test]
    async fn with_fetching_off_the_bundled_copy_is_served_and_nothing_is_fetched() {
        let (url, calls) = source(StatusCode::OK, breaches(5000)).await;
        let lists = lists_at(same(&url));
        for list in [ReportList::Breaches, ReportList::TwoFactor, ReportList::Passkeys] {
            let body = lists.list(list, false).await;
            assert!(!body.fetched);
            assert_eq!(&*body.bytes, bundled::bytes(list));
            assert_eq!(body.etag, etag_of(bundled::bytes(list)));
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_good_fetch_is_served_as_fetched_and_cached_for_the_hour() {
        let need = bundled::entries(ReportList::Breaches);
        let (url, calls) = source(StatusCode::OK, breaches(need.max(10))).await;
        let lists = lists_at(same(&url));
        let first = lists.list(ReportList::Breaches, true).await;
        assert!(first.fetched);
        assert!(first.bytes.starts_with(b"[{\"Name\":\"B0\""));
        let second = lists.list(ReportList::Breaches, true).await;
        assert_eq!(second, first);
        assert_eq!(calls.load(Ordering::SeqCst), 1, "one fetch an hour");
        // Turning fetching off serves the bundled copy at once.
        assert!(!lists.list(ReportList::Breaches, false).await.fetched);
    }

    #[tokio::test]
    async fn a_failed_fetch_falls_back_to_the_bundled_copy_and_waits_out_the_hour() {
        for status in [StatusCode::INTERNAL_SERVER_ERROR, StatusCode::FOUND, StatusCode::NOT_FOUND] {
            let (url, calls) = source(status, breaches(5000)).await;
            let lists = lists_at(same(&url));
            let body = lists.list(ReportList::Breaches, true).await;
            assert!(!body.fetched, "{status}");
            assert_eq!(&*body.bytes, bundled::bytes(ReportList::Breaches));
            lists.list(ReportList::Breaches, true).await;
            assert_eq!(calls.load(Ordering::SeqCst), 1, "{status}: no retry within the hour");
        }
    }

    #[tokio::test]
    async fn a_list_of_the_wrong_shape_or_too_small_is_refused() {
        let need = bundled::entries(ReportList::Breaches);
        for body in [
            "not json".to_owned(),
            "{}".to_owned(),
            "[]".to_owned(),
            r#"[{"Title":"no name"}]"#.to_owned(),
            breaches(1),
            breaches(need / 2 - 1),
        ] {
            let (url, _) = source(StatusCode::OK, body.clone()).await;
            let lists = lists_at(same(&url));
            let served = lists.list(ReportList::Breaches, true).await;
            assert!(!served.fetched, "{:?}", &body[..body.len().min(40)]);
        }
    }

    #[tokio::test]
    async fn an_oversized_list_is_refused() {
        let big = format!("[{}]", r#"{"Name":"x"},"#.repeat(MAX_BODY / 10));
        let (url, _) = source(StatusCode::OK, big).await;
        let served = lists_at(same(&url)).list(ReportList::Breaches, true).await;
        assert!(!served.fetched);
    }

    #[test]
    fn the_shapes_of_the_directories_are_checked() {
        let pairs = br#"[["a.example",{"documentation":"https://a.example/2fa"}],["b.example",{}]]"#;
        let object = br#"{"a.example":{"documentation":"https://a.example/2fa"},"b.example":{}}"#;
        for list in [ReportList::TwoFactor, ReportList::Passkeys] {
            assert!(acceptable(list, pairs, 4), "pairs");
            assert!(acceptable(list, object, 4), "object");
            assert!(!acceptable(list, pairs, 5), "fewer than half of the bundled");
            assert!(!acceptable(list, br#"[["a.example"]]"#, 1));
            assert!(!acceptable(list, br#"[[1,{}]]"#, 1));
            assert!(!acceptable(list, br#"{"a.example":"x"}"#, 1));
            assert!(!acceptable(list, b"[]", 0), "an empty list is nothing");
            assert!(!acceptable(list, b"42", 1));
        }
        assert!(!acceptable(ReportList::Breaches, pairs, 1), "not breaches");
    }

    #[test]
    fn an_etag_is_quoted_and_follows_the_bytes() {
        let a = etag_of(b"one");
        assert!(a.starts_with('"') && a.ends_with('"') && a.len() == 34);
        assert_eq!(a, etag_of(b"one"));
        assert_ne!(a, etag_of(b"two"));
    }

    #[test]
    fn the_upstream_addresses_are_https() {
        for list in [ReportList::Breaches, ReportList::TwoFactor, ReportList::Passkeys] {
            assert!(url_of(list).starts_with("https://"));
        }
    }
}
