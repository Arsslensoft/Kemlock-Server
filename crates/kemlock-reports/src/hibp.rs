//! The Have I Been Pwned breached-account lookup.
//!
//! `GET https://haveibeenpwned.com/api/v3/breachedaccount/{email}?truncateResponse=false` with the
//! operator's key in `hibp-api-key`. The address is percent-encoded strictly (everything but the
//! unreserved characters), redirects are off, the call takes at most 10 seconds and the answer at
//! most 1 MiB. The answer is cut down to the fields the reports show.
//!
//! The address never appears in a log line, a span or an error: an error from the HTTP client
//! carries the URL, so none is ever formatted; every failure is one of two words
//! ([`LookupError`]).

use kemlock_app::notices::BoxFuture;
use kemlock_app::reports::{Breach, BreachLookup, LookupError};
use reqwest::header::{HeaderValue, RETRY_AFTER};
use serde::Deserialize;
use std::time::Duration;

/// Have I Been Pwned's API.
const BASE_URL: &str = "https://haveibeenpwned.com/api/v3";

/// How long a lookup may take.
const TIMEOUT: Duration = Duration::from_secs(10);

/// The most bytes of an answer that are read.
const MAX_BODY: usize = 1 << 20;

/// The wait told when a 429 doesn't say, and the bounds of one that does.
const DEFAULT_RETRY_SECS: u64 = 2;
const MAX_RETRY_SECS: u64 = 3600;

/// The most breaches, and the most data classes of one, that are passed on.
const MAX_BREACHES: usize = 512;
const MAX_CLASSES: usize = 64;

/// The breached-account client.
#[derive(Clone, Debug)]
pub struct Hibp {
    http: reqwest::Client,
    base: String,
}

impl Hibp {
    /// A client for Have I Been Pwned.
    pub fn new() -> Result<Hibp, String> {
        Hibp::build(BASE_URL.to_owned(), TIMEOUT)
    }

    /// A client for another base address, for the tests, which play Have I Been Pwned on a local
    /// port. Nothing in the server calls it: the address is never a setting.
    #[doc(hidden)]
    pub fn with_base_url(base: impl Into<String>) -> Result<Hibp, String> {
        Hibp::build(base.into(), TIMEOUT)
    }

    fn build(base: String, timeout: Duration) -> Result<Hibp, String> {
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .user_agent(concat!("Klavidor-Server/", env!("CARGO_PKG_VERSION")))
            // A redirect would carry the key somewhere the operator never chose.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| "the HTTP client for the breach lookup could not be built".to_owned())?;
        Ok(Hibp {
            http,
            base: base.trim_end_matches('/').to_owned(),
        })
    }

    async fn lookup(&self, key: &str, email: &str) -> Result<Vec<Breach>, LookupError> {
        let mut key = HeaderValue::from_str(key.trim()).map_err(|_| LookupError::Unavailable)?;
        // Keeps the key out of any debug output of the request.
        key.set_sensitive(true);
        let url = format!(
            "{}/breachedaccount/{}?truncateResponse=false",
            self.base,
            encode_component(email)
        );
        let sent = self
            .http
            .get(url)
            .header("hibp-api-key", key)
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await;
        // The error is dropped unread: it carries the URL, which carries the address.
        let Ok(response) = sent else {
            tracing::warn!("the breach lookup could not reach its source");
            return Err(LookupError::Unavailable);
        };
        let status = response.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(Vec::new());
        }
        if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
            let wait = response
                .headers()
                .get(RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<u64>().ok())
                .unwrap_or(DEFAULT_RETRY_SECS)
                .clamp(1, MAX_RETRY_SECS);
            return Err(LookupError::RateLimited { retry_after: wait });
        }
        if !status.is_success() {
            // 401 is a key the source refused: the operator wants to know, and the status says it.
            tracing::warn!(status = status.as_u16(), "the breach lookup was refused");
            return Err(LookupError::Unavailable);
        }
        let body = read_capped(response).await?;
        parse(&body).ok_or_else(|| {
            tracing::warn!("the breach lookup's answer wasn't the JSON expected");
            LookupError::Unavailable
        })
    }
}

impl BreachLookup for Hibp {
    fn breached_account<'a>(
        &'a self,
        key: &'a str,
        email: &'a str,
    ) -> BoxFuture<'a, Result<Vec<Breach>, LookupError>> {
        Box::pin(self.lookup(key, email))
    }
}

/// The body of `response`, read as it arrives and refused past [`MAX_BODY`] bytes.
async fn read_capped(mut response: reqwest::Response) -> Result<Vec<u8>, LookupError> {
    if response
        .content_length()
        .is_some_and(|n| n > MAX_BODY as u64)
    {
        return Err(LookupError::Unavailable);
    }
    let mut body = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                if body.len() + chunk.len() > MAX_BODY {
                    return Err(LookupError::Unavailable);
                }
                body.extend_from_slice(&chunk);
            }
            Ok(None) => return Ok(body),
            Err(_) => return Err(LookupError::Unavailable),
        }
    }
}

/// `text` as one URL path component: every byte but an unreserved character (`A-Z a-z 0-9 - . _ ~`)
/// is written as `%XX`, so an address can't add a path segment, a query or a fragment.
fn encode_component(text: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(text.len() * 3);
    for &byte in text.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    out
}

/// One breach as the source writes it: only the fields the reports show are read.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Upstream {
    name: Option<String>,
    title: Option<String>,
    domain: Option<String>,
    breach_date: Option<String>,
    data_classes: Option<Vec<String>>,
    is_verified: Option<bool>,
}

/// `text` without control characters and at most `max` characters.
fn plain(text: &str, max: usize) -> String {
    text.chars().filter(|c| !c.is_control()).take(max).collect()
}

/// Whether `text` is a `YYYY-MM-DD` date.
fn is_date(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == 10
        && bytes.iter().enumerate().all(|(i, b)| match i {
            4 | 7 => *b == b'-',
            _ => b.is_ascii_digit(),
        })
}

/// The breaches of an answer, cut down to the contract's fields. `None` when the body isn't a
/// JSON array of breaches. A breach with no name or no valid date is left out: it is the source's
/// data, and untrusted.
fn parse(body: &[u8]) -> Option<Vec<Breach>> {
    let rows: Vec<Upstream> = serde_json::from_slice(body).ok()?;
    let mut out = Vec::with_capacity(rows.len().min(MAX_BREACHES));
    for row in rows {
        if out.len() == MAX_BREACHES {
            break;
        }
        let name = plain(row.name.as_deref().unwrap_or_default(), 128);
        let date = row.breach_date.unwrap_or_default();
        if name.is_empty() || !is_date(&date) {
            continue;
        }
        let title = plain(row.title.as_deref().unwrap_or_default(), 256);
        out.push(Breach {
            title: if title.is_empty() {
                name.clone()
            } else {
                title
            },
            name,
            domain: plain(row.domain.as_deref().unwrap_or_default(), 253),
            breach_date: date,
            data_classes: row
                .data_classes
                .unwrap_or_default()
                .iter()
                .map(|class| plain(class, 128))
                .filter(|class| !class.is_empty())
                .take(MAX_CLASSES)
                .collect(),
            is_verified: row.is_verified.unwrap_or(false),
        });
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::http::{HeaderMap, StatusCode, Uri, header};
    use axum::response::{IntoResponse, Response};
    use std::sync::{Arc, Mutex};

    /// What the mock source was asked.
    #[derive(Clone, Default)]
    struct Seen(Arc<Mutex<Vec<(String, HeaderMap)>>>);

    impl Seen {
        fn requests(&self) -> Vec<(String, HeaderMap)> {
            self.0.lock().expect("the lock").clone()
        }
    }

    /// Plays Have I Been Pwned on a local port: every request is noted, and `answer` replies.
    async fn mock<F>(answer: F) -> (String, Seen)
    where
        F: Fn(&str) -> Response + Clone + Send + Sync + 'static,
    {
        let seen = Seen::default();
        let note = seen.clone();
        let app = Router::new().fallback(move |uri: Uri, headers: HeaderMap| {
            let note = note.clone();
            let answer = answer.clone();
            async move {
                let target = uri
                    .path_and_query()
                    .map(ToString::to_string)
                    .unwrap_or_default();
                note.0
                    .lock()
                    .expect("the lock")
                    .push((target.clone(), headers));
                answer(&target)
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a local port");
        let base = format!(
            "http://{}/api/v3",
            listener.local_addr().expect("an address")
        );
        tokio::spawn(async move {
            axum::serve(listener, app).await.expect("the mock serves");
        });
        (base, seen)
    }

    fn json(body: &str) -> Response {
        (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            body.to_owned(),
        )
            .into_response()
    }

    const FULL: &str = r#"[
        {"Name":"Adobe","Title":"Adobe","Domain":"adobe.com","BreachDate":"2013-10-04",
         "AddedDate":"2013-12-04T00:00:00Z","ModifiedDate":"2022-05-15T23:52:49Z",
         "PwnCount":152445165,"Description":"<b>In October 2013</b>...",
         "LogoPath":"https://x/logo.png","DataClasses":["Email addresses","Password hints"],
         "IsVerified":true,"IsFabricated":false,"IsSensitive":false,"IsRetired":false,
         "IsSpamList":false,"IsMalware":false,"IsSubscriptionFree":false},
        {"Name":"NoDate","Title":"No date","BreachDate":"soon","DataClasses":[]},
        {"Title":"No name","BreachDate":"2020-01-01"}
    ]"#;

    #[tokio::test]
    async fn an_answer_is_cut_down_to_the_contract_and_asked_the_documented_way() {
        let (base, seen) = mock(|_| json(FULL)).await;
        let hibp = Hibp::with_base_url(base).expect("a client");
        let found = hibp
            .breached_account("the-key", "ada@example.org")
            .await
            .expect("an answer");
        assert_eq!(
            found,
            vec![Breach {
                name: "Adobe".to_owned(),
                title: "Adobe".to_owned(),
                domain: "adobe.com".to_owned(),
                breach_date: "2013-10-04".to_owned(),
                data_classes: vec!["Email addresses".to_owned(), "Password hints".to_owned()],
                is_verified: true,
            }],
            "a breach with no name or no valid date is left out"
        );
        let requests = seen.requests();
        assert_eq!(requests.len(), 1);
        let (target, headers) = &requests[0];
        assert_eq!(
            target,
            "/api/v3/breachedaccount/ada%40example.org?truncateResponse=false"
        );
        assert_eq!(headers["hibp-api-key"], "the-key");
        assert_eq!(
            headers[header::USER_AGENT],
            concat!("Klavidor-Server/", env!("CARGO_PKG_VERSION"))
        );
    }

    #[tokio::test]
    async fn an_address_cannot_add_a_path_a_query_or_a_fragment() {
        let (base, seen) = mock(|_| json("[]")).await;
        let hibp = Hibp::with_base_url(base).expect("a client");
        hibp.breached_account("k", "a+b%c/../d?e=f#g@example.org")
            .await
            .expect("an answer");
        let (target, _) = seen.requests().remove(0);
        assert_eq!(
            target,
            "/api/v3/breachedaccount/a%2Bb%25c%2F..%2Fd%3Fe%3Df%23g%40example.org?truncateResponse=false"
        );
    }

    #[test]
    fn only_unreserved_characters_stay_as_they_are() {
        assert_eq!(encode_component("aZ09-._~"), "aZ09-._~");
        assert_eq!(encode_component("a b@é"), "a%20b%40%C3%A9");
        assert_eq!(encode_component(""), "");
    }

    #[tokio::test]
    async fn not_found_is_no_breach() {
        let (base, _) = mock(|_| StatusCode::NOT_FOUND.into_response()).await;
        let hibp = Hibp::with_base_url(base).expect("a client");
        assert_eq!(
            hibp.breached_account("k", "ada@example.org").await,
            Ok(vec![])
        );
    }

    #[tokio::test]
    async fn a_429_passes_its_wait_on_within_bounds() {
        for (told, expected) in [("7", 7), ("0", 1), ("99999", 3600), ("soon", 2)] {
            let (base, _) = mock(move |_| {
                (StatusCode::TOO_MANY_REQUESTS, [(header::RETRY_AFTER, told)]).into_response()
            })
            .await;
            let hibp = Hibp::with_base_url(base).expect("a client");
            assert_eq!(
                hibp.breached_account("k", "ada@example.org").await,
                Err(LookupError::RateLimited {
                    retry_after: expected
                }),
                "Retry-After: {told}"
            );
        }
    }

    #[tokio::test]
    async fn a_refused_key_and_a_server_error_are_unavailable() {
        for status in [
            StatusCode::UNAUTHORIZED,
            StatusCode::FORBIDDEN,
            StatusCode::BAD_REQUEST,
            StatusCode::INTERNAL_SERVER_ERROR,
            StatusCode::SERVICE_UNAVAILABLE,
        ] {
            let (base, _) = mock(move |_| status.into_response()).await;
            let hibp = Hibp::with_base_url(base).expect("a client");
            assert_eq!(
                hibp.breached_account("k", "ada@example.org").await,
                Err(LookupError::Unavailable),
                "{status}"
            );
        }
    }

    #[tokio::test]
    async fn a_redirect_is_not_followed() {
        let (base, seen) = mock(|target| {
            if target.contains("/elsewhere") {
                json("[]")
            } else {
                (StatusCode::FOUND, [(header::LOCATION, "/api/v3/elsewhere")]).into_response()
            }
        })
        .await;
        let hibp = Hibp::with_base_url(base).expect("a client");
        assert_eq!(
            hibp.breached_account("k", "ada@example.org").await,
            Err(LookupError::Unavailable)
        );
        assert_eq!(seen.requests().len(), 1, "the redirect was not followed");
    }

    #[tokio::test]
    async fn an_answer_over_a_mebibyte_is_refused() {
        let big = format!("[{}]", "0,".repeat(MAX_BODY));
        let (base, _) = mock(move |_| json(&big)).await;
        let hibp = Hibp::with_base_url(base).expect("a client");
        assert_eq!(
            hibp.breached_account("k", "ada@example.org").await,
            Err(LookupError::Unavailable)
        );
    }

    #[tokio::test]
    async fn an_answer_that_is_not_breaches_is_unavailable() {
        for body in ["not json", "{}", r#"[{"Name":5}]"#, ""] {
            let (base, _) = mock(move |_| json(body)).await;
            let hibp = Hibp::with_base_url(base).expect("a client");
            assert_eq!(
                hibp.breached_account("k", "ada@example.org").await,
                Err(LookupError::Unavailable),
                "{body:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_slow_source_times_out() {
        let app = Router::new().fallback(|| async {
            tokio::time::sleep(Duration::from_secs(5)).await;
            json("[]")
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a local port");
        let base = format!("http://{}", listener.local_addr().expect("an address"));
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let hibp = Hibp::build(base, Duration::from_millis(200)).expect("a client");
        assert_eq!(
            hibp.breached_account("k", "ada@example.org").await,
            Err(LookupError::Unavailable)
        );
    }

    #[test]
    fn text_from_the_source_is_plain_and_bounded() {
        let long = "x".repeat(300);
        let body = format!(
            r#"[{{"Name":"A\u0007b","Title":"{long}","Domain":"","BreachDate":"2020-02-02","DataClasses":["ok","\u0000",""]}}]"#
        );
        let parsed = parse(body.as_bytes()).expect("a list");
        assert_eq!(parsed[0].name, "Ab");
        assert_eq!(parsed[0].title.chars().count(), 256);
        assert_eq!(parsed[0].data_classes, vec!["ok".to_owned()]);
        assert!(!parsed[0].is_verified);
    }

    #[tokio::test]
    async fn a_key_that_is_not_a_header_value_is_unavailable() {
        // Refused before anything is sent, so no source is needed.
        let hibp = Hibp::new().expect("a client");
        assert_eq!(
            hibp.breached_account("bad\nkey", "ada@example.org").await,
            Err(LookupError::Unavailable)
        );
    }
}
