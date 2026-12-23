//! The web vault, embedded in the binary at build time and served with the design's headers
//! (design: Security, "Web vault hardening"; Performance targets, "Precompressed web vault,
//! immutable cache").
//!
//! Behind the `web` cargo feature, so the Rust workspace builds without `web/dist`: run
//! `npm run build` in `web/` first, then `cargo build -p kemlock-server --features web`. A release
//! build reads every file into the binary; a debug build reads `web/dist` from disk on each
//! request, which is the development override ([`is_dev_override`]).
//!
//! `npm run build` writes each text asset beside brotli and gzip copies (`app.js.br`, `app.js.gz`)
//! and a content hash in the name of everything under `assets/`. Only those two copies of a text
//! asset are embedded, not the asset itself: that keeps the binary within the image's size limits
//! (release.yml, smoke). They go out as stored, brotli when the client takes it, else gzip, with
//! `Cache-Control: public, max-age=31536000, immutable`; the rare client that takes neither gets
//! the gzip copy unpacked, once per file and kept.
//! `index.html` and the few unhashed files are revalidated with an ETag. A path that isn't a file
//! and has no extension is a route of the app, so it gets `index.html`.

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use kemlock_api_kem::Problem;
use rust_embed::RustEmbed;
use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::Read as _;
use std::sync::{Arc, Mutex, OnceLock};

/// `web/dist`, as `npm run build` left it, without the originals of the text assets (their `.br`
/// and `.gz` copies stand for them) and without zstd copies an older build may have left.
#[derive(RustEmbed)]
#[folder = "../../web/dist"]
#[exclude = "*.html"]
#[exclude = "*.js"]
#[exclude = "*.css"]
#[exclude = "*.json"]
#[exclude = "*.svg"]
#[exclude = "*.txt"]
#[exclude = "*.wasm"]
#[exclude = "*.zst"]
struct Dist;

/// The Content-Security-Policy of every web vault response: scripts only from this server, plus
/// `'wasm-unsafe-eval'` for the crypto worker's WebAssembly; no inline script, no `eval`; Trusted
/// Types required, with the one policy `kemlock`. The one outside call is the breach check's
/// k-anonymity request.
pub const CONTENT_SECURITY_POLICY: &str = "default-src 'none'; script-src 'self' \
     'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data: blob:; font-src 'self'; \
     connect-src 'self' https://api.pwnedpasswords.com; worker-src 'self'; manifest-src 'self'; \
     frame-ancestors 'none'; base-uri 'none'; form-action 'self'; \
     require-trusted-types-for 'script'; trusted-types kemlock";

const IMMUTABLE: &str = "public, max-age=31536000, immutable";
const REVALIDATE: &str = "no-cache";

/// Whether files are read from `web/dist` on each request (a debug build) instead of from the
/// binary. The admin console and the build-hash check flag it.
pub fn is_dev_override() -> bool {
    cfg!(debug_assertions)
}

/// The routes that serve the web vault: `/` and everything else a GET asks for that the API and
/// the health routes didn't take. Unknown `/kem/...`, `/admin/v1/...` and `/fed/v1/...` addresses
/// stay JSON 404s instead of falling back to `index.html`.
pub fn router() -> Router {
    Router::new()
        .route("/", get(serve))
        .route("/{*path}", get(serve))
}

async fn serve(uri: Uri, headers: HeaderMap) -> Response {
    secure(respond(uri.path(), &headers).await)
}

/// The headers every web vault response carries, whatever its status.
fn secure(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CONTENT_SECURITY_POLICY),
    );
    for (name, value) in [
        ("cross-origin-opener-policy", "same-origin"),
        ("cross-origin-embedder-policy", "require-corp"),
        ("cross-origin-resource-policy", "same-origin"),
    ] {
        headers.insert(
            HeaderName::from_static(name),
            HeaderValue::from_static(value),
        );
    }
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response
}

fn is_api_path(trimmed: &str) -> bool {
    trimmed == "kem"
        || trimmed.starts_with("kem/")
        || trimmed == "admin/v1"
        || trimmed.starts_with("admin/v1/")
        || trimmed == "fed/v1"
        || trimmed.starts_with("fed/v1/")
}

async fn respond(path: &str, headers: &HeaderMap) -> Response {
    let trimmed = path.trim_start_matches('/');
    if is_api_path(trimmed) {
        return Problem::not_found().into_response();
    }
    let name = if trimmed.is_empty() {
        "index.html"
    } else {
        trimmed
    };
    if let Some(response) = file(name, headers).await {
        return response;
    }
    let last = name.rsplit('/').next().unwrap_or(name);
    if last.contains('.') || name.starts_with("assets/") {
        return text(StatusCode::NOT_FOUND, "not found");
    }
    let mut response = file("index.html", headers).await.unwrap_or_else(|| {
        text(
            StatusCode::NOT_FOUND,
            "the web vault is not built into this server",
        )
    });
    if carries_token(name) {
        let headers = response.headers_mut();
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        headers.remove(header::ETAG);
    }
    response
}

/// The pages a mailed link opens with a one-time token in the query (`/invite`, `/confirm-email`).
/// They are not stored: a cache keys what it keeps by the whole address, token and all.
fn carries_token(name: &str) -> bool {
    matches!(name.trim_end_matches('/'), "invite" | "confirm-email")
}

fn text(status: StatusCode, message: &'static str) -> Response {
    let mut response = Response::new(Body::from(message));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Encoding {
    Brotli,
    Gzip,
}

impl Encoding {
    /// The `Content-Encoding` token.
    fn token(self) -> &'static str {
        match self {
            Encoding::Brotli => "br",
            Encoding::Gzip => "gzip",
        }
    }

    /// The file extension `npm run build` gives the compressed copy.
    fn suffix(self) -> &'static str {
        match self {
            Encoding::Brotli => "br",
            Encoding::Gzip => "gz",
        }
    }
}

/// Whether an `Accept-Encoding` value offers `name` with a quality above zero.
fn offers(value: &str, name: &str) -> bool {
    value.split(',').any(|part| {
        let mut pieces = part.split(';');
        let token = pieces.next().unwrap_or("").trim();
        let refused = pieces.any(|piece| {
            piece
                .trim()
                .strip_prefix("q=")
                .and_then(|q| q.trim().parse::<f32>().ok())
                .is_some_and(|q| q <= 0.0)
        });
        token.eq_ignore_ascii_case(name) && !refused
    })
}

/// The encodings the client accepts, smallest first: brotli, gzip.
fn accepted(headers: &HeaderMap) -> Vec<Encoding> {
    let Some(value) = headers
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
    else {
        return Vec::new();
    };
    [Encoding::Brotli, Encoding::Gzip]
        .into_iter()
        .filter(|encoding| offers(value, encoding.token()))
        .collect()
}

fn content_type(name: &str) -> &'static str {
    match name.rsplit('.').next().unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json",
        "svg" => "image/svg+xml",
        "wasm" => "application/wasm",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        // Writing to a String can't fail.
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Whether an `If-None-Match` value names `etag` (or is `*`).
fn matches(value: &str, etag: &str) -> bool {
    value.split(',').any(|candidate| {
        let candidate = candidate.trim();
        candidate == "*" || candidate.trim_start_matches("W/") == etag
    })
}

fn body_of(data: Cow<'static, [u8]>) -> Body {
    match data {
        Cow::Borrowed(bytes) => Body::from(bytes),
        Cow::Owned(bytes) => Body::from(bytes),
    }
}

/// The gzip copies unpacked so far, by file name, for clients that take no encoding. At most one
/// entry per embedded text asset.
fn unpacked() -> &'static Mutex<HashMap<String, Arc<[u8]>>> {
    static UNPACKED: OnceLock<Mutex<HashMap<String, Arc<[u8]>>>> = OnceLock::new();
    UNPACKED.get_or_init(Mutex::default)
}

/// A text asset as it was before compression, from its embedded gzip copy.
/// Decompresses off the Tokio worker pool and without holding the global cache mutex.
async fn gunzip(name: &str, packed: Cow<'static, [u8]>) -> Option<Arc<[u8]>> {
    {
        let cache = unpacked()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(data) = cache.get(name) {
            return Some(Arc::clone(data));
        }
    }
    let decoded = tokio::task::spawn_blocking(move || {
        let mut data = Vec::new();
        flate2::read::GzDecoder::new(packed.as_ref())
            .read_to_end(&mut data)
            .ok()?;
        Some(Arc::<[u8]>::from(data))
    })
    .await
    .ok()??;
    let mut cache = unpacked()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let entry = cache
        .entry(name.to_owned())
        .or_insert_with(|| Arc::clone(&decoded));
    Some(Arc::clone(entry))
}

/// One embedded file, in the best encoding the client takes; `None` when there is no such file.
async fn file(name: &str, headers: &HeaderMap) -> Option<Response> {
    if name.contains("..") || name.contains('\\') {
        return None;
    }
    let mut chosen = None;
    for encoding in accepted(headers) {
        if let Some(variant) = Dist::get(&format!("{name}.{}", encoding.suffix())) {
            chosen = Some((encoding, variant));
            break;
        }
    }
    let (encoding, data, etag) = match chosen {
        Some((encoding, variant)) => (
            Some(encoding),
            body_of(variant.data),
            hex(&variant.metadata.sha256_hash()),
        ),
        None => match Dist::get(name) {
            // A font or an image, embedded as it is.
            Some(original) => (
                None,
                body_of(original.data),
                hex(&original.metadata.sha256_hash()),
            ),
            // A text asset: its gzip copy, unpacked. The tag differs from the gzip copy's, as the
            // representation does.
            None => {
                let packed = Dist::get(&format!("{name}.gz"))?;
                let etag = format!("{}-identity", hex(&packed.metadata.sha256_hash()));
                let data = gunzip(name, packed.data).await?;
                (None, Body::from(bytes::Bytes::from_owner(data)), etag)
            }
        },
    };

    let etag = format!("\"{etag}\"");
    let unchanged = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|value| matches(value, &etag));
    let mut response = if unchanged {
        let mut response = Response::new(Body::empty());
        *response.status_mut() = StatusCode::NOT_MODIFIED;
        response
    } else {
        let mut response = Response::new(data);
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(content_type(name)),
        );
        response
    };
    let headers = response.headers_mut();
    if let Ok(value) = HeaderValue::from_str(&etag) {
        headers.insert(header::ETAG, value);
    }
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(if name.starts_with("assets/") {
            IMMUTABLE
        } else {
            REVALIDATE
        }),
    );
    headers.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    if let Some(encoding) = encoding {
        headers.insert(
            header::CONTENT_ENCODING,
            HeaderValue::from_static(encoding.token()),
        );
    }
    Some(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Request;
    use tower::ServiceExt;

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.insert(
                HeaderName::from_static(name),
                HeaderValue::from_static(value),
            );
        }
        map
    }

    #[test]
    fn the_policy_is_the_designs() {
        for part in [
            "default-src 'none'",
            "script-src 'self' 'wasm-unsafe-eval'",
            "style-src 'self'",
            "frame-ancestors 'none'",
            "base-uri 'none'",
            "require-trusted-types-for 'script'",
            "trusted-types kemlock",
        ] {
            assert!(CONTENT_SECURITY_POLICY.contains(part), "{part}");
        }
        assert!(!CONTENT_SECURITY_POLICY.contains("unsafe-inline"));
        assert!(!CONTENT_SECURITY_POLICY.contains("'unsafe-eval'"));
    }

    #[test]
    fn the_smallest_accepted_encoding_wins() {
        let all = headers(&[("accept-encoding", "gzip, deflate, br, zstd")]);
        assert_eq!(accepted(&all), vec![Encoding::Brotli, Encoding::Gzip]);
        let gzip = headers(&[("accept-encoding", "gzip;q=1.0, identity;q=0.5")]);
        assert_eq!(accepted(&gzip), vec![Encoding::Gzip]);
        assert!(accepted(&HeaderMap::new()).is_empty());
    }

    #[test]
    fn a_zero_quality_refuses_an_encoding() {
        assert!(!offers("br;q=0, gzip", "br"));
        assert!(offers("br;q=0, gzip", "gzip"));
        assert!(offers("BR", "br"));
        assert!(!offers("brotli", "br"));
    }

    #[test]
    fn if_none_match_names_the_etag() {
        assert!(matches("\"abc\"", "\"abc\""));
        assert!(matches("W/\"abc\", \"def\"", "\"abc\""));
        assert!(matches("*", "\"abc\""));
        assert!(!matches("\"abd\"", "\"abc\""));
    }

    #[test]
    fn types_follow_the_extension() {
        assert_eq!(
            content_type("assets/app-1a2b.js"),
            "text/javascript; charset=utf-8"
        );
        assert_eq!(
            content_type("assets/app-1a2b.css"),
            "text/css; charset=utf-8"
        );
        assert_eq!(content_type("assets/crypto.wasm"), "application/wasm");
        assert_eq!(content_type("index.html"), "text/html; charset=utf-8");
        assert_eq!(content_type("unknown.bin"), "application/octet-stream");
    }

    #[test]
    fn hashes_are_lower_case_hex() {
        assert_eq!(hex(&[0x00, 0xab, 0xff]), "00abff");
    }

    async fn body(response: Response) -> Vec<u8> {
        axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("an embedded body")
            .to_vec()
    }

    #[test]
    fn only_the_compressed_copies_of_text_assets_are_embedded() {
        let names: Vec<_> = Dist::iter().collect();
        assert!(names.iter().any(|n| n == "index.html.br"));
        assert!(names.iter().any(|n| n == "index.html.gz"));
        assert!(!names.iter().any(|n| n == "index.html"));
        assert!(!names.iter().any(|n| n.ends_with(".zst")));
        assert!(
            !names
                .iter()
                .any(|n| n.ends_with(".wasm") || n.ends_with(".js"))
        );
    }

    #[tokio::test]
    async fn a_text_asset_goes_out_in_the_encoding_the_client_takes() {
        let on_disk = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../web/dist/index.html"
        ))
        .expect("web/dist/index.html");

        let br = file("index.html", &headers(&[("accept-encoding", "gzip, br")]))
            .await
            .expect("index");
        assert_eq!(br.headers()[header::CONTENT_ENCODING], "br");
        let br_tag = br.headers()[header::ETAG].clone();

        let gzip = file("index.html", &headers(&[("accept-encoding", "gzip")]))
            .await
            .expect("index");
        assert_eq!(gzip.headers()[header::CONTENT_ENCODING], "gzip");
        let gzip_tag = gzip.headers()[header::ETAG].clone();
        let mut unpacked = Vec::new();
        flate2::read::GzDecoder::new(body(gzip).await.as_slice())
            .read_to_end(&mut unpacked)
            .expect("gzip");
        assert_eq!(unpacked, on_disk);

        let plain = file("index.html", &HeaderMap::new()).await.expect("index");
        assert!(plain.headers().get(header::CONTENT_ENCODING).is_none());
        assert_eq!(
            plain.headers()[header::CONTENT_TYPE],
            "text/html; charset=utf-8"
        );
        let plain_tag = plain.headers()[header::ETAG].clone();
        assert_eq!(body(plain).await, on_disk);
        // Again, from what was unpacked the first time.
        assert_eq!(
            body(file("index.html", &HeaderMap::new()).await.expect("index")).await,
            on_disk
        );

        assert_ne!(plain_tag, gzip_tag);
        assert_ne!(plain_tag, br_tag);
        assert_ne!(gzip_tag, br_tag);
        let mut conditional = HeaderMap::new();
        conditional.insert(header::IF_NONE_MATCH, plain_tag);
        assert_eq!(
            file("index.html", &conditional)
                .await
                .expect("index")
                .status(),
            StatusCode::NOT_MODIFIED
        );
    }

    #[tokio::test]
    async fn a_missing_file_is_no_file() {
        assert!(
            file("assets/nothing-here.js", &HeaderMap::new())
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn a_file_name_that_climbs_out_is_no_file() {
        assert!(file("../Cargo.toml", &HeaderMap::new()).await.is_none());
        assert!(file("assets\\app.js", &HeaderMap::new()).await.is_none());
    }

    #[tokio::test]
    async fn the_page_of_a_mailed_link_is_the_web_vault_and_is_not_stored() {
        for path in [
            "/invite?token=abc",
            "/invite/?token=abc",
            "/confirm-email?token=abc",
        ] {
            let response = router()
                .oneshot(
                    Request::builder()
                        .uri(path)
                        .body(Body::empty())
                        .expect("a valid request"),
                )
                .await
                .expect("infallible");
            assert_eq!(response.status(), StatusCode::OK, "{path}");
            assert_eq!(
                response.headers()[header::CONTENT_TYPE],
                "text/html; charset=utf-8",
                "{path}"
            );
            assert_eq!(
                response.headers()[header::CACHE_CONTROL],
                "no-store",
                "{path}"
            );
            assert!(!response.headers().contains_key(header::ETAG), "{path}");
            assert_eq!(
                response.headers()[header::REFERRER_POLICY],
                "no-referrer",
                "{path}"
            );
        }
        assert!(!carries_token("vault"));
        assert!(!carries_token("invite/other"));
    }

    #[tokio::test]
    async fn an_unknown_api_address_is_a_json_404_with_the_headers() {
        for path in [
            "/kem/v1/nothing-here",
            "/kem/v2/nothing-here",
            "/admin/v1/nothing-here",
            "/admin/v1",
            "/fed/v1/nothing-here",
            "/fed/v1",
        ] {
            let response = router()
                .oneshot(
                    Request::builder()
                        .uri(path)
                        .body(Body::empty())
                        .expect("a valid request"),
                )
                .await
                .expect("infallible");
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
            assert_eq!(
                response.headers()[header::CONTENT_TYPE],
                "application/problem+json",
                "{path}"
            );
            assert_eq!(
                response.headers()[header::CONTENT_SECURITY_POLICY],
                CONTENT_SECURITY_POLICY,
                "{path}"
            );
            assert_eq!(
                response.headers()["cross-origin-opener-policy"],
                "same-origin",
                "{path}"
            );
        }
        // Admin SPA routes are not API paths and still fall back to index.html.
        assert!(!is_api_path("admin"));
        assert!(!is_api_path("admin/users"));
        assert!(!is_api_path("vault"));
    }
}
