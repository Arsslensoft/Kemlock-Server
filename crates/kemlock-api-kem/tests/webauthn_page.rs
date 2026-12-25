//! The passkey connector page the browser extension opens: `GET /kem/v1/webauthn` and its
//! script, served by the API's own router with a policy that allows no inline script.

mod common;

use axum::http::StatusCode;
use common::App;

const EXTENSION_ID: &str = "abcdefghijklmnopabcdefghijklmnop";

#[tokio::test]
async fn the_page_is_html_with_its_script_as_a_file_of_its_own() {
    let app = App::new(false);
    let reply = app.client().get("/kem/v1/webauthn").await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.content_type(), "text/html; charset=utf-8");
    let page = String::from_utf8(reply.body.clone()).expect("UTF-8");
    assert!(page.starts_with("<!doctype html>"));
    assert_eq!(
        page.matches("<script").count(),
        1,
        "one script, and it has a src"
    );
    assert!(page.contains("<script src=\"/kem/v1/webauthn/connector.js\"></script>"));
    assert!(!page.contains("<style"), "no inline style");
    assert!(!page.contains("{{"), "the placeholder is filled in");
}

#[tokio::test]
async fn the_page_needs_no_login_and_sets_the_hardening_headers() {
    let app = App::new(false);
    let reply = app.client().get("/kem/v1/webauthn").await;
    assert_eq!(reply.status, StatusCode::OK);
    let csp = reply.header("content-security-policy").expect("a policy");
    assert!(csp.contains("default-src 'none'"), "{csp}");
    assert!(csp.contains("script-src 'self'"), "{csp}");
    assert!(csp.contains("frame-ancestors 'none'"), "{csp}");
    assert!(csp.contains("connect-src 'none'"), "{csp}");
    assert!(csp.contains("require-trusted-types-for 'script'"), "{csp}");
    for forbidden in [
        "unsafe-inline",
        "unsafe-eval",
        "http:",
        "https:",
        "data:",
        "*",
    ] {
        assert!(!csp.contains(forbidden), "{forbidden} in {csp}");
    }
    assert_eq!(reply.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(reply.header("referrer-policy"), Some("no-referrer"));
    assert_eq!(reply.header("x-frame-options"), Some("DENY"));
    assert_eq!(reply.header("cache-control"), Some("no-store"));
}

#[tokio::test]
async fn the_page_carries_the_extensions_the_admin_named_and_only_those() {
    let none = App::new(false).client().get("/kem/v1/webauthn").await;
    let page = String::from_utf8(none.body).expect("UTF-8");
    assert!(
        page.contains("<meta name=\"kemlock-extension-ids\" content=\"\">"),
        "no extension is allowed until one is named"
    );

    let app = App::with_extension_ids(&[EXTENSION_ID, "0123456789abcdef0123456789abcdef01234567"]);
    let named = app.client().get("/kem/v1/webauthn").await;
    let page = String::from_utf8(named.body).expect("UTF-8");
    assert!(page.contains(&format!(
        "content=\"{EXTENSION_ID},0123456789abcdef0123456789abcdef01234567\""
    )));
}

#[tokio::test]
async fn the_script_is_javascript_under_the_same_policy() {
    let app = App::new(false);
    let reply = app.client().get("/kem/v1/webauthn/connector.js").await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.content_type(), "text/javascript; charset=utf-8");
    assert_eq!(reply.header("x-content-type-options"), Some("nosniff"));
    assert!(
        reply
            .header("content-security-policy")
            .is_some_and(|csp| csp.contains("script-src 'self'"))
    );
    let script = String::from_utf8(reply.body).expect("UTF-8");
    // It asks for the PRF extension with the salt the web vault uses, and answers only an
    // allowlisted extension.
    assert!(script.contains("navigator.credentials.get"));
    assert!(script.contains("kemlock/v1/prf-salt"));
    assert!(script.contains("kemlock-extension-ids"));
    assert!(script.contains(".chromiumapp.org"));
    assert!(script.contains(".extensions.allizom.org"));
    assert!(!script.contains("eval("));
    assert!(!script.contains("innerHTML"));
}

#[tokio::test]
async fn the_style_is_a_file_of_this_server_under_the_same_policy() {
    let app = App::new(false);
    let page = app.client().get("/kem/v1/webauthn").await;
    let page = String::from_utf8(page.body).expect("UTF-8");
    assert!(page.contains("<link rel=\"stylesheet\" href=\"/kem/v1/webauthn/connector.css\">"));
    let reply = app.client().get("/kem/v1/webauthn/connector.css").await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.content_type(), "text/css; charset=utf-8");
    assert_eq!(reply.header("x-content-type-options"), Some("nosniff"));
    assert!(
        reply
            .header("content-security-policy")
            .is_some_and(|csp| csp.contains("style-src 'self'"))
    );
}

#[tokio::test]
async fn the_script_can_make_a_credential_for_this_servers_host_only() {
    let app = App::new(false);
    let reply = app.client().get("/kem/v1/webauthn/connector.js").await;
    assert_eq!(reply.status, StatusCode::OK);
    let script = String::from_utf8(reply.body).expect("UTF-8");
    // `mode=create` makes a credential and answers it as PublicKeyCredential.toJSON() writes it,
    // with a hand-made form for a browser that has none.
    assert!(script.contains("navigator.credentials.create"));
    assert!(script.contains("'create'"));
    assert!(script.contains("credential.toJSON"));
    assert!(script.contains("attestationObject"));
    assert!(script.contains("clientDataJSON"));
    assert!(script.contains("getTransports"));
    // The relying party is the page's own host: another rp id is refused, not rewritten.
    assert!(script.contains("rp.id !== window.location.hostname"));
    assert!(script.contains("rpId: window.location.hostname"));
    // The PRF output travels in `prf` only, and a security key (`prf=0`) never asks for it.
    assert!(script.contains("results.prf = { enabled: results.prf.enabled === true }"));
    assert!(script.contains("if (!withPrf) return answer;"));
    // The answer still goes only to an allowlisted extension address.
    assert!(script.contains("redirectTarget("));
    assert!(script.contains("delete extensions.prf"));
    // What is being made is said on the page, in both cases.
    assert!(script.contains("Creating a passkey for"));
    assert!(script.contains("Adding a security key to your Klavidor account"));
    assert!(!script.contains("eval("));
    assert!(!script.contains("innerHTML"));
}

#[tokio::test]
async fn the_script_answers_the_apps_callback_and_only_that_exact_address() {
    let app = App::new(false);
    let reply = app.client().get("/kem/v1/webauthn/connector.js").await;
    assert_eq!(reply.status, StatusCode::OK);
    let script = String::from_utf8(reply.body).expect("UTF-8");
    // The app is not a page: its callback is one text, `kemlock://sso`, taken before the address is
    // parsed, so a case change, a path, a query or a fragment on it gets no answer.
    assert!(script.contains("var APP_REDIRECT = 'kemlock://sso';"));
    assert!(script.contains("if (text === APP_REDIRECT) return APP_REDIRECT;"));
    // The extension rules are as they were: https, the id on the list, the path / or /sso.
    assert!(script.contains("url.protocol !== 'https:'"));
    assert!(script.contains("REDIRECT_PATHS.indexOf(url.pathname)"));
    assert!(script.contains("allowed.indexOf(host.slice(0, -suffix.length))"));
    // The app's native sheets read the callback's state from the query, so the answer goes there;
    // an extension's address still gets the fragment.
    assert!(script.contains("delivery.redirect === APP_REDIRECT ? '?' : '#'"));
    assert!(script.contains("'result=' + encode(new TextEncoder().encode(text))"));
    // What goes to the app's callback is sealed to the app's one-time key (`rk`), which it must name.
    assert!(script.contains("var key = recipientKey(params.get('rk'));"));
    assert!(script.contains("'&result=' + encode(box.sealed)"));
    assert!(script.contains("kemlock-webauthn-result-v1"));
    // A browser may not open the app by script, so the page also offers a link the person taps.
    assert!(script.contains("Return to Klavidor"));
    assert!(script.contains("document.createElement('a')"));
    // Asking, the policy and the delivery to an opener are untouched.
    assert!(script.contains("navigator.credentials.get"));
    assert!(script.contains("window.opener.postMessage"));
    assert!(!script.contains("innerHTML"));
}

#[tokio::test]
async fn get_mode_for_the_apps_callback_is_refused_and_no_assertion_is_sent_there() {
    // Any Android app can claim the `kemlock` scheme, so `kemlock://sso` carries the result of
    // creating a credential only: never an assertion, and no PRF evaluation of one.
    let app = App::new(false);
    let reply = app.client().get("/kem/v1/webauthn/connector.js").await;
    assert_eq!(reply.status, StatusCode::OK);
    let script = String::from_utf8(reply.body).expect("UTF-8");
    let refusal =
        "if (delivery.redirect === APP_REDIRECT && !creating) throw new Error('invalid');";
    let refused_at = script
        .find(refusal)
        .expect("get is refused for the app's callback");
    let asks_at = script
        .find("await ask(options, withPrf)")
        .expect("the page asks for an assertion for the others");
    let reads_at = script
        .find("JSON.parse(new TextDecoder()")
        .expect("the options are read");
    assert!(
        refused_at < reads_at && refused_at < asks_at,
        "refused before anything is asked"
    );
    assert!(script.contains(
        "if (delivery.redirect === APP_REDIRECT && carriesAssertion(payload)) payload = { error: 'invalid' };"
    ));
    // A new credential carries authenticatorData too, so that says nothing about which it is.
    assert!(
        script.contains(
            "response.signature !== undefined || response.attestationObject === undefined"
        )
    );
    assert!(!script.contains("response.authenticatorData !== undefined"));
    // Creating is still allowed there, and an extension's address still gets both modes.
    assert!(script.contains("payload = creating ? await make(options, withPrf)"));
    assert!(!script.contains("APP_REDIRECT && creating"));
    // An authenticator that already holds the credential is told apart from "unavailable".
    assert!(script.contains("error.name === 'InvalidStateError') return 'exists';"));
    // The answer does not stay in the fallback link.
    assert!(script.contains("back.removeAttribute('href');"));
    assert!(script.contains("window.addEventListener('pagehide', clearBack);"));
}

#[tokio::test]
async fn the_policy_stays_tight_for_both_modes() {
    // The request, including its mode, is in the fragment, which no server sees, so there is one
    // page; the policy allows nothing the creation needs beyond what asking did.
    let app = App::new(false);
    let plain = app.client().get("/kem/v1/webauthn").await;
    let policy = plain
        .header("content-security-policy")
        .expect("a policy")
        .to_owned();
    assert_eq!(
        policy,
        "default-src 'none'; script-src 'self'; style-src 'self'; base-uri 'none'; \
         form-action 'none'; frame-ancestors 'none'; connect-src 'none'; \
         require-trusted-types-for 'script'"
    );
    let page = String::from_utf8(plain.body).expect("UTF-8");
    assert!(
        !page.contains("mode"),
        "the mode is never in the served page"
    );
}

#[tokio::test]
async fn the_connector_has_no_other_methods_and_unknown_paths_stay_not_found() {
    let app = App::new(false);
    let reply = app
        .client()
        .post("/kem/v1/webauthn", serde_json::json!({}))
        .await;
    assert!(
        matches!(
            reply.status,
            StatusCode::METHOD_NOT_ALLOWED | StatusCode::NOT_FOUND
        ),
        "{}",
        reply.status
    );
    let other = app.client().get("/kem/v1/webauthn/other.js").await;
    assert_eq!(other.status, StatusCode::NOT_FOUND);
}
