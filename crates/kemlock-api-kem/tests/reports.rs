//! The security report routes through the router, in-process, with a real DPoP client: what each
//! route answers and refuses, the limits, the proof of the account's email, and that the address of
//! a lookup is in no response, no stored value and no log line.

mod common;
#[path = "../../kemlock-app/tests/passkey_fakes/mod.rs"]
mod passkey_fakes;

use axum::Router;
use axum::http::StatusCode;
use common::{App, Client, Reply, Req, Session, register_and_sign_in};
use kemlock_api_kem::testing::DpopSigner;
use kemlock_api_kem::{ReportsApiDoc, ReportsRuntime, reports_router};
use kemlock_app::AppError;
use kemlock_app::notices::{BoxFuture, Notice, Notices, Outbox};
use kemlock_app::passkeys::{ChallengeKind, ChallengeRepo};
use kemlock_app::ports::StoreError;
use kemlock_app::reports::{
    ACCOUNT_LOOKUPS_PER_DAY, ACCOUNT_PROOF_MAILS_PER_DAY, Breach, BreachLookup, DAILY_WINDOW_SECS,
    DailyCount, EmailProofRecord, EmailProofRepo, ListBody, LookupError, Quota, ReportList,
    ReportLists, ReportQuotas, ReportsConfig, ReportsSettings,
};
use kemlock_app::second_step_guard::Reservation;
use kemlock_app::two_step::TwoStepSettings;
use kemlock_domain::{Email, UserId};
use passkey_fakes::FakePasskeys;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use time::{Duration, OffsetDateTime};
use utoipa::OpenApi;

/// The account's own address.
const EMAIL: &str = "sam@example.org";
/// An address nobody may find in a response, a stored value or a log line.
const NEEDLE: &str = "needle.lookup@example.org";
const KEY: &str = "the-operators-hibp-key";

const CONFIG: &str = "/kem/v1/reports/config";
const LOOKUP: &str = "/kem/v1/reports/breached-account";
const START: &str = "/kem/v1/reports/email-proof/start";
const FINISH: &str = "/kem/v1/reports/email-proof/finish";

/// What was mailed, and whether the server's mailer is set up (it isn't until the rig says so).
#[derive(Clone, Default)]
struct Mailbox(Arc<Mutex<Vec<Notice>>>, Arc<AtomicBool>);

impl Outbox for Mailbox {
    fn sends_mail(&self) -> bool {
        self.1.load(Ordering::Relaxed)
    }

    fn deliver(&self, notice: Notice) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.0.lock().expect("the lock").push(notice);
        })
    }
}

impl Mailbox {
    /// The address and code of every code mailed to prove an email, oldest first.
    fn proofs(&self) -> Vec<(String, String)> {
        self.0
            .lock()
            .expect("the lock")
            .iter()
            .filter_map(|notice| match notice {
                Notice::ReportsEmailProof(p) => Some((p.to.as_str().to_owned(), p.code.clone())),
                _ => None,
            })
            .collect()
    }

    fn last_code(&self) -> String {
        self.proofs().pop().expect("a code was mailed").1
    }
}

/// The challenge store of the passkey fakes, the stored proofs and the daily counts in maps.
#[derive(Clone, Default)]
struct Repos {
    challenges: FakePasskeys,
    proofs: Arc<Mutex<HashMap<UserId, EmailProofRecord>>>,
    quotas: Arc<Mutex<HashMap<(UserId, i16), Quota>>>,
}

impl Repos {
    /// What the account has used of a daily count.
    fn used(&self, user: UserId, what: DailyCount) -> i64 {
        self.quotas
            .lock()
            .expect("the lock")
            .get(&(user, what.code()))
            .map_or(0, |quota| quota.count)
    }

    /// Makes the account's count `used`, as the store would hold it after that many uses.
    fn set_used(&self, user: UserId, what: DailyCount, window_start: i64, used: i64) {
        self.quotas.lock().expect("the lock").insert(
            (user, what.code()),
            Quota {
                window_start,
                count: used,
            },
        );
    }
}

impl ReportQuotas for Repos {
    async fn reserve_daily(
        &self,
        user: UserId,
        what: DailyCount,
        now: i64,
        limit: u32,
    ) -> Result<Reservation, StoreError> {
        let mut quotas = self.quotas.lock().expect("the lock");
        let before = quotas
            .get(&(user, what.code()))
            .copied()
            .unwrap_or_default();
        let (after, answer) = before.reserve(now, limit, DAILY_WINDOW_SECS);
        quotas.insert((user, what.code()), after);
        Ok(answer)
    }

    async fn refund_daily(
        &self,
        user: UserId,
        what: DailyCount,
        now: i64,
    ) -> Result<(), StoreError> {
        let mut quotas = self.quotas.lock().expect("the lock");
        if let Some(before) = quotas.get(&(user, what.code())).copied() {
            quotas.insert((user, what.code()), before.refund(now, DAILY_WINDOW_SECS));
        }
        Ok(())
    }
}

impl ChallengeRepo for Repos {
    async fn put_challenge(
        &self,
        user: UserId,
        kind: ChallengeKind,
        state: &[u8],
        expires_at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        self.challenges
            .put_challenge(user, kind, state, expires_at)
            .await
    }

    async fn take_challenge(
        &self,
        user: UserId,
        kind: ChallengeKind,
        now: OffsetDateTime,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        self.challenges.take_challenge(user, kind, now).await
    }

    async fn purge_challenges(&self, before: OffsetDateTime) -> Result<u64, StoreError> {
        self.challenges.purge_challenges(before).await
    }
}

impl EmailProofRepo for Repos {
    async fn email_proof(&self, user: UserId) -> Result<Option<EmailProofRecord>, StoreError> {
        Ok(self.proofs.lock().expect("the lock").get(&user).cloned())
    }

    async fn put_email_proof(
        &self,
        user: UserId,
        email_mac: &[u8],
        at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        self.proofs.lock().expect("the lock").insert(
            user,
            EmailProofRecord {
                email_mac: email_mac.to_vec(),
                proven_at: at,
            },
        );
        Ok(())
    }
}

/// The admin's settings, changed by the test.
#[derive(Clone, Default)]
struct FakeConfig(Arc<Mutex<ReportsSettings>>);

impl ReportsConfig for FakeConfig {
    fn current(&self) -> BoxFuture<'_, Result<ReportsSettings, AppError>> {
        Box::pin(async move { Ok(self.0.lock().expect("the lock").clone()) })
    }
}

/// Have I Been Pwned, scripted: it notes what it was asked and answers what the test says.
#[derive(Clone)]
struct FakeLookup {
    calls: Arc<Mutex<Vec<(String, String)>>>,
    answer: Arc<Mutex<Result<Vec<Breach>, LookupError>>>,
}

impl FakeLookup {
    fn new() -> Self {
        FakeLookup {
            calls: Arc::default(),
            answer: Arc::new(Mutex::new(Ok(Vec::new()))),
        }
    }

    fn answer(&self, answer: Result<Vec<Breach>, LookupError>) {
        *self.answer.lock().expect("the lock") = answer;
    }

    fn calls(&self) -> Vec<(String, String)> {
        self.calls.lock().expect("the lock").clone()
    }
}

impl BreachLookup for FakeLookup {
    fn breached_account<'a>(
        &'a self,
        key: &'a str,
        email: &'a str,
    ) -> BoxFuture<'a, Result<Vec<Breach>, LookupError>> {
        Box::pin(async move {
            self.calls
                .lock()
                .expect("the lock")
                .push((key.to_owned(), email.to_owned()));
            self.answer.lock().expect("the lock").clone()
        })
    }
}

/// The lists, one small JSON document each.
#[derive(Clone, Default)]
struct FakeLists(Arc<Mutex<Vec<(ReportList, bool)>>>);

impl ReportLists for FakeLists {
    fn list(&self, list: ReportList, fetch: bool) -> BoxFuture<'_, ListBody> {
        Box::pin(async move {
            self.0.lock().expect("the lock").push((list, fetch));
            ListBody {
                bytes: Arc::from(format!("{{\"list\":\"{}\"}}", list.as_str()).into_bytes()),
                etag: format!("\"etag-{}\"", list.as_str()),
                fetched: fetch,
            }
        })
    }
}

struct Rig {
    app: App,
    router: Router,
    mailbox: Mailbox,
    repos: Repos,
    config: FakeConfig,
    lookup: FakeLookup,
    lists: FakeLists,
    calls: AtomicUsize,
}

/// The report routes beside the main router. `mail` says whether the server can send mail, and
/// whether the emailed-code method (`KEMLOCK_EMAIL_2FA`) is on with it.
fn rig(mail: bool) -> Rig {
    rig_with(mail, mail)
}

/// [`rig`] with the mailer and the emailed-code method set apart: `mail` is whether the server can
/// send mail now, `email_2fa` the `KEMLOCK_EMAIL_2FA` switch.
fn rig_with(mail: bool, email_2fa: bool) -> Rig {
    let mailbox = Mailbox::default();
    mailbox.1.store(mail, Ordering::Relaxed);
    let app = App::mailing(true, Arc::new(mailbox.clone()));
    let repos = Repos::default();
    let config = FakeConfig::default();
    let lookup = FakeLookup::new();
    let lists = FakeLists::default();
    let runtime = ReportsRuntime {
        repo: repos.clone(),
        notices: Notices::with_outbox(Arc::new(mailbox.clone())),
        two_step: TwoStepSettings {
            email_enabled: email_2fa,
            ..TwoStepSettings::default()
        },
        config: Arc::new(config.clone()),
        lookup: Arc::new(lookup.clone()),
        lists: Arc::new(lists.clone()),
    };
    let router = app
        .router
        .clone()
        .merge(reports_router(app.api.clone(), runtime));
    Rig {
        app,
        router,
        mailbox,
        repos,
        config,
        lookup,
        lists,
        calls: AtomicUsize::new(0),
    }
}

impl Rig {
    /// Changes the admin's settings.
    fn set(&self, change: impl FnOnce(&mut ReportsSettings)) {
        let mut settings = self.config.0.lock().expect("the lock");
        change(&mut settings);
    }

    /// The lookup on, with a key.
    fn lookup_on(&self) {
        self.set(|s| {
            s.lookup_enabled = true;
            s.hibp_key = Some(KEY.to_owned());
        });
    }

    async fn plain(&self) -> (Client, Session, UserId) {
        let device = Client::new(
            self.router.clone(),
            self.app.clock.clone(),
            DpopSigner::es256(),
        );
        let session = register_and_sign_in(&device, EMAIL).await;
        let user = UserId(uuid::Uuid::parse_str(&session.user_id).expect("a UUID"));
        (device, session, user)
    }

    /// A request from a new address each time, so the per-address limits don't speak.
    async fn send(
        &self,
        client: &Client,
        method: &str,
        uri: &str,
        token: &str,
        body: Option<Value>,
        raw: Option<&[u8]>,
    ) -> Reply {
        let n = self.calls.fetch_add(1, Ordering::Relaxed);
        let peer = SocketAddr::from((
            [
                10,
                5,
                u8::try_from(n / 250).unwrap_or(0),
                u8::try_from(n % 250).unwrap_or(0) + 1,
            ],
            40_000,
        ));
        client
            .send(
                method,
                uri,
                Req {
                    access_token: Some(token),
                    body,
                    raw_body: raw.map(<[u8]>::to_vec),
                    peer: Some(peer),
                    ..Req::default()
                },
            )
            .await
    }

    async fn authed(
        &self,
        client: &Client,
        method: &str,
        uri: &str,
        token: &str,
        body: Option<Value>,
    ) -> Reply {
        self.send(client, method, uri, token, body, None).await
    }

    /// A lookup of `email`.
    async fn look_up(&self, client: &Client, token: &str, email: &str) -> Reply {
        self.authed(
            client,
            "POST",
            LOOKUP,
            token,
            Some(json!({ "email": email })),
        )
        .await
    }

    /// Proves the account's email: asks for a code, enters it.
    async fn prove(&self, client: &Client, token: &str) {
        let asked = self.authed(client, "POST", START, token, None).await;
        assert_eq!(asked.status, StatusCode::NO_CONTENT, "{:?}", asked.json());
        let code = self.mailbox.last_code();
        let done = self
            .authed(client, "POST", FINISH, token, Some(json!({ "code": code })))
            .await;
        assert_eq!(done.status, StatusCode::NO_CONTENT, "{:?}", done.body);
    }

    fn pass_the_minute(&self) {
        self.app.clock.advance(Duration::seconds(61));
    }
}

fn breach(name: &str) -> Breach {
    Breach {
        name: name.to_owned(),
        title: format!("{name} (title)"),
        domain: format!("{}.example", name.to_lowercase()),
        breach_date: "2020-02-02".to_owned(),
        data_classes: vec!["Email addresses".to_owned(), "Passwords".to_owned()],
        is_verified: true,
    }
}

fn no_store(reply: &Reply) {
    assert_eq!(
        reply.header("cache-control"),
        Some("no-store"),
        "{}",
        reply.status
    );
}

// ---- config ----

#[tokio::test]
async fn the_config_says_what_is_on_and_whether_the_account_is_proven() {
    let rig = rig(true);
    let (device, session, _) = rig.plain().await;
    let token = session.access_token.as_str();

    let off = rig.authed(&device, "GET", CONFIG, token, None).await;
    assert_eq!(off.status, StatusCode::OK);
    no_store(&off);
    assert_eq!(
        off.json(),
        json!({
            "breachedAccount": {
                "enabled": false, "vaultEmails": false, "proofRequired": true, "proven": false
            },
            "lists": { "fetch": false }
        })
    );

    // Switched on with no key is still off.
    rig.set(|s| {
        s.lookup_enabled = true;
        s.vault_emails = true;
        s.lists_fetch = true;
    });
    let keyless = rig.authed(&device, "GET", CONFIG, token, None).await.json();
    assert_eq!(keyless["breachedAccount"]["enabled"], false);
    assert_eq!(keyless["breachedAccount"]["vaultEmails"], true);
    assert_eq!(keyless["lists"]["fetch"], true);

    rig.lookup_on();
    let on = rig.authed(&device, "GET", CONFIG, token, None).await.json();
    assert_eq!(on["breachedAccount"]["enabled"], true);
    assert_eq!(on["breachedAccount"]["proven"], false);

    rig.prove(&device, token).await;
    let proven = rig.authed(&device, "GET", CONFIG, token, None).await.json();
    assert_eq!(proven["breachedAccount"]["proven"], true);
}

#[tokio::test]
async fn without_mail_no_proof_is_asked_for() {
    let rig = rig(false);
    let (device, session, _) = rig.plain().await;
    let config = rig
        .authed(&device, "GET", CONFIG, &session.access_token, None)
        .await
        .json();
    assert_eq!(config["breachedAccount"]["proofRequired"], false);
}

#[tokio::test]
async fn the_proof_follows_the_mailer_and_not_the_emailed_code_switch() {
    // SMTP set up, `KEMLOCK_EMAIL_2FA` off: the proof is asked for, and can be given.
    let rig = rig_with(true, false);
    rig.lookup_on();
    let (device, session, _) = rig.plain().await;
    let token = session.access_token.as_str();
    let config = rig.authed(&device, "GET", CONFIG, token, None).await.json();
    assert_eq!(config["breachedAccount"]["proofRequired"], true);
    let blocked = rig.look_up(&device, token, EMAIL).await;
    assert_eq!(blocked.status, StatusCode::CONFLICT);
    assert_eq!(blocked.problem(), "email-proof-required");
    assert!(rig.lookup.calls().is_empty());
    rig.prove(&device, token).await;
    let own = rig.look_up(&device, token, EMAIL).await;
    assert_eq!(own.status, StatusCode::OK, "{:?}", own.json());

    // No SMTP, `KEMLOCK_EMAIL_2FA` on: nothing could be mailed, so nothing is asked for.
    let rig = rig_with(false, true);
    rig.lookup_on();
    let (device, session, _) = rig.plain().await;
    let token = session.access_token.as_str();
    let config = rig.authed(&device, "GET", CONFIG, token, None).await.json();
    assert_eq!(config["breachedAccount"]["proofRequired"], false);
    let own = rig.look_up(&device, token, EMAIL).await;
    assert_eq!(own.status, StatusCode::OK, "{:?}", own.json());
    let start = rig.authed(&device, "POST", START, token, None).await;
    assert_eq!(start.status, StatusCode::CONFLICT);
    assert_eq!(start.problem(), "no-mail");
    assert!(rig.mailbox.proofs().is_empty());
}

#[tokio::test]
async fn every_route_needs_a_signed_in_account() {
    let rig = rig(true);
    rig.lookup_on();
    let device = Client::new(
        rig.router.clone(),
        rig.app.clock.clone(),
        DpopSigner::es256(),
    );
    let routes = [
        ("GET", CONFIG),
        ("POST", LOOKUP),
        ("POST", START),
        ("POST", FINISH),
        ("GET", "/kem/v1/reports/data/breaches"),
    ];
    for (method, uri) in routes {
        let reply = device.send(method, uri, Req::default()).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{method} {uri}");
    }
    assert!(rig.lookup.calls().is_empty());
}

// ---- the lookup ----

#[tokio::test]
async fn a_lookup_is_off_until_it_is_on_with_a_key() {
    let rig = rig(false);
    let (device, session, _) = rig.plain().await;
    let token = session.access_token.as_str();

    let off = rig.look_up(&device, token, EMAIL).await;
    assert_eq!(off.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(off.problem(), "breach-lookup-off");
    no_store(&off);

    rig.set(|s| s.lookup_enabled = true);
    let keyless = rig.look_up(&device, token, EMAIL).await;
    assert_eq!(keyless.problem(), "breach-lookup-off", "on, but no key");

    rig.lookup_on();
    rig.set(|s| s.hibp_key = Some("   ".to_owned()));
    assert_eq!(
        rig.look_up(&device, token, EMAIL).await.problem(),
        "breach-lookup-off",
        "a blank key is no key"
    );
    assert!(rig.lookup.calls().is_empty());
}

#[tokio::test]
async fn a_lookup_answers_the_breaches_with_the_contract_fields_only() {
    let rig = rig(false);
    rig.lookup_on();
    let (device, session, _) = rig.plain().await;
    let token = session.access_token.as_str();

    rig.lookup
        .answer(Ok(vec![breach("Adobe"), breach("Canva")]));
    let found = rig.look_up(&device, token, EMAIL).await;
    assert_eq!(found.status, StatusCode::OK, "{:?}", found.json());
    no_store(&found);
    assert_eq!(
        found.json(),
        json!({"breaches": [
            {"name": "Adobe", "title": "Adobe (title)", "domain": "adobe.example",
             "breachDate": "2020-02-02", "dataClasses": ["Email addresses", "Passwords"],
             "isVerified": true},
            {"name": "Canva", "title": "Canva (title)", "domain": "canva.example",
             "breachDate": "2020-02-02", "dataClasses": ["Email addresses", "Passwords"],
             "isVerified": true},
        ]})
    );
    assert_eq!(rig.lookup.calls(), vec![(KEY.to_owned(), EMAIL.to_owned())]);

    rig.lookup.answer(Ok(Vec::new()));
    let none = rig.look_up(&device, token, EMAIL).await;
    assert_eq!(none.status, StatusCode::OK);
    assert_eq!(none.json(), json!({"breaches": []}));
}

#[tokio::test]
async fn a_body_that_is_not_a_lookup_or_an_address_that_is_not_one_is_a_400() {
    let rig = rig(false);
    rig.lookup_on();
    rig.set(|s| s.vault_emails = true);
    let (device, session, _) = rig.plain().await;
    let token = session.access_token.as_str();

    let sent = |text: &str| format!(r#"{{"email": "{text}"}}"#);
    let bodies: Vec<Vec<u8>> = vec![
        b"not json".to_vec(),
        b"{}".to_vec(),
        br#"{"email": 5}"#.to_vec(),
        format!(r#"{{"email": ["{NEEDLE}"]}}"#).into_bytes(),
        format!(r#"{{"email": "{NEEDLE}", "extra": 1}}"#).into_bytes(),
        sent("").into_bytes(),
        sent("needle").into_bytes(),
        sent("needle@").into_bytes(),
        sent("@example.org").into_bytes(),
        sent("needle@example").into_bytes(),
        sent("nee dle@example.org").into_bytes(),
        sent("needle@@example.org").into_bytes(),
        sent(&format!("{}@example.org", "n".repeat(250))).into_bytes(),
    ];
    for body in bodies {
        let reply = rig
            .send(&device, "POST", LOOKUP, token, None, Some(&body))
            .await;
        assert_eq!(
            reply.status,
            StatusCode::BAD_REQUEST,
            "{}",
            String::from_utf8_lossy(&body)
        );
        let text = String::from_utf8_lossy(&reply.body).to_string();
        assert!(
            !text.contains("needle"),
            "the address is in an error: {text}"
        );
        no_store(&reply);
    }
    assert!(rig.lookup.calls().is_empty(), "nothing was sent upstream");
}

#[tokio::test]
async fn another_address_needs_the_admin_to_allow_it_and_the_accounts_own_is_compared_loosely() {
    let rig = rig(false);
    rig.lookup_on();
    let (device, session, _) = rig.plain().await;
    let token = session.access_token.as_str();

    let refused = rig.look_up(&device, token, NEEDLE).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(refused.problem(), "email-not-allowed");
    assert!(!String::from_utf8_lossy(&refused.body).contains("needle"));
    no_store(&refused);
    assert!(rig.lookup.calls().is_empty());

    // The account's own address, trimmed and in any case, with no proof asked for without mail.
    let own = rig.look_up(&device, token, "  SAM@Example.ORG ").await;
    assert_eq!(own.status, StatusCode::OK, "{:?}", own.json());
    assert_eq!(rig.lookup.calls(), vec![(KEY.to_owned(), EMAIL.to_owned())]);

    // Another one, once the admin allows addresses of the vault.
    rig.set(|s| s.vault_emails = true);
    let other = rig
        .look_up(&device, token, &format!(" {} ", NEEDLE.to_uppercase()))
        .await;
    assert_eq!(other.status, StatusCode::OK, "{:?}", other.json());
    assert_eq!(rig.lookup.calls()[1], (KEY.to_owned(), NEEDLE.to_owned()));
}

#[tokio::test]
async fn the_accounts_own_address_needs_its_proof_while_the_server_can_mail() {
    let rig = rig(true);
    rig.lookup_on();
    let (device, session, user) = rig.plain().await;
    let token = session.access_token.as_str();

    let blocked = rig.look_up(&device, token, EMAIL).await;
    assert_eq!(blocked.status, StatusCode::CONFLICT);
    assert_eq!(blocked.problem(), "email-proof-required");
    assert!(rig.lookup.calls().is_empty());

    // Another address is not the account's to prove.
    rig.set(|s| s.vault_emails = true);
    let other = rig.look_up(&device, token, NEEDLE).await;
    assert_eq!(other.status, StatusCode::OK, "{:?}", other.json());
    assert_eq!(rig.lookup.calls().len(), 1);

    rig.prove(&device, token).await;
    let own = rig.look_up(&device, token, EMAIL).await;
    assert_eq!(own.status, StatusCode::OK, "{:?}", own.json());
    assert_eq!(rig.lookup.calls().len(), 2);

    // What is kept is a keyed hash, not the address.
    let record = rig
        .repos
        .proofs
        .lock()
        .expect("the lock")
        .get(&user)
        .cloned()
        .expect("a proof is kept");
    assert_eq!(record.email_mac.len(), 32);
    assert!(
        !record
            .email_mac
            .windows(EMAIL.len())
            .any(|w| w == EMAIL.as_bytes())
    );

    // A changed account email voids the proof: the new address is not proven.
    let mut account = rig.app.store.user(user).expect("the account");
    account.email = Email::parse("sam.new@example.org").expect("an address");
    rig.app.store.put_user(account);
    let config = rig.authed(&device, "GET", CONFIG, token, None).await.json();
    assert_eq!(config["breachedAccount"]["proven"], false);
    let moved = rig.look_up(&device, token, "sam.new@example.org").await;
    assert_eq!(moved.status, StatusCode::CONFLICT);
    assert_eq!(moved.problem(), "email-proof-required");
}

#[tokio::test]
async fn the_limits_are_20_a_day_for_an_account_and_10_a_minute_for_the_server() {
    let rig = rig(false);
    rig.lookup_on();
    let (device, session, _) = rig.plain().await;
    let token = session.access_token.as_str();

    // Twenty lookups, ten a minute.
    for _ in 0..2 {
        for _ in 0..10 {
            let reply = rig.look_up(&device, token, EMAIL).await;
            assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.json());
        }
        rig.pass_the_minute();
    }
    let over = rig.look_up(&device, token, EMAIL).await;
    assert_eq!(over.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(over.problem(), "rate-limited");
    assert!(over.header("retry-after").is_some());
    assert!(over.json()["retryAfter"].as_u64().is_some());
    no_store(&over);
    assert_eq!(rig.lookup.calls().len(), 20, "the 21st never went upstream");
}

#[tokio::test]
async fn an_accounts_day_is_counted_in_the_store_and_not_in_memory() {
    let rig = rig(false);
    rig.lookup_on();
    let (device, session, user) = rig.plain().await;
    let token = session.access_token.as_str();

    let first = rig.look_up(&device, token, EMAIL).await;
    assert_eq!(first.status, StatusCode::OK, "{:?}", first.json());
    assert_eq!(rig.repos.used(user, DailyCount::BreachLookup), 1);

    // Another replica, or this one after a restart, has this count in the store and nothing in its
    // memory: 19 are used, so one more fits and the next doesn't.
    let now = rig.app.now();
    rig.repos.set_used(
        user,
        DailyCount::BreachLookup,
        now,
        i64::from(ACCOUNT_LOOKUPS_PER_DAY) - 1,
    );
    let last = rig.look_up(&device, token, EMAIL).await;
    assert_eq!(last.status, StatusCode::OK, "{:?}", last.json());
    let over = rig.look_up(&device, token, EMAIL).await;
    assert_eq!(over.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(over.header("retry-after").is_some());
    assert_eq!(rig.lookup.calls().len(), 2, "the refused one went nowhere");
}

#[tokio::test]
async fn a_lookup_that_could_not_be_made_gives_the_accounts_try_back() {
    let rig = rig(false);
    rig.lookup_on();
    let (device, session, user) = rig.plain().await;
    let token = session.access_token.as_str();

    rig.lookup.answer(Err(LookupError::Unavailable));
    let failed = rig.look_up(&device, token, EMAIL).await;
    assert_eq!(failed.status, StatusCode::BAD_GATEWAY);
    assert_eq!(
        rig.repos.used(user, DailyCount::BreachLookup),
        0,
        "an outage or a refused key is not the account's try"
    );

    // Have I Been Pwned's own pause is spent, as a try that reached it.
    rig.lookup
        .answer(Err(LookupError::RateLimited { retry_after: 5 }));
    let paused = rig.look_up(&device, token, EMAIL).await;
    assert_eq!(paused.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(rig.repos.used(user, DailyCount::BreachLookup), 1);
}

#[tokio::test]
async fn a_lookup_is_in_the_event_log_without_the_address() {
    let rig = rig(false);
    rig.lookup_on();
    rig.set(|s| s.vault_emails = true);
    let (device, session, user) = rig.plain().await;
    let token = session.access_token.as_str();

    let refused = rig.look_up(&device, token, "not an address").await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert!(
        rig.app
            .store
            .events()
            .iter()
            .all(|e| e.action != "reports.breach-lookup"),
        "a lookup that was never made is not logged"
    );

    let found = rig.look_up(&device, token, NEEDLE).await;
    assert_eq!(found.status, StatusCode::OK, "{:?}", found.json());
    let events = rig.app.store.events();
    let lookups: Vec<_> = events
        .iter()
        .filter(|e| e.action == "reports.breach-lookup")
        .collect();
    assert_eq!(lookups.len(), 1);
    assert_eq!(lookups[0].actor, Some(user));
    assert_eq!(lookups[0].target, None);
    assert!(!format!("{events:?}").contains("needle"));
}

#[tokio::test]
async fn the_server_wide_limit_counts_every_account_and_gives_back_the_account_try() {
    let rig = rig(false);
    rig.lookup_on();
    let (device, session, _) = rig.plain().await;
    let token = session.access_token.as_str();

    for _ in 0..10 {
        assert_eq!(
            rig.look_up(&device, token, EMAIL).await.status,
            StatusCode::OK
        );
    }
    let over = rig.look_up(&device, token, EMAIL).await;
    assert_eq!(
        over.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{:?}",
        over.json()
    );
    assert!(over.header("retry-after").is_some());
    assert_eq!(rig.lookup.calls().len(), 10);

    // The refused try wasn't the account's: ten more fit in its day.
    rig.pass_the_minute();
    for _ in 0..10 {
        let reply = rig.look_up(&device, token, EMAIL).await;
        assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.json());
    }
    assert_eq!(rig.lookup.calls().len(), 20);
}

#[tokio::test]
async fn have_i_been_pwneds_own_limit_and_failures_are_passed_on() {
    let rig = rig(false);
    rig.lookup_on();
    let (device, session, _) = rig.plain().await;
    let token = session.access_token.as_str();

    rig.lookup
        .answer(Err(LookupError::RateLimited { retry_after: 17 }));
    let limited = rig.look_up(&device, token, EMAIL).await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.header("retry-after"), Some("17"));
    assert_eq!(limited.json()["retryAfter"], 17);
    no_store(&limited);

    rig.lookup.answer(Err(LookupError::Unavailable));
    let failed = rig.look_up(&device, token, EMAIL).await;
    assert_eq!(failed.status, StatusCode::BAD_GATEWAY);
    assert_eq!(failed.problem(), "breach-lookup-unavailable");
    no_store(&failed);
}

// ---- the proof ----

#[tokio::test]
async fn without_mail_a_proof_cannot_be_started() {
    let rig = rig(false);
    let (device, session, _) = rig.plain().await;
    let token = session.access_token.as_str();
    let start = rig.authed(&device, "POST", START, token, None).await;
    assert_eq!(start.status, StatusCode::CONFLICT);
    assert_eq!(start.problem(), "no-mail");
    no_store(&start);
    assert!(rig.mailbox.proofs().is_empty());
    let finish = rig
        .authed(
            &device,
            "POST",
            FINISH,
            token,
            Some(json!({"code": "123456"})),
        )
        .await;
    assert_eq!(finish.problem(), "invalid-request", "no code was asked for");
}

#[tokio::test]
async fn a_proof_is_a_mailed_code_asked_for_every_thirty_seconds_and_good_once() {
    let rig = rig(true);
    let (device, session, _) = rig.plain().await;
    let token = session.access_token.as_str();

    let start = rig.authed(&device, "POST", START, token, None).await;
    assert_eq!(start.status, StatusCode::NO_CONTENT);
    no_store(&start);
    let proofs = rig.mailbox.proofs();
    assert_eq!(proofs.len(), 1);
    assert_eq!(proofs[0].0, EMAIL, "mailed to the account's address");

    let soon = rig.authed(&device, "POST", START, token, None).await;
    assert_eq!(soon.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(soon.header("retry-after").is_some());
    assert_eq!(rig.mailbox.proofs().len(), 1, "no second mail");

    let code = rig.mailbox.last_code();
    let wrong = rig
        .authed(
            &device,
            "POST",
            FINISH,
            token,
            Some(json!({"code": "000000"})),
        )
        .await;
    assert_eq!(wrong.status, StatusCode::BAD_REQUEST);
    no_store(&wrong);
    let right = rig
        .authed(
            &device,
            "POST",
            FINISH,
            token,
            Some(json!({"code": format!(" {code} ")})),
        )
        .await;
    assert_eq!(right.status, StatusCode::NO_CONTENT, "{:?}", right.body);
    let again = rig
        .authed(&device, "POST", FINISH, token, Some(json!({"code": code})))
        .await;
    assert_eq!(again.status, StatusCode::BAD_REQUEST, "a code is good once");

    for body in [json!({}), json!({"code": 5}), json!({"code": "1", "x": 2})] {
        let bad = rig.authed(&device, "POST", FINISH, token, Some(body)).await;
        assert_eq!(bad.status, StatusCode::BAD_REQUEST);
    }
}

#[tokio::test]
async fn a_code_mailed_to_an_old_address_proves_nothing_about_the_new_one() {
    let rig = rig(true);
    let (device, session, user) = rig.plain().await;
    let token = session.access_token.as_str();

    let start = rig.authed(&device, "POST", START, token, None).await;
    assert_eq!(start.status, StatusCode::NO_CONTENT);
    let code = rig.mailbox.last_code();

    // The sign-in address changes before the code is entered.
    let mut account = rig.app.store.user(user).expect("the account");
    account.email = Email::parse("sam.new@example.org").expect("an address");
    rig.app.store.put_user(account);

    let late = rig
        .authed(&device, "POST", FINISH, token, Some(json!({"code": code})))
        .await;
    assert_eq!(late.status, StatusCode::BAD_REQUEST, "{:?}", late.json());
    assert!(
        rig.repos.proofs.lock().expect("the lock").is_empty(),
        "no proof was stored"
    );
    let config = rig.authed(&device, "GET", CONFIG, token, None).await.json();
    assert_eq!(config["breachedAccount"]["proven"], false);

    // A code asked for at the new address does prove it.
    rig.prove(&device, token).await;
    assert_eq!(
        rig.mailbox.proofs().last().map(|p| p.0.as_str()),
        Some("sam.new@example.org")
    );
    let config = rig.authed(&device, "GET", CONFIG, token, None).await.json();
    assert_eq!(config["breachedAccount"]["proven"], true);
}

#[tokio::test]
async fn an_account_may_ask_for_ten_proof_mails_a_day_counted_in_the_store() {
    let rig = rig(true);
    let (device, session, user) = rig.plain().await;
    let token = session.access_token.as_str();

    let start = rig.authed(&device, "POST", START, token, None).await;
    assert_eq!(start.status, StatusCode::NO_CONTENT);
    let soon = rig.authed(&device, "POST", START, token, None).await;
    assert_eq!(soon.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        rig.repos.used(user, DailyCount::ProofMail),
        1,
        "the mail that wasn't sent is not counted"
    );

    // Nine used in the store (by this or another replica): one more mail, then none.
    let now = rig.app.now();
    rig.repos.set_used(
        user,
        DailyCount::ProofMail,
        now,
        i64::from(ACCOUNT_PROOF_MAILS_PER_DAY) - 1,
    );
    rig.app.clock.advance(Duration::seconds(31));
    let last = rig.authed(&device, "POST", START, token, None).await;
    assert_eq!(last.status, StatusCode::NO_CONTENT);
    rig.app.clock.advance(Duration::seconds(31));
    let over = rig.authed(&device, "POST", START, token, None).await;
    assert_eq!(over.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(over.header("retry-after").is_some());
    assert_eq!(
        rig.mailbox.proofs().len(),
        2,
        "the refused one sent nothing"
    );
}

#[tokio::test]
async fn a_proof_that_cannot_be_mailed_costs_no_mail_of_the_day() {
    let rig = rig(false);
    let (device, session, user) = rig.plain().await;
    let token = session.access_token.as_str();
    let start = rig.authed(&device, "POST", START, token, None).await;
    assert_eq!(start.problem(), "no-mail");
    assert_eq!(rig.repos.used(user, DailyCount::ProofMail), 0);
}

#[tokio::test]
async fn guessing_the_proof_code_is_slowed_down_per_account() {
    let rig = rig(true);
    let (device, session, _) = rig.plain().await;
    let token = session.access_token.as_str();
    let start = rig.authed(&device, "POST", START, token, None).await;
    assert_eq!(start.status, StatusCode::NO_CONTENT);

    let mut last = StatusCode::OK;
    for _ in 0..7 {
        let guess = rig
            .authed(
                &device,
                "POST",
                FINISH,
                token,
                Some(json!({"code": "000000"})),
            )
            .await;
        last = guess.status;
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
    // The right code is refused too while the account waits.
    let code = rig.mailbox.last_code();
    let waiting = rig
        .authed(&device, "POST", FINISH, token, Some(json!({"code": code})))
        .await;
    assert_eq!(waiting.status, StatusCode::TOO_MANY_REQUESTS);
}

// ---- the lists ----

#[tokio::test]
async fn a_list_is_served_with_its_etag_and_where_it_came_from() {
    let rig = rig(false);
    let (device, session, _) = rig.plain().await;
    let token = session.access_token.as_str();

    for (path, list) in [
        ("breaches", ReportList::Breaches),
        ("two-factor", ReportList::TwoFactor),
        ("passkeys", ReportList::Passkeys),
    ] {
        let uri = format!("/kem/v1/reports/data/{path}");
        let bundled = rig.authed(&device, "GET", &uri, token, None).await;
        assert_eq!(bundled.status, StatusCode::OK, "{path}");
        no_store(&bundled);
        assert_eq!(bundled.header("content-type"), Some("application/json"));
        assert_eq!(bundled.json(), json!({"list": list.as_str()}));
        assert_eq!(
            bundled.header("etag"),
            Some(format!("\"etag-{}\"", list.as_str()).as_str())
        );
        assert_eq!(bundled.header("x-kemlock-list-source"), Some("bundled"));
    }

    // The admin's switch is passed on, and the answer says the list was fetched.
    rig.set(|s| s.lists_fetch = true);
    let fetched = rig
        .authed(&device, "GET", "/kem/v1/reports/data/passkeys", token, None)
        .await;
    assert_eq!(fetched.header("x-kemlock-list-source"), Some("upstream"));
    let asked = rig.lists.0.lock().expect("the lock").clone();
    assert_eq!(asked.first(), Some(&(ReportList::Breaches, false)));
    assert_eq!(asked.last(), Some(&(ReportList::Passkeys, true)));
}

#[tokio::test]
async fn a_list_the_caller_has_is_not_sent_again_and_an_unknown_list_is_a_404() {
    let rig = rig(false);
    let (device, session, _) = rig.plain().await;
    let token = session.access_token.as_str();
    let uri = "/kem/v1/reports/data/breaches";

    let etag = "\"etag-breaches\"".to_owned();
    for header in [
        etag.clone(),
        format!("W/{etag}"),
        format!("\"x\", {etag}"),
        "*".to_owned(),
    ] {
        let reply = rig
            .send_with(&device, uri, token, &[("if-none-match", header.clone())])
            .await;
        assert_eq!(reply.status, StatusCode::NOT_MODIFIED, "{header}");
        assert!(reply.body.is_empty());
        assert_eq!(reply.header("etag"), Some(etag.as_str()));
        no_store(&reply);
    }
    let changed = rig
        .send_with(
            &device,
            uri,
            token,
            &[("if-none-match", "\"old\"".to_owned())],
        )
        .await;
    assert_eq!(changed.status, StatusCode::OK);

    for list in [
        "strength",
        "Breaches",
        "../breaches",
        "breaches.json",
        "two_factor",
    ] {
        let reply = rig
            .authed(
                &device,
                "GET",
                &format!("/kem/v1/reports/data/{list}"),
                token,
                None,
            )
            .await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{list}");
    }
}

impl Rig {
    /// A GET with extra headers.
    async fn send_with(
        &self,
        client: &Client,
        uri: &str,
        token: &str,
        headers: &[(&str, String)],
    ) -> Reply {
        let n = self.calls.fetch_add(1, Ordering::Relaxed);
        let peer = SocketAddr::from((
            [
                10,
                6,
                u8::try_from(n / 250).unwrap_or(0),
                u8::try_from(n % 250).unwrap_or(0) + 1,
            ],
            40_000,
        ));
        let headers: Vec<(&str, String)> = headers.to_vec();
        client
            .send(
                "GET",
                uri,
                Req {
                    access_token: Some(token),
                    headers,
                    peer: Some(peer),
                    ..Req::default()
                },
            )
            .await
    }
}

// ---- the address stays out of logs ----

/// Every event and span the code under test emits, as text.
#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<String>>>);

struct Collect<'a>(&'a mut String);

impl tracing::field::Visit for Collect<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        use std::fmt::Write;
        let _ = write!(self.0, " {}={:?}", field.name(), value);
    }
}

impl tracing::Subscriber for Logs {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        let mut text = span.metadata().name().to_owned();
        span.record(&mut Collect(&mut text));
        self.0.lock().expect("the lock").push(text);
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut text = event.metadata().name().to_owned();
        event.record(&mut Collect(&mut text));
        self.0.lock().expect("the lock").push(text);
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

#[tokio::test]
async fn the_address_of_a_lookup_is_in_no_response_no_log_line_and_no_stored_value() {
    let logs = Logs::default();
    let _guard = tracing::subscriber::set_default(logs.clone());
    // The capture works: a line of the test's own is in it.
    tracing::info!("the capture is on");

    let rig = rig(true);
    rig.lookup_on();
    let (device, session, user) = rig.plain().await;
    let token = session.access_token.as_str();
    let mut seen: Vec<String> = Vec::new();
    let mut note = |reply: &Reply| {
        seen.push(String::from_utf8_lossy(&reply.body).to_string());
        seen.push(format!("{:?}", reply.headers));
    };

    // Refused while the admin allows only the account's own address.
    note(&rig.look_up(&device, token, NEEDLE).await);
    rig.set(|s| s.vault_emails = true);
    // A good lookup, a limit from upstream, a failure, a malformed body.
    rig.lookup.answer(Ok(vec![breach("Adobe")]));
    note(&rig.look_up(&device, token, NEEDLE).await);
    rig.lookup
        .answer(Err(LookupError::RateLimited { retry_after: 3 }));
    note(&rig.look_up(&device, token, NEEDLE).await);
    rig.lookup.answer(Err(LookupError::Unavailable));
    note(&rig.look_up(&device, token, NEEDLE).await);
    let malformed = format!(r#"{{"email": "{NEEDLE}", "email": 1, "x"#);
    note(
        &rig.send(
            &device,
            "POST",
            LOOKUP,
            token,
            None,
            Some(malformed.as_bytes()),
        )
        .await,
    );
    // And the proof, which goes through the mailer and the store.
    rig.prove(&device, token).await;

    let logged = logs.0.lock().expect("the lock").join("\n");
    assert!(
        logged.contains("capture"),
        "the capture saw the test's own line"
    );
    for text in seen.iter().chain(std::iter::once(&logged)) {
        assert!(!text.contains(NEEDLE), "the address leaked: {text}");
        assert!(
            !text.contains("needle"),
            "part of the address leaked: {text}"
        );
    }
    // The lookup itself was made: the address left only through the port.
    assert!(rig.lookup.calls().iter().any(|(_, email)| email == NEEDLE));
    let stored = format!(
        "{:?}",
        rig.repos.proofs.lock().expect("the lock").get(&user)
    );
    assert!(!stored.contains("needle") && !stored.contains(EMAIL));
}

// ---- the document ----

#[test]
fn the_document_lists_the_five_routes() {
    let document = serde_json::to_value(ReportsApiDoc::openapi()).expect("a document");
    for (path, method) in [
        ("/kem/v1/reports/config", "get"),
        ("/kem/v1/reports/breached-account", "post"),
        ("/kem/v1/reports/email-proof/start", "post"),
        ("/kem/v1/reports/email-proof/finish", "post"),
        ("/kem/v1/reports/data/{list}", "get"),
    ] {
        assert!(
            document["paths"][path][method].is_object(),
            "{method} {path} is documented"
        );
    }
}

#[test]
fn the_document_declares_the_headers_the_routes_send() {
    let document = serde_json::to_value(ReportsApiDoc::openapi()).expect("a document");
    let lookup = &document["paths"]["/kem/v1/reports/breached-account"]["post"]["responses"];
    assert!(
        lookup["429"]["headers"]["Retry-After"].is_object(),
        "the 429 of a lookup says how long to wait"
    );
    let list = &document["paths"]["/kem/v1/reports/data/{list}"]["get"]["responses"];
    for status in ["200", "304"] {
        for header in ["ETag", "X-Kemlock-List-Source"] {
            assert!(
                list[status]["headers"][header].is_object(),
                "{status} declares {header}"
            );
        }
    }
}
