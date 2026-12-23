//! Emergency access over HTTP against the fakes, with real DPoP. The timer is the use case itself,
//! run by the test where the server's job runner would.

mod common;
#[path = "../../kemlock-app/tests/file_fakes/mod.rs"]
mod file_fakes;

use axum::http::StatusCode;
use common::*;
use file_fakes::FakeAttachments;
use kemlock_api_kem::files_router;
use kemlock_api_kem::testing::DpopSigner;
use kemlock_app::devices::LogNotices;
use kemlock_app::emergency::ApproveDue;
use kemlock_app::files::FilesConfig;
use kemlock_blob::{ObjectBlobStore, kma1};
use serde_json::{Value, json};
use time::Duration;

const GRANTOR: &str = "sam@example.org";
const CONTACT: &str = "kim@example.org";
/// A `kx1` sealed box of a 64-byte root key.
const SEALED_LEN: usize = 1 + 1600 + 12 + 64 + 16;

fn sealed_box() -> String {
    b64(&[0x77_u8; SEALED_LEN])
}

struct Scene {
    app: App,
    sam: Client,
    kim: Client,
    sam_session: Session,
    kim_session: Session,
}

async fn scene() -> Scene {
    let app = App::new(true);
    let sam = app.client();
    let kim = app.client();
    let sam_session = register_and_sign_in(&sam, GRANTOR).await;
    let kim_session = register_and_sign_in(&kim, CONTACT).await;
    Scene {
        app,
        sam,
        kim,
        sam_session,
        kim_session,
    }
}

impl Scene {
    async fn call(
        &self,
        who: &Client,
        session: &Session,
        method: &str,
        uri: &str,
        body: Option<Value>,
    ) -> Reply {
        who.send(
            method,
            uri,
            Req {
                access_token: Some(&session.access_token),
                body,
                ..Req::default()
            },
        )
        .await
    }

    async fn sam(&self, method: &str, uri: &str, body: Option<Value>) -> Reply {
        self.call(&self.sam, &self.sam_session, method, uri, body)
            .await
    }

    async fn kim(&self, method: &str, uri: &str, body: Option<Value>) -> Reply {
        self.call(&self.kim, &self.kim_session, method, uri, body)
            .await
    }

    /// Signs both accounts in again, after the clock moved past their access tokens.
    async fn relogin(&mut self) {
        let sam = sign_in_reply(&self.sam, GRANTOR, test_device()).await;
        self.sam_session = Session::from_tokens(&sam.json()["tokens"]);
        let kim = sign_in_reply(&self.kim, CONTACT, test_device()).await;
        self.kim_session = Session::from_tokens(&kim.json()["tokens"]);
    }

    /// The grantor approves early, proving the password again.
    async fn approve(&self, id: &str) -> Reply {
        let proof = password_proof(&self.sam, GRANTOR).await;
        self.sam(
            "POST",
            &format!("/kem/v1/emergency/grants/{id}/approve"),
            Some(json!({ "proof": proof })),
        )
        .await
    }

    /// Runs the timer the way the server's job would.
    async fn run_timer(&self) -> u64 {
        ApproveDue {
            users: self.app.store.clone(),
            grants: self.app.store.clone(),
            notices: LogNotices,
            env: self.app.crypto.clone(),
            events: self.app.store.clone(),
        }
        .execute()
        .await
        .expect("the timer runs")
    }

    async fn invite(&self, kind: &str, days: u32) -> String {
        let reply = self
            .sam(
                "POST",
                "/kem/v1/emergency/grants",
                Some(json!({"email": CONTACT, "kind": kind, "waitDays": days})),
            )
            .await;
        assert_eq!(reply.status, StatusCode::CREATED, "{:?}", reply.json());
        reply.json()["id"].as_str().expect("id").to_owned()
    }

    /// A confirmed grant, ready for the contact to ask.
    async fn confirmed(&self, kind: &str, days: u32) -> String {
        let id = self.invite(kind, days).await;
        let accepted = self
            .kim(
                "POST",
                &format!("/kem/v1/emergency/grants/{id}/accept"),
                None,
            )
            .await;
        assert_eq!(accepted.status, StatusCode::OK, "{:?}", accepted.json());
        let confirmed = self
            .sam(
                "POST",
                &format!("/kem/v1/emergency/grants/{id}/confirm"),
                Some(json!({"sealedKey": sealed_box()})),
            )
            .await;
        assert_eq!(confirmed.status, StatusCode::OK, "{:?}", confirmed.json());
        id
    }
}

#[tokio::test]
async fn a_box_for_another_key_version_is_a_409_and_stores_nothing() {
    let s = scene().await;
    let id = s.invite("view", 7).await;
    let accepted = s
        .kim(
            "POST",
            &format!("/kem/v1/emergency/grants/{id}/accept"),
            None,
        )
        .await;
    assert_eq!(accepted.status, StatusCode::OK, "{:?}", accepted.json());
    let stale = s
        .sam(
            "POST",
            &format!("/kem/v1/emergency/grants/{id}/confirm"),
            Some(json!({"sealedKey": sealed_box(), "keyVersion": 99})),
        )
        .await;
    assert_eq!(stale.status, StatusCode::CONFLICT, "{:?}", stale.json());
    assert_eq!(stale.problem(), "key-version-stale");
    let current = stale.json()["currentKeyVersion"].clone();
    assert!(current.is_number(), "{:?}", stale.json());
    // Still waiting for a confirmation, and the right version is kept.
    let kept = s
        .sam(
            "POST",
            &format!("/kem/v1/emergency/grants/{id}/confirm"),
            Some(json!({"sealedKey": sealed_box(), "keyVersion": current})),
        )
        .await;
    assert_eq!(kept.status, StatusCode::OK, "{:?}", kept.json());
    assert_eq!(kept.json()["state"], "confirmed");
}

#[tokio::test]
async fn the_whole_path_from_invitation_to_the_sealed_key() {
    let mut s = scene().await;

    let invited = s
        .sam(
            "POST",
            "/kem/v1/emergency/grants",
            Some(json!({"email": CONTACT, "kind": "takeover", "waitDays": 7})),
        )
        .await;
    assert_eq!(invited.status, StatusCode::CREATED, "{:?}", invited.json());
    let invited = invited.json();
    let id = invited["id"].as_str().expect("id").to_owned();
    assert_eq!(invited["state"], "invited");
    assert_eq!(invited["granteeEmail"], CONTACT);
    assert_eq!(invited["kind"], "takeover");
    assert_eq!(invited["waitDays"], 7);
    assert!(invited.get("sealedKey").is_none());

    // The contact sees the invitation, and accepts it.
    let kim_list = s.kim("GET", "/kem/v1/emergency", None).await.json();
    assert_eq!(kim_list["grantors"][0]["grant"]["id"], id);
    assert_eq!(kim_list["grantors"][0]["grantorEmail"], GRANTOR);
    let accepted = s
        .kim(
            "POST",
            &format!("/kem/v1/emergency/grants/{id}/accept"),
            None,
        )
        .await;
    assert_eq!(accepted.status, StatusCode::OK, "{:?}", accepted.json());
    assert_eq!(accepted.json()["state"], "accepted");

    // The grantor sees the contact's keys to check and seal to.
    let sam_list = s.sam("GET", "/kem/v1/emergency", None).await.json();
    let view = &sam_list["trustedContacts"][0];
    assert_eq!(view["grant"]["id"], id);
    assert!(view["contactKeys"]["publicBundle"].as_str().is_some());
    assert!(view["contactKeys"]["keyVersion"].is_number());

    let confirmed = s
        .sam(
            "POST",
            &format!("/kem/v1/emergency/grants/{id}/confirm"),
            Some(json!({"sealedKey": sealed_box()})),
        )
        .await;
    assert_eq!(confirmed.status, StatusCode::OK, "{:?}", confirmed.json());
    assert_eq!(confirmed.json()["state"], "confirmed");

    // The contact asks; nothing is released yet.
    let started = s
        .kim(
            "POST",
            &format!("/kem/v1/emergency/grants/{id}/initiate"),
            None,
        )
        .await;
    assert_eq!(started.status, StatusCode::OK, "{:?}", started.json());
    let started = started.json();
    assert_eq!(started["state"], "recovery-initiated");
    assert!(started["dueAt"].as_str().is_some());
    // This server sends no mail, so nothing has warned the owner yet.
    assert_eq!(started["ownerTold"], false);
    let early = s
        .kim("GET", &format!("/kem/v1/emergency/grants/{id}/key"), None)
        .await;
    assert_eq!(early.status, StatusCode::FORBIDDEN);

    // The owner's device reads the request, which warns them; the wait ends and the timer
    // approves.
    let sam_list = s.sam("GET", "/kem/v1/emergency", None).await.json();
    assert_eq!(sam_list["trustedContacts"][0]["grant"]["ownerTold"], true);
    s.app.clock.advance(Duration::days(7));
    assert_eq!(s.run_timer().await, 1);
    s.relogin().await;
    let released = s
        .kim("GET", &format!("/kem/v1/emergency/grants/{id}/key"), None)
        .await;
    assert_eq!(released.status, StatusCode::OK, "{:?}", released.json());
    let released = released.json();
    assert_eq!(released["sealedKey"], sealed_box());
    assert_eq!(released["kind"], "takeover");
    assert_eq!(released["grantId"], id);
}

#[tokio::test]
async fn the_grantors_refusal_beats_the_timer() {
    let mut s = scene().await;
    let id = s.confirmed("view", 7).await;
    let started = s
        .kim(
            "POST",
            &format!("/kem/v1/emergency/grants/{id}/initiate"),
            None,
        )
        .await;
    assert_eq!(started.status, StatusCode::OK);
    // Warned, so only the refusal keeps the timer from approving.
    let seen = s.sam("GET", "/kem/v1/emergency", None).await;
    assert_eq!(seen.status, StatusCode::OK, "{:?}", seen.json());

    let rejected = s
        .sam(
            "POST",
            &format!("/kem/v1/emergency/grants/{id}/reject"),
            None,
        )
        .await;
    assert_eq!(rejected.status, StatusCode::OK, "{:?}", rejected.json());
    assert_eq!(rejected.json()["state"], "rejected");

    s.app.clock.advance(Duration::days(30));
    assert_eq!(s.run_timer().await, 0);
    s.relogin().await;
    let key = s
        .kim("GET", &format!("/kem/v1/emergency/grants/{id}/key"), None)
        .await;
    assert_eq!(key.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn the_grantor_can_approve_early() {
    let s = scene().await;
    let id = s.confirmed("view", 30).await;
    s.kim(
        "POST",
        &format!("/kem/v1/emergency/grants/{id}/initiate"),
        None,
    )
    .await;

    let approved = s.approve(&id).await;
    assert_eq!(approved.status, StatusCode::OK, "{:?}", approved.json());

    let key = s
        .kim("GET", &format!("/kem/v1/emergency/grants/{id}/key"), None)
        .await;
    assert_eq!(key.status, StatusCode::OK);
    assert_eq!(key.json()["sealedKey"], sealed_box());
}

#[tokio::test]
async fn a_session_alone_cannot_skip_the_wait() {
    let s = scene().await;
    let id = s.confirmed("view", 30).await;
    s.kim(
        "POST",
        &format!("/kem/v1/emergency/grants/{id}/initiate"),
        None,
    )
    .await;
    let approve = format!("/kem/v1/emergency/grants/{id}/approve");

    let bare = s.sam("POST", &approve, None).await;
    assert!(bare.status.is_client_error(), "no proof: {:?}", bare.status);
    let guess = s
        .sam("POST", &approve, Some(json!({"proof": "123456"})))
        .await;
    assert_eq!(guess.status, StatusCode::BAD_REQUEST, "{:?}", guess.json());
    // The contact's own password proves nothing about the grantor.
    let proof = password_proof(&s.kim, CONTACT).await;
    let other = s
        .kim("POST", &approve, Some(json!({ "proof": proof })))
        .await;
    assert_eq!(other.status, StatusCode::NOT_FOUND);

    let key = s
        .kim("GET", &format!("/kem/v1/emergency/grants/{id}/key"), None)
        .await;
    assert_eq!(key.status, StatusCode::FORBIDDEN);
    assert_eq!(s.approve(&id).await.status, StatusCode::OK);
}

#[tokio::test]
async fn the_grantor_never_gets_the_contacts_box_and_a_stranger_gets_nothing() {
    let s = scene().await;
    let id = s.confirmed("view", 1).await;
    s.kim(
        "POST",
        &format!("/kem/v1/emergency/grants/{id}/initiate"),
        None,
    )
    .await;
    s.approve(&id).await;

    let grantor = s
        .sam("GET", &format!("/kem/v1/emergency/grants/{id}/key"), None)
        .await;
    assert_eq!(grantor.status, StatusCode::NOT_FOUND);

    let stranger_client = s.app.client();
    let stranger = register_and_sign_in(&stranger_client, "lee@example.org").await;
    let reply = s
        .call(
            &stranger_client,
            &stranger,
            "GET",
            &format!("/kem/v1/emergency/grants/{id}/key"),
            None,
        )
        .await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    let listed = s
        .call(
            &stranger_client,
            &stranger,
            "GET",
            "/kem/v1/emergency",
            None,
        )
        .await
        .json();
    assert_eq!(listed["trustedContacts"], json!([]));
    assert_eq!(listed["grantors"], json!([]));
}

#[tokio::test]
async fn lists_never_carry_the_sealed_key() {
    let s = scene().await;
    s.confirmed("takeover", 14).await;
    for reply in [
        s.sam("GET", "/kem/v1/emergency", None).await,
        s.kim("GET", "/kem/v1/emergency", None).await,
    ] {
        assert_eq!(reply.status, StatusCode::OK);
        let text = String::from_utf8_lossy(&reply.body).into_owned();
        assert!(!text.contains("sealedKey"), "{text}");
    }
}

#[tokio::test]
async fn invitations_are_checked() {
    let s = scene().await;
    for body in [
        json!({"email": CONTACT, "kind": "view", "waitDays": 0}),
        json!({"email": CONTACT, "kind": "view", "waitDays": 91}),
        json!({"email": GRANTOR, "kind": "view", "waitDays": 7}),
        json!({"email": "nope", "kind": "view", "waitDays": 7}),
        json!({"email": CONTACT, "kind": "own", "waitDays": 7}),
        json!({"email": CONTACT, "kind": "view"}),
    ] {
        let reply = s
            .sam("POST", "/kem/v1/emergency/grants", Some(body.clone()))
            .await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{body}");
    }
    s.invite("view", 7).await;
    let twice = s
        .sam(
            "POST",
            "/kem/v1/emergency/grants",
            Some(json!({"email": CONTACT, "kind": "takeover", "waitDays": 3})),
        )
        .await;
    assert_eq!(twice.status, StatusCode::CONFLICT);
    assert_eq!(twice.problem(), "already-exists");
}

#[tokio::test]
async fn steps_out_of_order_and_by_the_wrong_party_are_refused() {
    let s = scene().await;
    let id = s.invite("view", 7).await;
    let path = |step: &str| format!("/kem/v1/emergency/grants/{id}/{step}");

    // The grantor can't accept their own invitation; the contact can't confirm.
    assert_eq!(
        s.sam("POST", &path("accept"), None).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        s.kim(
            "POST",
            &path("confirm"),
            Some(json!({"sealedKey": sealed_box()}))
        )
        .await
        .status,
        StatusCode::NOT_FOUND
    );
    // Confirming before the contact accepted is out of order.
    assert_eq!(
        s.sam(
            "POST",
            &path("confirm"),
            Some(json!({"sealedKey": sealed_box()}))
        )
        .await
        .status,
        StatusCode::BAD_REQUEST
    );
    s.kim("POST", &path("accept"), None).await;
    // A box of the wrong shape is refused.
    assert_eq!(
        s.sam(
            "POST",
            &path("confirm"),
            Some(json!({"sealedKey": b64(&[1u8; 20])}))
        )
        .await
        .status,
        StatusCode::BAD_REQUEST
    );
    // Asking before confirmation is out of order.
    assert_eq!(
        s.kim("POST", &path("initiate"), None).await.status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        s.sam("POST", "/kem/v1/emergency/grants/not-a-uuid/accept", None)
            .await
            .status,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn either_party_can_end_a_grant() {
    let s = scene().await;
    let id = s.confirmed("view", 7).await;
    let uri = format!("/kem/v1/emergency/grants/{id}");

    let stranger_client = s.app.client();
    let stranger = register_and_sign_in(&stranger_client, "lee@example.org").await;
    let denied = s
        .call(&stranger_client, &stranger, "DELETE", &uri, None)
        .await;
    assert_eq!(denied.status, StatusCode::NOT_FOUND);

    let gone = s.kim("DELETE", &uri, None).await;
    assert_eq!(gone.status, StatusCode::NO_CONTENT);
    let listed = s.sam("GET", "/kem/v1/emergency", None).await.json();
    assert_eq!(listed["trustedContacts"], json!([]));
    assert_eq!(
        s.sam("DELETE", &uri, None).await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn emergency_routes_need_a_signed_in_device() {
    let s = scene().await;
    let reply = s.sam.get("/kem/v1/emergency").await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
}

const GRANTS: &str = "/kem/v1/emergency/grants";

impl Scene {
    /// Names `email` and returns the reply, whatever it is.
    async fn invite_to(&self, email: &str) -> Reply {
        self.sam(
            "POST",
            GRANTS,
            Some(json!({"email": email, "kind": "view", "waitDays": 7})),
        )
        .await
    }
}

#[tokio::test]
async fn inviting_and_revoking_in_turn_does_not_mail_one_address_without_end() {
    let mut s = scene().await;
    // Each invitation is mailed; revoking it frees the slot of the ten live grants, but not the
    // address's budget of the day.
    for round in 0..5 {
        let invited = s.invite_to("pat@example.org").await;
        assert_eq!(
            invited.status,
            StatusCode::CREATED,
            "round {round}: {:?}",
            invited.json()
        );
        let id = invited.json()["id"].as_str().expect("id").to_owned();
        let revoked = s.sam("DELETE", &format!("{GRANTS}/{id}"), None).await;
        assert_eq!(revoked.status, StatusCode::NO_CONTENT);
    }
    let sixth = s.invite_to("pat@example.org").await;
    assert_eq!(
        sixth.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{:?}",
        sixth.json()
    );
    assert_eq!(sixth.problem(), "rate-limited");

    // Another account can't mail that address either, and the address spelled another way is the
    // same address; other addresses are fine.
    let lee_client = s.app.client();
    let lee = register_and_sign_in(&lee_client, "lee@example.org").await;
    let elsewhere = s
        .call(
            &lee_client,
            &lee,
            "POST",
            GRANTS,
            Some(json!({"email": " Pat@Example.org ", "kind": "view", "waitDays": 7})),
        )
        .await;
    assert_eq!(elsewhere.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        s.invite_to("quinn@example.org").await.status,
        StatusCode::CREATED
    );

    // A day later the address can be named again.
    s.app.clock.advance(Duration::hours(25));
    s.relogin().await;
    assert_eq!(
        s.invite_to("pat@example.org").await.status,
        StatusCode::CREATED
    );
}

#[tokio::test]
async fn one_account_may_name_only_so_many_contacts_in_a_day_whatever_it_revokes() {
    let s = scene().await;
    for n in 0..10 {
        let invited = s.invite_to(&format!("contact{n}@example.org")).await;
        assert_eq!(
            invited.status,
            StatusCode::CREATED,
            "{n}: {:?}",
            invited.json()
        );
        let id = invited.json()["id"].as_str().expect("id").to_owned();
        s.sam("DELETE", &format!("{GRANTS}/{id}"), None).await;
    }
    // No live grant is left, and the eleventh is still refused.
    let overview = s.sam("GET", "/kem/v1/emergency", None).await.json();
    assert_eq!(overview["trustedContacts"], json!([]));
    let eleventh = s.invite_to("contact10@example.org").await;
    assert_eq!(
        eleventh.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{:?}",
        eleventh.json()
    );
}

#[tokio::test]
async fn an_invitation_that_is_refused_uses_none_of_the_budget() {
    let s = scene().await;
    s.invite("view", 7).await;
    // Eight duplicates (409) and eight malformed invitations (400) are never 429: nothing was
    // mailed, so nothing was counted. The malformed one is to another address, as one to the
    // invited contact is a duplicate before it is read.
    for _ in 0..8 {
        assert_eq!(s.invite_to(CONTACT).await.status, StatusCode::CONFLICT);
        let bad = s
            .sam(
                "POST",
                GRANTS,
                Some(json!({"email": "other@example.org", "kind": "view", "waitDays": 0})),
            )
            .await;
        assert_eq!(bad.status, StatusCode::BAD_REQUEST);
    }
    assert_eq!(
        s.invite_to("pat@example.org").await.status,
        StatusCode::CREATED
    );
}

#[tokio::test]
async fn a_contact_whose_request_is_refused_may_ask_again_only_so_often_in_a_day() {
    let mut s = scene().await;
    let id = s.confirmed("view", 7).await;
    let path = |step: &str| format!("{GRANTS}/{id}/{step}");
    for round in 0..3 {
        let asked = s.kim("POST", &path("initiate"), None).await;
        assert_eq!(
            asked.status,
            StatusCode::OK,
            "round {round}: {:?}",
            asked.json()
        );
        let refused = s.sam("POST", &path("reject"), None).await;
        assert_eq!(refused.status, StatusCode::OK, "{:?}", refused.json());
    }
    let fourth = s.kim("POST", &path("initiate"), None).await;
    assert_eq!(
        fourth.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{:?}",
        fourth.json()
    );
    assert_eq!(fourth.problem(), "rate-limited");
    // The wait is the time until the day's window ends, not a short backoff.
    let wait: u64 = fourth
        .header("retry-after")
        .and_then(|v| v.parse().ok())
        .expect("a Retry-After");
    assert!(wait > 80_000 && wait <= 86_400, "Retry-After {wait}");

    s.app.clock.advance(Duration::hours(25));
    s.relogin().await;
    let later = s.kim("POST", &path("initiate"), None).await;
    assert_eq!(later.status, StatusCode::OK, "{:?}", later.json());
}

#[tokio::test]
async fn a_request_that_is_refused_for_its_state_uses_none_of_the_budget() {
    let s = scene().await;
    let id = s.invite("view", 7).await;
    let path = |step: &str| format!("{GRANTS}/{id}/{step}");
    // Not accepted, not confirmed, by the wrong party: all refused before any mail.
    for _ in 0..6 {
        let early = s.kim("POST", &path("initiate"), None).await;
        assert_ne!(early.status, StatusCode::TOO_MANY_REQUESTS);
        assert!(early.status.is_client_error());
    }
    s.kim("POST", &path("accept"), None).await;
    s.sam(
        "POST",
        &path("confirm"),
        Some(json!({"sealedKey": sealed_box()})),
    )
    .await;
    let asked = s.kim("POST", &path("initiate"), None).await;
    assert_eq!(asked.status, StatusCode::OK, "{:?}", asked.json());
}

/// [`scene`] with the file routes beside the API's own.
async fn scene_with_files() -> Scene {
    let app = App::new(true);
    let router = app.router.clone().merge(files_router(
        app.api.clone(),
        fakes::NoSpaceStore,
        ObjectBlobStore::memory(),
        FakeAttachments::new(),
        FilesConfig::default(),
    ));
    let sam = Client::new(router.clone(), app.clock.clone(), DpopSigner::es256());
    let kim = Client::new(router, app.clock.clone(), DpopSigner::es256());
    let sam_session = register_and_sign_in(&sam, GRANTOR).await;
    let kim_session = register_and_sign_in(&kim, CONTACT).await;
    Scene {
        app,
        sam,
        kim,
        sam_session,
        kim_session,
    }
}

/// Writes a new item of the grantor's vault and returns its id.
async fn grantors_item(s: &Scene) -> String {
    let id = new_item_id();
    let reply = s
        .sam
        .send(
            "PUT",
            &format!("/kem/v1/items/{id}"),
            Req {
                access_token: Some(&s.sam_session.access_token),
                headers: vec![("if-none-match", "*".to_owned())],
                body: Some(item_json(&s.sam_session.user_id, &id, 1)),
                ..Req::default()
            },
        )
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{:?}", reply.json());
    id
}

/// Uploads a small file to the grantor's `item` and returns its id and bytes.
async fn grantors_file(s: &Scene, item: &str) -> (String, Vec<u8>) {
    let len = usize::try_from(kma1::sealed_length(100)).expect("fits");
    let mut bytes = b"KMA1".to_vec();
    bytes.resize(len, 7);
    let started = s
        .sam(
            "POST",
            &format!("/kem/v1/items/{item}/files"),
            Some(json!({ "size": len })),
        )
        .await;
    assert_eq!(started.status, StatusCode::CREATED, "{:?}", started.json());
    let file = started.json()["fileId"]
        .as_str()
        .expect("a file id")
        .to_owned();
    let uploaded = s
        .sam
        .send(
            "PUT",
            &format!("/kem/v1/items/{item}/files/{file}"),
            Req {
                access_token: Some(&s.sam_session.access_token),
                headers: vec![
                    ("content-type", "application/octet-stream".to_owned()),
                    ("content-length", len.to_string()),
                ],
                raw_body: Some(bytes.clone()),
                ..Req::default()
            },
        )
        .await;
    assert_eq!(uploaded.status, StatusCode::OK, "{:?}", uploaded.json());
    (file, bytes)
}

#[tokio::test]
async fn the_contact_reads_the_grantors_vault_only_while_the_key_is_released() {
    let s = scene_with_files().await;
    let items = [grantors_item(&s).await, grantors_item(&s).await];
    let (file, bytes) = grantors_file(&s, &items[0]).await;
    let id = s.confirmed("view", 30).await;
    let items_uri = format!("/kem/v1/emergency/grants/{id}/items");
    let file_uri = format!("/kem/v1/emergency/grants/{id}/files/{file}");

    // Confirmed, and asked for, is not released.
    for _ in 0..2 {
        assert_eq!(
            s.kim("GET", &items_uri, None).await.status,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            s.kim("GET", &file_uri, None).await.status,
            StatusCode::FORBIDDEN
        );
        s.kim(
            "POST",
            &format!("/kem/v1/emergency/grants/{id}/initiate"),
            None,
        )
        .await;
    }
    let approved = s.approve(&id).await;
    assert_eq!(approved.status, StatusCode::OK, "{:?}", approved.json());

    // One item a page, each once.
    let first = s.kim("GET", &format!("{items_uri}?limit=1"), None).await;
    assert_eq!(first.status, StatusCode::OK, "{:?}", first.json());
    let first = first.json();
    assert_eq!(first["items"].as_array().expect("items").len(), 1);
    assert!(first["items"][0]["ciphertext"].is_string());
    assert!(first["items"][0]["itemKey"].is_string());
    assert!(first["items"][0]["updatedAt"].is_string());
    let next = first["next"].as_str().expect("another page").to_owned();
    let second = s
        .kim("GET", &format!("{items_uri}?limit=1&cursor={next}"), None)
        .await
        .json();
    assert_eq!(second["items"].as_array().expect("items").len(), 1);
    assert_eq!(second["next"], Value::Null);
    let mut seen = [&first, &second].map(|page| {
        page["items"][0]["id"]
            .as_str()
            .expect("an item id")
            .to_owned()
    });
    seen.sort();
    let mut written = items.clone();
    written.sort();
    assert_eq!(seen, written);

    let downloaded = s.kim("GET", &file_uri, None).await;
    assert_eq!(downloaded.status, StatusCode::OK);
    assert_eq!(downloaded.body, bytes);

    // Only the contact: the grantor is no contact of their own grant.
    assert_eq!(
        s.sam("GET", &items_uri, None).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        s.sam("GET", &file_uri, None).await.status,
        StatusCode::NOT_FOUND
    );
    let unknown = format!("/kem/v1/emergency/grants/{id}/files/{}", new_item_id());
    assert_eq!(
        s.kim("GET", &unknown, None).await.status,
        StatusCode::NOT_FOUND
    );

    // The grantor takes the approval back: the next request gets nothing.
    let rejected = s
        .sam(
            "POST",
            &format!("/kem/v1/emergency/grants/{id}/reject"),
            None,
        )
        .await;
    assert_eq!(rejected.status, StatusCode::OK, "{:?}", rejected.json());
    assert_eq!(
        s.kim("GET", &items_uri, None).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        s.kim("GET", &file_uri, None).await.status,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn a_request_nudges_the_owner_and_a_server_without_mail_says_so() {
    let s = scene().await;
    let id = s.confirmed("view", 7).await;
    let overview = s.sam("GET", "/kem/v1/emergency", None).await.json();
    assert_eq!(overview["mailConfigured"], false);

    let mut nudges = s.app.hub.subscribe();
    let asked = s
        .kim(
            "POST",
            &format!("/kem/v1/emergency/grants/{id}/initiate"),
            None,
        )
        .await;
    assert_eq!(asked.status, StatusCode::OK, "{:?}", asked.json());
    let owner: uuid::Uuid = s.sam_session.user_id.parse().expect("an account id");
    assert_eq!(
        nudges.try_recv(),
        Ok(kemlock_domain::Owner::User(kemlock_domain::UserId(owner)))
    );
}

#[tokio::test]
async fn access_opens_only_once_the_owner_was_warned() {
    let mut s = scene().await;
    let id = s.confirmed("view", 1).await;
    let asked = s
        .kim(
            "POST",
            &format!("/kem/v1/emergency/grants/{id}/initiate"),
            None,
        )
        .await;
    assert_eq!(asked.status, StatusCode::OK, "{:?}", asked.json());
    let wait_end = asked.json()["dueAt"].clone();

    // The wait is over and the contact's own reading warns nobody.
    s.app.clock.advance(Duration::days(2));
    assert_eq!(s.run_timer().await, 0);
    s.relogin().await;
    let kim = s.kim("GET", "/kem/v1/emergency", None).await.json();
    assert_eq!(kim["grantors"][0]["grant"]["ownerTold"], false);
    assert_eq!(kim["grantors"][0]["grant"]["dueAt"], wait_end);

    // The owner's device reads it: access opens 23 hours from then.
    let sam = s.sam("GET", "/kem/v1/emergency", None).await.json();
    assert_eq!(sam["trustedContacts"][0]["grant"]["ownerTold"], true);
    let kim = s.kim("GET", "/kem/v1/emergency", None).await.json();
    assert_eq!(kim["grantors"][0]["grant"]["ownerTold"], true);
    assert_ne!(kim["grantors"][0]["grant"]["dueAt"], wait_end);
    assert_eq!(s.run_timer().await, 0);
    s.app.clock.advance(Duration::hours(23));
    assert_eq!(s.run_timer().await, 1);
    s.relogin().await;
    let kim = s.kim("GET", "/kem/v1/emergency", None).await.json();
    assert_eq!(kim["grantors"][0]["grant"]["ownerTold"], Value::Null);
}
