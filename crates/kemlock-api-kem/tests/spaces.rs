//! The spaces routes, in-process: a device signs in with real OPAQUE and DPoP, then drives
//! `/kem/v1/spaces` against the in-memory fakes of `kemlock-app`.

mod common;
#[path = "../../kemlock-app/tests/file_fakes/mod.rs"]
mod file_fakes;
/// `space_fakes` names the fakes by their path at a test crate's root.
mod fakes {
    pub(crate) use super::common::fakes::*;
}
#[path = "../../kemlock-app/tests/space_fakes/mod.rs"]
mod space_fakes;

use axum::Router;
use axum::http::StatusCode;
use common::{App, Client, Reply, Req, Session, b64, register_and_sign_in_with};
use kemlock_api_kem::spaces_router;
use kemlock_api_kem::testing::DpopSigner;
use kemlock_app::federation_view::{
    BoxFut, FederationView, MergedVersion, Resolution, SharedView, SiblingSet, VaultServers,
};
use kemlock_app::notices::{BoxFuture, InvitationNotice, Notice, Outbox, SignInHint};
use kemlock_app::ports::StoreError;
use kemlock_domain::{
    ChangeId, Hlc, Item, ItemFormat, ItemId, ItemKind, Owner, Revision, ServerId, SpaceId, UserId,
};
use serde_json::{Value, json};
use space_fakes::{FakeSpaces, name, sealed_key};
use uuid::Uuid;

/// A device signed in as one person.
struct Person {
    client: Client,
    session: Session,
    id: UserId,
    email: String,
    /// The key this person signs confirmations with.
    signing: kemlock_crypto::sig1::SigningKey,
    /// The public-key bundle they registered, which carries that key's public half.
    bundle: Vec<u8>,
}

impl Person {
    async fn call(&self, method: &str, uri: &str, body: Option<Value>) -> Reply {
        self.client
            .send(
                method,
                uri,
                Req {
                    access_token: Some(self.session.access_token.as_str()),
                    body,
                    ..Req::default()
                },
            )
            .await
    }

    async fn get(&self, uri: &str) -> Reply {
        self.call("GET", uri, None).await
    }

    async fn post(&self, uri: &str, body: Value) -> Reply {
        self.call("POST", uri, Some(body)).await
    }

    async fn put(&self, uri: &str, body: Value) -> Reply {
        self.call("PUT", uri, Some(body)).await
    }

    async fn delete(&self, uri: &str) -> Reply {
        self.call("DELETE", uri, None).await
    }

    /// The fingerprint of this person's public-key bundle, as their app would show it.
    fn fingerprint(&self) -> Vec<u8> {
        kemlock_crypto::bundle::Bundle::from_bytes(&self.bundle)
            .expect("the bundle parses")
            .fingerprint()
            .to_vec()
    }
}

/// The main router with the spaces routes merged in, and the apps' clock to sign proofs by.
struct Rig {
    app: App,
    router: Router,
}

impl Rig {
    fn new() -> Rig {
        Rig::over(App::new(true))
    }

    /// A rig whose emails go to `outbox`.
    fn mailing(outbox: std::sync::Arc<dyn Outbox>) -> Rig {
        Rig::over(App::mailing(true, outbox))
    }

    fn over(app: App) -> Rig {
        let spaces = FakeSpaces::new(app.store.clone());
        let router = app
            .router_with(spaces.clone())
            .merge(spaces_router(app.api.clone(), spaces));
        Rig { app, router }
    }

    async fn person(&self, email: &str) -> Person {
        let client = Client::new(
            self.router.clone(),
            self.app.clock.clone(),
            DpopSigner::es256(),
        );
        let signing = kemlock_crypto::sig1::SigningKey::generate();
        let session = register_and_sign_in_with(&client, email, |user| {
            common::fakes::signed_bundle(user, &signing)
        })
        .await;
        let id = UserId(session.user_id.parse().expect("a user id"));
        let bundle = real_bundle(id, &signing);
        Person {
            client,
            session,
            id,
            email: email.to_owned(),
            signing,
            bundle,
        }
    }
}

/// A public-key bundle for `user` with `signing`'s public key, which confirmations are checked
/// against. The exchange half is filler: the server only checks its length.
fn real_bundle(user: UserId, signing: &kemlock_crypto::sig1::SigningKey) -> Vec<u8> {
    kemlock_crypto::bundle::Bundle {
        account_id: *user.as_bytes(),
        key_version: 1,
        kx1_public: kemlock_crypto::kx1::PublicKey::from_bytes(&[0x42; 1600]).expect("a length"),
        sig_public: signing.public_key().expect("a public key").into(),
    }
    .to_bytes()
}

fn sealed(fill: u8) -> String {
    b64(&sealed_key(fill))
}

/// A key sealed to `user` with a filler signature: for requests refused before any signature is
/// checked.
fn user_key(user: UserId, fill: u8) -> Value {
    json!({"user": user.to_string(), "sealed": sealed(fill), "signature": b64(&[0x55u8; 3373])})
}

/// `by`'s signature (base64url) over the box `sealed(fill)` of the space key (`collection` `None`)
/// or of a collection key, sealed to `recipient` at `version` (docs/crypto.md, "Signed key boxes").
fn key_sig(
    by: &Person,
    space: Uuid,
    collection: Option<Uuid>,
    version: u32,
    recipient: UserId,
    fill: u8,
) -> String {
    use kemlock_crypto::key_box::{self, Kind};
    let boxed = sealed_key(fill);
    let (kind, aad) = match collection {
        None => (
            Kind::Space,
            key_box::space_aad(space.as_bytes(), version, recipient.as_bytes()),
        ),
        Some(collection) => (
            Kind::Collection,
            key_box::collection_aad(
                space.as_bytes(),
                collection.as_bytes(),
                version,
                recipient.as_bytes(),
            ),
        ),
    };
    let signature = key_box::Statement {
        kind,
        aad: &aad,
        sealed_box: &boxed,
        sealer: *by.id.as_bytes(),
        sealer_key_version: 1,
    }
    .sign(&by.signing)
    .expect("the box signs");
    b64(&signature)
}

/// A key sealed to `recipient`, signed by `by`.
fn signed_key(
    by: &Person,
    space: Uuid,
    collection: Option<Uuid>,
    version: u32,
    recipient: UserId,
    fill: u8,
) -> Value {
    json!({
        "user": recipient.to_string(),
        "sealed": sealed(fill),
        "signature": key_sig(by, space, collection, version, recipient, fill),
    })
}

/// Sam makes a space with its first collection.
async fn make_space(sam: &Person) -> (Uuid, Uuid) {
    let space = Uuid::new_v4();
    let collection = Uuid::new_v4();
    let reply = sam
        .post(
            "/kem/v1/spaces",
            json!({
                "id": space.to_string(),
                "name": b64(&name(1)),
                "sealedSpaceKey": sealed(2),
                "sealedSpaceKeySignature": key_sig(sam, space, None, 1, sam.id, 2),
                "collection": {
                    "id": collection.to_string(),
                    "name": b64(&name(3)),
                    "sealedKey": sealed(4),
                    "sealedKeySignature": key_sig(sam, space, Some(collection), 1, sam.id, 4),
                },
            }),
        )
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{:?}", reply.json());
    (space, collection)
}

/// `owner` invites `member` with Edit on `collection`; the member accepts; `owner` confirms.
async fn join(owner: &Person, member: &Person, space: Uuid, collection: Uuid) {
    let invited = owner
        .post(
            &format!("/kem/v1/spaces/{space}/members"),
            json!({
                "email": member.email,
                "role": "member",
                "grants": [{"collection": collection.to_string(), "permission": "edit"}],
            }),
        )
        .await;
    assert_eq!(invited.status, StatusCode::CREATED, "{:?}", invited.json());
    let accepted = member
        .post(
            &format!("/kem/v1/spaces/{space}/members/me/accept"),
            json!({}),
        )
        .await;
    assert_eq!(accepted.status, StatusCode::OK, "{:?}", accepted.json());
    let confirmed = owner
        .post(
            &format!("/kem/v1/spaces/{space}/members/{}/confirm", member.id),
            confirm_body(owner, member, space, collection, 6),
        )
        .await;
    assert_eq!(confirmed.status, StatusCode::OK, "{:?}", confirmed.json());
}

/// The body that confirms `member` into `space`: `confirmer` signs, with their own key, that they
/// compared the member's fingerprint (docs/crypto.md, "Member confirmation").
fn confirm_body(
    confirmer: &Person,
    member: &Person,
    space: Uuid,
    collection: Uuid,
    fill: u8,
) -> Value {
    let fingerprint: [u8; 64] = member
        .fingerprint()
        .try_into()
        .expect("a fingerprint is 64 bytes");
    let statement = kemlock_crypto::confirm::Statement {
        space: *space.as_bytes(),
        member: *member.id.as_bytes(),
        member_key_version: 1,
        fingerprint: &fingerprint,
        confirmer: *confirmer.id.as_bytes(),
    };
    let signature = statement
        .sign(&confirmer.signing)
        .expect("the confirmation signs");
    json!({
        "fingerprint": b64(&fingerprint),
        "statement": b64(&statement.to_bytes()),
        "signature": b64(&signature),
        "sealedSpaceKey": sealed(5),
        "sealedSpaceKeySignature": key_sig(confirmer, space, None, 1, member.id, 5),
        "collectionKeys": [{"collection": collection.to_string(), "sealed": sealed(fill),
            "signature": key_sig(confirmer, space, Some(collection), 1, member.id, fill)}],
    })
}

#[tokio::test]
async fn the_spaces_routes_need_a_signed_in_device() {
    let rig = Rig::new();
    let client = Client::new(
        rig.router.clone(),
        rig.app.clock.clone(),
        DpopSigner::es256(),
    );
    let reply = client.get("/kem/v1/spaces").await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert_eq!(reply.problem(), "unauthorized");
    // Answers from the spaces routes carry the DPoP nonce too.
    assert!(reply.header("dpop-nonce").is_some());
}

#[tokio::test]
async fn a_space_is_made_listed_and_viewed() {
    let app = App::new(true);
    let spaces = FakeSpaces::new(app.store.clone());
    let router = app
        .router_with(spaces.clone())
        .merge(spaces_router(app.api.clone(), spaces.clone()));
    let rig = Rig { app, router };
    let sam = rig.person("sam@example.org").await;
    let zed = rig.person("zed@example.org").await;
    let (space, collection) = make_space(&sam).await;

    let list = sam.get("/kem/v1/spaces").await;
    assert_eq!(list.status, StatusCode::OK);
    let list = list.json();
    assert_eq!(list.as_array().map(Vec::len), Some(1));
    assert_eq!(list[0]["space"]["id"], space.to_string());
    assert_eq!(list[0]["member"]["role"], "owner");
    assert_eq!(list[0]["member"]["state"], "confirmed");
    assert_eq!(list[0]["chainHead"], Value::Null, "it has no chain");
    assert_eq!(list[0]["manifestCounter"], Value::Null, "nor a list");
    spaces.list_items(kemlock_domain::SpaceId(space), 7);
    let list = sam.get("/kem/v1/spaces").await.json();
    assert_eq!(list[0]["manifestCounter"], 7);

    let view = sam.get(&format!("/kem/v1/spaces/{space}")).await;
    assert_eq!(view.status, StatusCode::OK);
    let view = view.json();
    assert_eq!(view["space"]["keyVersion"], 1);
    assert_eq!(view["space"]["keysPendingSince"], Value::Null);
    assert_eq!(view["me"]["sealedSpaceKey"], sealed(2));
    assert_eq!(view["collections"][0]["id"], collection.to_string());
    assert_eq!(view["grants"][0]["grantee"], format!("user:{}", sam.id));
    assert_eq!(view["grants"][0]["permission"], "manage");
    assert_eq!(view["collectionKeys"][0]["sealed"], sealed(4));

    // Someone outside the space sees nothing of it, and a missing space looks the same.
    assert!(
        zed.get("/kem/v1/spaces")
            .await
            .json()
            .as_array()
            .expect("a list")
            .is_empty()
    );
    let hidden = zed.get(&format!("/kem/v1/spaces/{space}")).await;
    assert_eq!(hidden.status, StatusCode::NOT_FOUND);
    let missing = zed.get(&format!("/kem/v1/spaces/{}", Uuid::new_v4())).await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    assert_eq!(hidden.problem(), missing.problem());
    let not_a_uuid = sam.get("/kem/v1/spaces/nope").await;
    assert_eq!(not_a_uuid.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_space_id_is_taken_once_and_values_must_be_base64url() {
    let rig = Rig::new();
    let sam = rig.person("sam@example.org").await;
    let (space, collection) = make_space(&sam).await;
    let body = |id: Uuid, name_field: &str| {
        json!({
            "id": id.to_string(),
            "name": name_field,
            "sealedSpaceKey": sealed(2),
            "sealedSpaceKeySignature": key_sig(&sam, id, None, 1, sam.id, 2),
            "collection": {
                "id": collection.to_string(),
                "name": b64(&name(3)),
                "sealedKey": sealed(4),
                "sealedKeySignature": key_sig(&sam, id, Some(collection), 1, sam.id, 4),
            },
        })
    };
    let again = sam
        .post("/kem/v1/spaces", body(space, &b64(&name(1))))
        .await;
    assert_eq!(again.status, StatusCode::CONFLICT);
    assert_eq!(again.problem(), "already-exists");
    let padded = sam
        .post("/kem/v1/spaces", body(Uuid::new_v4(), "not base64!"))
        .await;
    assert_eq!(padded.status, StatusCode::BAD_REQUEST);
    assert_eq!(padded.problem(), "invalid-request");
    // A body that isn't what the route takes is refused.
    let extra = sam
        .post(
            "/kem/v1/spaces",
            json!({"id": Uuid::new_v4().to_string(), "surprise": 1}),
        )
        .await;
    assert_eq!(extra.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_member_is_invited_accepts_and_is_confirmed_with_a_fingerprint() {
    let rig = Rig::new();
    let sam = rig.person("sam@example.org").await;
    let ana = rig.person("ana@example.org").await;
    let zed = rig.person("zed@example.org").await;
    let (space, collection) = make_space(&sam).await;

    let invited = sam
        .post(
            &format!("/kem/v1/spaces/{space}/members"),
            json!({
                "email": "ana@example.org",
                "role": "member",
                "grants": [{"collection": collection.to_string(), "permission": "edit"}],
            }),
        )
        .await;
    assert_eq!(invited.status, StatusCode::CREATED);
    let invited = invited.json();
    assert_eq!(invited["state"], "invited");
    assert_eq!(invited["sealedSpaceKey"], Value::Null);

    // Ana sees the invitation, and her own row of the space and nothing else of it.
    let mine = ana.get("/kem/v1/spaces").await.json();
    assert_eq!(mine[0]["member"]["state"], "invited");
    let view = ana.get(&format!("/kem/v1/spaces/{space}")).await.json();
    assert_eq!(view["me"]["state"], "invited");
    assert_eq!(view["collections"], json!([]));
    // Both name who invited her, as the invitation's mail does. Sam, who is confirmed, reads the
    // member list instead.
    assert_eq!(mine[0]["member"]["invitedBy"], sam.id.to_string());
    assert_eq!(mine[0]["inviterEmail"], "sam@example.org");
    assert_eq!(view["inviterEmail"], "sam@example.org");
    let owned = sam.get("/kem/v1/spaces").await.json();
    assert_eq!(owned[0]["inviterEmail"], Value::Null);
    // Only the invitee accepts, for themselves.
    let other = ana
        .post(
            &format!("/kem/v1/spaces/{space}/members/{}/accept", sam.id),
            json!({}),
        )
        .await;
    assert_eq!(other.status, StatusCode::FORBIDDEN);
    let accepted = ana
        .post(
            &format!("/kem/v1/spaces/{space}/members/me/accept"),
            json!({}),
        )
        .await;
    assert_eq!(accepted.status, StatusCode::OK);
    assert_eq!(accepted.json()["state"], "accepted");

    // The owner sees the member list with what's needed to compare and seal.
    let members = sam
        .get(&format!("/kem/v1/spaces/{space}/members"))
        .await
        .json();
    let ana_row = members
        .as_array()
        .and_then(|rows| rows.iter().find(|m| m["user"] == ana.id.to_string()))
        .expect("Ana is listed");
    assert_eq!(ana_row["state"], "accepted");
    assert_eq!(ana_row["email"], "ana@example.org");
    assert_eq!(ana_row["publicBundle"], b64(&ana.bundle));
    assert_eq!(ana_row["needsReconfirmation"], false);

    // A fingerprint that isn't hers confirms nobody.
    let mut wrong = confirm_body(&sam, &ana, space, collection, 6);
    wrong["fingerprint"] = json!(b64(&zed.fingerprint()));
    let refused = sam
        .post(
            &format!("/kem/v1/spaces/{space}/members/{}/confirm", ana.id),
            wrong,
        )
        .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused.problem(), "fingerprint-mismatch");
    // A member can't confirm; a stranger can't tell the space exists.
    let by_member = ana
        .post(
            &format!("/kem/v1/spaces/{space}/members/{}/confirm", ana.id),
            confirm_body(&ana, &ana, space, collection, 6),
        )
        .await;
    assert_eq!(by_member.status, StatusCode::NOT_FOUND);
    let by_stranger = zed
        .post(
            &format!("/kem/v1/spaces/{space}/members/{}/confirm", ana.id),
            confirm_body(&zed, &ana, space, collection, 6),
        )
        .await;
    assert_eq!(by_stranger.status, StatusCode::NOT_FOUND);

    let body = confirm_body(&sam, &ana, space, collection, 6);
    let confirmed = sam
        .post(
            &format!("/kem/v1/spaces/{space}/members/{}/confirm", ana.id),
            body.clone(),
        )
        .await;
    assert_eq!(confirmed.status, StatusCode::OK, "{:?}", confirmed.json());
    let confirmed = confirmed.json();
    assert_eq!(confirmed["state"], "confirmed");
    assert_eq!(confirmed["confirmation"]["by"], sam.id.to_string());
    assert_eq!(
        confirmed["confirmation"]["fingerprint"],
        b64(&ana.fingerprint())
    );
    assert_eq!(confirmed["confirmation"]["signature"], body["signature"]);
    assert_eq!(confirmed["confirmation"]["statement"], body["statement"]);

    // Now Ana holds the keys and sees the collection; as a member she can't invite or confirm.
    let view = ana.get(&format!("/kem/v1/spaces/{space}")).await.json();
    assert_eq!(view["me"]["sealedSpaceKey"], sealed(5));
    assert_eq!(view["collections"][0]["id"], collection.to_string());
    assert_eq!(view["collectionKeys"][0]["sealed"], sealed(6));
    let forbidden = ana
        .post(
            &format!("/kem/v1/spaces/{space}/members"),
            json!({"email": "zed@example.org", "role": "member"}),
        )
        .await;
    assert_eq!(forbidden.status, StatusCode::FORBIDDEN);
    assert_eq!(forbidden.problem(), "forbidden");
}

#[tokio::test]
async fn roles_change_only_as_the_rules_allow() {
    let rig = Rig::new();
    let sam = rig.person("sam@example.org").await;
    let ana = rig.person("ana@example.org").await;
    let (space, collection) = make_space(&sam).await;
    join(&sam, &ana, space, collection).await;
    let role = |who: UserId, role: &str| {
        let uri = format!("/kem/v1/spaces/{space}/members/{who}/role");
        (uri, json!({"role": role, "custom": []}))
    };

    // Ana can't make anyone an owner, and the last owner can't step down.
    let (uri, body) = role(ana.id, "owner");
    assert_eq!(ana.put(&uri, body).await.status, StatusCode::FORBIDDEN);
    let (uri, body) = role(sam.id, "admin");
    let last = sam.put(&uri, body).await;
    assert_eq!(last.status, StatusCode::CONFLICT);
    assert_eq!(last.problem(), "last-owner");
    // Sam makes Ana an owner, a Custom role carries permissions by name, and an unknown one fails.
    let (uri, body) = role(ana.id, "owner");
    let made = sam.put(&uri, body).await;
    assert_eq!(made.status, StatusCode::OK, "{:?}", made.json());
    assert_eq!(made.json()["role"], "owner");
    let custom = sam
        .put(
            &format!("/kem/v1/spaces/{space}/members/{}/role", ana.id),
            json!({"role": "custom", "custom": ["manage-users", "create-collections"]}),
        )
        .await;
    assert_eq!(custom.status, StatusCode::OK, "{:?}", custom.json());
    assert_eq!(
        custom.json()["custom"],
        json!(["manage-users", "create-collections"])
    );
    let unknown = sam
        .put(
            &format!("/kem/v1/spaces/{space}/members/{}/role", ana.id),
            json!({"role": "custom", "custom": ["fly"]}),
        )
        .await;
    assert_eq!(unknown.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn revoking_pauses_the_space_until_the_keys_are_replaced() {
    let rig = Rig::new();
    let sam = rig.person("sam@example.org").await;
    let ana = rig.person("ana@example.org").await;
    let (space, collection) = make_space(&sam).await;
    join(&sam, &ana, space, collection).await;

    let revoked = sam
        .post(
            &format!("/kem/v1/spaces/{space}/members/{}/revoke", ana.id),
            json!({}),
        )
        .await;
    assert_eq!(revoked.status, StatusCode::OK, "{:?}", revoked.json());
    let revoked = revoked.json();
    assert_eq!(revoked["keysPending"], true);
    assert_eq!(revoked["exposed"][0]["collection"], collection.to_string());
    assert_eq!(revoked["exposed"][0]["liveItems"], 0);

    // Ana no longer sees the space; Sam sees it paused, and key-bearing changes are 423.
    assert_eq!(
        ana.get(&format!("/kem/v1/spaces/{space}")).await.status,
        StatusCode::NOT_FOUND
    );
    let view = sam.get(&format!("/kem/v1/spaces/{space}")).await.json();
    assert!(view["space"]["keysPendingSince"].is_number());
    assert!(view["collections"][0]["staleSince"].is_number());
    let paused = sam
        .post(
            &format!("/kem/v1/spaces/{space}/collections"),
            json!({"id": Uuid::new_v4().to_string(), "name": b64(&name(9)),
                   "keys": [user_key(sam.id, 7)]}),
        )
        .await;
    assert_eq!(paused.status, StatusCode::LOCKED);
    assert_eq!(paused.problem(), "space-keys-pending");

    // An incomplete replacement is refused and changes nothing; a complete one lands.
    let incomplete = sam
        .post(
            &format!("/kem/v1/spaces/{space}/key-replacement"),
            json!({"spaceKeyVersion": 2}),
        )
        .await;
    assert_eq!(incomplete.status, StatusCode::BAD_REQUEST);
    let still = sam.get(&format!("/kem/v1/spaces/{space}")).await.json();
    assert_eq!(still["space"]["keyVersion"], 1);

    let landed = sam
        .post(
            &format!("/kem/v1/spaces/{space}/key-replacement"),
            json!({
                "spaceKeyVersion": 2,
                "spaceName": b64(&name(40)),
                "sealedSpaceKeys": [signed_key(&sam, space, None, 2, sam.id, 20)],
                "collectionNames": [{"id": collection.to_string(), "name": b64(&name(41))}],
                "groupNames": [],
                "collections": [{
                    "collection": collection.to_string(),
                    "keyVersion": 2,
                    "keys": [signed_key(&sam, space, Some(collection), 2, sam.id, 21)],
                }],
                "writes": [],
            }),
        )
        .await;
    assert_eq!(landed.status, StatusCode::OK, "{:?}", landed.json());
    assert_eq!(landed.json()["items"], json!([]));
    let after = sam.get(&format!("/kem/v1/spaces/{space}")).await.json();
    assert_eq!(after["space"]["keyVersion"], 2);
    assert_eq!(after["space"]["keysPendingSince"], Value::Null);
    assert_eq!(after["collections"][0]["keyVersion"], 2);
    assert_eq!(after["me"]["sealedSpaceKey"], sealed(20));
    assert_eq!(after["collectionKeys"][0]["sealed"], sealed(21));

    // Nothing waits any more; a second replacement is a conflict of state, and Ana, revoked, can
    // be restored to wait for confirmation.
    let nothing = sam
        .post(
            &format!("/kem/v1/spaces/{space}/key-replacement"),
            json!({"spaceKeyVersion": 3}),
        )
        .await;
    assert_eq!(nothing.status, StatusCode::CONFLICT);
    let again = sam
        .post(
            &format!("/kem/v1/spaces/{space}/members/{}/revoke", ana.id),
            json!({}),
        )
        .await;
    assert_eq!(again.status, StatusCode::CONFLICT);
    assert_eq!(again.problem(), "wrong-state");
    let restored = sam
        .post(
            &format!("/kem/v1/spaces/{space}/members/{}/restore", ana.id),
            json!({}),
        )
        .await;
    assert_eq!(restored.status, StatusCode::OK);
    assert_eq!(restored.json()["state"], "accepted");
}

#[tokio::test]
async fn a_member_who_leaves_is_removed() {
    let rig = Rig::new();
    let sam = rig.person("sam@example.org").await;
    let ana = rig.person("ana@example.org").await;
    let (space, collection) = make_space(&sam).await;
    join(&sam, &ana, space, collection).await;

    let left = ana
        .delete(&format!("/kem/v1/spaces/{space}/members/me"))
        .await;
    assert_eq!(left.status, StatusCode::OK, "{:?}", left.json());
    assert_eq!(left.json()["keysPending"], true);
    assert!(
        ana.get("/kem/v1/spaces")
            .await
            .json()
            .as_array()
            .expect("a list")
            .is_empty()
    );
    // The only owner can't leave.
    let owner = sam
        .delete(&format!("/kem/v1/spaces/{space}/members/me"))
        .await;
    assert_eq!(owner.status, StatusCode::CONFLICT);
    assert_eq!(owner.problem(), "last-owner");
}

/// The write `item` of a space, signed by `by` with their own key at key version 1, the statement
/// binding `bound` as the collection (docs/crypto.md, "Signed item writes"). `bound` is not
/// necessarily the collection the body names: that is what a replay changes.
fn space_signed(by: &Person, space: Uuid, bound: Uuid, mut item: Value) -> Value {
    use kemlock_crypto::{item_write, owner::Owner};
    let ciphertext = item["ciphertext"].as_str().map(common::unb64);
    let item_key = item["itemKey"].as_str().map(common::unb64);
    let sealed = match (&ciphertext, &item_key) {
        (Some(c), Some(k)) => Some((c.as_slice(), k.as_slice())),
        _ => None,
    };
    let id: Uuid = item["id"]
        .as_str()
        .and_then(|s| s.parse().ok())
        .expect("an item id");
    let key_version = u32::try_from(item["keyVersion"].as_u64().expect("a key version"))
        .expect("a key version fits");
    let statement = item_write::Statement {
        owner: Owner::space(*space.as_bytes()),
        item_id: *id.as_bytes(),
        kind: "login",
        revision: item["revision"].as_u64().expect("a revision"),
        deleted: item["deleted"].as_bool().unwrap_or(false),
        envelope: item_write::envelope_hash(key_version, sealed).expect("the hash"),
        writer: *by.id.as_bytes(),
        writer_key_version: 1,
        collection: Some(*bound.as_bytes()),
    };
    item["writer"] = json!(by.id.to_string());
    item["writerKeyVersion"] = json!(1);
    item["writeSignature"] = json!(b64(&statement.sign(&by.signing).expect("signs")));
    item
}

#[tokio::test]
async fn a_space_write_is_signed_over_its_collection_and_a_replay_into_another_is_refused() {
    let rig = Rig::new();
    let sam = rig.person("sam@example.org").await;
    let ana = rig.person("ana@example.org").await;
    let lee = rig.person("lee@example.org").await;
    let (space, c1) = make_space(&sam).await;
    join(&sam, &ana, space, c1).await;

    // A second collection, which Ana may edit too: the refusals below are the signature's, not
    // a lack of access.
    let c2 = Uuid::new_v4();
    let made = sam
        .post(
            &format!("/kem/v1/spaces/{space}/collections"),
            json!({"id": c2.to_string(), "name": b64(&name(10)),
                   "keys": [signed_key(&sam, space, Some(c2), 1, sam.id, 11)]}),
        )
        .await;
    assert_eq!(made.status, StatusCode::CREATED, "{:?}", made.json());
    let granted = sam
        .put(
            &format!("/kem/v1/spaces/{space}/grants"),
            json!({"collection": c2.to_string(), "grantee": format!("user:{}", ana.id),
                   "permission": "edit",
                   "keys": [signed_key(&sam, space, Some(c2), 1, ana.id, 12)]}),
        )
        .await;
    assert_eq!(granted.status, StatusCode::OK, "{:?}", granted.json());

    // Lee may only view C1.
    let invited = sam
        .post(
            &format!("/kem/v1/spaces/{space}/members"),
            json!({
                "email": "lee@example.org",
                "role": "member",
                "grants": [{"collection": c1.to_string(), "permission": "view"}],
            }),
        )
        .await;
    assert_eq!(invited.status, StatusCode::CREATED, "{:?}", invited.json());
    lee.post(
        &format!("/kem/v1/spaces/{space}/members/me/accept"),
        json!({}),
    )
    .await;
    let confirmed = sam
        .post(
            &format!("/kem/v1/spaces/{space}/members/{}/confirm", lee.id),
            confirm_body(&sam, &lee, space, c1, 7),
        )
        .await;
    assert_eq!(confirmed.status, StatusCode::OK, "{:?}", confirmed.json());

    let id = Uuid::new_v4();
    let body = space_item(space, Some(c1), id, 1);
    let in_c1 = space_signed(&ana, space, c1, body.clone());

    // The signature of a write into C1, replayed with the item put in C2, is refused.
    let mut replayed = in_c1.clone();
    replayed["collectionId"] = json!(c2.to_string());
    let refused = ana.put_new(id, replayed).await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused.problem(), "invalid-signature");

    // A signature that binds C2, for an item put in C1, is refused too.
    let binds_c2 = space_signed(&ana, space, c2, body);
    let refused = ana.put_new(id, binds_c2).await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused.problem(), "invalid-signature");

    // Nothing was stored by either.
    let synced = sam.get("/kem/v1/sync").await.json();
    assert_eq!(synced["items"].as_array().map(Vec::len), Some(0));

    // Signed with C1, a write into C1 is accepted, and its signature is stored and served back.
    let created = ana.put_new(id, in_c1.clone()).await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.json());
    assert_eq!(created.json()["collectionId"], c1.to_string());
    assert_eq!(created.json()["writer"], ana.id.to_string());
    assert_eq!(created.json()["writeSignature"], in_c1["writeSignature"]);
    let synced = sam.get("/kem/v1/sync").await.json();
    let items = synced["items"].as_array().expect("a list");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["writer"], ana.id.to_string());
    assert_eq!(items[0]["writeSignature"], in_c1["writeSignature"]);

    // Moving the item to C2 under a signature that binds C1 is refused; one that binds C2 is not.
    let update = |bound: Uuid| space_signed(&ana, space, bound, space_item(space, Some(c2), id, 2));
    let bound_to_c1 = ana
        .write(
            "PUT",
            &format!("/kem/v1/items/{id}"),
            ("if-match", "1"),
            update(c1),
        )
        .await;
    assert_eq!(bound_to_c1.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(bound_to_c1.problem(), "invalid-signature");
    let moved = ana
        .write(
            "PUT",
            &format!("/kem/v1/items/{id}"),
            ("if-match", "1"),
            update(c2),
        )
        .await;
    assert_eq!(moved.status, StatusCode::OK, "{:?}", moved.json());
    assert_eq!(moved.json()["collectionId"], c2.to_string());

    // A member without edit on C1 is refused, whatever their signature says.
    let other = Uuid::new_v4();
    let viewer = lee
        .put_new(
            other,
            space_signed(&lee, space, c1, space_item(space, Some(c1), other, 1)),
        )
        .await;
    assert_eq!(viewer.status, StatusCode::FORBIDDEN, "{:?}", viewer.json());
}

#[tokio::test]
async fn the_key_replacement_route_takes_an_unsigned_rewrite_in_a_signed_only_space_and_checks_a_signature()
 {
    let rig = Rig::new();
    let sam = rig.person("sam@example.org").await;
    let ana = rig.person("ana@example.org").await;
    let (space, collection) = make_space(&sam).await;
    join(&sam, &ana, space, collection).await;
    let id = Uuid::new_v4();
    let created = sam
        .put_new(id, space_item(space, Some(collection), id, 1))
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.json());

    // The space takes signed writes only, and then loses a member: its keys wait for replacement.
    let asked = sam
        .call(
            "PUT",
            &format!("/kem/v1/owners/space:{space}/signed-writes"),
            None,
        )
        .await;
    assert_eq!(asked.status, StatusCode::NO_CONTENT, "{:?}", asked.json());
    let revoked = sam
        .post(
            &format!("/kem/v1/spaces/{space}/members/{}/revoke", ana.id),
            json!({}),
        )
        .await;
    assert_eq!(revoked.status, StatusCode::OK, "{:?}", revoked.json());

    let replacement = |write: Value| {
        json!({
            "spaceKeyVersion": 2,
            "spaceName": b64(&name(40)),
            "sealedSpaceKeys": [signed_key(&sam, space, None, 2, sam.id, 20)],
            "collectionNames": [{"id": collection.to_string(), "name": b64(&name(41))}],
            "groupNames": [],
            "collections": [{
                "collection": collection.to_string(),
                "keyVersion": 2,
                "keys": [signed_key(&sam, space, Some(collection), 2, sam.id, 21)],
            }],
            "writes": [{"collection": collection.to_string(), "expectedRevision": 1, "item": write}],
        })
    };
    let mut rewrite = space_item(space, Some(collection), id, 2);
    rewrite["keyVersion"] = json!(2);

    // A signature that doesn't cover this write is refused, and nothing changes.
    let bad = space_signed(&sam, space, Uuid::new_v4(), rewrite.clone());
    let refused = sam
        .post(
            &format!("/kem/v1/spaces/{space}/key-replacement"),
            replacement(bad),
        )
        .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused.problem(), "invalid-signature");
    let still = sam.get(&format!("/kem/v1/spaces/{space}")).await.json();
    assert_eq!(still["space"]["keyVersion"], 1);

    // An owner's unsigned re-write is accepted: no client is left at 423 for want of one that signs.
    let landed = sam
        .post(
            &format!("/kem/v1/spaces/{space}/key-replacement"),
            replacement(rewrite),
        )
        .await;
    assert_eq!(landed.status, StatusCode::OK, "{:?}", landed.json());
    assert_eq!(landed.json()["items"][0]["revision"], 2);
}

#[tokio::test]
async fn collections_groups_and_grants_are_shaped_over_http() {
    let rig = Rig::new();
    let sam = rig.person("sam@example.org").await;
    let ana = rig.person("ana@example.org").await;
    let (space, everyone) = make_space(&sam).await;
    join(&sam, &ana, space, everyone).await;

    // A collection made with keys for exactly its grantees: Sam alone here.
    let finance = Uuid::new_v4();
    let missing_key = sam
        .post(
            &format!("/kem/v1/spaces/{space}/collections"),
            json!({"id": finance.to_string(), "name": b64(&name(10)), "keys": []}),
        )
        .await;
    assert_eq!(missing_key.status, StatusCode::BAD_REQUEST);
    let made = sam
        .post(
            &format!("/kem/v1/spaces/{space}/collections"),
            json!({"id": finance.to_string(), "name": b64(&name(10)),
                   "keys": [signed_key(&sam, space, Some(finance), 1, sam.id, 11)]}),
        )
        .await;
    assert_eq!(made.status, StatusCode::CREATED, "{:?}", made.json());
    assert_eq!(made.json()["keyVersion"], 1);
    // Ana, an editor of Everyone only, can't see Finance.
    let ana_collections = ana
        .get(&format!("/kem/v1/spaces/{space}/collections"))
        .await
        .json();
    assert_eq!(ana_collections.as_array().map(Vec::len), Some(1));

    // Granting needs the key sealed to Ana; with it, she sees the collection.
    let no_key = sam
        .put(
            &format!("/kem/v1/spaces/{space}/grants"),
            json!({"collection": finance.to_string(), "grantee": format!("user:{}", ana.id),
                   "permission": "view", "keys": []}),
        )
        .await;
    assert_eq!(no_key.status, StatusCode::BAD_REQUEST);
    let granted = sam
        .put(
            &format!("/kem/v1/spaces/{space}/grants"),
            json!({"collection": finance.to_string(), "grantee": format!("user:{}", ana.id),
                   "permission": "view",
                   "keys": [signed_key(&sam, space, Some(finance), 1, ana.id, 12)]}),
        )
        .await;
    assert_eq!(granted.status, StatusCode::OK, "{:?}", granted.json());
    assert_eq!(granted.json()["permission"], "view");
    assert_eq!(
        ana.get(&format!("/kem/v1/spaces/{space}/collections"))
            .await
            .json()
            .as_array()
            .map(Vec::len),
        Some(2)
    );
    let grants = sam
        .get(&format!("/kem/v1/spaces/{space}/grants"))
        .await
        .json();
    assert!(grants.as_array().expect("a list").len() >= 4);

    // A bad permission or grantee is a bad request.
    let bad_permission = sam
        .put(
            &format!("/kem/v1/spaces/{space}/grants"),
            json!({"collection": finance.to_string(), "grantee": format!("user:{}", ana.id),
                   "permission": "own", "keys": []}),
        )
        .await;
    assert_eq!(bad_permission.status, StatusCode::BAD_REQUEST);
    let bad_grantee = sam
        .put(
            &format!("/kem/v1/spaces/{space}/grants"),
            json!({"collection": finance.to_string(), "grantee": "team:x",
                   "permission": "view", "keys": []}),
        )
        .await;
    assert_eq!(bad_grantee.status, StatusCode::BAD_REQUEST);

    // Revoking the grant takes it away once.
    let grant_uri = format!("/kem/v1/spaces/{space}/grants/{finance}/user:{}", ana.id);
    assert_eq!(sam.delete(&grant_uri).await.status, StatusCode::NO_CONTENT);
    assert_eq!(sam.delete(&grant_uri).await.status, StatusCode::NOT_FOUND);

    // A group: made, renamed, deleted.
    let ops = Uuid::new_v4();
    let group = sam
        .post(
            &format!("/kem/v1/spaces/{space}/groups"),
            json!({"id": ops.to_string(), "name": b64(&name(20)), "members": [ana.id.to_string()]}),
        )
        .await;
    assert_eq!(group.status, StatusCode::CREATED, "{:?}", group.json());
    assert_eq!(group.json()["members"], json!([ana.id.to_string()]));
    let renamed = sam
        .put(
            &format!("/kem/v1/spaces/{space}/groups/{ops}"),
            json!({"name": b64(&name(21))}),
        )
        .await;
    assert_eq!(renamed.status, StatusCode::OK, "{:?}", renamed.json());
    assert_eq!(renamed.json()["name"], b64(&name(21)));
    let groups = sam
        .get(&format!("/kem/v1/spaces/{space}/groups"))
        .await
        .json();
    assert_eq!(groups.as_array().map(Vec::len), Some(1));
    assert_eq!(
        sam.delete(&format!("/kem/v1/spaces/{space}/groups/{ops}"))
            .await
            .status,
        StatusCode::NO_CONTENT
    );

    // A collection: renamed and moved to the top, then deleted while empty.
    let moved = sam
        .put(
            &format!("/kem/v1/spaces/{space}/collections/{finance}"),
            json!({"name": b64(&name(30)), "moveToTop": true}),
        )
        .await;
    assert_eq!(moved.status, StatusCode::OK, "{:?}", moved.json());
    assert_eq!(moved.json()["parent"], Value::Null);
    let both = sam
        .put(
            &format!("/kem/v1/spaces/{space}/collections/{finance}"),
            json!({"parent": everyone.to_string(), "moveToTop": true}),
        )
        .await;
    assert_eq!(both.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        sam.delete(&format!("/kem/v1/spaces/{space}/collections/{finance}"))
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        sam.delete(&format!("/kem/v1/spaces/{space}/collections/{finance}"))
            .await
            .status,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn the_spaces_openapi_names_every_route() {
    let doc = serde_json::to_value(kemlock_api_kem::spaces_openapi()).expect("the document");
    for (path, method) in [
        ("/kem/v1/spaces", "get"),
        ("/kem/v1/spaces", "post"),
        ("/kem/v1/spaces/{id}", "get"),
        ("/kem/v1/spaces/{id}/members", "get"),
        ("/kem/v1/spaces/{id}/members", "post"),
        ("/kem/v1/spaces/{id}/members/{user}/accept", "post"),
        ("/kem/v1/spaces/{id}/members/{user}/confirm", "post"),
        ("/kem/v1/spaces/{id}/members/{user}/role", "put"),
        ("/kem/v1/spaces/{id}/members/{user}/revoke", "post"),
        ("/kem/v1/spaces/{id}/members/{user}/restore", "post"),
        ("/kem/v1/spaces/{id}/members/{user}", "delete"),
        ("/kem/v1/spaces/{id}/collections", "get"),
        ("/kem/v1/spaces/{id}/collections", "post"),
        ("/kem/v1/spaces/{id}/collections/{collection}", "put"),
        ("/kem/v1/spaces/{id}/collections/{collection}", "delete"),
        ("/kem/v1/spaces/{id}/groups", "get"),
        ("/kem/v1/spaces/{id}/groups", "post"),
        ("/kem/v1/spaces/{id}/groups/{group}", "put"),
        ("/kem/v1/spaces/{id}/groups/{group}", "delete"),
        ("/kem/v1/spaces/{id}/grants", "get"),
        ("/kem/v1/spaces/{id}/grants", "put"),
        (
            "/kem/v1/spaces/{id}/grants/{collection}/{grantee}",
            "delete",
        ),
        ("/kem/v1/spaces/{id}/key-replacement", "post"),
    ] {
        assert!(
            doc["paths"][path][method].is_object(),
            "{method} {path} is documented"
        );
    }
}

// ---- items of a space ----

/// An item of `space` in `collection`, in docs/crypto.md's wire shape with random sealed bytes.
fn space_item(space: Uuid, collection: Option<Uuid>, id: Uuid, revision: u64) -> Value {
    let mut item = json!({
        "id": id.to_string(),
        "owner": format!("space:{space}"),
        "kind": "login",
        "format": "kem1",
        "revision": revision,
        "keyVersion": 1,
        "ciphertext": b64(&kemlock_crypto::rand::bytes::<64>()),
        "itemKey": b64(&kemlock_crypto::rand::bytes::<60>()),
        "deleted": false,
    });
    if let Some(collection) = collection {
        item["collectionId"] = json!(collection.to_string());
    }
    item
}

impl Person {
    /// A write with a precondition header, as the item routes take.
    async fn write(
        &self,
        method: &str,
        uri: &str,
        header: (&'static str, &str),
        body: Value,
    ) -> Reply {
        self.client
            .send(
                method,
                uri,
                Req {
                    access_token: Some(self.session.access_token.as_str()),
                    headers: vec![(header.0, header.1.to_owned())],
                    body: Some(body),
                    ..Req::default()
                },
            )
            .await
    }

    async fn put_new(&self, id: Uuid, body: Value) -> Reply {
        self.write(
            "PUT",
            &format!("/kem/v1/items/{id}"),
            ("if-none-match", "*"),
            body,
        )
        .await
    }
}

#[tokio::test]
async fn a_member_with_edit_writes_a_space_item_and_syncs_it_with_its_collection() {
    let rig = Rig::new();
    let sam = rig.person("sam@example.org").await;
    let ana = rig.person("ana@example.org").await;
    let (space, collection) = make_space(&sam).await;
    join(&sam, &ana, space, collection).await;

    let id = Uuid::new_v4();
    let created = ana
        .put_new(id, space_item(space, Some(collection), id, 1))
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.json());
    assert_eq!(created.json()["collectionId"], collection.to_string());
    assert_eq!(created.json()["owner"], format!("space:{space}"));

    // Sam, a member too, receives it in his sync, with the collection that holds its key.
    let synced = sam.get("/kem/v1/sync").await;
    assert_eq!(synced.status, StatusCode::OK);
    let items = synced.json()["items"].clone();
    assert_eq!(items.as_array().map(Vec::len), Some(1));
    assert_eq!(items[0]["id"], id.to_string());
    assert_eq!(items[0]["collectionId"], collection.to_string());

    // A replacement names the revision it replaces, as for a vault item.
    let replaced = ana
        .write(
            "PUT",
            &format!("/kem/v1/items/{id}"),
            ("if-match", "1"),
            space_item(space, Some(collection), id, 2),
        )
        .await;
    assert_eq!(replaced.status, StatusCode::OK, "{:?}", replaced.json());
    let stale = ana
        .write(
            "PUT",
            &format!("/kem/v1/items/{id}"),
            ("if-match", "1"),
            space_item(space, Some(collection), id, 2),
        )
        .await;
    assert_eq!(stale.status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn a_spaces_files_are_listed_to_its_owner_and_admins_only() {
    let app = App::new(true);
    let spaces = FakeSpaces::new(app.store.clone());
    let router = app
        .router_with(spaces.clone())
        .merge(spaces_router(app.api.clone(), spaces.clone()))
        .merge(kemlock_api_kem::files_router(
            app.api.clone(),
            spaces,
            kemlock_blob::ObjectBlobStore::memory(),
            file_fakes::FakeAttachments::new(),
            kemlock_app::files::FilesConfig::default(),
        ));
    let rig = Rig { app, router };
    let sam = rig.person("sam@example.org").await;
    let ana = rig.person("ana@example.org").await;
    let eve = rig.person("eve@example.org").await;
    let (space, collection) = make_space(&sam).await;
    join(&sam, &ana, space, collection).await;
    let item = Uuid::new_v4();
    let created = ana
        .put_new(item, space_item(space, Some(collection), item, 1))
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.json());
    // A file whose item write never came.
    let started = ana
        .post(
            &format!("/kem/v1/items/{item}/files"),
            json!({ "size": 64 }),
        )
        .await;
    assert_eq!(started.status, StatusCode::CREATED, "{:?}", started.json());

    let uri = format!("/kem/v1/spaces/{space}/files");
    let listed = sam.get(&uri).await;
    assert_eq!(listed.status, StatusCode::OK, "{:?}", listed.json());
    let files = listed.json()["files"].clone();
    assert_eq!(files.as_array().map(Vec::len), Some(1));
    assert_eq!(files[0]["fileId"], started.json()["fileId"]);
    assert_eq!(files[0]["itemId"], item.to_string());
    assert_eq!(files[0]["size"], 64);

    assert_eq!(ana.get(&uri).await.status, StatusCode::FORBIDDEN);
    assert_eq!(eve.get(&uri).await.status, StatusCode::NOT_FOUND);

    // An admin who may only view the collection sees the file and can't remove it.
    let bo = rig.person("bo@example.org").await;
    let invited = sam
        .post(
            &format!("/kem/v1/spaces/{space}/members"),
            json!({
                "email": bo.email,
                "role": "member",
                "grants": [{"collection": collection.to_string(), "permission": "view"}],
            }),
        )
        .await;
    assert_eq!(invited.status, StatusCode::CREATED, "{:?}", invited.json());
    bo.post(
        &format!("/kem/v1/spaces/{space}/members/me/accept"),
        json!({}),
    )
    .await;
    let confirmed = sam
        .post(
            &format!("/kem/v1/spaces/{space}/members/{}/confirm", bo.id),
            confirm_body(&sam, &bo, space, collection, 6),
        )
        .await;
    assert_eq!(confirmed.status, StatusCode::OK, "{:?}", confirmed.json());
    assert_eq!(ana_as_admin(&sam, space, bo.id).await, StatusCode::OK);
    assert_eq!(bo.get(&uri).await.status, StatusCode::OK);
    let file = files[0]["fileId"].as_str().expect("an id");
    let refused = bo
        .delete(&format!("/kem/v1/items/{item}/files/{file}"))
        .await;
    assert_eq!(
        refused.status,
        StatusCode::FORBIDDEN,
        "{:?}",
        refused.json()
    );
}

#[tokio::test]
async fn a_space_item_is_refused_without_a_collection_or_to_an_outsider() {
    let rig = Rig::new();
    let sam = rig.person("sam@example.org").await;
    let zed = rig.person("zed@example.org").await;
    let (space, collection) = make_space(&sam).await;

    let id = Uuid::new_v4();
    let no_collection = sam.put_new(id, space_item(space, None, id, 1)).await;
    assert_eq!(no_collection.status, StatusCode::BAD_REQUEST);
    // Someone outside the space learns nothing of it, as for its other routes.
    let outsider = zed
        .put_new(id, space_item(space, Some(collection), id, 1))
        .await;
    assert_eq!(outsider.status, StatusCode::NOT_FOUND);
    // A vault item has no collection.
    let mut vault = common::item_json(&zed.id.to_string(), &id.to_string(), 1);
    vault["collectionId"] = json!(collection.to_string());
    let stray = zed.put_new(id, vault).await;
    assert_eq!(stray.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_member_with_only_a_view_cannot_write() {
    let rig = Rig::new();
    let sam = rig.person("sam@example.org").await;
    let lee = rig.person("lee@example.org").await;
    let (space, collection) = make_space(&sam).await;
    let invited = sam
        .post(
            &format!("/kem/v1/spaces/{space}/members"),
            json!({
                "email": "lee@example.org",
                "role": "member",
                "grants": [{"collection": collection.to_string(), "permission": "view"}],
            }),
        )
        .await;
    assert_eq!(invited.status, StatusCode::CREATED, "{:?}", invited.json());
    lee.post(
        &format!("/kem/v1/spaces/{space}/members/me/accept"),
        json!({}),
    )
    .await;
    let confirmed = sam
        .post(
            &format!("/kem/v1/spaces/{space}/members/{}/confirm", lee.id),
            confirm_body(&sam, &lee, space, collection, 6),
        )
        .await;
    assert_eq!(confirmed.status, StatusCode::OK, "{:?}", confirmed.json());

    let id = Uuid::new_v4();
    let refused = lee
        .put_new(id, space_item(space, Some(collection), id, 1))
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_batch_stores_vault_and_space_items_together() {
    let rig = Rig::new();
    let sam = rig.person("sam@example.org").await;
    let (space, collection) = make_space(&sam).await;

    let (own, shared) = (Uuid::new_v4(), Uuid::new_v4());
    let batch = sam
        .post(
            "/kem/v1/items:batch",
            json!({"writes": [
                {"item": common::item_json(&sam.id.to_string(), &own.to_string(), 1)},
                {"item": space_item(space, Some(collection), shared, 1)},
            ]}),
        )
        .await;
    assert_eq!(batch.status, StatusCode::OK, "{:?}", batch.json());
    let items = batch.json()["items"].clone();
    assert_eq!(items.as_array().map(Vec::len), Some(2));
    assert!(items[0].get("collectionId").is_none());
    assert_eq!(items[1]["collectionId"], collection.to_string());

    // One bad write stores none of them: the second names no collection.
    let (first, second) = (Uuid::new_v4(), Uuid::new_v4());
    let refused = sam
        .post(
            "/kem/v1/items:batch",
            json!({"writes": [
                {"item": common::item_json(&sam.id.to_string(), &first.to_string(), 1)},
                {"item": space_item(space, None, second, 1)},
            ]}),
        )
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    let synced = sam.get("/kem/v1/sync").await.json();
    let ids: Vec<&str> = synced["items"]
        .as_array()
        .expect("a list")
        .iter()
        .filter_map(|i| i["id"].as_str())
        .collect();
    assert!(ids.contains(&own.to_string().as_str()));
    assert!(!ids.contains(&first.to_string().as_str()));
}

/// A client gives an item whose id is taken a new one, so the answer names the write, in a batch
/// of several, and says nothing of the item that holds the id.
#[tokio::test]
async fn a_batch_names_the_write_whose_id_another_owner_holds() {
    let rig = Rig::new();
    let sam = rig.person("sam@example.org").await;
    let zed = rig.person("zed@example.org").await;
    let (space, collection) = make_space(&sam).await;

    // Sam's own vault item: taken for Zed's vault, and for the space Sam moves it to.
    let held = Uuid::new_v4();
    let made = sam
        .put_new(
            held,
            common::item_json(&sam.id.to_string(), &held.to_string(), 1),
        )
        .await;
    assert_eq!(made.status, StatusCode::CREATED, "{:?}", made.json());

    let (first, last) = (Uuid::new_v4(), Uuid::new_v4());
    let refused_to_zed = zed
        .post(
            "/kem/v1/items:batch",
            json!({"writes": [
                {"item": common::item_json(&zed.id.to_string(), &first.to_string(), 1)},
                {"item": common::item_json(&zed.id.to_string(), &held.to_string(), 1)},
                {"item": common::item_json(&zed.id.to_string(), &last.to_string(), 1)},
            ]}),
        )
        .await;
    let refused_in_space = sam
        .post(
            "/kem/v1/items:batch",
            json!({"writes": [
                {"item": space_item(space, Some(collection), first, 1)},
                {"item": space_item(space, Some(collection), held, 1)},
                {"item": space_item(space, Some(collection), last, 1)},
            ]}),
        )
        .await;
    let refused_alone = sam
        .put_new(held, space_item(space, Some(collection), held, 1))
        .await;
    for refused in [refused_to_zed, refused_in_space, refused_alone] {
        assert_eq!(refused.status, StatusCode::CONFLICT, "{:?}", refused.json());
        let problem = refused.json();
        assert_eq!(problem["type"], "urn:kemlock:problem:already-exists");
        assert_eq!(problem["itemId"], held.to_string());
        assert!(problem.get("currentRevision").is_none(), "{problem}");
        assert!(!problem.to_string().contains(&sam.id.to_string()));
    }
    for person in [&sam, &zed] {
        let synced = person.get("/kem/v1/sync").await.json().to_string();
        assert!(!synced.contains(&first.to_string()), "nothing was stored");
        assert!(!synced.contains(&last.to_string()), "nothing was stored");
    }
}

#[tokio::test]
async fn a_confirmation_must_be_the_confirmers_signature_over_this_members_fingerprint() {
    let rig = Rig::new();
    let sam = rig.person("sam@example.org").await;
    let ana = rig.person("ana@example.org").await;
    let zed = rig.person("zed@example.org").await;
    let (space, collection) = make_space(&sam).await;
    let invited = sam
        .post(
            &format!("/kem/v1/spaces/{space}/members"),
            json!({
                "email": "ana@example.org",
                "role": "member",
                "grants": [{"collection": collection.to_string(), "permission": "edit"}],
            }),
        )
        .await;
    assert_eq!(invited.status, StatusCode::CREATED, "{:?}", invited.json());
    ana.post(
        &format!("/kem/v1/spaces/{space}/members/me/accept"),
        json!({}),
    )
    .await;
    let uri = format!("/kem/v1/spaces/{space}/members/{}/confirm", ana.id);

    // A signature with another key (here Zed's) is no confirmation by Sam.
    let mut forged = confirm_body(&sam, &ana, space, collection, 6);
    forged["signature"] = confirm_body(&zed, &ana, space, collection, 6)["signature"].clone();
    let refused = sam.post(&uri, forged).await;
    assert_eq!(
        refused.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        refused.json()
    );

    // A statement about another member, signed by Sam, doesn't confirm Ana.
    let mut about_zed = confirm_body(&sam, &zed, space, collection, 6);
    about_zed["fingerprint"] =
        confirm_body(&sam, &ana, space, collection, 6)["fingerprint"].clone();
    let refused = sam.post(&uri, about_zed).await;
    assert_eq!(
        refused.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        refused.json()
    );

    // The signature is over the statement's bytes: a flipped byte breaks it.
    let mut flipped = confirm_body(&sam, &ana, space, collection, 6);
    let mut statement = common::unb64(flipped["statement"].as_str().expect("a statement"));
    statement[60] ^= 1;
    flipped["statement"] = json!(b64(&statement));
    let refused = sam.post(&uri, flipped).await;
    assert_eq!(
        refused.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        refused.json()
    );

    // None of those left Ana half confirmed.
    let view = ana.get(&format!("/kem/v1/spaces/{space}")).await.json();
    assert_eq!(view["me"]["state"], "accepted");

    let confirmed = sam
        .post(&uri, confirm_body(&sam, &ana, space, collection, 6))
        .await;
    assert_eq!(confirmed.status, StatusCode::OK, "{:?}", confirmed.json());
}

// ---------------------------------------------------------------------------------------------
// Space manifests.

/// A manifest of `space`'s items at `counter`, signed with `person`'s key.
fn space_manifest(person: &Person, space: Uuid, counter: u64) -> Value {
    use kemlock_crypto::manifest::{Entry, Manifest};
    use kemlock_crypto::owner::Owner;
    let manifest = Manifest {
        owner: Owner::space(*space.as_bytes()),
        counter,
        entries: vec![Entry::live([2; 16], 3, b"cipher two")],
    };
    json!({
        "manifest": b64(&manifest.to_bytes().expect("encodes")),
        "signature": b64(&manifest.sign(&person.signing).expect("signs")),
    })
}

/// A manifest of `person`'s own items at `counter`.
fn own_manifest(person: &Person, counter: u64) -> Value {
    use kemlock_crypto::manifest::{Entry, Manifest};
    use kemlock_crypto::owner::Owner;
    let manifest = Manifest {
        owner: Owner::user(*person.id.as_bytes()),
        counter,
        entries: vec![Entry::live([1; 16], 1, b"cipher one")],
    };
    json!({
        "manifest": b64(&manifest.to_bytes().expect("encodes")),
        "signature": b64(&manifest.sign(&person.signing).expect("signs")),
    })
}

#[tokio::test]
async fn a_member_with_edit_stores_the_spaces_manifest_and_members_read_it() {
    let rig = Rig::new();
    let sam = rig.person("sam@example.org").await;
    let ana = rig.person("ana@example.org").await;
    let (space, collection) = make_space(&sam).await;
    join(&sam, &ana, space, collection).await;
    let uri = format!("/kem/v1/manifests/space:{space}");

    assert_eq!(sam.get(&uri).await.status, StatusCode::NOT_FOUND);
    let body = space_manifest(&ana, space, 3);
    let put = ana.put(&uri, body.clone()).await;
    assert_eq!(put.status, StatusCode::OK, "{:?}", put.json());
    assert_eq!(put.json()["owner"], format!("space:{space}"));
    assert_eq!(put.json()["counter"], 3);
    assert_eq!(put.json()["signer"], ana.id.to_string());

    // Every confirmed member reads what any member stored, signer named.
    let read = sam.get(&uri).await;
    assert_eq!(read.status, StatusCode::OK, "{:?}", read.json());
    assert_eq!(read.json()["manifest"], body["manifest"]);
    assert_eq!(read.json()["signer"], ana.id.to_string());

    // The counter only goes up, per space: the account's own counter is another one.
    let stale = sam.put(&uri, space_manifest(&sam, space, 3)).await;
    assert_eq!(stale.status, StatusCode::CONFLICT);
    assert_eq!(stale.json()["currentCounter"], 3);
    let next = sam.put(&uri, space_manifest(&sam, space, 4)).await;
    assert_eq!(next.status, StatusCode::OK, "{:?}", next.json());
    assert_eq!(next.json()["signer"], sam.id.to_string());
    let own = sam
        .put(
            &format!("/kem/v1/manifests/user:{}", sam.id),
            own_manifest(&sam, 1),
        )
        .await;
    assert_eq!(own.status, StatusCode::OK, "{:?}", own.json());
    let (second, _) = make_space(&sam).await;
    let elsewhere = sam
        .put(
            &format!("/kem/v1/manifests/space:{second}"),
            space_manifest(&sam, second, 1),
        )
        .await;
    assert_eq!(elsewhere.status, StatusCode::OK, "{:?}", elsewhere.json());
}

#[tokio::test]
async fn a_spaces_manifest_is_refused_to_outsiders_viewers_and_forgeries() {
    let rig = Rig::new();
    let sam = rig.person("sam@example.org").await;
    let lee = rig.person("lee@example.org").await;
    let zed = rig.person("zed@example.org").await;
    let (space, collection) = make_space(&sam).await;
    let uri = format!("/kem/v1/manifests/space:{space}");

    // Lee is a confirmed member with view only.
    let invited = sam
        .post(
            &format!("/kem/v1/spaces/{space}/members"),
            json!({
                "email": "lee@example.org",
                "role": "member",
                "grants": [{"collection": collection.to_string(), "permission": "view"}],
            }),
        )
        .await;
    assert_eq!(invited.status, StatusCode::CREATED, "{:?}", invited.json());
    lee.post(
        &format!("/kem/v1/spaces/{space}/members/me/accept"),
        json!({}),
    )
    .await;
    let confirmed = sam
        .post(
            &format!("/kem/v1/spaces/{space}/members/{}/confirm", lee.id),
            confirm_body(&sam, &lee, space, collection, 6),
        )
        .await;
    assert_eq!(confirmed.status, StatusCode::OK, "{:?}", confirmed.json());

    let viewer = lee.put(&uri, space_manifest(&lee, space, 1)).await;
    assert_eq!(viewer.status, StatusCode::FORBIDDEN);
    // A viewer reads, a stranger can't tell the space is there.
    let stored = sam.put(&uri, space_manifest(&sam, space, 1)).await;
    assert_eq!(stored.status, StatusCode::OK, "{:?}", stored.json());
    assert_eq!(lee.get(&uri).await.status, StatusCode::OK);
    let stranger_put = zed.put(&uri, space_manifest(&zed, space, 2)).await;
    let stranger_get = zed.get(&uri).await;
    let missing = zed
        .get(&format!("/kem/v1/manifests/space:{}", Uuid::new_v4()))
        .await;
    assert_eq!(stranger_put.status, StatusCode::NOT_FOUND);
    assert_eq!(stranger_get.status, StatusCode::NOT_FOUND);
    assert_eq!(stranger_get.problem(), missing.problem());

    // The signature must be the signer's own, and the bytes must name this space.
    let forged = sam.put(&uri, space_manifest(&zed, space, 2)).await;
    assert_eq!(
        forged.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        forged.json()
    );
    let (other, _) = make_space(&sam).await;
    let mismatched = sam.put(&uri, space_manifest(&sam, other, 2)).await;
    assert_eq!(mismatched.status, StatusCode::BAD_REQUEST);
    assert_eq!(sam.get(&uri).await.json()["counter"], 1);
}

#[tokio::test]
async fn a_space_waiting_for_new_keys_takes_no_manifest() {
    let rig = Rig::new();
    let sam = rig.person("sam@example.org").await;
    let ana = rig.person("ana@example.org").await;
    let (space, collection) = make_space(&sam).await;
    join(&sam, &ana, space, collection).await;
    let uri = format!("/kem/v1/manifests/space:{space}");
    let revoked = sam
        .post(
            &format!("/kem/v1/spaces/{space}/members/{}/revoke", ana.id),
            json!({}),
        )
        .await;
    assert_eq!(revoked.status, StatusCode::OK, "{:?}", revoked.json());

    let paused = sam.put(&uri, space_manifest(&sam, space, 1)).await;
    assert_eq!(paused.status, StatusCode::LOCKED, "{:?}", paused.json());
    // The revoked member is out of the space entirely.
    assert_eq!(ana.get(&uri).await.status, StatusCode::NOT_FOUND);
    assert_eq!(
        ana.put(&uri, space_manifest(&ana, space, 1)).await.status,
        StatusCode::NOT_FOUND
    );
}

/// Keeps the invitations that are mailed.
#[derive(Default)]
struct Invitations(std::sync::Mutex<Vec<InvitationNotice>>);

impl Outbox for Invitations {
    fn deliver(&self, notice: Notice) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            if let Notice::Invitation(invitation) = notice {
                self.0.lock().expect("the lock").push(invitation);
            }
        })
    }
}

#[tokio::test]
async fn an_invitation_is_mailed_with_the_link_to_its_space() {
    let mailbox = std::sync::Arc::new(Invitations::default());
    let rig = Rig::mailing(mailbox.clone());
    let sam = rig.person("sam@example.org").await;
    let _ana = rig.person("ana@example.org").await;
    let (space, collection) = make_space(&sam).await;

    let invited = sam
        .post(
            &format!("/kem/v1/spaces/{space}/members"),
            json!({
                "email": "ana@example.org",
                "role": "member",
                "grants": [{"collection": collection.to_string(), "permission": "edit"}],
            }),
        )
        .await;
    assert_eq!(invited.status, StatusCode::CREATED);
    for _ in 0..200 {
        if !mailbox.0.lock().expect("the lock").is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    let sent = mailbox.0.lock().expect("the lock").clone();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].to.as_str(), "ana@example.org");
    assert_eq!(sent[0].space_id, Some(kemlock_domain::SpaceId(space)));
    // The server can't read the space's sealed name, so the mail has none; it names the inviter by
    // the email of their account.
    assert_eq!(sent[0].space, None);
    assert_eq!(sent[0].inviter.as_deref(), Some("sam@example.org"));
    // No server is paired: the mail says nothing of which account signs in.
    assert_eq!(sent[0].sign_in, SignInHint::Usual);
}

/// A view of a paired server whose every account has its home elsewhere.
struct HomeElsewhere;

type Seen<'a, T> = kemlock_app::federation_view::BoxFut<'a, Result<T, StoreError>>;

impl FederationView for HomeElsewhere {
    fn vault_servers(&self, _vault: Owner) -> Seen<'_, Option<VaultServers>> {
        Box::pin(async { Ok(None) })
    }
    fn siblings(&self, _owner: Owner) -> Seen<'_, Vec<SiblingSet>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn resolve_siblings(
        &self,
        _owner: Owner,
        _item: ItemId,
        _resolution: Resolution,
    ) -> Seen<'_, u64> {
        Box::pin(async { Ok(0) })
    }
    fn is_replica_account(&self, _user: UserId) -> Seen<'_, bool> {
        Box::pin(async { Ok(false) })
    }
    fn sign_in_hint(&self, _user: UserId) -> Seen<'_, SignInHint> {
        Box::pin(async { Ok(SignInHint::HomeElsewhere(None)) })
    }
}

#[tokio::test]
async fn an_invitation_of_a_paired_server_says_which_account_signs_in() {
    let mailbox = std::sync::Arc::new(Invitations::default());
    let mut rig = Rig::mailing(mailbox.clone());
    let view: SharedView = std::sync::Arc::new(HomeElsewhere);
    rig.router = rig.router.layer(axum::Extension(view));
    let sam = rig.person("sam@example.org").await;
    let _ana = rig.person("ana@example.org").await;
    let (space, _collection) = make_space(&sam).await;

    let invited = sam
        .post(
            &format!("/kem/v1/spaces/{space}/members"),
            json!({"email": "ana@example.org", "role": "member"}),
        )
        .await;
    assert_eq!(invited.status, StatusCode::CREATED);
    for _ in 0..200 {
        if !mailbox.0.lock().expect("the lock").is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    // Ana has a password here, so it is this server's account they sign in with.
    let sent = mailbox.0.lock().expect("the lock").clone();
    assert_eq!(sent[0].sign_in, SignInHint::ThisServer);
}

#[tokio::test]
async fn a_refused_invitation_mails_nobody() {
    let mailbox = std::sync::Arc::new(Invitations::default());
    let rig = Rig::mailing(mailbox.clone());
    let sam = rig.person("sam@example.org").await;
    let (space, _collection) = make_space(&sam).await;
    // No such account.
    let refused = sam
        .post(
            &format!("/kem/v1/spaces/{space}/members"),
            json!({"email": "nobody@example.org", "role": "member"}),
        )
        .await;
    assert_ne!(refused.status, StatusCode::CREATED);
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(mailbox.0.lock().expect("the lock").is_empty());
}

fn lookup_uri(space: Uuid, email: &str) -> String {
    format!("/kem/v1/spaces/{space}/lookup?email={email}")
}

#[tokio::test]
async fn an_admin_looks_an_account_up_by_email_and_gets_its_id_and_bundle() {
    let rig = Rig::new();
    let sam = rig.person("sam@example.org").await;
    let ana = rig.person("ana@example.org").await;
    let (space, _collection) = make_space(&sam).await;

    let found = sam.get(&lookup_uri(space, "ana@example.org")).await;
    assert_eq!(found.status, StatusCode::OK, "{:?}", found.json());
    let found = found.json();
    assert_eq!(found["account"], ana.id.to_string());
    assert_eq!(found["bundle"], b64(&ana.bundle));
    // The signature and key version come with it, so the inviter can check the bundle first.
    assert!(
        found["bundleSignature"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "{found}"
    );
    assert!(found["keyVersion"].is_u64(), "{found}");
}

#[tokio::test]
async fn a_custom_member_with_manage_users_looks_up_and_a_plain_member_may_not() {
    let rig = Rig::new();
    let sam = rig.person("sam@example.org").await;
    let ana = rig.person("ana@example.org").await;
    let bob = rig.person("bob@example.org").await;
    let zed = rig.person("zed@example.org").await;
    let (space, collection) = make_space(&sam).await;
    join(&sam, &ana, space, collection).await;
    join(&sam, &bob, space, collection).await;

    // A plain member is refused; someone outside the space finds no such space.
    let member = bob.get(&lookup_uri(space, "zed@example.org")).await;
    assert_eq!(member.status, StatusCode::FORBIDDEN);
    assert_eq!(member.problem(), "forbidden");
    let outsider = zed.get(&lookup_uri(space, "ana@example.org")).await;
    assert_eq!(outsider.status, StatusCode::NOT_FOUND);
    assert_eq!(outsider.problem(), "not-found");

    // Custom without Manage users is refused too; with it, the lookup answers.
    let role_uri = format!("/kem/v1/spaces/{space}/members/{}/role", ana.id);
    let role = |custom: Value| sam.put(&role_uri, json!({"role": "custom", "custom": custom}));
    let made = role(json!(["create-collections"])).await;
    assert_eq!(made.status, StatusCode::OK, "{:?}", made.json());
    assert_eq!(
        ana.get(&lookup_uri(space, "zed@example.org")).await.status,
        StatusCode::FORBIDDEN
    );
    let made = role(json!(["manage-users"])).await;
    assert_eq!(made.status, StatusCode::OK, "{:?}", made.json());
    let found = ana.get(&lookup_uri(space, "zed@example.org")).await;
    assert_eq!(found.status, StatusCode::OK, "{:?}", found.json());
    assert_eq!(found.json()["account"], zed.id.to_string());
}

#[tokio::test]
async fn looking_up_an_unknown_email_is_404_no_account() {
    let rig = Rig::new();
    let sam = rig.person("sam@example.org").await;
    let (space, _collection) = make_space(&sam).await;

    let unknown = sam.get(&lookup_uri(space, "nobody@example.org")).await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    assert_eq!(unknown.problem(), "no-account");
    let not_an_email = sam.get(&lookup_uri(space, "nope")).await;
    assert_eq!(not_an_email.status, StatusCode::BAD_REQUEST);
    let missing = sam.get(&format!("/kem/v1/spaces/{space}/lookup")).await;
    assert_eq!(missing.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn lookups_are_limited_per_caller() {
    let rig = Rig::new();
    let sam = rig.person("sam@example.org").await;
    let ana = rig.person("ana@example.org").await;
    let (space, collection) = make_space(&sam).await;
    join(&sam, &ana, space, collection).await;
    let role = ana_as_admin(&sam, space, ana.id).await;
    assert_eq!(role, StatusCode::OK);

    for _ in 0..10 {
        let reply = sam.get(&lookup_uri(space, "ana@example.org")).await;
        assert_eq!(reply.status, StatusCode::OK);
    }
    let over = sam.get(&lookup_uri(space, "ana@example.org")).await;
    assert_eq!(over.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(over.problem(), "rate-limited");
    // The limit is the caller's own: another admin is not slowed down by it.
    let other = ana.get(&lookup_uri(space, "sam@example.org")).await;
    assert_eq!(other.status, StatusCode::OK, "{:?}", other.json());
}

async fn ana_as_admin(sam: &Person, space: Uuid, ana: UserId) -> StatusCode {
    sam.put(
        &format!("/kem/v1/spaces/{space}/members/{ana}/role"),
        json!({"role": "admin", "custom": []}),
    )
    .await
    .status
}

async fn invite_plain(inviter: &Person, space: Uuid, email: &str) {
    let invited = inviter
        .post(
            &format!("/kem/v1/spaces/{space}/members"),
            json!({"email": email, "role": "member"}),
        )
        .await;
    assert_eq!(invited.status, StatusCode::CREATED, "{:?}", invited.json());
}

fn resend_uri(space: Uuid, member: UserId) -> String {
    format!("/kem/v1/spaces/{space}/members/{member}/resend")
}

#[tokio::test]
async fn an_invitation_is_mailed_again_once_in_ten_minutes_per_member() {
    let mailbox = std::sync::Arc::new(Invitations::default());
    let rig = Rig::mailing(mailbox.clone());
    let sam = rig.person("sam@example.org").await;
    let ana = rig.person("ana@example.org").await;
    let zed = rig.person("zed@example.org").await;
    let (space, _collection) = make_space(&sam).await;
    invite_plain(&sam, space, "ana@example.org").await;
    invite_plain(&sam, space, "zed@example.org").await;

    let again = sam.post(&resend_uri(space, ana.id), json!({})).await;
    assert_eq!(again.status, StatusCode::NO_CONTENT);
    // The second try inside the window waits; another member's turn is their own.
    let soon = sam.post(&resend_uri(space, ana.id), json!({})).await;
    assert_eq!(soon.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(soon.problem(), "rate-limited");
    assert_eq!(soon.header("retry-after"), Some("600"));
    let other = sam.post(&resend_uri(space, zed.id), json!({})).await;
    assert_eq!(other.status, StatusCode::NO_CONTENT);

    for _ in 0..200 {
        if mailbox.0.lock().expect("the lock").len() >= 4 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    let sent = mailbox.0.lock().expect("the lock").clone();
    // Two invitations, then two resends: one each, the refused try mailed nothing.
    let to: Vec<&str> = sent.iter().map(|n| n.to.as_str()).collect();
    assert_eq!(sent.len(), 4, "{to:?}");
    assert_eq!(to.iter().filter(|t| **t == "ana@example.org").count(), 2);
    assert_eq!(to.iter().filter(|t| **t == "zed@example.org").count(), 2);
    assert!(
        sent.iter()
            .all(|n| n.inviter.as_deref() == Some("sam@example.org"))
    );
}

#[tokio::test]
async fn only_a_manager_resends_and_only_while_the_member_is_invited() {
    let mailbox = std::sync::Arc::new(Invitations::default());
    let rig = Rig::mailing(mailbox.clone());
    let sam = rig.person("sam@example.org").await;
    let ana = rig.person("ana@example.org").await;
    let bob = rig.person("bob@example.org").await;
    let zed = rig.person("zed@example.org").await;
    let (space, collection) = make_space(&sam).await;
    join(&sam, &bob, space, collection).await;
    invite_plain(&sam, space, "ana@example.org").await;

    // A plain member can't; someone outside the space finds nothing.
    let member = bob.post(&resend_uri(space, ana.id), json!({})).await;
    assert_eq!(member.status, StatusCode::FORBIDDEN);
    let outsider = zed.post(&resend_uri(space, ana.id), json!({})).await;
    assert_eq!(outsider.status, StatusCode::NOT_FOUND);
    // Nobody is invited who isn't in the space, and a confirmed member has no invitation to send.
    let stranger = sam.post(&resend_uri(space, zed.id), json!({})).await;
    assert_eq!(stranger.status, StatusCode::CONFLICT);
    assert_eq!(stranger.problem(), "wrong-state");
    let confirmed = sam.post(&resend_uri(space, bob.id), json!({})).await;
    assert_eq!(confirmed.status, StatusCode::CONFLICT);
    // Once Ana accepts, there is nothing to resend.
    let accepted = ana
        .post(
            &format!("/kem/v1/spaces/{space}/members/me/accept"),
            json!({}),
        )
        .await;
    assert_eq!(accepted.status, StatusCode::OK);
    let late = sam.post(&resend_uri(space, ana.id), json!({})).await;
    assert_eq!(late.status, StatusCode::CONFLICT);

    // Refused tries mailed nobody and used no turn: only the first invitation and the confirmed
    // member's earlier one were sent.
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(mailbox.0.lock().expect("the lock").len(), 2);
}

#[tokio::test]
async fn a_refused_resend_does_not_use_the_members_turn() {
    let rig = Rig::new();
    let sam = rig.person("sam@example.org").await;
    let ana = rig.person("ana@example.org").await;
    let bob = rig.person("bob@example.org").await;
    let (space, collection) = make_space(&sam).await;
    join(&sam, &bob, space, collection).await;
    invite_plain(&sam, space, "ana@example.org").await;

    // Bob is refused (and not counted), so Sam's resend is the first of the window.
    let refused = bob.post(&resend_uri(space, ana.id), json!({})).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    let sent = sam.post(&resend_uri(space, ana.id), json!({})).await;
    assert_eq!(sent.status, StatusCode::NO_CONTENT);
}

/// The body that makes a space with the two signatures given.
fn space_body(
    space: Uuid,
    collection: Uuid,
    space_key_signature: String,
    collection_key_signature: String,
) -> Value {
    json!({
        "id": space.to_string(),
        "name": b64(&name(1)),
        "sealedSpaceKey": sealed(2),
        "sealedSpaceKeySignature": space_key_signature,
        "collection": {
            "id": collection.to_string(),
            "name": b64(&name(3)),
            "sealedKey": sealed(4),
            "sealedKeySignature": collection_key_signature,
        },
    })
}

#[tokio::test]
async fn a_sealed_key_must_carry_the_signature_of_the_member_who_sends_it() {
    let rig = Rig::new();
    let sam = rig.person("sam@example.org").await;
    let zed = rig.person("zed@example.org").await;
    let space = Uuid::new_v4();
    let collection = Uuid::new_v4();
    let good_space_key = key_sig(&sam, space, None, 1, sam.id, 2);
    let good_collection_key = key_sig(&sam, space, Some(collection), 1, sam.id, 4);

    // Another member's signature over the same box isn't the sender's.
    for (why, space_key, collection_key) in [
        (
            "a space key signed by Zed",
            key_sig(&zed, space, None, 1, sam.id, 2),
            good_collection_key.clone(),
        ),
        (
            "a collection key signed by Zed",
            good_space_key.clone(),
            key_sig(&zed, space, Some(collection), 1, sam.id, 4),
        ),
        (
            // Signed for a box that isn't the one sent.
            "a signature over another box",
            key_sig(&sam, space, None, 1, sam.id, 3),
            good_collection_key.clone(),
        ),
        (
            // Signed for another recipient or key version.
            "a signature for another version",
            good_space_key.clone(),
            key_sig(&sam, space, Some(collection), 2, sam.id, 4),
        ),
        (
            "a filler signature",
            b64(&[0x55u8; 3373]),
            good_collection_key.clone(),
        ),
        (
            "a short signature",
            b64(&[1u8; 10]),
            good_collection_key.clone(),
        ),
    ] {
        let refused = sam
            .post(
                "/kem/v1/spaces",
                space_body(space, collection, space_key, collection_key),
            )
            .await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{why}");
    }
    // Nothing was made by any of them.
    assert_eq!(
        sam.get(&format!("/kem/v1/spaces/{space}")).await.status,
        StatusCode::NOT_FOUND
    );

    // The signature is required, not optional.
    let mut unsigned = space_body(
        space,
        collection,
        good_space_key.clone(),
        good_collection_key.clone(),
    );
    unsigned
        .as_object_mut()
        .expect("an object")
        .remove("sealedSpaceKeySignature");
    let missing = sam.post("/kem/v1/spaces", unsigned).await;
    assert!(missing.status.is_client_error(), "{:?}", missing.status);

    // The right ones land, and the copies are served with who sealed them.
    let made = sam
        .post(
            "/kem/v1/spaces",
            space_body(
                space,
                collection,
                good_space_key.clone(),
                good_collection_key.clone(),
            ),
        )
        .await;
    assert_eq!(made.status, StatusCode::CREATED, "{:?}", made.json());
    let view = sam.get(&format!("/kem/v1/spaces/{space}")).await.json();
    let sealed_by = |at: &Value| {
        (
            at["sealedBy"]["account"].clone(),
            at["sealedBy"]["keyVersion"].clone(),
            at["sealedBy"]["signature"].clone(),
        )
    };
    assert_eq!(
        sealed_by(&view["me"]),
        (
            json!(sam.id.to_string()),
            json!(1),
            json!(good_space_key.clone())
        )
    );
    assert_eq!(
        sealed_by(&view["collectionKeys"][0]),
        (
            json!(sam.id.to_string()),
            json!(1),
            json!(good_collection_key)
        )
    );
}

#[tokio::test]
async fn a_confirmation_seals_keys_signed_by_the_confirmer() {
    let rig = Rig::new();
    let sam = rig.person("sam@example.org").await;
    let ana = rig.person("ana@example.org").await;
    let zed = rig.person("zed@example.org").await;
    let (space, collection) = make_space(&sam).await;
    let invited = sam
        .post(
            &format!("/kem/v1/spaces/{space}/members"),
            json!({
                "email": ana.email,
                "role": "member",
                "grants": [{"collection": collection.to_string(), "permission": "edit"}],
            }),
        )
        .await;
    assert_eq!(invited.status, StatusCode::CREATED, "{:?}", invited.json());
    let accepted = ana
        .post(
            &format!("/kem/v1/spaces/{space}/members/me/accept"),
            json!({}),
        )
        .await;
    assert_eq!(accepted.status, StatusCode::OK, "{:?}", accepted.json());

    // A server that sealed a key of its own can't have Sam's signature on it, and Zed can't lend
    // his: the space key box and each collection key box must be signed by the confirmer.
    let uri = format!("/kem/v1/spaces/{space}/members/{}/confirm", ana.id);
    let mut forged_space_key = confirm_body(&sam, &ana, space, collection, 6);
    forged_space_key["sealedSpaceKeySignature"] = json!(key_sig(&zed, space, None, 1, ana.id, 5));
    assert_eq!(
        sam.post(&uri, forged_space_key).await.status,
        StatusCode::BAD_REQUEST
    );
    let mut forged_collection_key = confirm_body(&sam, &ana, space, collection, 6);
    forged_collection_key["collectionKeys"][0]["signature"] =
        json!(key_sig(&zed, space, Some(collection), 1, ana.id, 6));
    assert_eq!(
        sam.post(&uri, forged_collection_key).await.status,
        StatusCode::BAD_REQUEST
    );
    let still = sam
        .get(&format!("/kem/v1/spaces/{space}/members"))
        .await
        .json();
    assert!(
        still
            .as_array()
            .expect("a list")
            .iter()
            .any(|m| m["user"] == json!(ana.id.to_string()) && m["state"] == "accepted")
    );

    let confirmed = sam
        .post(&uri, confirm_body(&sam, &ana, space, collection, 6))
        .await;
    assert_eq!(confirmed.status, StatusCode::OK, "{:?}", confirmed.json());
    assert_eq!(
        confirmed.json()["sealedBy"]["account"],
        json!(sam.id.to_string())
    );
    let view = ana.get(&format!("/kem/v1/spaces/{space}")).await.json();
    assert_eq!(view["me"]["sealedBy"]["account"], json!(sam.id.to_string()));
    assert_eq!(
        view["collectionKeys"][0]["sealedBy"]["account"],
        json!(sam.id.to_string())
    );
}

/// The body that seals the current keys again to `member`, signed by `by`.
fn reseal_body(by: &Person, member: &Person, space: Uuid, collection: Uuid, fill: u8) -> Value {
    json!({"members": [{
        "user": member.id.to_string(),
        "sealedSpaceKey": sealed(fill),
        "sealedSpaceKeySignature": key_sig(by, space, None, 1, member.id, fill),
        "collectionKeys": [{
            "collection": collection.to_string(),
            "sealed": sealed(fill + 1),
            "signature": key_sig(by, space, Some(collection), 1, member.id, fill + 1),
        }],
    }]})
}

#[tokio::test]
async fn an_owner_seals_the_keys_again_and_the_copies_come_back_signed() {
    let rig = Rig::new();
    let sam = rig.person("sam@example.org").await;
    let ana = rig.person("ana@example.org").await;
    let zed = rig.person("zed@example.org").await;
    let (space, collection) = make_space(&sam).await;
    join(&sam, &ana, space, collection).await;
    let uri = format!("/kem/v1/spaces/{space}/reseal");

    // Another member's signature isn't the sender's, and an ordinary member can't re-seal.
    let forged = sam
        .post(&uri, reseal_body(&zed, &ana, space, collection, 30))
        .await;
    assert_eq!(
        forged.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        forged.json()
    );
    let by_member = ana
        .post(&uri, reseal_body(&ana, &ana, space, collection, 30))
        .await;
    assert_eq!(by_member.status, StatusCode::FORBIDDEN);

    // A signature is made afresh each time (ML-DSA is hedged), so the one sent is the one to find.
    let body = reseal_body(&sam, &ana, space, collection, 30);
    let done = sam.post(&uri, body.clone()).await;
    assert_eq!(done.status, StatusCode::OK, "{:?}", done.json());
    assert_eq!(done.json()["resealed"], 1);
    let view = ana.get(&format!("/kem/v1/spaces/{space}")).await.json();
    assert_eq!(view["me"]["sealedSpaceKey"], sealed(30));
    assert_eq!(view["me"]["sealedBy"]["account"], json!(sam.id.to_string()));
    assert_eq!(
        view["me"]["sealedBy"]["signature"],
        body["members"][0]["sealedSpaceKeySignature"]
    );
    assert_eq!(view["collectionKeys"][0]["sealed"], sealed(31));
    assert_eq!(
        view["collectionKeys"][0]["sealedBy"]["account"],
        json!(sam.id.to_string())
    );
    // Her role, grants and confirmation are as they were.
    assert_eq!(view["me"]["state"], "confirmed");
    assert_eq!(view["me"]["confirmation"]["by"], json!(sam.id.to_string()));
}

#[tokio::test]
async fn inviting_removing_and_inviting_again_mails_once_in_ten_minutes() {
    let mailbox = std::sync::Arc::new(Invitations::default());
    let rig = Rig::mailing(mailbox.clone());
    let sam = rig.person("sam@example.org").await;
    let ana = rig.person("ana@example.org").await;
    let (space, _collection) = make_space(&sam).await;

    // Invite, decline and invite again, three times over: each invitation is made, one mail goes.
    for _ in 0..3 {
        invite_plain(&sam, space, "ana@example.org").await;
        let declined = ana
            .delete(&format!("/kem/v1/spaces/{space}/members/me"))
            .await;
        assert_eq!(declined.status, StatusCode::OK, "{:?}", declined.json());
    }
    for _ in 0..200 {
        if !mailbox.0.lock().expect("the lock").is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    let sent = mailbox.0.lock().expect("the lock").clone();
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0].to.as_str(), "ana@example.org");
}

#[tokio::test]
async fn who_may_not_invite_learns_nothing_about_an_address_from_the_answer() {
    let rig = Rig::new();
    let sam = rig.person("sam@example.org").await;
    let bob = rig.person("bob@example.org").await;
    let zed = rig.person("zed@example.org").await;
    let (space, collection) = make_space(&sam).await;
    join(&sam, &bob, space, collection).await;

    let uri = format!("/kem/v1/spaces/{space}/members");
    // A plain member, and someone outside the space, get one answer for an address with an
    // account and one for an address with none.
    for (who, status) in [(&bob, StatusCode::FORBIDDEN), (&zed, StatusCode::NOT_FOUND)] {
        let known = who
            .post(&uri, json!({"email": "sam@example.org", "role": "member"}))
            .await;
        let unknown = who
            .post(
                &uri,
                json!({"email": "nobody@example.org", "role": "member"}),
            )
            .await;
        assert_eq!(known.status, status, "{:?}", known.json());
        assert_eq!(unknown.status, status, "{:?}", unknown.json());
        assert_eq!(known.problem(), unknown.problem());
    }
}

#[tokio::test]
async fn inviting_by_email_is_limited_per_caller_apart_from_lookups() {
    let rig = Rig::new();
    let sam = rig.person("sam@example.org").await;
    let (space, _collection) = make_space(&sam).await;
    let uri = format!("/kem/v1/spaces/{space}/members");

    // A burst of an onboarding is let through: thirty in ten minutes.
    for n in 0..30 {
        let tried = sam
            .post(
                &uri,
                json!({"email": format!("nobody{n}@example.org"), "role": "member"}),
            )
            .await;
        assert_eq!(
            tried.status,
            StatusCode::NOT_FOUND,
            "{n}: {:?}",
            tried.json()
        );
    }
    let over = sam
        .post(
            &uri,
            json!({"email": "nobody30@example.org", "role": "member"}),
        )
        .await;
    assert_eq!(
        over.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{:?}",
        over.json()
    );
    assert_eq!(over.problem(), "rate-limited");
    // The wait is what is left of the ten minutes, and it does not grow with more tries.
    assert_eq!(over.header("retry-after"), Some("600"));
    rig.app.clock.advance(time::Duration::seconds(120));
    let still = sam
        .post(
            &uri,
            json!({"email": "nobody31@example.org", "role": "member"}),
        )
        .await;
    assert_eq!(still.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(still.header("retry-after"), Some("480"));

    // The lookups have a budget of their own.
    let looked = sam.get(&lookup_uri(space, "nobody@example.org")).await;
    assert_eq!(looked.status, StatusCode::NOT_FOUND);
    assert_eq!(looked.problem(), "no-account");
}

// ---- the versions two servers wrote of a space's item --------------------------------------

/// Federation as the sync and resolve routes see it: the versions held beside heads.
#[derive(Default)]
struct Beside {
    sets: std::sync::Mutex<Vec<(Owner, SiblingSet)>>,
    resolved: std::sync::Mutex<Vec<(Owner, ItemId, Resolution)>>,
}

impl FederationView for Beside {
    fn vault_servers(&self, _vault: Owner) -> BoxFut<'_, Result<Option<VaultServers>, StoreError>> {
        Box::pin(async { Ok(None) })
    }

    fn siblings(&self, owner: Owner) -> BoxFut<'_, Result<Vec<SiblingSet>, StoreError>> {
        Box::pin(async move {
            let sets = self.sets.lock().expect("lock");
            Ok(sets
                .iter()
                .filter(|(of, _)| *of == owner)
                .map(|(_, set)| set.clone())
                .collect())
        })
    }

    fn resolve_siblings(
        &self,
        owner: Owner,
        item: ItemId,
        resolution: Resolution,
    ) -> BoxFut<'_, Result<u64, StoreError>> {
        Box::pin(async move {
            self.resolved
                .lock()
                .expect("lock")
                .push((owner, item, resolution));
            Ok(1)
        })
    }

    fn is_replica_account(&self, _user: UserId) -> BoxFut<'_, Result<bool, StoreError>> {
        Box::pin(async { Ok(false) })
    }
}

impl Beside {
    /// Holds a second version of the space's item `id` beside its head.
    fn write_beside(&self, space: Uuid, id: Uuid) {
        let owner = Owner::Space(SpaceId(space));
        let item = ItemId(id);
        let version = Item {
            id: item,
            owner,
            kind: ItemKind::try_from("login".to_owned()).expect("a kind"),
            format: ItemFormat::Kem1,
            revision: Revision(1),
            key_version: 1,
            ciphertext: Some(vec![0x5a; 64]),
            item_key: Some(vec![0x5b; 60]),
            deleted_at: None,
            updated_at: time::OffsetDateTime::UNIX_EPOCH,
            change: ChangeId {
                origin: ServerId::random(),
                seq: 1,
                hlc: Hlc(1),
            },
            signature: None,
        };
        let set = SiblingSet {
            item,
            siblings: vec![version],
        };
        self.sets.lock().expect("lock").push((owner, set));
    }
}

/// The items a sync gave sibling versions of, each with the collection its versions name.
async fn beside(person: &Person) -> Vec<(String, String)> {
    let synced = person.get("/kem/v1/sync").await;
    assert_eq!(synced.status, StatusCode::OK);
    let json = synced.json();
    let mut listed: Vec<(String, String)> = json["siblings"]
        .as_array()
        .expect("a list")
        .iter()
        .map(|set| {
            let id = set["itemId"].as_str().expect("an id");
            let head = json["items"]
                .as_array()
                .expect("items")
                .iter()
                .find(|item| item["id"] == id)
                .expect("a sibling is only ever sent beside its item");
            let collection = set["versions"][0]["collectionId"]
                .as_str()
                .expect("a collection");
            assert_eq!(head["collectionId"], collection);
            assert_eq!(set["versions"][0]["owner"], head["owner"]);
            (id.to_owned(), collection.to_owned())
        })
        .collect();
    listed.sort();
    listed
}

#[tokio::test]
async fn a_spaces_siblings_go_to_those_who_get_the_item_and_only_an_editor_drops_them() {
    let view = std::sync::Arc::new(Beside::default());
    let mut rig = Rig::new();
    let shared: SharedView = view.clone();
    rig.router = rig.router.clone().layer(axum::Extension(shared));
    let sam = rig.person("sam@example.org").await;
    let ana = rig.person("ana@example.org").await;
    let vic = rig.person("vic@example.org").await;
    let pat = rig.person("pat@example.org").await;
    let zed = rig.person("zed@example.org").await;
    let (space, everyone) = make_space(&sam).await;
    join(&sam, &ana, space, everyone).await;
    // Vic may only look; Pat is invited and not confirmed.
    for (person, permission) in [(&vic, "view"), (&pat, "edit")] {
        let invited = sam
            .post(
                &format!("/kem/v1/spaces/{space}/members"),
                json!({
                    "email": person.email,
                    "role": "member",
                    "grants": [{"collection": everyone.to_string(), "permission": permission}],
                }),
            )
            .await;
        assert_eq!(invited.status, StatusCode::CREATED, "{:?}", invited.json());
        let accepted = person
            .post(
                &format!("/kem/v1/spaces/{space}/members/me/accept"),
                json!({}),
            )
            .await;
        assert_eq!(accepted.status, StatusCode::OK, "{:?}", accepted.json());
    }
    let confirmed = sam
        .post(
            &format!("/kem/v1/spaces/{space}/members/{}/confirm", vic.id),
            confirm_body(&sam, &vic, space, everyone, 6),
        )
        .await;
    assert_eq!(confirmed.status, StatusCode::OK, "{:?}", confirmed.json());
    // Finance, which only Sam opens.
    let finance = Uuid::new_v4();
    let made = sam
        .post(
            &format!("/kem/v1/spaces/{space}/collections"),
            json!({"id": finance.to_string(), "name": b64(&name(10)),
                   "keys": [signed_key(&sam, space, Some(finance), 1, sam.id, 11)]}),
        )
        .await;
    assert_eq!(made.status, StatusCode::CREATED, "{:?}", made.json());

    let (shared_item, finance_item) = (Uuid::new_v4(), Uuid::new_v4());
    for (id, collection) in [(shared_item, everyone), (finance_item, finance)] {
        let created = sam
            .put_new(id, space_item(space, Some(collection), id, 1))
            .await;
        assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.json());
        view.write_beside(space, id);
    }

    // Every confirmed member is sent every envelope of the space, and the siblings with them.
    let mut both = vec![
        (shared_item.to_string(), everyone.to_string()),
        (finance_item.to_string(), finance.to_string()),
    ];
    both.sort();
    for member in [&sam, &ana, &vic] {
        assert_eq!(beside(member).await, both, "{}", member.email);
    }
    for outsider in [&pat, &zed] {
        assert_eq!(beside(outsider).await, Vec::new(), "{}", outsider.email);
    }

    let resolve = |id: Uuid| format!("/kem/v1/items/{id}/siblings/resolve");
    for (person, id, status) in [
        (&zed, shared_item, StatusCode::NOT_FOUND),
        (&pat, shared_item, StatusCode::NOT_FOUND),
        (&vic, shared_item, StatusCode::FORBIDDEN),
        (&ana, finance_item, StatusCode::FORBIDDEN),
    ] {
        let reply = person.post(&resolve(id), json!({})).await;
        assert_eq!(reply.status, status, "{}: {:?}", person.email, reply.json());
    }
    assert!(view.resolved.lock().expect("lock").is_empty());

    // The versions are listed once, on the last page.
    let first = sam.get("/kem/v1/sync?limit=1").await.json();
    assert_eq!(first["more"], true);
    assert_eq!(first["siblings"], json!([]));
    let since = first["cursor"].as_str().expect("a cursor");
    let last = sam
        .get(&format!("/kem/v1/sync?limit=1&since={since}"))
        .await
        .json();
    assert_eq!(last["more"], false);
    assert_eq!(last["siblings"].as_array().map(Vec::len), Some(2));

    let short = json!({"merged": [{"revision": 1, "hash": b64(&[1; 31])}]});
    let reply = ana.post(&resolve(shared_item), short).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{:?}", reply.json());

    let named = json!({"merged": [{"revision": 1, "hash": b64(&[7; 32])}]});
    let reply = ana.post(&resolve(shared_item), named).await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.json());
    assert_eq!(reply.json()["resolved"], 1);
    let reply = ana.post(&resolve(shared_item), json!({})).await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.json());
    let asked = |merged| {
        (
            Owner::Space(SpaceId(space)),
            ItemId(shared_item),
            Resolution {
                actor: ana.id,
                merged,
            },
        )
    };
    assert_eq!(
        *view.resolved.lock().expect("lock"),
        vec![
            asked(Some(vec![MergedVersion {
                revision: Revision(1),
                hash: [7; 32],
            }])),
            asked(None),
        ]
    );
}

impl Beside {
    /// Puts `versions` versions of `size` bytes beside item `n` of `owner`.
    fn hold(&self, owner: Owner, n: u128, versions: u64, size: usize) {
        let item = ItemId(Uuid::from_u128(n));
        let version = |seq| Item {
            id: item,
            owner,
            kind: ItemKind::try_from("login".to_owned()).expect("a kind"),
            format: ItemFormat::Kem1,
            revision: Revision(1),
            key_version: 1,
            ciphertext: Some(vec![0x5a; size]),
            item_key: Some(vec![0x5b; 60]),
            deleted_at: None,
            updated_at: time::OffsetDateTime::UNIX_EPOCH,
            change: ChangeId {
                origin: ServerId::random(),
                seq,
                hlc: Hlc(1),
            },
            signature: None,
        };
        let set = SiblingSet {
            item,
            siblings: (1..=versions).map(version).collect(),
        };
        self.sets.lock().expect("lock").push((owner, set));
    }

    fn drop_set(&self, n: u128) {
        let item = ItemId(Uuid::from_u128(n));
        self.sets
            .lock()
            .expect("lock")
            .retain(|(_, set)| set.item != item);
    }
}

/// The items whose sets the last page of a full sync lists, in order, and the answer's length.
async fn listed_beside(person: &Person) -> (Vec<u128>, usize) {
    let synced = person.get("/kem/v1/sync").await;
    assert_eq!(synced.status, StatusCode::OK);
    let json = synced.json();
    assert_eq!(json["more"], false);
    let listed = json["siblings"]
        .as_array()
        .expect("a list")
        .iter()
        .map(|set| {
            let id = set["itemId"].as_str().expect("an id");
            Uuid::parse_str(id).expect("a UUID").as_u128()
        })
        .collect();
    (listed, json.to_string().len())
}

#[tokio::test]
async fn an_answers_siblings_keep_within_what_the_apps_read() {
    const KIB: usize = 1024;
    /// What the apps read of one answer.
    const APPS_READ: usize = 8 * 1024 * 1024;
    let view = std::sync::Arc::new(Beside::default());
    let mut rig = Rig::new();
    let shared: SharedView = view.clone();
    rig.router = rig.router.clone().layer(axum::Extension(shared));
    let sam = rig.person("sam@example.org").await;
    let (space, everyone) = make_space(&sam).await;
    let (own, theirs) = (Owner::User(sam.id), Owner::Space(SpaceId(space)));

    // More versions than the apps read of one set, and three of 1.2 MiB, 800 KiB and 100 KiB.
    view.hold(theirs, 1, 65, 10);
    view.hold(theirs, 4, 1, 100 * KIB);
    view.hold(theirs, 3, 2, 400 * KIB);
    view.hold(theirs, 2, 3, 400 * KIB);
    // The account's own come first, whatever their ids.
    view.hold(own, 9, 1, 500 * KIB);
    assert_eq!(listed_beside(&sam).await.0, vec![9, 2, 4]);
    // The one left out has its turn once an earlier one is resolved.
    view.drop_set(2);
    assert_eq!(listed_beside(&sam).await.0, vec![9, 3, 4]);

    // A set over the budget by itself waits for the others, then goes alone.
    view.sets.lock().expect("lock").clear();
    view.hold(theirs, 5, 3, 900 * KIB);
    view.hold(theirs, 6, 1, 100);
    assert_eq!(listed_beside(&sam).await.0, vec![6]);
    view.drop_set(6);
    assert_eq!(listed_beside(&sam).await.0, vec![5]);

    // One no answer could hold is never listed, and none is cut short.
    view.drop_set(5);
    view.hold(theirs, 7, 7, 1024 * KIB);
    let (listed, length) = listed_beside(&sam).await;
    assert_eq!(listed, Vec::<u128>::new());
    assert!(length < APPS_READ, "{length}");

    // What the page's own items take is not there for the sets.
    view.drop_set(7);
    for _ in 0..4 {
        let id = Uuid::new_v4();
        let mut item = space_item(space, Some(everyone), id, 1);
        item["ciphertext"] = json!(b64(&vec![1; 1000 * KIB]));
        let created = sam.put_new(id, item).await;
        assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.json());
    }
    view.hold(theirs, 8, 2, 1000 * KIB);
    let (listed, length) = listed_beside(&sam).await;
    assert_eq!(listed, Vec::<u128>::new());
    assert!(length < APPS_READ, "{length}");
}
