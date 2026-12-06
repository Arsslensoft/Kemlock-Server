//! The change-password routes of a space through the router, in-process, with real DPoP clients:
//! who may ask, clear and see a request, that an item of another space is refused, that a second
//! ask keeps the first, that the editors get a content-free nudge, and what the event log keeps.
//! Spaces, members, collections and grants are seeded straight into the fake space store; items
//! are written through the item route by a member with edit.

mod common;
/// `space_fakes` names the fakes by their path at a test crate's root.
mod fakes {
    pub(crate) use super::common::fakes::*;
}
#[path = "../../kemlock-app/tests/space_fakes/mod.rs"]
mod space_fakes;

use axum::Router;
use axum::http::StatusCode;
use common::{App, Client, Reply, Req, Session, b64, register_and_sign_in};
use kemlock_api_kem::testing::DpopSigner;
use kemlock_api_kem::{
    ChangePasswordApiDoc, ReportMetaApiDoc, change_password_router, report_meta_router,
    spaces_router,
};
use kemlock_app::ports::StoreError;
use kemlock_app::spaces::{
    ChangePasswordRepo, ChangePasswordRequest, ReportMeta, ReportMetaRepo, SpaceChanges, SpaceRepo,
};
use kemlock_domain::spaces::{
    Collection, CollectionGrant, CollectionId, CollectionPermission, CustomPermissions, Grantee,
    Member, MemberState, Space, SpaceRole,
};
use kemlock_domain::{ItemId, Owner, SpaceId, UserId};
use serde_json::{Value, json};
use space_fakes::FakeSpaces;
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use time::OffsetDateTime;
use utoipa::OpenApi;
use uuid::Uuid;

/// The requests, in a map.
#[derive(Clone, Default)]
struct Requests(Arc<Mutex<BTreeMap<(SpaceId, ItemId), ChangePasswordRequest>>>);

impl ChangePasswordRepo for Requests {
    async fn put_request(
        &self,
        request: ChangePasswordRequest,
    ) -> Result<(ChangePasswordRequest, bool), StoreError> {
        let mut rows = self.0.lock().expect("the lock");
        if let Some(stored) = rows.get(&(request.space, request.item)) {
            return Ok((stored.clone(), false));
        }
        rows.insert((request.space, request.item), request.clone());
        Ok((request, true))
    }

    async fn requests_of(&self, space: SpaceId) -> Result<Vec<ChangePasswordRequest>, StoreError> {
        let mut found: Vec<_> = self
            .0
            .lock()
            .expect("the lock")
            .values()
            .filter(|r| r.space == space)
            .cloned()
            .collect();
        found.sort_by_key(|r| (r.requested_at, r.item));
        Ok(found)
    }

    async fn delete_request(&self, space: SpaceId, item: ItemId) -> Result<bool, StoreError> {
        Ok(self
            .0
            .lock()
            .expect("the lock")
            .remove(&(space, item))
            .is_some())
    }
}

/// The sealed report data, in a map.
#[derive(Clone, Default)]
struct Metas(Arc<Mutex<BTreeMap<SpaceId, ReportMeta>>>);

impl ReportMetaRepo for Metas {
    async fn report_meta(&self, space: SpaceId) -> Result<Option<ReportMeta>, StoreError> {
        Ok(self.0.lock().expect("the lock").get(&space).cloned())
    }

    async fn put_report_meta(&self, meta: ReportMeta, expected: u64) -> Result<bool, StoreError> {
        let mut rows = self.0.lock().expect("the lock");
        if rows.get(&meta.space).map_or(0, |m| m.revision) != expected {
            return Ok(false);
        }
        rows.insert(meta.space, meta);
        Ok(true)
    }
}

/// A device signed in as one person.
struct Person {
    client: Client,
    session: Session,
    id: UserId,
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

    async fn ask(&self, space: SpaceId, item: Uuid) -> Reply {
        self.call("POST", &request_uri(space, item), None).await
    }

    async fn clear(&self, space: SpaceId, item: Uuid) -> Reply {
        self.call("DELETE", &request_uri(space, item), None).await
    }

    async fn list(&self, space: SpaceId) -> Reply {
        self.call(
            "GET",
            &format!("/kem/v1/spaces/{space}/change-password-requests"),
            None,
        )
        .await
    }

    /// The ids of the items the person sees requests for, in the order given.
    async fn seen(&self, space: SpaceId) -> Vec<String> {
        let reply = self.list(space).await;
        assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.json());
        reply.json()["requests"]
            .as_array()
            .expect("a list")
            .iter()
            .map(|r| r["itemId"].as_str().expect("an item id").to_owned())
            .collect()
    }

    /// Deletes an item the person wrote at revision 1 into `collection`.
    async fn delete_item(&self, space: SpaceId, collection: CollectionId, item: Uuid) {
        let reply = self
            .client
            .send(
                "PUT",
                &format!("/kem/v1/items/{item}"),
                Req {
                    access_token: Some(self.session.access_token.as_str()),
                    headers: vec![("if-match", "1".to_owned())],
                    body: Some(json!({
                        "id": item.to_string(),
                        "owner": format!("space:{space}"),
                        "kind": "login",
                        "format": "kem1",
                        "revision": 2,
                        "keyVersion": 1,
                        "deleted": true,
                        "collectionId": collection.0.to_string(),
                    })),
                    ..Req::default()
                },
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.json());
    }

    /// Writes a new item into a collection of the space, which the person must have edit on.
    async fn write_item(&self, space: SpaceId, collection: CollectionId) -> Uuid {
        let id = Uuid::new_v4();
        let reply = self
            .client
            .send(
                "PUT",
                &format!("/kem/v1/items/{id}"),
                Req {
                    access_token: Some(self.session.access_token.as_str()),
                    headers: vec![("if-none-match", "*".to_owned())],
                    body: Some(json!({
                        "id": id.to_string(),
                        "owner": format!("space:{space}"),
                        "kind": "login",
                        "format": "kem1",
                        "revision": 1,
                        "keyVersion": 1,
                        "ciphertext": b64(&kemlock_crypto::rand::bytes::<64>()),
                        "itemKey": b64(&kemlock_crypto::rand::bytes::<60>()),
                        "deleted": false,
                        "collectionId": collection.0.to_string(),
                    })),
                    ..Req::default()
                },
            )
            .await;
        assert_eq!(reply.status, StatusCode::CREATED, "{:?}", reply.json());
        id
    }
}

fn request_uri(space: SpaceId, item: Uuid) -> String {
    format!("/kem/v1/spaces/{space}/items/{item}/change-password-request")
}

struct Rig {
    app: App,
    router: Router,
    spaces: FakeSpaces<common::fakes::FakeStore>,
    requests: Requests,
    metas: Metas,
    /// The last byte of the address the next person's device connects from: one address each, so
    /// that nobody's sign-in counts against another's limit.
    next_peer: AtomicU8,
}

impl Rig {
    fn new() -> Rig {
        let app = App::new(true);
        let spaces = FakeSpaces::new(app.store.clone());
        let requests = Requests::default();
        let metas = Metas::default();
        let router = app
            .router_with(spaces.clone())
            .merge(spaces_router(app.api.clone(), spaces.clone()))
            .merge(change_password_router(
                app.api.clone(),
                spaces.clone(),
                requests.clone(),
            ))
            .merge(report_meta_router(
                app.api.clone(),
                spaces.clone(),
                metas.clone(),
            ));
        Rig {
            app,
            router,
            spaces,
            requests,
            metas,
            next_peer: AtomicU8::new(1),
        }
    }

    async fn person(&self, email: &str) -> Person {
        let mut client = Client::new(
            self.router.clone(),
            self.app.clock.clone(),
            DpopSigner::es256(),
        );
        let peer = self.next_peer.fetch_add(1, Ordering::Relaxed);
        client.peer = Some(SocketAddr::from(([10, 0, 0, peer], 40_000)));
        let session = register_and_sign_in(&client, email).await;
        let id = UserId(session.user_id.parse().expect("a user id"));
        Person {
            client,
            session,
            id,
        }
    }

    /// A space with these confirmed members and collections, and these grants.
    async fn seed(
        &self,
        members: &[(UserId, SpaceRole)],
        collections: &[CollectionId],
        grants: &[(CollectionId, UserId, CollectionPermission)],
    ) -> SpaceId {
        let space = SpaceId::random();
        let now = OffsetDateTime::UNIX_EPOCH;
        let mut changes = SpaceChanges::new(space);
        changes.space = Some(Space {
            id: space,
            name: vec![1; 32],
            key_version: 1,
            keys_pending_since: None,
            created_at: now,
            updated_at: now,
        });
        for (user, role) in members {
            let mut member = Member::invited(
                space,
                *user,
                *role,
                CustomPermissions::NONE,
                members[0].0,
                now,
            );
            member.state = MemberState::Confirmed;
            changes.members.push(member);
        }
        for collection in collections {
            changes.collections.push(Collection {
                id: *collection,
                space,
                parent: None,
                name: vec![2; 32],
                key_version: 1,
                stale_since: None,
                created_at: now,
            });
        }
        for (collection, user, permission) in grants {
            changes.grants.push(CollectionGrant {
                collection: *collection,
                grantee: Grantee::Member(*user),
                permission: *permission,
            });
        }
        self.spaces.create(changes).await.expect("a space is made");
        space
    }
}

/// Everyone a space of these tests has: an owner and an admin with no grant, a manager, an editor
/// and a viewer of the collection `a`, `other` who edits only the collection `b`, and someone who
/// is not in the space.
struct World {
    rig: Rig,
    owner: Person,
    admin: Person,
    manager: Person,
    editor: Person,
    viewer: Person,
    other: Person,
    outsider: Person,
    space: SpaceId,
    a: CollectionId,
    b: CollectionId,
}

async fn world() -> World {
    let rig = Rig::new();
    let owner = rig.person("owner@example.org").await;
    let admin = rig.person("admin@example.org").await;
    let manager = rig.person("manager@example.org").await;
    let editor = rig.person("editor@example.org").await;
    let viewer = rig.person("viewer@example.org").await;
    let other = rig.person("other@example.org").await;
    let outsider = rig.person("outsider@example.org").await;
    let (a, b) = (CollectionId(Uuid::new_v4()), CollectionId(Uuid::new_v4()));
    let space = rig
        .seed(
            &[
                (owner.id, SpaceRole::Owner),
                (admin.id, SpaceRole::Admin),
                (manager.id, SpaceRole::Member),
                (editor.id, SpaceRole::Member),
                (viewer.id, SpaceRole::Member),
                (other.id, SpaceRole::Member),
            ],
            &[a, b],
            &[
                (a, manager.id, CollectionPermission::Manage),
                (a, editor.id, CollectionPermission::Edit),
                (a, viewer.id, CollectionPermission::View),
                (b, other.id, CollectionPermission::Edit),
            ],
        )
        .await;
    World {
        rig,
        owner,
        admin,
        manager,
        editor,
        viewer,
        other,
        outsider,
        space,
        a,
        b,
    }
}

#[tokio::test]
async fn the_routes_need_a_signed_in_device() {
    let rig = Rig::new();
    let client = Client::new(
        rig.router.clone(),
        rig.app.clock.clone(),
        DpopSigner::es256(),
    );
    let uri = request_uri(SpaceId::random(), Uuid::new_v4());
    for method in ["POST", "DELETE"] {
        let reply = client.send(method, &uri, Req::default()).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{method}");
    }
    let listed = client
        .get(&format!(
            "/kem/v1/spaces/{}/change-password-requests",
            SpaceId::random()
        ))
        .await;
    assert_eq!(listed.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn an_owner_an_admin_and_a_manager_of_the_collection_may_ask() {
    let w = world().await;
    for (who, name) in [
        (&w.owner, "owner"),
        (&w.admin, "admin"),
        (&w.manager, "manager"),
    ] {
        let item = w.editor.write_item(w.space, w.a).await;
        let reply = who.ask(w.space, item).await;
        assert_eq!(
            reply.status,
            StatusCode::CREATED,
            "{name}: {:?}",
            reply.json()
        );
        let body = reply.json();
        assert_eq!(body["itemId"], item.to_string());
        assert_eq!(body["requestedBy"], who.id.to_string());
        assert!(body["requestedAt"].is_i64());
    }
}

#[tokio::test]
async fn an_editor_a_viewer_and_an_outsider_may_not_ask() {
    let w = world().await;
    let item = w.editor.write_item(w.space, w.a).await;
    // Edit alone is not enough, and nor is viewing; a manager of another collection has no say
    // over this one.
    for (who, name) in [
        (&w.editor, "editor"),
        (&w.viewer, "viewer"),
        (&w.other, "other"),
    ] {
        let reply = who.ask(w.space, item).await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{name}");
    }
    // Someone outside the space learns nothing about it.
    let reply = w.outsider.ask(w.space, item).await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    assert!(w.rig.requests.0.lock().expect("the lock").is_empty());
}

#[tokio::test]
async fn an_item_of_another_space_or_one_that_isnt_there_is_refused() {
    let w = world().await;
    // The owner of a second space has an item there, in a collection they edit.
    let c = CollectionId(Uuid::new_v4());
    let second = w
        .rig
        .seed(
            &[(w.editor.id, SpaceRole::Owner)],
            &[c],
            &[(c, w.editor.id, CollectionPermission::Edit)],
        )
        .await;
    let foreign = w.editor.write_item(second, c).await;
    // Ask about it through the first space, of which the owner is the owner.
    assert_eq!(
        w.owner.ask(w.space, foreign).await.status,
        StatusCode::NOT_FOUND
    );
    // Clearing what isn't an item of this space is fine for someone who may tidy up: there is
    // nothing to learn from it, and nothing is removed.
    assert_eq!(
        w.owner.clear(w.space, foreign).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        w.owner.ask(w.space, Uuid::new_v4()).await.status,
        StatusCode::NOT_FOUND
    );
    // A personal item is not a space's either.
    assert!(w.rig.requests.0.lock().expect("the lock").is_empty());
    // Ids that aren't ids.
    let bad = w
        .owner
        .call(
            "POST",
            &format!(
                "/kem/v1/spaces/{}/items/not-an-id/change-password-request",
                w.space
            ),
            None,
        )
        .await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_second_ask_keeps_the_first_and_nudges_nobody_again() {
    let w = world().await;
    let item = w.editor.write_item(w.space, w.a).await;
    let first = w.manager.ask(w.space, item).await;
    assert_eq!(first.status, StatusCode::CREATED);
    let again = w.manager.ask(w.space, item).await;
    assert_eq!(again.status, StatusCode::OK);
    assert_eq!(again.json(), first.json());
    // Another manager's ask finds the first, with its asker.
    let theirs = w.owner.ask(w.space, item).await;
    assert_eq!(theirs.status, StatusCode::OK);
    assert_eq!(theirs.json()["requestedBy"], w.manager.id.to_string());
    assert_eq!(w.rig.requests.0.lock().expect("the lock").len(), 1);
    // One request, one event.
    let asked: Vec<_> = w
        .rig
        .app
        .store
        .events()
        .into_iter()
        .filter(|e| e.action == "space.change-password-request")
        .collect();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].actor, Some(w.manager.id));
    assert_eq!(asked[0].target, Some(format!("{}/{item}", w.space)));
}

#[tokio::test]
async fn editors_of_the_collection_get_a_nudge_and_nobody_else() {
    let w = world().await;
    let item = w.editor.write_item(w.space, w.a).await;
    let mut heard = w.rig.app.hub.subscribe();
    let reply = w.owner.ask(w.space, item).await;
    assert_eq!(reply.status, StatusCode::CREATED);
    let mut nudged = BTreeSet::new();
    while let Ok(owner) = heard.try_recv() {
        match owner {
            Owner::User(user) => {
                nudged.insert(user);
            }
            Owner::Space(_) => panic!("a space's members aren't all told"),
        }
    }
    // The manager and the editor edit the collection; the viewer, the member of the other
    // collection and the owner and admin, with no grant, don't.
    assert_eq!(nudged, BTreeSet::from([w.manager.id, w.editor.id]));
    // A repeat, a refusal and a clearing tell nobody.
    assert_eq!(w.owner.ask(w.space, item).await.status, StatusCode::OK);
    assert_eq!(
        w.viewer.ask(w.space, item).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        w.editor.clear(w.space, item).await.status,
        StatusCode::NO_CONTENT
    );
    assert!(heard.try_recv().is_err());
}

#[tokio::test]
async fn editors_managers_owners_and_admins_clear_and_the_rest_may_not() {
    let w = world().await;
    let item = w.editor.write_item(w.space, w.a).await;
    for (who, name, allowed) in [
        (&w.editor, "editor", true),
        (&w.manager, "manager", true),
        (&w.owner, "owner", true),
        (&w.admin, "admin", true),
        (&w.viewer, "viewer", false),
        (&w.other, "other", false),
    ] {
        assert_eq!(
            w.manager.ask(w.space, item).await.status,
            StatusCode::CREATED,
            "{name}"
        );
        let reply = who.clear(w.space, item).await;
        if allowed {
            assert_eq!(reply.status, StatusCode::NO_CONTENT, "{name}");
            assert!(w.rig.requests.0.lock().expect("the lock").is_empty());
        } else {
            assert_eq!(reply.status, StatusCode::FORBIDDEN, "{name}");
            assert_eq!(w.rig.requests.0.lock().expect("the lock").len(), 1);
            w.manager.clear(w.space, item).await;
        }
    }
    let outsider = w.outsider.clear(w.space, item).await;
    assert_eq!(outsider.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn clearing_is_repeatable_and_a_cleared_item_can_be_asked_for_again() {
    let w = world().await;
    let item = w.editor.write_item(w.space, w.a).await;
    // Nothing to clear is still 204.
    assert_eq!(
        w.editor.clear(w.space, item).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        w.manager.ask(w.space, item).await.status,
        StatusCode::CREATED
    );
    assert_eq!(
        w.editor.clear(w.space, item).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        w.editor.clear(w.space, item).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        w.manager.ask(w.space, item).await.status,
        StatusCode::CREATED
    );
    // Only the clearing that removed a request is an event.
    let cleared = w
        .rig
        .app
        .store
        .events()
        .into_iter()
        .filter(|e| e.action == "space.change-password-clear")
        .count();
    assert_eq!(cleared, 1);
}

#[tokio::test]
async fn a_member_sees_the_requests_on_the_collections_they_hold() {
    let w = world().await;
    let in_a = w.editor.write_item(w.space, w.a).await;
    let in_b = w.other.write_item(w.space, w.b).await;
    assert_eq!(w.owner.ask(w.space, in_a).await.status, StatusCode::CREATED);
    assert_eq!(w.owner.ask(w.space, in_b).await.status, StatusCode::CREATED);
    // Owners and admins see all, in the order they were made (the fake clock stands still, so
    // the item id breaks the tie).
    let mut both = vec![in_a.to_string(), in_b.to_string()];
    both.sort();
    assert_eq!(w.owner.seen(w.space).await, both);
    assert_eq!(w.admin.seen(w.space).await, both);
    // Others see what their grants reach.
    assert_eq!(w.editor.seen(w.space).await, vec![in_a.to_string()]);
    assert_eq!(w.viewer.seen(w.space).await, vec![in_a.to_string()]);
    assert_eq!(w.manager.seen(w.space).await, vec![in_a.to_string()]);
    assert_eq!(w.other.seen(w.space).await, vec![in_b.to_string()]);
    // Someone outside the space has no such list.
    assert_eq!(w.outsider.list(w.space).await.status, StatusCode::NOT_FOUND);
    // The shape: itemId, requestedAt and requestedBy, nothing else.
    let reply = w.editor.list(w.space).await;
    let first = &reply.json()["requests"][0];
    let mut keys: Vec<&str> = first
        .as_object()
        .expect("an object")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(keys, ["itemId", "requestedAt", "requestedBy"]);
}

#[tokio::test]
async fn a_request_moves_with_its_item_and_goes_when_the_item_is_deleted() {
    let w = world().await;
    let item = w.editor.write_item(w.space, w.a).await;
    assert_eq!(w.owner.ask(w.space, item).await.status, StatusCode::CREATED);
    // The editor deletes the item: nobody is shown a request for it, and it can't be asked for.
    let deleted = w
        .editor
        .client
        .send(
            "PUT",
            &format!("/kem/v1/items/{item}"),
            Req {
                access_token: Some(w.editor.session.access_token.as_str()),
                headers: vec![("if-match", "1".to_owned())],
                body: Some(json!({
                    "id": item.to_string(),
                    "owner": format!("space:{}", w.space),
                    "kind": "login",
                    "format": "kem1",
                    "revision": 2,
                    "keyVersion": 1,
                    "deleted": true,
                    "collectionId": w.a.0.to_string(),
                })),
                ..Req::default()
            },
        )
        .await;
    assert_eq!(deleted.status, StatusCode::OK, "{:?}", deleted.json());
    assert!(w.owner.seen(w.space).await.is_empty());
    assert_eq!(
        w.manager.ask(w.space, item).await.status,
        StatusCode::NOT_FOUND
    );
}

/// A request in the map, as one the store keeps for an item that is gone.
fn plant(rig: &Rig, space: SpaceId, item: Uuid, by: UserId) {
    let request = ChangePasswordRequest {
        id: Uuid::new_v4(),
        space,
        item: ItemId(item),
        requested_by: by,
        requested_at: OffsetDateTime::UNIX_EPOCH,
    };
    rig.requests
        .0
        .lock()
        .expect("the lock")
        .insert((space, ItemId(item)), request);
}

#[tokio::test]
async fn a_request_left_on_a_gone_item_is_cleared_by_those_who_may_tidy_up() {
    let w = world().await;
    let item = w.editor.write_item(w.space, w.a).await;
    assert_eq!(
        w.manager.ask(w.space, item).await.status,
        StatusCode::CREATED
    );
    w.editor.delete_item(w.space, w.a, item).await;
    // The request is still there (the fake store of requests is not the SQL one that drops it),
    // and a viewer, who edits nothing and didn't ask, may not touch it; an outsider has no space.
    assert_eq!(
        w.viewer.clear(w.space, item).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        w.outsider.clear(w.space, item).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(w.rig.requests.0.lock().expect("the lock").len(), 1);
    // Someone with edit on a collection of the space, though not the item's, may.
    assert_eq!(
        w.other.clear(w.space, item).await.status,
        StatusCode::NO_CONTENT
    );
    assert!(w.rig.requests.0.lock().expect("the lock").is_empty());

    // The requester may clear their own, even without edit on anything.
    plant(&w.rig, w.space, item, w.viewer.id);
    assert_eq!(
        w.viewer.clear(w.space, item).await.status,
        StatusCode::NO_CONTENT
    );
    assert!(w.rig.requests.0.lock().expect("the lock").is_empty());
    // An Owner or Admin may, and repeating is fine.
    plant(&w.rig, w.space, item, w.manager.id);
    assert_eq!(
        w.admin.clear(w.space, item).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        w.owner.clear(w.space, item).await.status,
        StatusCode::NO_CONTENT
    );
    // Nobody can ask for a deleted item.
    assert_eq!(
        w.manager.ask(w.space, item).await.status,
        StatusCode::NOT_FOUND
    );
    // A clearing that removed a request is the one event.
    let cleared = w
        .rig
        .app
        .store
        .events()
        .into_iter()
        .filter(|e| e.action == "space.change-password-clear")
        .count();
    assert_eq!(cleared, 3);
}

#[tokio::test]
async fn a_space_holds_at_most_1000_open_requests() {
    let w = world().await;
    let (item, next) = (
        w.editor.write_item(w.space, w.a).await,
        w.editor.write_item(w.space, w.a).await,
    );
    plant(&w.rig, w.space, item, w.manager.id);
    for _ in 0..999 {
        plant(&w.rig, w.space, Uuid::new_v4(), w.manager.id);
    }
    // A repeat ask of an item that has one is no new request.
    assert_eq!(w.owner.ask(w.space, item).await.status, StatusCode::OK);
    let over = w.owner.ask(w.space, next).await;
    assert_eq!(over.status, StatusCode::CONFLICT, "{:?}", over.json());
    assert_eq!(
        over.json()["type"],
        "urn:kemlock:problem:too-many-change-password-requests"
    );
    assert_eq!(over.json()["limit"], 1000);
    assert_eq!(w.rig.requests.0.lock().expect("the lock").len(), 1000);
    // Another space has its own count, and clearing one makes room.
    let c = CollectionId(Uuid::new_v4());
    let second = w
        .rig
        .seed(
            &[(w.editor.id, SpaceRole::Owner)],
            &[c],
            &[(c, w.editor.id, CollectionPermission::Edit)],
        )
        .await;
    let theirs = w.editor.write_item(second, c).await;
    assert_eq!(
        w.editor.ask(second, theirs).await.status,
        StatusCode::CREATED
    );
    assert_eq!(
        w.editor.clear(w.space, item).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(w.owner.ask(w.space, next).await.status, StatusCode::CREATED);
}

#[tokio::test]
async fn an_account_makes_at_most_120_writes_an_hour() {
    let w = world().await;
    let item = w.editor.write_item(w.space, w.a).await;
    for n in 0..120 {
        let reply = w.manager.clear(w.space, item).await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT, "write {n}");
    }
    let over = w.manager.clear(w.space, item).await;
    assert_eq!(over.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(over.header("retry-after").is_some());
    // Another account has its own count.
    assert_eq!(
        w.editor.clear(w.space, item).await.status,
        StatusCode::NO_CONTENT
    );
}

#[tokio::test]
async fn the_requests_and_the_report_data_share_one_budget_of_120_writes_an_hour() {
    let w = world().await;
    let item = w.editor.write_item(w.space, w.a).await;
    for n in 0..119 {
        let reply = w.owner.clear(w.space, item).await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT, "write {n}");
    }
    // The 120th, of the other kind, is the last.
    let last = w.owner.put_meta(w.space, &[1; 30], 1, 0).await;
    assert_eq!(last.status, StatusCode::OK, "{:?}", last.json());
    assert_eq!(
        w.owner.clear(w.space, item).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        w.owner.put_meta(w.space, &[2; 30], 1, 1).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    // Reads are not writes, and another account has its own count.
    assert_eq!(w.owner.get_meta(w.space).await.status, StatusCode::OK);
    assert_eq!(
        w.admin.put_meta(w.space, &[3; 30], 1, 1).await.status,
        StatusCode::OK
    );
}

#[test]
fn the_document_lists_the_three_routes() {
    let document = serde_json::to_value(ChangePasswordApiDoc::openapi()).expect("a document");
    let item = &document["paths"]["/kem/v1/spaces/{id}/items/{item}/change-password-request"];
    assert!(item["post"].is_object());
    assert!(item["delete"].is_object());
    let list = &document["paths"]["/kem/v1/spaces/{id}/change-password-requests"];
    assert!(list["get"].is_object());
    for schema in ["ChangePasswordRequestDto", "ChangePasswordRequestsDto"] {
        assert!(
            document["components"]["schemas"][schema].is_object(),
            "{schema}"
        );
    }
}

fn meta_uri(space: SpaceId) -> String {
    format!("/kem/v1/spaces/{space}/report-meta")
}

impl Person {
    async fn put_meta(
        &self,
        space: SpaceId,
        sealed: &[u8],
        key_version: u32,
        expected: u64,
    ) -> Reply {
        self.call(
            "PUT",
            &meta_uri(space),
            Some(json!({
                "sealed": b64(sealed),
                "keyVersion": key_version,
                "expectedRevision": expected,
            })),
        )
        .await
    }

    async fn get_meta(&self, space: SpaceId) -> Reply {
        self.call("GET", &meta_uri(space), None).await
    }
}

#[tokio::test]
async fn a_space_with_no_report_data_reads_as_revision_zero() {
    let w = world().await;
    for who in [&w.owner, &w.editor, &w.viewer] {
        let reply = who.get_meta(w.space).await;
        assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.json());
        let body = reply.json();
        assert_eq!(body["revision"], 0);
        assert!(body["sealed"].is_null());
        assert!(body["keyVersion"].is_null());
    }
    assert_eq!(
        w.outsider.get_meta(w.space).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        w.outsider.get_meta(SpaceId::random()).await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn an_owner_and_an_admin_write_the_data_and_every_member_reads_it() {
    let w = world().await;
    let first = w.owner.put_meta(w.space, &[7; 40], 1, 0).await;
    assert_eq!(first.status, StatusCode::OK, "{:?}", first.json());
    assert_eq!(first.json()["revision"], 1);
    let second = w.admin.put_meta(w.space, &[8; 50], 1, 1).await;
    assert_eq!(second.status, StatusCode::OK, "{:?}", second.json());
    assert_eq!(second.json()["revision"], 2);
    for who in [&w.owner, &w.manager, &w.editor, &w.viewer, &w.other] {
        let body = who.get_meta(w.space).await.json();
        assert_eq!(body["revision"], 2);
        assert_eq!(body["sealed"], b64(&[8; 50]));
        assert_eq!(body["keyVersion"], 1);
        assert!(body["updatedAt"].is_i64());
    }
}

#[tokio::test]
async fn only_an_owner_or_admin_writes_and_an_outsider_has_no_such_space() {
    let w = world().await;
    for (who, name) in [
        (&w.manager, "manager"),
        (&w.editor, "editor"),
        (&w.viewer, "viewer"),
    ] {
        let reply = who.put_meta(w.space, &[1; 30], 1, 0).await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{name}");
    }
    let outsider = w.outsider.put_meta(w.space, &[1; 30], 1, 0).await;
    assert_eq!(outsider.status, StatusCode::NOT_FOUND);
    assert!(w.rig.metas.0.lock().expect("the lock").is_empty());
}

#[tokio::test]
async fn a_write_over_another_revision_is_refused_with_the_current_one() {
    let w = world().await;
    assert_eq!(
        w.owner.put_meta(w.space, &[1; 30], 1, 0).await.status,
        StatusCode::OK
    );
    // The same admin write twice: the second names a revision that has moved.
    let again = w.admin.put_meta(w.space, &[2; 30], 1, 0).await;
    assert_eq!(again.status, StatusCode::CONFLICT);
    assert_eq!(again.json()["currentRevision"], 1);
    let ahead = w.admin.put_meta(w.space, &[2; 30], 1, 5).await;
    assert_eq!(ahead.status, StatusCode::CONFLICT);
    assert_eq!(ahead.json()["currentRevision"], 1);
    // Nothing was replaced.
    assert_eq!(
        w.admin.get_meta(w.space).await.json()["sealed"],
        b64(&[1; 30])
    );
}

#[tokio::test]
async fn the_data_must_be_sealed_under_the_current_space_key_and_fit() {
    let w = world().await;
    let old = w.owner.put_meta(w.space, &[1; 30], 2, 0).await;
    assert_eq!(old.status, StatusCode::CONFLICT);
    assert_eq!(old.json()["currentKeyVersion"], 1);

    assert_eq!(
        w.owner.put_meta(w.space, &[], 1, 0).await.status,
        StatusCode::BAD_REQUEST
    );
    let big = w
        .owner
        .put_meta(w.space, &vec![1; 64 * 1024 + 1], 1, 0)
        .await;
    assert_eq!(big.status, StatusCode::BAD_REQUEST);
    let bad = w
        .owner
        .call(
            "PUT",
            &meta_uri(w.space),
            Some(json!({"sealed": "not base64!", "keyVersion": 1, "expectedRevision": 0})),
        )
        .await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);
    let unknown = w
        .owner
        .call(
            "PUT",
            &meta_uri(w.space),
            Some(json!({"sealed": b64(&[1; 30]), "keyVersion": 1, "expectedRevision": 0, "x": 1})),
        )
        .await;
    assert_eq!(unknown.status, StatusCode::BAD_REQUEST);
    // Exactly 64 KiB is allowed.
    let full = w.owner.put_meta(w.space, &vec![1; 64 * 1024], 1, 0).await;
    assert_eq!(full.status, StatusCode::OK, "{:?}", full.json());
}

#[tokio::test]
async fn a_space_waiting_for_new_keys_takes_no_report_data() {
    let w = world().await;
    let now = OffsetDateTime::UNIX_EPOCH;
    let mut paused = SpaceChanges::new(w.space);
    paused.space = Some(Space {
        id: w.space,
        name: vec![1; 32],
        key_version: 1,
        keys_pending_since: Some(now),
        created_at: now,
        updated_at: now,
    });
    w.rig
        .spaces
        .apply(paused)
        .await
        .expect("the space is paused");
    let reply = w.owner.put_meta(w.space, &[1; 30], 1, 0).await;
    assert_eq!(reply.status, StatusCode::LOCKED, "{:?}", reply.json());
    // Reading still works.
    assert_eq!(w.viewer.get_meta(w.space).await.status, StatusCode::OK);
}

#[tokio::test]
async fn a_write_of_report_data_is_an_event_without_content() {
    let w = world().await;
    assert_eq!(
        w.owner.put_meta(w.space, &[9; 30], 1, 0).await.status,
        StatusCode::OK
    );
    let events: Vec<_> = w
        .rig
        .app
        .store
        .events()
        .into_iter()
        .filter(|e| e.action == "space.report-meta.put")
        .collect();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].actor, Some(w.owner.id));
    assert_eq!(events[0].target, Some(w.space.to_string()));
    // A refused write is none.
    assert_eq!(
        w.editor.put_meta(w.space, &[9; 30], 1, 1).await.status,
        StatusCode::FORBIDDEN
    );
    let count = w
        .rig
        .app
        .store
        .events()
        .into_iter()
        .filter(|e| e.action == "space.report-meta.put")
        .count();
    assert_eq!(count, 1);
}

#[test]
fn the_document_lists_the_report_data_routes() {
    let document = serde_json::to_value(ReportMetaApiDoc::openapi()).expect("a document");
    let path = &document["paths"]["/kem/v1/spaces/{id}/report-meta"];
    assert!(path["get"].is_object());
    assert!(path["put"].is_object());
    for schema in ["PutReportMetaRequest", "ReportMetaDto"] {
        assert!(
            document["components"]["schemas"][schema].is_object(),
            "{schema}"
        );
    }
}
