mod fakes;

use fakes::*;
use kemlock_app::ports::{Clock, DeviceRepo, RefreshToken, StoreError, TokenRepo, TokenSigner};
use kemlock_app::{AppError, REUSE_GRACE, SignedIn, TokenPair};
use kemlock_domain::{DeviceId, UserId};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use time::{Duration, OffsetDateTime};

const EMAIL: &str = "sam@example.org";
const JKT: &str = "jkt-1";

async fn signed_in() -> (World, UserId, TokenPair) {
    let world = World::new().with_signups();
    let user = make_user(&world, EMAIL).await;
    let SignedIn::Tokens(tokens) = sign_in_with(&world, EMAIL, &PASSWORD, device("Pixel"), JKT)
        .await
        .expect("signs in")
    else {
        panic!("tokens expected");
    };
    (world, user, tokens)
}

#[tokio::test]
async fn a_refresh_rotates_the_token_and_keeps_the_family() {
    let (world, user, first) = signed_in().await;
    world.env.clock.advance(Duration::minutes(9));

    let second = world
        .refresh()
        .execute(&first.refresh_token, JKT)
        .await
        .expect("the refresh works");
    assert_ne!(second.refresh_token, first.refresh_token);
    assert_ne!(second.access_token, first.access_token);
    assert_eq!(second.user, user);
    assert_eq!(second.device, first.device);
    assert!(second.access_expires_at > first.access_expires_at);

    // The old token is kept as used; the new one is of the same family.
    let rows = world.store.refresh_tokens();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].family, rows[1].family);
    assert_eq!(rows.iter().filter(|t| t.used_at.is_some()).count(), 1);

    // And the new token rotates again.
    world
        .refresh()
        .execute(&second.refresh_token, JKT)
        .await
        .expect("the next refresh works");
}

#[tokio::test]
async fn a_refresh_token_used_twice_revokes_the_whole_family_and_the_device() {
    let (world, user, first) = signed_in().await;
    let second = world
        .refresh()
        .execute(&first.refresh_token, JKT)
        .await
        .expect("the first use works");

    // The device uses the successor, and the copy of the first token comes back after the grace.
    let third = world
        .refresh()
        .execute(&second.refresh_token, JKT)
        .await
        .expect("the successor works");
    world.env.clock.advance(REUSE_GRACE + Duration::seconds(1));
    let reuse = world.refresh().execute(&first.refresh_token, JKT).await;
    assert_eq!(reuse, Err(AppError::SessionEnded("refresh-token-reuse")));
    assert!(world.store.refresh_tokens().is_empty());
    // The device is no longer bound to its key, which open live sockets notice.
    let device = DeviceRepo::get(&world.store, first.device)
        .await
        .expect("get")
        .expect("the device is kept");
    assert_eq!(device.dpop_jkt, None);

    // The newest token, which the legitimate device holds, is dead too.
    let after = world.refresh().execute(&third.refresh_token, JKT).await;
    assert_eq!(after, Err(AppError::Unauthorized));
    assert!(
        world
            .store
            .events()
            .iter()
            .any(|e| e.action == "auth.refresh_reuse" && e.actor == Some(user))
    );
}

#[tokio::test]
async fn a_refresh_token_from_another_key_is_refused_and_ends_the_family() {
    let (world, _user, first) = signed_in().await;
    let stolen = world
        .refresh()
        .execute(&first.refresh_token, "jkt-thief")
        .await;
    assert_eq!(stolen, Err(AppError::SessionEnded("dpop-key-mismatch")));
    assert!(world.store.refresh_tokens().is_empty());
}

#[tokio::test]
async fn a_refresh_token_expires_after_thirty_days() {
    let (world, _user, first) = signed_in().await;
    world.env.clock.advance(Duration::days(30));
    assert_eq!(
        world.refresh().execute(&first.refresh_token, JKT).await,
        Err(AppError::SessionEnded("expired"))
    );
}

#[tokio::test]
async fn a_token_that_isnt_one_is_unauthorized() {
    let (world, _user, _first) = signed_in().await;
    let unknown = kemlock_app::b64url::encode(&[7u8; 32]);
    for garbage in ["", "not base64!", "AAAA", unknown.as_str()] {
        assert_eq!(
            world.refresh().execute(garbage, JKT).await,
            Err(AppError::Unauthorized),
            "{garbage:?}"
        );
    }
}

#[tokio::test]
async fn a_token_whose_device_is_gone_ends_the_session() {
    let (world, user, _first) = signed_in().await;
    let raw = [3u8; 32];
    let now = world.env.now();
    TokenRepo::insert(
        &world.store,
        &RefreshToken {
            hash: kemlock_crypto::hash::sha256(&raw),
            family: uuid::Uuid::from_u128(1),
            user,
            device: kemlock_domain::DeviceId::random(),
            security_stamp: world
                .store
                .user(user)
                .expect("the user exists")
                .security_stamp,
            created_at: now,
            expires_at: now + Duration::days(1),
            used_at: None,
            successor_salt: None,
        },
    )
    .await
    .expect("inserts");
    assert_eq!(
        world
            .refresh()
            .execute(&kemlock_app::b64url::encode(&raw), JKT)
            .await,
        Err(AppError::SessionEnded("signed-out"))
    );
}

#[tokio::test]
async fn the_new_access_token_authenticates_with_the_same_key() {
    let (world, user, first) = signed_in().await;
    let second = world
        .refresh()
        .execute(&first.refresh_token, JKT)
        .await
        .expect("the refresh works");
    let actor = world
        .authenticate()
        .execute(&second.access_token, JKT)
        .await
        .expect("authenticates");
    assert_eq!(actor.user, user);
    assert_eq!(actor.device, first.device);
}

#[tokio::test]
async fn a_rotation_that_loses_the_race_with_a_revocation_leaves_no_live_token() {
    let (world, user, first) = signed_in().await;
    let raw = kemlock_app::b64url::decode(&first.refresh_token).expect("base64url");

    // Two requests carry the same refresh token. The first one's take wins: the token is used.
    let winner = TokenRepo::take(
        &world.store,
        kemlock_crypto::hash::sha256(&raw),
        world.env.now(),
        [1; 32],
    )
    .await
    .expect("take")
    .expect("the token exists");
    assert_eq!(winner.used_at, None, "the winner sees it unused");

    // A copy of it from another key revokes the whole family.
    assert_eq!(
        world
            .refresh()
            .execute(&first.refresh_token, "jkt-thief")
            .await,
        Err(AppError::SessionEnded("refresh-token-reuse"))
    );

    // Only now does the winner issue its successor, in the family that was just revoked. It
    // must not leave a usable token behind, or reuse detection would have been defeated.
    let account = world.store.user(user).expect("the user exists");
    let device = DeviceRepo::get(&world.store, first.device)
        .await
        .expect("get")
        .expect("the device exists");
    let issued = world
        .sessions()
        .issue(
            &account,
            &device,
            JKT,
            Some(kemlock_app::Continued {
                family: winner.family,
                signed_in_at: world.env.now(),
                token: [8; 32],
            }),
        )
        .await;
    assert_eq!(
        issued.map(|_| ()),
        Err(AppError::SessionEnded("refresh-token-reuse"))
    );
    assert!(world.store.refresh_tokens().is_empty());
}

#[tokio::test]
async fn a_refresh_after_a_security_stamp_change_is_refused_and_ends_the_family() {
    let (world, user, first) = signed_in().await;
    // A password change: the account's stamp moves on.
    let mut account = world.store.user(user).expect("the user exists");
    account.security_stamp = uuid::Uuid::from_u128(0xc0ffee);
    world.store.put_user(account);

    // The access token is already refused by `authenticate`; the refresh token must not carry
    // the session over the change either, or the old session would renew itself for 30 days.
    assert_eq!(
        world.refresh().execute(&first.refresh_token, JKT).await,
        Err(AppError::SessionEnded("security-stamp-changed"))
    );
    assert!(world.store.refresh_tokens().is_empty());
    assert!(
        world
            .store
            .events()
            .iter()
            .any(|e| e.action == "auth.refresh_stamp_changed" && e.actor == Some(user))
    );

    // Signing in again after the change works, with a token of the new stamp.
    let SignedIn::Tokens(again) = sign_in_with(&world, EMAIL, &PASSWORD, device("Pixel"), JKT)
        .await
        .expect("signs in")
    else {
        panic!("tokens expected");
    };
    world
        .refresh()
        .execute(&again.refresh_token, JKT)
        .await
        .expect("a token of the new stamp refreshes");
}

#[tokio::test]
async fn every_refresh_token_carries_the_stamp_of_its_account() {
    let (world, user, first) = signed_in().await;
    let stamp = world
        .store
        .user(user)
        .expect("the user exists")
        .security_stamp;
    let second = world
        .refresh()
        .execute(&first.refresh_token, JKT)
        .await
        .expect("the refresh works");
    assert!(
        world
            .store
            .refresh_tokens()
            .iter()
            .all(|t| t.security_stamp == stamp)
    );
    assert_eq!(world.store.refresh_tokens().len(), 2);
    assert_ne!(second.refresh_token, first.refresh_token);
}

#[tokio::test]
async fn a_disabled_account_cannot_refresh_even_with_its_stamp_unchanged() {
    let (world, user, first) = signed_in().await;
    // The stamp stays what it was: the flag alone must stop the refresh.
    world.store.set_account_disabled(user, true);

    let result = world.refresh().execute(&first.refresh_token, JKT).await;
    assert_eq!(result, Err(AppError::SessionEnded("account-disabled")));
    assert!(
        world.store.refresh_tokens().is_empty(),
        "the family is revoked"
    );
    assert!(
        world
            .store
            .events()
            .iter()
            .any(|e| e.action == "auth.refresh_disabled" && e.actor == Some(user))
    );

    // Enabling the account doesn't bring the session back: the device signs in again.
    world.store.set_account_disabled(user, false);
    let again = world.refresh().execute(&first.refresh_token, JKT).await;
    assert_eq!(again, Err(AppError::Unauthorized));
}

#[tokio::test]
async fn an_account_whose_deletion_is_pending_cannot_refresh() {
    let (world, user, first) = signed_in().await;
    world.store.set_erasure_pending(user, true);

    let result = world.refresh().execute(&first.refresh_token, JKT).await;
    assert_eq!(result, Err(AppError::SessionEnded("account-being-deleted")));
    assert!(
        world.store.refresh_tokens().is_empty(),
        "the family is revoked"
    );
}

#[tokio::test]
async fn a_refresh_keeps_the_time_of_the_sign_in_it_descends_from() {
    let (world, _user, first) = signed_in().await;
    let signed_in_at = world.env.now();
    let claims = world
        .signer
        .verify(&first.access_token, world.env.now())
        .expect("the access token verifies");
    assert_eq!(claims.auth_time, signed_in_at);

    // Two refreshes, 9 minutes apart: each token is young, the sign-in is not.
    world.env.clock.advance(Duration::minutes(9));
    let second = world
        .refresh()
        .execute(&first.refresh_token, JKT)
        .await
        .expect("the first refresh works");
    world.env.clock.advance(Duration::minutes(9));
    let third = world
        .refresh()
        .execute(&second.refresh_token, JKT)
        .await
        .expect("the second refresh works");
    let claims = world
        .signer
        .verify(&third.access_token, world.env.now())
        .expect("the access token verifies");
    assert_eq!(claims.issued_at, world.env.now());
    assert_eq!(claims.auth_time, signed_in_at);
}

/// A device store that ends the device's session (clears its key) in the middle of a refresh:
/// after the refresh read the device, before it wrote anything back.
#[derive(Clone)]
struct EndsTheSession(FakeStore);

impl DeviceRepo for EndsTheSession {
    async fn get(
        &self,
        id: kemlock_domain::DeviceId,
    ) -> Result<Option<kemlock_domain::Device>, kemlock_app::ports::StoreError> {
        let read = self.0.get(id).await?;
        if let Some(mut device) = read.clone() {
            device.dpop_jkt = None;
            self.0.upsert(&device).await?;
        }
        Ok(read)
    }

    async fn upsert(
        &self,
        device: &kemlock_domain::Device,
    ) -> Result<(), kemlock_app::ports::StoreError> {
        self.0.upsert(device).await
    }

    async fn list(
        &self,
        user: UserId,
    ) -> Result<Vec<kemlock_domain::Device>, kemlock_app::ports::StoreError> {
        self.0.list(user).await
    }

    async fn remove(
        &self,
        id: kemlock_domain::DeviceId,
    ) -> Result<(), kemlock_app::ports::StoreError> {
        self.0.remove(id).await
    }
}

#[tokio::test]
async fn a_refresh_racing_the_end_of_a_session_does_not_put_the_devices_key_back() {
    let (world, _user, first) = signed_in().await;
    let racing = kemlock_app::Refresh {
        users: world.store.clone(),
        sessions: kemlock_app::Sessions {
            devices: EndsTheSession(world.store.clone()),
            tokens: world.store.clone(),
            signer: world.signer.clone(),
            env: world.env.clone(),
            events: world.store.clone(),
            two_factor: world.store.clone(),
            config: world.config,
        },
    };
    let result = racing.execute(&first.refresh_token, JKT).await;
    assert_eq!(
        result.map(|_| ()),
        Err(AppError::SessionEnded("signed-out"))
    );

    // The key the session end cleared stays cleared, and no new token was issued.
    let device = DeviceRepo::get(&world.store, first.device)
        .await
        .expect("get")
        .expect("the device is kept");
    assert_eq!(device.dpop_jkt, None);
    assert!(world.store.refresh_tokens().is_empty());
}

/// Renews with `token` from the device's key, expecting it to work.
async fn renew(world: &World, token: &str) -> TokenPair {
    world
        .refresh()
        .execute(token, JKT)
        .await
        .expect("the refresh works")
}

/// Expects `token` to be reuse, which ends the session.
async fn expect_reuse(world: &World, token: &str) {
    assert_eq!(
        world.refresh().execute(token, JKT).await.map(|_| ()),
        Err(AppError::SessionEnded("refresh-token-reuse"))
    );
    assert!(world.store.refresh_tokens().is_empty());
}

fn reuse_was_recorded(world: &World) -> bool {
    world
        .store
        .events()
        .iter()
        .any(|e| e.action == "auth.refresh_reuse")
}

#[tokio::test]
async fn renewals_within_the_grace_get_the_same_successor() {
    // Two renewals racing, or one retried at once: whichever answer is kept, it is the token.
    let (world, _user, first) = signed_in().await;
    let one = renew(&world, &first.refresh_token).await;
    world.env.clock.advance(REUSE_GRACE - Duration::seconds(1));
    let other = renew(&world, &first.refresh_token).await;
    assert_eq!(other.refresh_token, one.refresh_token);
    assert_eq!(other.refresh_expires_at, one.refresh_expires_at);
    assert_eq!(world.store.refresh_tokens().len(), 2);
    renew(&world, &one.refresh_token).await;
    assert!(!reuse_was_recorded(&world));
}

#[tokio::test]
async fn two_renewals_at_once_leave_one_successor() {
    let (world, _user, first) = signed_in().await;
    let renewal = world.refresh();
    let (one, other) = tokio::join!(
        renewal.execute(&first.refresh_token, JKT),
        renewal.execute(&first.refresh_token, JKT)
    );
    assert_eq!(
        one.expect("works").refresh_token,
        other.expect("works").refresh_token
    );
    assert_eq!(world.store.refresh_tokens().len(), 2);
}

#[tokio::test]
async fn a_used_token_within_the_grace_gets_its_successor_even_once_used() {
    let (world, _user, first) = signed_in().await;
    let second = renew(&world, &first.refresh_token).await;
    let third = renew(&world, &second.refresh_token).await;
    let again = renew(&world, &first.refresh_token).await;
    assert_eq!(again.refresh_token, second.refresh_token);
    // No second chain: that successor leads to the same next token.
    let next = renew(&world, &again.refresh_token).await;
    assert_eq!(next.refresh_token, third.refresh_token);
    assert_eq!(world.store.refresh_tokens().len(), 3);
}

#[tokio::test]
async fn a_lost_answer_is_made_up_for_long_after_while_the_successor_is_unused() {
    let (world, _user, first) = signed_in().await;
    let lost = renew(&world, &first.refresh_token).await;
    world.env.clock.advance(Duration::days(3));

    let retried = renew(&world, &first.refresh_token).await;
    assert_ne!(retried.refresh_token, lost.refresh_token);
    let rows = world.store.refresh_tokens();
    assert!(rows.iter().all(|t| t.family == rows[0].family));
    assert!(!reuse_was_recorded(&world));
    // A retry of the retry joins it.
    let joined = renew(&world, &first.refresh_token).await;
    assert_eq!(joined.refresh_token, retried.refresh_token);
    // And that answer can be lost as well.
    world.env.clock.advance(Duration::days(1));
    let last = renew(&world, &first.refresh_token).await;
    assert_ne!(last.refresh_token, retried.refresh_token);
    renew(&world, &last.refresh_token).await;
}

#[tokio::test]
async fn a_replaced_successor_is_reuse() {
    // Someone holds it after all: two parties are on the chain.
    let (world, _user, first) = signed_in().await;
    let replaced = renew(&world, &first.refresh_token).await;
    world.env.clock.advance(REUSE_GRACE + Duration::seconds(1));
    let newer = renew(&world, &first.refresh_token).await;

    expect_reuse(&world, &replaced.refresh_token).await;
    assert_eq!(
        world.refresh().execute(&newer.refresh_token, JKT).await,
        Err(AppError::Unauthorized)
    );
}

#[tokio::test]
async fn a_copied_store_is_caught_whichever_side_renews_first() {
    // The thief has the token and the key. The device renews, then the thief, later: the
    // device's successor is retired, and its next renewal ends the session.
    let (world, _user, stolen) = signed_in().await;
    let devices = renew(&world, &stolen.refresh_token).await;
    world.env.clock.advance(Duration::hours(1));
    let thiefs = renew(&world, &stolen.refresh_token).await;
    expect_reuse(&world, &devices.refresh_token).await;
    assert_eq!(
        world.refresh().execute(&thiefs.refresh_token, JKT).await,
        Err(AppError::Unauthorized)
    );

    // The thief first and on: the device's copy is reuse once the thief has moved on.
    let (world, _user, stolen) = signed_in().await;
    let thiefs = renew(&world, &stolen.refresh_token).await;
    renew(&world, &thiefs.refresh_token).await;
    world.env.clock.advance(Duration::hours(1));
    expect_reuse(&world, &stolen.refresh_token).await;
}

#[tokio::test]
async fn a_late_retry_passes_every_other_check_and_needs_the_same_key() {
    let (world, user, first) = signed_in().await;
    renew(&world, &first.refresh_token).await;
    world.env.clock.advance(Duration::days(2));
    world.store.set_account_disabled(user, true);
    assert_eq!(
        world.refresh().execute(&first.refresh_token, JKT).await,
        Err(AppError::SessionEnded("account-disabled"))
    );

    let (world, _user, first) = signed_in().await;
    renew(&world, &first.refresh_token).await;
    world.env.clock.advance(Duration::days(30));
    assert_eq!(
        world.refresh().execute(&first.refresh_token, JKT).await,
        Err(AppError::SessionEnded("expired"))
    );

    let (world, _user, first) = signed_in().await;
    renew(&world, &first.refresh_token).await;
    world.env.clock.advance(Duration::days(2));
    assert_eq!(
        world
            .refresh()
            .execute(&first.refresh_token, "jkt-thief")
            .await,
        Err(AppError::SessionEnded("refresh-token-reuse"))
    );
    assert!(world.store.refresh_tokens().is_empty());
}

/// A token store in which the successor is used just after it is looked at.
#[derive(Clone)]
struct UsesTheSuccessor {
    store: FakeStore,
    successor: [u8; 32],
}

impl TokenRepo for UsesTheSuccessor {
    async fn insert(&self, token: &RefreshToken) -> Result<(), StoreError> {
        TokenRepo::insert(&self.store, token).await
    }

    async fn take(
        &self,
        hash: [u8; 32],
        now: OffsetDateTime,
        salt: [u8; 32],
    ) -> Result<Option<RefreshToken>, StoreError> {
        TokenRepo::take(&self.store, hash, now, salt).await
    }

    async fn find(&self, hash: [u8; 32]) -> Result<Option<RefreshToken>, StoreError> {
        let found = TokenRepo::find(&self.store, hash).await?;
        if hash == self.successor {
            TokenRepo::take(&self.store, hash, OffsetDateTime::UNIX_EPOCH, [6; 32]).await?;
        }
        Ok(found)
    }

    async fn replace_successor(
        &self,
        hash: [u8; 32],
        was: [u8; 32],
        salt: [u8; 32],
        retired: &RefreshToken,
        now: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        TokenRepo::replace_successor(&self.store, hash, was, salt, retired, now).await
    }

    async fn revoke_family(&self, family: uuid::Uuid) -> Result<(), StoreError> {
        TokenRepo::revoke_family(&self.store, family).await
    }

    async fn revoke_device(&self, device: DeviceId) -> Result<(), StoreError> {
        TokenRepo::revoke_device(&self.store, device).await
    }

    async fn device_tokens(&self, device: DeviceId) -> Result<Vec<RefreshToken>, StoreError> {
        TokenRepo::device_tokens(&self.store, device).await
    }
}

#[tokio::test]
async fn a_successor_used_while_it_is_being_replaced_is_reuse() {
    let (world, _user, first) = signed_in().await;
    let second = renew(&world, &first.refresh_token).await;
    world.env.clock.advance(REUSE_GRACE + Duration::seconds(1));
    let raw = kemlock_app::b64url::decode(&second.refresh_token).expect("base64url");
    let racing = kemlock_app::Refresh {
        users: world.store.clone(),
        sessions: kemlock_app::Sessions {
            devices: world.store.clone(),
            tokens: UsesTheSuccessor {
                store: world.store.clone(),
                successor: kemlock_crypto::hash::sha256(&raw),
            },
            signer: world.signer.clone(),
            env: world.env.clone(),
            events: world.store.clone(),
            two_factor: world.store.clone(),
            config: world.config,
        },
    };
    assert_eq!(
        racing.execute(&first.refresh_token, JKT).await.map(|_| ()),
        Err(AppError::SessionEnded("refresh-token-reuse"))
    );
    assert!(world.store.refresh_tokens().is_empty());
}

#[tokio::test]
async fn another_server_knows_nothing_of_a_refresh_token() {
    // Refresh tokens are not replicated: a federated replica holds the account and the device's
    // key but signs its own sessions, so a token of the home server presented there is unknown
    // and ends nothing.
    let (home, user, first) = signed_in().await;
    let replica = World::new();
    replica
        .store
        .put_user(home.store.user(user).expect("the user exists"));
    let device = DeviceRepo::get(&home.store, first.device)
        .await
        .expect("get")
        .expect("the device exists");
    DeviceRepo::upsert(&replica.store, &device)
        .await
        .expect("replicated");
    assert_eq!(
        replica.refresh().execute(&first.refresh_token, JKT).await,
        Err(AppError::Unauthorized)
    );
    assert!(!reuse_was_recorded(&replica));
    let kept = DeviceRepo::get(&replica.store, first.device)
        .await
        .expect("get")
        .expect("the device is kept");
    assert_eq!(kept.dpop_jkt.as_deref(), Some(JKT));
    renew(&home, &first.refresh_token).await;
}

#[tokio::test]
async fn a_used_token_from_another_key_is_reuse_within_the_grace() {
    let (world, _user, first) = signed_in().await;
    world
        .refresh()
        .execute(&first.refresh_token, JKT)
        .await
        .expect("the first use works");
    assert_eq!(
        world
            .refresh()
            .execute(&first.refresh_token, "jkt-thief")
            .await,
        Err(AppError::SessionEnded("refresh-token-reuse"))
    );
    assert!(world.store.refresh_tokens().is_empty());
    let device = DeviceRepo::get(&world.store, first.device)
        .await
        .expect("get")
        .expect("the device is kept");
    assert_eq!(device.dpop_jkt, None);
}

#[tokio::test]
async fn a_retry_within_the_grace_still_passes_every_other_check() {
    // Each of these happens between the first use and the retry.
    let (world, user, first) = signed_in().await;
    world
        .refresh()
        .execute(&first.refresh_token, JKT)
        .await
        .expect("the first use works");
    let mut account = world.store.user(user).expect("the user exists");
    account.security_stamp = uuid::Uuid::from_u128(0xc0ffee);
    world.store.put_user(account);
    assert_eq!(
        world.refresh().execute(&first.refresh_token, JKT).await,
        Err(AppError::SessionEnded("security-stamp-changed"))
    );

    let (world, user, first) = signed_in().await;
    world
        .refresh()
        .execute(&first.refresh_token, JKT)
        .await
        .expect("the first use works");
    world.store.set_account_disabled(user, true);
    assert_eq!(
        world.refresh().execute(&first.refresh_token, JKT).await,
        Err(AppError::SessionEnded("account-disabled"))
    );

    let (world, user, first) = signed_in().await;
    world
        .refresh()
        .execute(&first.refresh_token, JKT)
        .await
        .expect("the first use works");
    world.store.set_erasure_pending(user, true);
    assert_eq!(
        world.refresh().execute(&first.refresh_token, JKT).await,
        Err(AppError::SessionEnded("account-being-deleted"))
    );

    let (world, _user, first) = signed_in().await;
    world
        .env
        .clock
        .advance(Duration::days(30) - Duration::seconds(1));
    world
        .refresh()
        .execute(&first.refresh_token, JKT)
        .await
        .expect("the first use works");
    world.env.clock.advance(Duration::seconds(2));
    assert_eq!(
        world.refresh().execute(&first.refresh_token, JKT).await,
        Err(AppError::SessionEnded("expired"))
    );
}

/// A device store where the person removes the device just after it is read the second time: once
/// to see whose key it holds, and again as the session is ended.
#[derive(Clone)]
struct RemovesTheDevice(FakeStore, Arc<AtomicUsize>);

impl DeviceRepo for RemovesTheDevice {
    async fn get(
        &self,
        id: kemlock_domain::DeviceId,
    ) -> Result<Option<kemlock_domain::Device>, kemlock_app::ports::StoreError> {
        let read = self.0.get(id).await?;
        if read.is_some() && self.1.fetch_add(1, Ordering::SeqCst) == 1 {
            DeviceRepo::remove(&self.0, id).await?;
        }
        Ok(read)
    }

    async fn upsert(
        &self,
        device: &kemlock_domain::Device,
    ) -> Result<(), kemlock_app::ports::StoreError> {
        self.0.upsert(device).await
    }

    async fn list(
        &self,
        user: UserId,
    ) -> Result<Vec<kemlock_domain::Device>, kemlock_app::ports::StoreError> {
        self.0.list(user).await
    }

    async fn remove(
        &self,
        id: kemlock_domain::DeviceId,
    ) -> Result<(), kemlock_app::ports::StoreError> {
        self.0.remove(id).await
    }
}

#[tokio::test]
async fn ending_a_session_does_not_bring_back_a_device_removed_meanwhile() {
    let (world, user, first) = signed_in().await;
    let second = renew(&world, &first.refresh_token).await;
    renew(&world, &second.refresh_token).await;
    world.env.clock.advance(REUSE_GRACE);
    let racing = kemlock_app::Refresh {
        users: world.store.clone(),
        sessions: kemlock_app::Sessions {
            devices: RemovesTheDevice(world.store.clone(), Arc::default()),
            tokens: world.store.clone(),
            signer: world.signer.clone(),
            env: world.env.clone(),
            events: world.store.clone(),
            two_factor: world.store.clone(),
            config: world.config,
        },
    };
    let result = racing.execute(&first.refresh_token, JKT).await;
    assert_eq!(
        result.map(|_| ()),
        Err(AppError::SessionEnded("refresh-token-reuse"))
    );
    assert!(world.store.devices_of(user).is_empty());
}

/// A token store in which another renewal replaces the successor just before it is written.
#[derive(Clone)]
struct RetiresTheSuccessor {
    store: FakeStore,
    used: [u8; 32],
    successor: [u8; 32],
    at: OffsetDateTime,
}

impl TokenRepo for RetiresTheSuccessor {
    async fn insert(&self, token: &RefreshToken) -> Result<(), StoreError> {
        if token.hash == self.successor {
            let used = TokenRepo::find(&self.store, self.used).await?;
            let held = used.and_then(|t| t.successor_salt).expect("a successor");
            let retired = RefreshToken {
                used_at: Some(self.at),
                successor_salt: None,
                ..token.clone()
            };
            TokenRepo::replace_successor(&self.store, self.used, held, [9; 32], &retired, self.at)
                .await?;
        }
        TokenRepo::insert(&self.store, token).await
    }

    async fn take(
        &self,
        hash: [u8; 32],
        now: OffsetDateTime,
        salt: [u8; 32],
    ) -> Result<Option<RefreshToken>, StoreError> {
        TokenRepo::take(&self.store, hash, now, salt).await
    }

    async fn find(&self, hash: [u8; 32]) -> Result<Option<RefreshToken>, StoreError> {
        TokenRepo::find(&self.store, hash).await
    }

    async fn replace_successor(
        &self,
        hash: [u8; 32],
        was: [u8; 32],
        salt: [u8; 32],
        retired: &RefreshToken,
        now: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        TokenRepo::replace_successor(&self.store, hash, was, salt, retired, now).await
    }

    async fn revoke_family(&self, family: uuid::Uuid) -> Result<(), StoreError> {
        TokenRepo::revoke_family(&self.store, family).await
    }

    async fn revoke_device(&self, device: DeviceId) -> Result<(), StoreError> {
        TokenRepo::revoke_device(&self.store, device).await
    }

    async fn device_tokens(&self, device: DeviceId) -> Result<Vec<RefreshToken>, StoreError> {
        TokenRepo::device_tokens(&self.store, device).await
    }
}

#[tokio::test]
async fn a_successor_retired_before_it_is_written_is_not_handed_out() {
    let (world, _user, first) = signed_in().await;
    let second = renew(&world, &first.refresh_token).await;
    let hash = |token: &str| {
        kemlock_crypto::hash::sha256(&kemlock_app::b64url::decode(token).expect("base64url"))
    };
    let racing = kemlock_app::Refresh {
        users: world.store.clone(),
        sessions: kemlock_app::Sessions {
            devices: world.store.clone(),
            tokens: RetiresTheSuccessor {
                store: world.store.clone(),
                used: hash(&first.refresh_token),
                successor: hash(&second.refresh_token),
                at: world.env.now(),
            },
            signer: world.signer.clone(),
            env: world.env.clone(),
            events: world.store.clone(),
            two_factor: world.store.clone(),
            config: world.config,
        },
    };
    let joined = racing
        .execute(&first.refresh_token, JKT)
        .await
        .expect("joins the renewal that replaced the successor");
    assert_ne!(joined.refresh_token, second.refresh_token);
    renew(&world, &joined.refresh_token).await;
}
