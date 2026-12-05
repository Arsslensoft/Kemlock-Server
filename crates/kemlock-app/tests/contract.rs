//! The use cases behind the app's sync client: signed manifests, the device list with the last use
//! of each device, and the account's keys.

mod fakes;

use fakes::*;
use kemlock_app::account_keys::AccountKeys;
use kemlock_app::devices::{KeyCopyRepo, ListDevices, RecordDeviceUse, USE_GRANULARITY};
use kemlock_app::manifests::{
    GetManifest, ManifestError, ManifestHeader, ManifestVerifier, OwnVault, PutManifest,
    PutManifestInput,
};
use kemlock_app::ports::{Clock, CryptoError};
use kemlock_app::{Actor, AppError, DeviceInfo, SignedIn};
use kemlock_domain::manifest::SignedManifest;
use kemlock_domain::unlock::{DeviceKeyCopy, KeyProtection};
use kemlock_domain::{DeviceId, DeviceKind, Owner, SpaceId, UserId};
use time::Duration;

const EMAIL: &str = "sam@example.org";
const JKT: &str = "jkt-1";

// ---------------------------------------------------------------------------------------------
// Signed manifests.

/// Reads the manifest of these tests: the owner's 17 bytes, the counter as 8 bytes, and nothing
/// else. A signature of `GOOD` bytes verifies.
#[derive(Clone, Copy)]
struct FakeVerifier;

const GOOD: u8 = 0x5a;

fn manifest_bytes(owner: Owner, counter: u64) -> Vec<u8> {
    let mut bytes = owner.to_bytes().to_vec();
    bytes.extend_from_slice(&counter.to_be_bytes());
    bytes
}

fn good_signature() -> Vec<u8> {
    vec![GOOD; SignedManifest::SIGNATURE_LEN]
}

impl ManifestVerifier for FakeVerifier {
    fn verify(
        &self,
        bundle: &[u8],
        manifest: &[u8],
        signature: &[u8],
    ) -> Result<ManifestHeader, CryptoError> {
        if bundle.is_empty() || manifest.len() != 25 || signature.iter().any(|b| *b != GOOD) {
            return Err(CryptoError::Invalid);
        }
        let mut owner = [0u8; 17];
        owner.copy_from_slice(&manifest[..17]);
        let mut counter = [0u8; 8];
        counter.copy_from_slice(&manifest[17..]);
        Ok(ManifestHeader {
            owner: Owner::from_bytes(&owner).ok_or(CryptoError::Invalid)?,
            counter: u64::from_be_bytes(counter),
        })
    }
}

fn put_manifest(
    world: &World,
) -> PutManifest<FakeStore, FakeStore, FakeVerifier, FakeEnv, OwnVault> {
    PutManifest {
        manifests: world.store.clone(),
        users: world.store.clone(),
        verifier: FakeVerifier,
        clock: world.env.clone(),
        access: OwnVault,
    }
}

fn manifest_input(owner: Owner, counter: u64) -> PutManifestInput {
    PutManifestInput {
        owner,
        bytes: manifest_bytes(owner, counter),
        signature: good_signature(),
    }
}

async fn account() -> (World, UserId, Actor) {
    let world = World::new().with_signups();
    let user = make_user(&world, EMAIL).await;
    let me = actor(user);
    (world, user, me)
}

#[tokio::test]
async fn a_signed_manifest_is_stored_with_its_signer_and_read_back() {
    let (world, user, me) = account().await;
    let owner = Owner::User(user);

    let stored = put_manifest(&world)
        .execute(&me, manifest_input(owner, 4))
        .await
        .expect("stores");
    assert_eq!(stored.counter, 4);
    assert_eq!(stored.signer, user);
    assert_eq!(stored.bytes, manifest_bytes(owner, 4));
    assert_eq!(stored.stored_at, world.env.now());

    let got = GetManifest {
        manifests: world.store.clone(),
        access: OwnVault,
    }
    .execute(&me, owner)
    .await
    .expect("reads");
    assert_eq!(got, stored);
}

#[tokio::test]
async fn a_counter_not_above_the_stored_one_is_stale() {
    let (world, user, me) = account().await;
    let owner = Owner::User(user);
    put_manifest(&world)
        .execute(&me, manifest_input(owner, 5))
        .await
        .expect("stores");

    for counter in [5, 4, 0] {
        let refused = put_manifest(&world)
            .execute(&me, manifest_input(owner, counter))
            .await;
        assert_eq!(
            refused.map(|_| ()),
            Err(ManifestError::Stale { current: 5 })
        );
    }
    assert_eq!(world.store.manifest_of(owner).expect("stored").counter, 5);

    put_manifest(&world)
        .execute(&me, manifest_input(owner, 6))
        .await
        .expect("a higher counter is accepted");
    assert_eq!(world.store.manifest_of(owner).expect("stored").counter, 6);
}

#[tokio::test]
async fn a_manifest_that_does_not_verify_or_names_another_owner_is_refused() {
    let (world, user, me) = account().await;
    let owner = Owner::User(user);

    let mut forged = manifest_input(owner, 1);
    forged.signature = vec![0x11; SignedManifest::SIGNATURE_LEN];
    let refused = put_manifest(&world).execute(&me, forged).await;
    assert!(matches!(
        refused,
        Err(ManifestError::App(AppError::Invalid(_)))
    ));

    // Signed rightly, but for a space: the bytes and the route disagree.
    let mut mismatched = manifest_input(owner, 1);
    mismatched.bytes = manifest_bytes(Owner::Space(SpaceId::random()), 1);
    let refused = put_manifest(&world).execute(&me, mismatched).await;
    assert!(matches!(
        refused,
        Err(ManifestError::App(AppError::Invalid(_)))
    ));
    assert_eq!(world.store.manifest_of(owner), None, "nothing was stored");
}

#[tokio::test]
async fn sizes_counters_and_owners_are_checked_before_anything_is_stored() {
    let (world, user, me) = account().await;
    let owner = Owner::User(user);
    let invalid = |r: Result<SignedManifest, ManifestError>| {
        matches!(r, Err(ManifestError::App(AppError::Invalid(_))))
    };

    let mut short_signature = manifest_input(owner, 1);
    short_signature.signature.truncate(100);
    assert!(invalid(
        put_manifest(&world).execute(&me, short_signature).await
    ));

    let mut empty = manifest_input(owner, 1);
    empty.bytes.clear();
    assert!(invalid(put_manifest(&world).execute(&me, empty).await));

    let mut huge = manifest_input(owner, 1);
    huge.bytes = vec![0; SignedManifest::MAX_BYTES + 1];
    assert!(invalid(put_manifest(&world).execute(&me, huge).await));

    let too_far = manifest_input(owner, SignedManifest::MAX_COUNTER + 1);
    assert!(invalid(put_manifest(&world).execute(&me, too_far).await));

    let space = Owner::Space(SpaceId::random());
    assert!(invalid(
        put_manifest(&world)
            .execute(&me, manifest_input(space, 1))
            .await
    ));

    let someone_else = Owner::User(UserId::random());
    let refused = put_manifest(&world)
        .execute(&me, manifest_input(someone_else, 1))
        .await;
    assert_eq!(
        refused.map(|_| ()),
        Err(ManifestError::App(AppError::Forbidden))
    );
    assert_eq!(world.store.manifest_of(owner), None);
}

#[tokio::test]
async fn an_account_with_no_published_keys_cannot_store_a_manifest() {
    let (world, user, me) = account().await;
    let mut bare = world.store.user(user).expect("the account");
    bare.public_bundle.clear();
    world.store.put_user(bare);
    let refused = put_manifest(&world)
        .execute(&me, manifest_input(Owner::User(user), 1))
        .await;
    assert!(matches!(
        refused,
        Err(ManifestError::App(AppError::Invalid(_)))
    ));
}

#[tokio::test]
async fn reading_a_manifest_is_for_its_owner_and_needs_one_to_exist() {
    let (world, user, me) = account().await;
    let get = GetManifest {
        manifests: world.store.clone(),
        access: OwnVault,
    };
    assert_eq!(
        get.execute(&me, Owner::User(user)).await,
        Err(AppError::NotFound)
    );
    assert_eq!(
        get.execute(&me, Owner::User(UserId::random())).await,
        Err(AppError::Forbidden)
    );
}

// ---------------------------------------------------------------------------------------------
// The device list and each device's last use.

async fn signed_in(world: &World, email: &str, info: DeviceInfo, jkt: &str) -> Actor {
    let SignedIn::Tokens(tokens) = sign_in_with(world, email, &PASSWORD, info, jkt)
        .await
        .expect("signs in")
    else {
        panic!("tokens expected");
    };
    Actor {
        user: tokens.user,
        device: tokens.device,
        admin: false,
    }
}

fn record(world: &World) -> RecordDeviceUse<FakeStore, FakeEnv> {
    RecordDeviceUse {
        uses: world.store.clone(),
        clock: world.env.clone(),
    }
}

fn list(world: &World) -> ListDevices<FakeStore, FakeStore> {
    ListDevices {
        devices: world.store.clone(),
        copies: world.store.clone(),
    }
}

fn last_seen(world: &World, user: UserId, device: DeviceId) -> time::OffsetDateTime {
    world
        .store
        .devices_of(user)
        .into_iter()
        .find(|d| d.id == device)
        .expect("listed")
        .last_seen_at
}

#[tokio::test]
async fn a_use_moves_the_devices_last_seen() {
    let (world, user, _me) = account().await;
    let phone = signed_in(&world, EMAIL, device("Pixel"), JKT).await;

    world.env.clock.advance(Duration::hours(1));
    record(&world).execute(phone.device).await;
    assert_eq!(last_seen(&world, user, phone.device), world.env.now());
}

#[tokio::test]
async fn a_use_inside_the_granularity_does_not_move_and_a_gone_device_is_ignored() {
    let (world, user, _me) = account().await;
    let phone = signed_in(&world, EMAIL, device("Pixel"), JKT).await;

    let first = last_seen(&world, user, phone.device);
    world.env.clock.advance(USE_GRANULARITY / 2);
    record(&world).execute(phone.device).await;
    assert_eq!(last_seen(&world, user, phone.device), first);
    world.env.clock.advance(USE_GRANULARITY * 2);
    record(&world).execute(phone.device).await;
    assert_eq!(last_seen(&world, user, phone.device), world.env.now());

    // A device signed out between the token check and the record: nothing happens, nothing fails.
    record(&world).execute(DeviceId::random()).await;
}

#[tokio::test]
async fn the_list_shows_name_kind_times_and_trust() {
    let (world, user, _me) = account().await;
    let phone = signed_in(&world, EMAIL, device("Pixel"), JKT).await;
    world.env.clock.advance(Duration::hours(1));
    let browser = signed_in(
        &world,
        EMAIL,
        DeviceInfo {
            id: None,
            name: "Firefox".to_owned(),
            kind: DeviceKind::KemlockBrowser,
        },
        "jkt-2",
    )
    .await;
    assert_eq!(browser.user, user);

    // The phone was used two hours later than the browser signed in.
    world.env.clock.advance(Duration::hours(2));
    record(&world).execute(phone.device).await;
    let used = world.env.now();

    // The phone also keeps a trusted-device copy.
    world
        .store
        .put_key_copy(&DeviceKeyCopy {
            device: phone.device,
            wrapped_key: vec![1; 92],
            protection: KeyProtection::SecureEnclave,
            created_at: world.env.now(),
            updated_at: world.env.now(),
        })
        .await
        .expect("a key copy");

    let entries = list(&world).execute(&phone).await.expect("lists");
    assert_eq!(entries.len(), 2);
    // Most recently seen first: the phone's use is the newest event.
    assert_eq!(entries[0].id, phone.device);
    assert_eq!(entries[0].name, "Pixel");
    assert_eq!(entries[0].kind, DeviceKind::KemlockAndroid);
    assert_eq!(entries[0].last_seen_at, used);
    assert!(entries[0].current && entries[0].trusted);

    assert_eq!(entries[1].id, browser.device);
    assert_eq!(entries[1].name, "Firefox");
    assert_eq!(entries[1].kind, DeviceKind::KemlockBrowser);
    assert!(!entries[1].current && !entries[1].trusted);
}

#[tokio::test]
async fn the_list_holds_only_the_callers_devices() {
    let (world, _user, _me) = account().await;
    let phone = signed_in(&world, EMAIL, device("Pixel"), JKT).await;
    make_user(&world, "kim@example.org").await;
    signed_in(&world, "kim@example.org", device("Kims phone"), "jkt-k").await;

    let entries = list(&world).execute(&phone).await.expect("lists");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "Pixel");
}

#[tokio::test]
async fn a_replaced_dpop_key_ends_the_old_keys_tokens() {
    let (world, _user, _me) = account().await;
    let first = signed_in(&world, EMAIL, device("Pixel"), "jkt-old").await;
    assert_eq!(world.store.refresh_tokens().len(), 1);
    let mut info = device("Pixel");
    info.id = Some(first.device);
    let second = signed_in(&world, EMAIL, info, "jkt-new").await;
    assert_eq!(first.device, second.device);
    let tokens = world.store.refresh_tokens();
    assert_eq!(tokens.len(), 1, "the old key's token is gone");
}

// ---------------------------------------------------------------------------------------------
// The account's keys.

#[tokio::test]
async fn the_account_keys_are_what_registration_stored() {
    let (world, user, _me) = account().await;
    let stored = world.store.user(user).expect("the account");
    let keys = AccountKeys {
        users: world.store.clone(),
    }
    .execute(user)
    .await
    .expect("keys");
    assert_eq!(keys.key_version, stored.key_version);
    assert_eq!(keys.kdf, stored.kdf);
    assert_eq!(keys.wrapped_root_key, stored.wrapped_root_key);
    assert_eq!(keys.public_bundle, stored.public_bundle);
    assert_eq!(keys.bundle_signature, stored.bundle_signature);
    assert_eq!(keys.sealed_private_keys, stored.sealed_private_keys);
}

#[tokio::test]
async fn an_account_without_keys_has_none_to_give() {
    let (world, user, _me) = account().await;
    let mut keyless = world.store.user(user).expect("the account");
    keyless.public_bundle.clear();
    world.store.put_user(keyless);
    let keys = AccountKeys {
        users: world.store.clone(),
    };
    assert_eq!(keys.execute(user).await, Err(AppError::NotFound));
    assert_eq!(
        keys.execute(UserId::random()).await,
        Err(AppError::Unauthorized)
    );
}
