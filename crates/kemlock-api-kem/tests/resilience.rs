//! End-to-end HTTP router tests for the 5-pillar Post-Breach Cryptographic Resilience suite
//! (`docs/resilience-spec.md`):
//!
//! 1. **2SKD (`sk1` + `v2` wrap/OPAQUE)**: anti-enumeration `prelogin`, `require_2skd` signup
//!    policy, `v2` registration/login/unwrap, `v1 -> v2` password upgrade, and `1 -> 0` downgrade
//!    refusal.
//! 2. **OPRF epoch rotation**: multi-epoch login continuity, `rekeyOpaqueEpoch` signal, and online
//!    `/kem/v1/account/opaque-epoch/{start,finish}` migration.
//! 3. **Web Vault policy**: global and per-account `allow_web_vault = false` blocking
//!    `DeviceKind::KemlockWeb` while desktop/mobile/CLI devices stay open.
//! 4. **Passwordless / Passkey PRF**: `DELETE /kem/v1/account/password` gated on 2+ PRF passkeys
//!    and a current Recovery Kit.

#![allow(clippy::unwrap_used)]

mod common;
#[path = "../../kemlock-app/tests/passkey_fakes/mod.rs"]
mod passkey_fakes;

use axum::Router;
use axum::http::StatusCode;
use common::fakes::profile::FakeProfile;
use common::{
    App, Client, PASSWORD, Reply, Req, Session, b64, register_and_sign_in, test_device, unb64,
};
use kemlock_api_kem::testing::DpopSigner;
use kemlock_api_kem::{profile_router, resilience_router};
use kemlock_app::notices::{BoxFuture, Notice, Outbox};
use kemlock_app::passkeys::PasskeyRepo;
use kemlock_app::ports::{Clock, PasswordAuth, StoreError};
use kemlock_app::profile::ProfileRepo;
use kemlock_app::recovery_kit::RecoveryKitRepo;
use kemlock_app::register::WRAPPED_ROOT_KEY_LEN;
use kemlock_crypto::keys::RootKey;
use kemlock_crypto::password_wrap::{auth_secret_v2, open_v2, seal_v2};
use kemlock_crypto::sk1::ClientSecretKey;
use kemlock_domain::{
    Email, EmailChange, KdfParams, Passkey, PasskeyId, PrfWrap, RecoveryKit, User, UserId,
    UserResilience,
};
use passkey_fakes::FakePasskeys;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use time::OffsetDateTime;

fn next_peer() -> SocketAddr {
    static NEXT: AtomicU32 = AtomicU32::new(1);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    SocketAddr::from(([10, 9, (n >> 8) as u8, (n & 0xff) as u8], 6000))
}

#[derive(Clone)]
struct ResilienceRepos {
    passkeys: FakePasskeys,
    kits: Arc<Mutex<HashMap<UserId, RecoveryKit>>>,
    profile: FakeProfile,
}

impl ResilienceRepos {
    fn over(store: &common::fakes::FakeStore) -> Self {
        ResilienceRepos {
            passkeys: FakePasskeys::default(),
            kits: Arc::default(),
            profile: FakeProfile::over(store),
        }
    }
}

impl ProfileRepo for ResilienceRepos {
    async fn has_sso_identity(&self, user: UserId) -> Result<bool, StoreError> {
        self.profile.has_sso_identity(user).await
    }
    async fn put_email_change(&self, change: &EmailChange) -> Result<(), StoreError> {
        self.profile.put_email_change(change).await
    }
    async fn email_change_of(&self, user: UserId) -> Result<Option<EmailChange>, StoreError> {
        self.profile.email_change_of(user).await
    }
    async fn email_change_by_token(
        &self,
        token_hash: [u8; 32],
    ) -> Result<Option<EmailChange>, StoreError> {
        self.profile.email_change_by_token(token_hash).await
    }
    async fn set_name(&self, user: UserId, name: Option<&str>) -> Result<bool, StoreError> {
        self.profile.set_name(user, name).await
    }
    async fn remove_email_change(&self, user: UserId) -> Result<(), StoreError> {
        self.profile.remove_email_change(user).await
    }
    async fn replace_credentials(&self, before: &User, after: &User) -> Result<bool, StoreError> {
        self.profile.replace_credentials(before, after).await
    }
    async fn replace_credentials_and_resilience(
        &self,
        before: &User,
        after: &User,
        resilience: UserResilience,
    ) -> Result<bool, StoreError> {
        self.profile
            .replace_credentials_and_resilience(before, after, resilience)
            .await
    }
    async fn rekey_credentials(
        &self,
        before: &User,
        after: &User,
        resilience: UserResilience,
    ) -> Result<bool, StoreError> {
        self.profile
            .rekey_credentials(before, after, resilience)
            .await
    }
    async fn apply_email_change(
        &self,
        change: &EmailChange,
        before: &User,
        after: &User,
    ) -> Result<bool, StoreError> {
        self.profile.apply_email_change(change, before, after).await
    }
}

impl PasskeyRepo for ResilienceRepos {
    async fn passkeys_of(&self, user: UserId) -> Result<Vec<Passkey>, StoreError> {
        self.passkeys.passkeys_of(user).await
    }
    async fn passkey_by_credential(
        &self,
        credential_id: &[u8],
    ) -> Result<Option<Passkey>, StoreError> {
        self.passkeys.passkey_by_credential(credential_id).await
    }
    async fn insert_passkey(&self, passkey: &Passkey) -> Result<(), StoreError> {
        self.passkeys.insert_passkey(passkey).await
    }
    async fn rename_passkey(
        &self,
        user: UserId,
        id: PasskeyId,
        name: &str,
    ) -> Result<(), StoreError> {
        self.passkeys.rename_passkey(user, id, name).await
    }
    async fn delete_passkey(&self, user: UserId, id: PasskeyId) -> Result<(), StoreError> {
        self.passkeys.delete_passkey(user, id).await
    }
    async fn record_passkey_use(
        &self,
        id: PasskeyId,
        credential: &[u8],
        at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        self.passkeys.record_passkey_use(id, credential, at).await
    }
    async fn set_passkey_wrap(
        &self,
        user: UserId,
        id: PasskeyId,
        wrap: Option<&PrfWrap>,
    ) -> Result<(), StoreError> {
        self.passkeys.set_passkey_wrap(user, id, wrap).await
    }
    async fn set_passkey_wrap_if_unset(
        &self,
        user: UserId,
        id: PasskeyId,
        wrap: &PrfWrap,
    ) -> Result<bool, StoreError> {
        self.passkeys
            .set_passkey_wrap_if_unset(user, id, wrap)
            .await
    }
}

impl RecoveryKitRepo for ResilienceRepos {
    async fn recovery_kit(&self, user: UserId) -> Result<Option<RecoveryKit>, StoreError> {
        Ok(self.kits.lock().expect("kits lock").get(&user).cloned())
    }
    async fn insert_recovery_kit(
        &self,
        user: UserId,
        kit: &RecoveryKit,
    ) -> Result<bool, StoreError> {
        let mut g = self.kits.lock().expect("kits lock");
        if g.contains_key(&user) {
            return Ok(false);
        }
        g.insert(user, kit.clone());
        Ok(true)
    }
    async fn replace_recovery_kit(
        &self,
        user: UserId,
        kit: &RecoveryKit,
    ) -> Result<bool, StoreError> {
        Ok(self
            .kits
            .lock()
            .expect("kits lock")
            .insert(user, kit.clone())
            .is_some())
    }
    async fn remove_recovery_kit(&self, user: UserId) -> Result<bool, StoreError> {
        Ok(self.kits.lock().expect("kits lock").remove(&user).is_some())
    }
}

struct Rig {
    app: App,
    router: Router,
    repos: ResilienceRepos,
}

/// The mail the server sent.
#[derive(Clone, Default)]
struct Mailbox(Arc<Mutex<Vec<Notice>>>);

impl Outbox for Mailbox {
    fn deliver(&self, notice: Notice) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.0.lock().expect("the lock").push(notice);
        })
    }
}

impl Mailbox {
    /// Whether `to` was told that the sign-in record of the account changed, with the other
    /// devices signed out.
    fn told_password_changed(&self, to: &str) -> bool {
        self.0.lock().expect("the lock").iter().any(|notice| {
            matches!(notice, Notice::PasswordChanged(n)
                if n.to.as_str() == to && n.others_signed_out)
        })
    }
}

fn rig() -> Rig {
    rig_over(App::new(true))
}

fn rig_over(app: App) -> Rig {
    let repos = ResilienceRepos::over(&app.store);
    let router = app
        .router
        .clone()
        .merge(profile_router(app.api.clone(), repos.profile.clone()))
        .merge(resilience_router(app.api.clone(), repos.clone()));
    Rig { app, router, repos }
}

impl Rig {
    fn client(&self) -> Client {
        let mut c = Client::new(
            self.router.clone(),
            self.app.clock.clone(),
            DpopSigner::es256(),
        );
        c.peer = Some(next_peer());
        c
    }

    async fn authed(
        &self,
        client: &Client,
        session: &Session,
        method: &str,
        uri: &str,
        body: Option<Value>,
    ) -> Reply {
        client
            .send(
                method,
                uri,
                Req {
                    access_token: Some(session.access_token.as_str()),
                    body,
                    peer: Some(next_peer()),
                    ..Req::default()
                },
            )
            .await
    }

    async fn reauth(&self, client: &Client, email: &str, secret: &[u8]) -> (String, String) {
        let (state, request) =
            kemlock_crypto::opaque::client_login_start(secret).expect("login start");
        let started = client
            .send(
                "POST",
                "/kem/v1/auth/opaque/start",
                Req {
                    body: Some(json!({"email": email, "request": b64(&request)})),
                    peer: Some(next_peer()),
                    ..Req::default()
                },
            )
            .await;
        assert_eq!(started.status, StatusCode::OK, "{:?}", started.json());
        let j = started.json();
        let response = unb64(j["response"].as_str().expect("response"));
        let (finalization, _sk, _ek) =
            kemlock_crypto::opaque::client_login_finish(state, secret, &response)
                .expect("login finish");
        (
            j["loginState"].as_str().expect("loginState").to_owned(),
            b64(&finalization),
        )
    }

    async fn sign_in_with_secret(
        &self,
        client: &Client,
        email: &str,
        secret: &[u8],
        device: Value,
    ) -> Option<(Reply, [u8; 64])> {
        let (state, request) =
            kemlock_crypto::opaque::client_login_start(secret).expect("login start");
        let started = client
            .send(
                "POST",
                "/kem/v1/auth/opaque/start",
                Req {
                    body: Some(json!({"email": email, "request": b64(&request)})),
                    peer: Some(next_peer()),
                    ..Req::default()
                },
            )
            .await;
        assert_eq!(started.status, StatusCode::OK);
        let j = started.json();
        let response = unb64(j["response"].as_str().expect("response"));
        let (finalization, _sk, export_key) =
            kemlock_crypto::opaque::client_login_finish(state, secret, &response).ok()?;
        let reply = client
            .send(
                "POST",
                "/kem/v1/auth/opaque/finish",
                Req {
                    body: Some(json!({
                        "email": email,
                        "loginState": j["loginState"],
                        "finalization": b64(&finalization),
                        "device": device,
                    })),
                    peer: Some(next_peer()),
                    ..Req::default()
                },
            )
            .await;
        let mut ek = [0u8; 64];
        ek.copy_from_slice(export_key.as_slice());
        Some((reply, ek))
    }
}

fn default_kdf_json(salt: &[u8; 16]) -> Value {
    let d = KdfParams::new_account(*salt);
    json!({
        "memoryKib": d.memory_kib,
        "iterations": d.iterations,
        "parallelism": d.parallelism,
        "salt": b64(salt),
    })
}

#[tokio::test]
async fn v2_signup_prelogin_anti_enumeration_and_require_2skd() {
    let rig = rig();
    let client = rig.client();

    // 1. Unknown address prelogin mirrors the server's default_sk (0 when require_2skd = false,
    //    1 when require_2skd = true) so prelogin never leaks account existence!
    let pre_unknown = client
        .post(
            "/kem/v1/auth/prelogin",
            json!({"email": "ghost@example.org"}),
        )
        .await;
    assert_eq!(pre_unknown.status, StatusCode::OK);
    let pj = pre_unknown.json();
    assert_eq!(pj["secretKeyVersion"], 0);
    assert_eq!(pj["opaqueEpoch"], 1);

    // 2. Existing v1 account returns secretKeyVersion = 0.
    let _v1_session = register_and_sign_in(&client, "v1@example.org").await;
    let pre_v1 = client
        .post("/kem/v1/auth/prelogin", json!({"email": "v1@example.org"}))
        .await;
    assert_eq!(pre_v1.json()["secretKeyVersion"], 0);

    // 3. Enforce require_2skd: unknown prelogin now reports secretKeyVersion = 1, and v1
    //    registration (secretKeyVersion = 0) is rejected.
    rig.app.api.live.set_require_2skd(true);
    let pre_unknown_strict = client
        .post(
            "/kem/v1/auth/prelogin",
            json!({"email": "ghost@example.org"}),
        )
        .await;
    assert_eq!(pre_unknown_strict.json()["secretKeyVersion"], 1);
    let (reg_state_v1, reg_req_v1) =
        kemlock_crypto::opaque::client_registration_start(&PASSWORD).expect("reg start");
    let start_v1 = client
        .post(
            "/kem/v1/accounts/register/start",
            json!({"email": "refused@example.org", "request": b64(&reg_req_v1)}),
        )
        .await
        .json();
    let uid_refused = UserId::random();
    let (upload_v1, _) = kemlock_crypto::opaque::client_registration_finish(
        reg_state_v1,
        &PASSWORD,
        &unb64(start_v1["response"].as_str().unwrap()),
    )
    .unwrap();
    let (bundle_ref, sig_ref) = common::fakes::bundle_and_signature(uid_refused);
    let refused = client
        .post(
            "/kem/v1/accounts/register/finish",
            json!({
                "userId": uid_refused.to_string(),
                "email": "refused@example.org",
                "name": "Refused",
                "upload": b64(&upload_v1),
                "kdf": default_kdf_json(&[3u8; 16]),
                "wrappedRootKey": b64(&[0xaa; WRAPPED_ROOT_KEY_LEN]),
                "publicBundle": b64(&bundle_ref),
                "bundleSignature": b64(&sig_ref),
                "sealedPrivateKeys": b64(&[0xbb; 64]),
                "secretKeyVersion": 0,
            }),
        )
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);

    // 4. Register a real v2 (2SKD) account with sk1 + auth_secret_v2 + seal_v2.
    let sk = ClientSecretKey::generate();
    let salt = [4u8; 16];
    let auth_sec = auth_secret_v2(&PASSWORD, sk.as_bytes(), &salt).expect("auth v2");
    let (reg_state, reg_req) =
        kemlock_crypto::opaque::client_registration_start(&auth_sec).expect("reg start");
    let started = client
        .post(
            "/kem/v1/accounts/register/start",
            json!({"email": "ada@example.org", "request": b64(&reg_req)}),
        )
        .await;
    assert_eq!(started.status, StatusCode::OK);
    let sj = started.json();
    let user = UserId::random();
    let (upload, export_key) = kemlock_crypto::opaque::client_registration_finish(
        reg_state,
        &auth_sec,
        &unb64(sj["response"].as_str().unwrap()),
    )
    .expect("reg finish");
    let root = RootKey::generate();
    let wrapped = seal_v2(
        &PASSWORD,
        sk.as_bytes(),
        &export_key,
        &root,
        user.0.as_bytes(),
        1,
    )
    .expect("seal v2");
    let (bundle, sig) = common::fakes::bundle_and_signature(user);
    let finished = client
        .post(
            "/kem/v1/accounts/register/finish",
            json!({
                "userId": user.to_string(),
                "email": "ada@example.org",
                "name": "Ada",
                "upload": b64(&upload),
                "kdf": default_kdf_json(&salt),
                "wrappedRootKey": b64(&wrapped),
                "publicBundle": b64(&bundle),
                "bundleSignature": b64(&sig),
                "sealedPrivateKeys": b64(&[0xcc; 64]),
                "secretKeyVersion": 1,
            }),
        )
        .await;
    assert_eq!(
        finished.status,
        StatusCode::CREATED,
        "{:?}",
        finished.json()
    );

    // Prelogin reports secretKeyVersion = 1.
    let pre_ada = client
        .post("/kem/v1/auth/prelogin", json!({"email": "ada@example.org"}))
        .await
        .json();
    assert_eq!(pre_ada["secretKeyVersion"], 1);

    // Bare master key without Secret Key cannot complete OPAQUE login!
    let wrong = rig
        .sign_in_with_secret(&client, "ada@example.org", &PASSWORD, test_device())
        .await;
    assert!(
        wrong.is_none() || wrong.unwrap().0.status == StatusCode::UNAUTHORIZED,
        "password without sk1 must fail OPAQUE"
    );

    // Master key + sk1 signs in and unwraps the exact RootKey!
    let (login_reply, login_ek) = rig
        .sign_in_with_secret(&client, "ada@example.org", &auth_sec, test_device())
        .await
        .expect("v2 OPAQUE completes");
    assert_eq!(login_reply.status, StatusCode::OK);
    let session = Session::from_tokens(&login_reply.json()["tokens"]);

    let keys_reply = rig
        .authed(&client, &session, "GET", "/kem/v1/account/keys", None)
        .await;
    assert_eq!(keys_reply.status, StatusCode::OK);
    let fetched_wrap = unb64(keys_reply.json()["wrappedRootKey"].as_str().unwrap());
    let opened = open_v2(
        &PASSWORD,
        sk.as_bytes(),
        &login_ek,
        &fetched_wrap,
        user.0.as_bytes(),
        1,
    )
    .expect("open v2");
    assert_eq!(opened.as_bytes(), root.as_bytes());
}

#[tokio::test]
async fn password_change_upgrades_v1_to_v2_and_refuses_downgrade() {
    let rig = rig();
    let client = rig.client();
    let session = register_and_sign_in(&client, "up@example.org").await;

    // Profile starts at secretKeyVersion = 0.
    let prof0 = rig
        .authed(&client, &session, "GET", "/kem/v1/account/profile", None)
        .await
        .json();
    assert_eq!(prof0["secretKeyVersion"], 0);

    // Upgrade v1 -> v2 via PUT /kem/v1/account/password with secretKeyVersion = 1.
    let sk = ClientSecretKey::generate();
    let new_salt = [5u8; 16];
    let new_auth = auth_secret_v2(&[7u8; 32], sk.as_bytes(), &new_salt).expect("auth v2");
    let (reg_state, reg_req) =
        kemlock_crypto::opaque::client_registration_start(&new_auth).unwrap();
    let cred_start = rig
        .authed(
            &client,
            &session,
            "POST",
            "/kem/v1/account/credentials/start",
            Some(json!({"request": b64(&reg_req)})),
        )
        .await
        .json();
    let (upload, _) = kemlock_crypto::opaque::client_registration_finish(
        reg_state,
        &new_auth,
        &unb64(cred_start["response"].as_str().unwrap()),
    )
    .unwrap();
    let (login_state, finalization) = rig.reauth(&client, "up@example.org", &PASSWORD).await;
    let upgraded = rig
        .authed(
            &client,
            &session,
            "PUT",
            "/kem/v1/account/password",
            Some(json!({
                "loginState": login_state,
                "finalization": finalization,
                "upload": b64(&upload),
                "kdf": default_kdf_json(&new_salt),
                "wrappedRootKey": b64(&[0xdd; WRAPPED_ROOT_KEY_LEN]),
                "ticket": cred_start["ticket"],
                "signOutOthers": false,
                "secretKeyVersion": 1,
            })),
        )
        .await;
    assert_eq!(upgraded.status, StatusCode::OK, "{:?}", upgraded.json());

    let prof1 = rig
        .authed(&client, &session, "GET", "/kem/v1/account/profile", None)
        .await
        .json();
    assert_eq!(prof1["secretKeyVersion"], 1);

    // Attempt 1 -> 0 downgrade is refused with 400!
    let (reg_state2, reg_req2) =
        kemlock_crypto::opaque::client_registration_start(&[8u8; 32]).unwrap();
    let cred_start2 = rig
        .authed(
            &client,
            &session,
            "POST",
            "/kem/v1/account/credentials/start",
            Some(json!({"request": b64(&reg_req2)})),
        )
        .await
        .json();
    let (upload2, _) = kemlock_crypto::opaque::client_registration_finish(
        reg_state2,
        &[8u8; 32],
        &unb64(cred_start2["response"].as_str().unwrap()),
    )
    .unwrap();
    let (ls2, fin2) = rig.reauth(&client, "up@example.org", &new_auth).await;
    let downgrade = rig
        .authed(
            &client,
            &session,
            "PUT",
            "/kem/v1/account/password",
            Some(json!({
                "loginState": ls2,
                "finalization": fin2,
                "upload": b64(&upload2),
                "kdf": default_kdf_json(&[6u8; 16]),
                "wrappedRootKey": b64(&[0xee; WRAPPED_ROOT_KEY_LEN]),
                "ticket": cred_start2["ticket"],
                "signOutOthers": false,
                "secretKeyVersion": 0,
            })),
        )
        .await;
    assert_eq!(downgrade.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn oprf_epoch_rotation_signals_rekey_and_migrates_account_online() {
    let rig = rig();
    let client = rig.client();
    let _initial = register_and_sign_in(&client, "epoch@example.org").await;

    // Rotate server OPRF seed to epoch 2 while epoch 1 stays active-for-verify (retiring).
    let new_epoch = rig.app.crypto.password.rotate_epoch();
    assert_eq!(new_epoch, 2);

    // The account has not re-keyed, and prelogin says of it what it says of an email with none:
    // everything but the salt, which differs from account to account anyway.
    let mut answers = Vec::new();
    for email in ["epoch@example.org", "nobody@example.org"] {
        let mut answer = client
            .post("/kem/v1/auth/prelogin", json!({"email": email}))
            .await
            .json();
        answer.as_object_mut().expect("an object").remove("kdf");
        answers.push(answer);
    }
    assert_eq!(answers[0], answers[1]);
    assert_eq!(answers[0]["opaqueEpoch"], 2);

    // Account registered at epoch 1 still logs in seamlessly and receives rekeyOpaqueEpoch = 2!
    let (login1, _) = rig
        .sign_in_with_secret(&client, "epoch@example.org", &PASSWORD, test_device())
        .await
        .expect("epoch 1 login succeeds");
    assert_eq!(login1.status, StatusCode::OK);
    let lj1 = login1.json();
    assert_eq!(lj1["rekeyOpaqueEpoch"], 2);
    let session = Session::from_tokens(&lj1["tokens"]);

    // Client lazily re-keys OPAQUE record to epoch 2 online!
    let (rk_state, rk_req) =
        kemlock_crypto::opaque::client_registration_start(&PASSWORD).expect("rekey start");
    let rk_started = rig
        .authed(
            &client,
            &session,
            "POST",
            "/kem/v1/account/opaque-epoch/start",
            Some(json!({"request": b64(&rk_req)})),
        )
        .await;
    assert_eq!(rk_started.status, StatusCode::OK);
    let rkj = rk_started.json();
    assert_eq!(rkj["epoch"], 2);
    let (rk_upload, _) = kemlock_crypto::opaque::client_registration_finish(
        rk_state,
        &PASSWORD,
        &unb64(rkj["response"].as_str().unwrap()),
    )
    .unwrap();
    let (rk_ls, rk_fin) = rig.reauth(&client, "epoch@example.org", &PASSWORD).await;
    let rk_finished = rig
        .authed(
            &client,
            &session,
            "PUT",
            "/kem/v1/account/opaque-epoch/finish",
            Some(json!({
                "loginState": rk_ls,
                "finalization": rk_fin,
                "upload": b64(&rk_upload),
                "wrappedRootKey": b64(&[0x77; WRAPPED_ROOT_KEY_LEN]),
                "ticket": rkj["ticket"],
            })),
        )
        .await;
    assert_eq!(
        rk_finished.status,
        StatusCode::OK,
        "{:?}",
        rk_finished.json()
    );
    assert_eq!(rk_finished.json()["epoch"], 2);

    // Next login runs under epoch 2 with no rekeyOpaqueEpoch hint!
    let (login2, _) = rig
        .sign_in_with_secret(&client, "epoch@example.org", &PASSWORD, test_device())
        .await
        .expect("epoch 2 login succeeds");
    assert_eq!(login2.status, StatusCode::OK);
    assert!(login2.json().get("rekeyOpaqueEpoch").is_none());
}

/// Rotates the server to epoch 2, signs the account in under epoch 1 and asks for the first
/// message of the re-keying: the session, the answer (with the ticket) and the client's upload.
async fn start_rekey(rig: &Rig, client: &Client, email: &str) -> (Session, Value, Vec<u8>) {
    assert_eq!(rig.app.crypto.password.rotate_epoch(), 2);
    let (login, _) = rig
        .sign_in_with_secret(client, email, &PASSWORD, test_device())
        .await
        .expect("the login under epoch 1 succeeds");
    assert_eq!(login.status, StatusCode::OK);
    let session = Session::from_tokens(&login.json()["tokens"]);
    let (started, upload) = start_rekey_on(rig, client, &session).await;
    (session, started, upload)
}

/// The first message of the re-keying, for a session that exists already.
async fn start_rekey_on(rig: &Rig, client: &Client, session: &Session) -> (Value, Vec<u8>) {
    let (state, request) =
        kemlock_crypto::opaque::client_registration_start(&PASSWORD).expect("registration start");
    let started = rig
        .authed(
            client,
            session,
            "POST",
            "/kem/v1/account/opaque-epoch/start",
            Some(json!({"request": b64(&request)})),
        )
        .await;
    assert_eq!(started.status, StatusCode::OK, "{:?}", started.json());
    let started = started.json();
    let (upload, _) = kemlock_crypto::opaque::client_registration_finish(
        state,
        &PASSWORD,
        &unb64(started["response"].as_str().expect("response")),
    )
    .expect("registration finish");
    (started, upload)
}

#[tokio::test]
async fn rekeying_the_opaque_record_needs_the_password_proved_again() {
    let mailbox = Mailbox::default();
    let rig = rig_over(App::mailing(true, Arc::new(mailbox.clone())));
    let client = rig.client();
    let email = "rekey-proof@example.org";
    let _first = register_and_sign_in(&client, email).await;
    let (session, started, upload) = start_rekey(&rig, &client, email).await;
    let before = rig.app.store.user_by_email(email).expect("the account");

    // A stolen session alone (no login state, no finalization) changes nothing.
    let stolen = rig
        .authed(
            &client,
            &session,
            "PUT",
            "/kem/v1/account/opaque-epoch/finish",
            Some(json!({
                "upload": b64(&upload),
                "wrappedRootKey": b64(&[0x66; WRAPPED_ROOT_KEY_LEN]),
                "ticket": started["ticket"],
            })),
        )
        .await;
    assert_eq!(stolen.status, StatusCode::BAD_REQUEST);
    let untouched = rig.app.store.user_by_email(email).expect("the account");
    assert_eq!(untouched.opaque_record, before.opaque_record);
    assert_eq!(untouched.wrapped_root_key, before.wrapped_root_key);
    assert_eq!(untouched.security_stamp, before.security_stamp);

    // A change of address asked for before is pending; re-keying drops it so an older-epoch record
    // cannot later overwrite the re-keyed one.
    let user = rig.app.store.user_by_email(email).expect("the account").id;
    let pending = EmailChange {
        user,
        email: Email::parse("new-rekey-proof@example.org").expect("an address"),
        token_hash: [7; 32],
        opaque_record: vec![1],
        kdf: before.kdf.clone(),
        wrapped_root_key: vec![2],
        key_version: 1,
        opaque_epoch: Some(1),
        auth_protocol_version: Some(1),
        secret_key_version: Some(0),
        requested_at: OffsetDateTime::now_utc(),
        expires_at: OffsetDateTime::now_utc() + time::Duration::hours(1),
    };
    rig.repos
        .profile
        .put_email_change(&pending)
        .await
        .expect("a pending change");

    // With the password proved again it goes through and ends the other sessions.
    let (login_state, finalization) = rig.reauth(&client, email, &PASSWORD).await;
    let body = json!({
        "loginState": login_state,
        "finalization": finalization,
        "upload": b64(&upload),
        "wrappedRootKey": b64(&[0x66; WRAPPED_ROOT_KEY_LEN]),
        "ticket": started["ticket"],
    });
    let done = rig
        .authed(
            &client,
            &session,
            "PUT",
            "/kem/v1/account/opaque-epoch/finish",
            Some(body.clone()),
        )
        .await;
    assert_eq!(done.status, StatusCode::OK, "{:?}", done.json());
    assert_eq!(done.json()["epoch"], 2);
    let after = rig.app.store.user_by_email(email).expect("the account");
    assert_ne!(after.security_stamp, before.security_stamp);
    assert_eq!(after.wrapped_root_key, vec![0x66; WRAPPED_ROOT_KEY_LEN]);
    // Nothing says the password changed: it did not. The pending change of address is dropped.
    assert!(!mailbox.told_password_changed(email));
    assert!(rig.repos.profile.pending(user).is_none());
    assert!(
        rig.app
            .store
            .events()
            .iter()
            .any(|event| event.action == "account.opaque_epoch_rekeyed")
    );
    let old = rig
        .authed(&client, &session, "GET", "/kem/v1/account/profile", None)
        .await;
    assert_eq!(old.status, StatusCode::UNAUTHORIZED);
    let fresh = Session::from_tokens(&done.json()["tokens"]);
    let new = rig
        .authed(&client, &fresh, "GET", "/kem/v1/account/profile", None)
        .await;
    assert_eq!(new.status, StatusCode::OK);

    // The login state was spent: the same request again changes nothing more.
    let again = rig
        .authed(
            &client,
            &fresh,
            "PUT",
            "/kem/v1/account/opaque-epoch/finish",
            Some(body),
        )
        .await;
    assert_ne!(again.status, StatusCode::OK);
    assert_eq!(
        rig.app
            .store
            .user_by_email(email)
            .expect("the account")
            .security_stamp,
        after.security_stamp
    );
}

#[tokio::test]
async fn rekeying_the_opaque_record_with_a_second_step_on_asks_its_proof_too() {
    use kemlock_app::ports::{SecretSeal, TwoFactor, TwoFactorMethod, TwoFactorRepo};
    const TOTP_SECRET: &[u8] = b"12345678901234567890";
    const TOTP_SECRET_BASE32: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    let rig = rig();
    let client = rig.client();
    let email = "rekey-step@example.org";
    let session = register_and_sign_in(&client, email).await;
    assert_eq!(rig.app.crypto.password.rotate_epoch(), 2);
    let (started, upload) = start_rekey_on(&rig, &client, &session).await;
    let before = rig.app.store.user_by_email(email).expect("the account");
    rig.app
        .store
        .put(&TwoFactor {
            user: before.id,
            method: TwoFactorMethod::Totp,
            sealed_secret: rig
                .app
                .crypto
                .seal(kemlock_app::sealed::PURPOSE_TOTP, TOTP_SECRET),
            enabled: true,
            created_at: rig.app.clock.now(),
        })
        .await
        .expect("the second step is stored");

    let (login_state, finalization) = rig.reauth(&client, email, &PASSWORD).await;
    let mut body = json!({
        "loginState": login_state,
        "finalization": finalization,
        "upload": b64(&upload),
        "wrappedRootKey": b64(&[0x66; WRAPPED_ROOT_KEY_LEN]),
        "ticket": started["ticket"],
    });
    // The password alone is not enough: refused before the password is spent, nothing written.
    let bare = rig
        .authed(
            &client,
            &session,
            "PUT",
            "/kem/v1/account/opaque-epoch/finish",
            Some(body.clone()),
        )
        .await;
    assert_eq!(bare.status, StatusCode::BAD_REQUEST, "{:?}", bare.json());
    let untouched = rig.app.store.user_by_email(email).expect("the account");
    assert_eq!(untouched.opaque_record, before.opaque_record);
    assert_eq!(untouched.security_stamp, before.security_stamp);

    // With the code of the authenticator app beside the password it goes through.
    body["proof"] = json!(common::totp_now(&rig.app, TOTP_SECRET_BASE32));
    let done = rig
        .authed(
            &client,
            &session,
            "PUT",
            "/kem/v1/account/opaque-epoch/finish",
            Some(body),
        )
        .await;
    assert_eq!(done.status, StatusCode::OK, "{:?}", done.json());
    assert_ne!(
        rig.app
            .store
            .user_by_email(email)
            .expect("the account")
            .security_stamp,
        before.security_stamp
    );
}

#[tokio::test]
async fn rekeying_a_record_that_is_under_the_active_epoch_is_refused() {
    let rig = rig();
    let client = rig.client();
    let email = "rekey-current@example.org";
    let session = register_and_sign_in(&client, email).await;
    let before = rig.app.store.user_by_email(email).expect("the account");

    let (_state, request) =
        kemlock_crypto::opaque::client_registration_start(&PASSWORD).expect("registration start");
    let started = rig
        .authed(
            &client,
            &session,
            "POST",
            "/kem/v1/account/opaque-epoch/start",
            Some(json!({"request": b64(&request)})),
        )
        .await;
    assert_eq!(started.status, StatusCode::CONFLICT);
    assert_eq!(started.problem(), "opaque-epoch-current");

    let finished = rig
        .authed(
            &client,
            &session,
            "PUT",
            "/kem/v1/account/opaque-epoch/finish",
            Some(json!({
                "loginState": b64(&[1u8; 8]),
                "finalization": b64(&[2u8; 8]),
                "upload": b64(&[3u8; 8]),
                "wrappedRootKey": b64(&[0x55; WRAPPED_ROOT_KEY_LEN]),
                "ticket": b64(&[4u8; 8]),
            })),
        )
        .await;
    assert_eq!(finished.status, StatusCode::CONFLICT);
    assert_eq!(finished.problem(), "opaque-epoch-current");
    let after = rig.app.store.user_by_email(email).expect("the account");
    assert_eq!(after.security_stamp, before.security_stamp);
    assert_eq!(after.wrapped_root_key, before.wrapped_root_key);
}

#[tokio::test]
async fn rekeying_the_opaque_record_loses_to_a_write_made_meanwhile() {
    let rig = rig();
    let client = rig.client();
    let email = "rekey-race@example.org";
    let _first = register_and_sign_in(&client, email).await;
    let (session, started, upload) = start_rekey(&rig, &client, email).await;
    let before = rig.app.store.user_by_email(email).expect("the account");

    // Another request writes the account between the read and the write.
    rig.repos.profile.interfere_once();
    let (login_state, finalization) = rig.reauth(&client, email, &PASSWORD).await;
    let lost = rig
        .authed(
            &client,
            &session,
            "PUT",
            "/kem/v1/account/opaque-epoch/finish",
            Some(json!({
                "loginState": login_state,
                "finalization": finalization,
                "upload": b64(&upload),
                "wrappedRootKey": b64(&[0x66; WRAPPED_ROOT_KEY_LEN]),
                "ticket": started["ticket"],
            })),
        )
        .await;
    assert_eq!(lost.status, StatusCode::CONFLICT);
    assert_eq!(lost.problem(), "account-changed");
    let after = rig.app.store.user_by_email(email).expect("the account");
    assert_eq!(after.opaque_record, before.opaque_record);
    assert_eq!(after.wrapped_root_key, before.wrapped_root_key);
}

#[tokio::test]
async fn web_vault_policy_blocks_kemlock_web_globally_and_per_account() {
    let rig = rig();
    let client = rig.client();
    let session = register_and_sign_in(&client, "web@example.org").await;

    // 1. Global allow_web_vault = false blocks kemlock-web, leaves kemlock-cli open.
    rig.app.api.live.set_allow_web_vault(false);
    let (web_try, _) = rig
        .sign_in_with_secret(
            &client,
            "web@example.org",
            &PASSWORD,
            json!({"name": "Browser", "kind": "kemlock-web"}),
        )
        .await
        .unwrap();
    assert_eq!(web_try.status, StatusCode::FORBIDDEN);
    assert_eq!(
        web_try.json()["type"],
        "urn:kemlock:problem:web-vault-disabled"
    );

    let (cli_try, _) = rig
        .sign_in_with_secret(&client, "web@example.org", &PASSWORD, test_device())
        .await
        .unwrap();
    assert_eq!(cli_try.status, StatusCode::OK);

    // 2. Restore global allow_web_vault, then disable per-account via PATCH /kem/v1/account/profile.
    rig.app.api.live.set_allow_web_vault(true);
    let patched = rig
        .authed(
            &client,
            &session,
            "PATCH",
            "/kem/v1/account/profile",
            Some(json!({"allowWebVault": false})),
        )
        .await;
    assert_eq!(patched.status, StatusCode::OK, "{:?}", patched.json());
    assert_eq!(patched.json()["allowWebVault"], false);

    let (web_try2, _) = rig
        .sign_in_with_secret(
            &client,
            "web@example.org",
            &PASSWORD,
            json!({"name": "Browser", "kind": "kemlock-web"}),
        )
        .await
        .unwrap();
    assert_eq!(web_try2.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn passwordless_account_requires_two_prf_passkeys_and_current_recovery_kit() {
    let rig = rig();
    let client = rig.client();
    let session = register_and_sign_in(&client, "prf@example.org").await;
    let user_id = UserId(session.user_id.parse().unwrap());

    // Without 2 PRF passkeys + Recovery Kit, DELETE /kem/v1/account/password returns 409!
    let (ls0, fin0) = rig.reauth(&client, "prf@example.org", &PASSWORD).await;
    let blocked = rig
        .authed(
            &client,
            &session,
            "DELETE",
            "/kem/v1/account/password",
            Some(json!({"loginState": ls0, "finalization": fin0})),
        )
        .await;
    assert_eq!(blocked.status, StatusCode::CONFLICT);
    assert_eq!(
        blocked.json()["type"],
        "urn:kemlock:problem:passwordless-not-ready"
    );

    // Enrol 2 PRF passkeys at key_version = 1 + a RecoveryKit at key_version = 1.
    for (name, cred) in [("YubiKey A", b"cred-a"), ("YubiKey B", b"cred-b")] {
        rig.repos.passkeys.insert_for_test(user_id, name, cred);
    }
    let pks = rig.repos.passkeys.of(user_id);
    for pk in &pks {
        rig.repos
            .passkeys
            .set_passkey_wrap(
                user_id,
                pk.id,
                Some(&PrfWrap {
                    wrapped_key: vec![0x55; WRAPPED_ROOT_KEY_LEN],
                    key_version: 1,
                }),
            )
            .await
            .unwrap();
    }
    rig.repos
        .insert_recovery_kit(
            user_id,
            &RecoveryKit {
                kit_id: "ABCD2345".to_owned(),
                wrapped_key: vec![0x66; 92],
                key_version: 1,
                created_at: rig.app.clock.now(),
            },
        )
        .await
        .unwrap();

    // Now DELETE /kem/v1/account/password succeeds!
    let (ls1, fin1) = rig.reauth(&client, "prf@example.org", &PASSWORD).await;
    let removed = rig
        .authed(
            &client,
            &session,
            "DELETE",
            "/kem/v1/account/password",
            Some(json!({"loginState": ls1, "finalization": fin1})),
        )
        .await;
    assert_eq!(removed.status, StatusCode::OK, "{:?}", removed.json());
    let new_session = Session::from_tokens(&removed.json()["tokens"]);

    // Profile now reports hasPassword = false.
    let prof = rig
        .authed(
            &client,
            &new_session,
            "GET",
            "/kem/v1/account/profile",
            None,
        )
        .await
        .json();
    assert_eq!(prof["hasPassword"], false);
}

#[tokio::test]
async fn opaque2_sk2_sig2_registration_login_upgrade_downgrade_and_epoch_rotation() {
    use kemlock_crypto::{
        bundle::Bundle,
        kx1,
        opaque2::{self, LoginStartMsg, RegistrationStartMsg, verify_server_kx1_public},
        password_wrap::{auth_secret_v3, open_v3, seal_v3},
        sig2,
        sk2::ClientSecretKeyV2,
    };

    let rig = rig();
    let client = rig.client();

    // 1. Fetch server sig2 identity key from /kem/v1/config and prelogin for a new account.
    let cfg = client.get("/kem/v1/config").await.json();
    let srv_id_pk = sig2::PublicKey::from_bytes(&unb64(
        cfg["opaque2IdentityKey"]
            .as_str()
            .expect("opaque2IdentityKey"),
    ))
    .expect("valid sig2 pk");

    let email = "pq@example.org";
    let pre = client
        .post("/kem/v1/auth/prelogin", json!({"email": email}))
        .await
        .json();
    // What a real account registered by any client says, so it doesn't tell them apart.
    assert_eq!(pre["authProtocolVersion"], 1);
    assert_eq!(pre["oprfSuite"], 1);
    let epoch = pre["opaqueEpoch"].as_u64().unwrap() as u32;
    let srv_kx1_pk = kx1::PublicKey::from_bytes(&unb64(
        pre["serverKx1Public"].as_str().expect("serverKx1Public"),
    ))
    .unwrap();
    let srv_kx1_sig = unb64(pre["serverKx1Sig"].as_str().expect("serverKx1Sig"));
    verify_server_kx1_public(epoch, &srv_kx1_pk, &srv_kx1_sig, &srv_id_pk)
        .expect("serverKx1Sig verifies under server sig2 identity key");

    // 2. Register a full PQ Category 5 account (`opaque2` + `sk2` + `sig2` Bundle v2) using
    //    decomposed fields on `/kem/v2/auth/register/{start,finish}`.
    let sk2 = ClientSecretKeyV2::generate();
    let salt = [0x12u8; 16];
    let auth_sec = auth_secret_v3(&PASSWORD, sk2.as_bytes(), &salt).expect("auth_secret_v3");
    let (reg_state, reg_req_bytes) =
        opaque2::client_registration_start(&auth_sec, email.as_bytes(), epoch, &srv_kx1_pk)
            .expect("opaque2 reg start");
    let reg_msg = RegistrationStartMsg::from_bytes(&reg_req_bytes).unwrap();
    let reg_start = client
        .post(
            "/kem/v2/auth/register/start",
            json!({
                "email": email,
                "epoch": reg_msg.epoch,
                "ctS": b64(&reg_msg.ct_s),
                "sealedOprfReq": b64(&reg_msg.sealed_oprf_req),
            }),
        )
        .await;
    assert_eq!(reg_start.status, StatusCode::OK, "{:?}", reg_start.json());
    let reg_start_json = reg_start.json();
    let (opaque2_record, export_key_reg) = opaque2::client_registration_finish(
        reg_state,
        &auth_sec,
        &unb64(reg_start_json["sealedOprfResp"].as_str().unwrap()),
    )
    .expect("opaque2 reg finish");

    let uid = UserId::random();
    let root_key = RootKey::from_bytes(&[0x7a; 64]);
    let wrapped_root = seal_v3(
        &PASSWORD,
        sk2.as_bytes(),
        &export_key_reg,
        &root_key,
        uid.as_bytes(),
        1,
    )
    .expect("seal_v3");

    let sig2_sk = sig2::SigningKey::from_bytes(&[0x33; 64]);
    let (_, user_kx1_pk) = kx1::generate().unwrap();
    let bundle_v2 = Bundle {
        account_id: *uid.as_bytes(),
        key_version: 1,
        kx1_public: user_kx1_pk,
        sig_public: sig2_sk.public_key().unwrap().into(),
    };
    let bundle_sig = bundle_v2.sign(&sig2_sk).unwrap();
    let bundle_bytes = bundle_v2.to_bytes();
    assert_eq!(bundle_bytes.len(), 4261);
    assert_eq!(bundle_sig.len(), 4691);

    let reg_fin = client
        .post(
            "/kem/v2/auth/register/finish",
            json!({
                "userId": uid.to_string(),
                "email": email,
                "name": "Ada PQ",
                "opaque2Record": b64(&opaque2_record),
                "kdf": default_kdf_json(&salt),
                "wrappedRootKey": b64(&wrapped_root),
                "publicBundle": b64(&bundle_bytes),
                "bundleSignature": b64(&bundle_sig),
                "sealedPrivateKeys": b64(&[0xcc; 189]),
                "secretKeyVersion": 2,
            }),
        )
        .await;
    assert_eq!(reg_fin.status, StatusCode::CREATED, "{:?}", reg_fin.json());

    // Prelogin for the registered account reports authProtocolVersion = 2 and secretKeyVersion = 2.
    let pre_after = client
        .post("/kem/v1/auth/prelogin", json!({"email": email}))
        .await
        .json();
    assert_eq!(pre_after["authProtocolVersion"], 2);
    assert_eq!(pre_after["secretKeyVersion"], 2);

    // 3. Anti-downgrade: attempting to log into an `opaque2` account via `/kem/v1/auth/opaque/*`
    //    must fail with 401 Unauthorized (never succeeding or leaking protocol state on start).
    let v1_downgrade = rig
        .sign_in_with_secret(&client, email, &auth_sec, test_device())
        .await;
    assert!(
        v1_downgrade.is_none() || v1_downgrade.unwrap().0.status == StatusCode::UNAUTHORIZED,
        "opaque2 account must not log in via opaque1"
    );

    // 4. Sign in via `/kem/v2/auth/login/{start,finish}` and unwrap root_key with `open_v3`.
    let (login_state, login_req_bytes) =
        opaque2::client_login_start(&auth_sec, email.as_bytes(), epoch, &srv_kx1_pk).unwrap();
    let login_msg = LoginStartMsg::from_bytes(&login_req_bytes).unwrap();
    let l_start = client
        .send(
            "POST",
            "/kem/v2/auth/login/start",
            Req {
                body: Some(json!({
                    "email": email,
                    "epoch": login_msg.epoch,
                    "clientNonce": b64(&login_msg.client_nonce),
                    "ctS": b64(&login_msg.ct_s),
                    "ephCPk": b64(login_msg.eph_c_pk.as_bytes()),
                    "sealedOprfReq": b64(&login_msg.sealed_oprf_req),
                })),
                peer: Some(next_peer()),
                ..Req::default()
            },
        )
        .await;
    assert_eq!(l_start.status, StatusCode::OK, "{:?}", l_start.json());
    let lsj = l_start.json();
    let (client_mac, _session_key, export_key_login) = opaque2::client_login_finish(
        login_state,
        &auth_sec,
        &unb64(lsj["response"].as_str().unwrap()),
    )
    .expect("opaque2 client_login_finish");
    let l_fin = client
        .send(
            "POST",
            "/kem/v2/auth/login/finish",
            Req {
                body: Some(json!({
                    "email": email,
                    "loginStateToken": lsj["loginStateToken"],
                    "clientMac": b64(&client_mac),
                    "device": test_device(),
                })),
                peer: Some(next_peer()),
                ..Req::default()
            },
        )
        .await;
    assert_eq!(l_fin.status, StatusCode::OK, "{:?}", l_fin.json());
    let pq_session = Session::from_tokens(&l_fin.json()["tokens"]);
    let recovered = open_v3(
        &PASSWORD,
        sk2.as_bytes(),
        &export_key_login,
        &wrapped_root,
        uid.as_bytes(),
        1,
    )
    .expect("open_v3");
    assert_eq!(recovered.as_bytes(), root_key.as_bytes());

    // 5. Anti-enumeration on `/kem/v2/auth/login/start` for unknown email: returns identical 3608 B response.
    let (_ghost_state, ghost_req) =
        opaque2::client_login_start(&auth_sec, b"unknown-pq@example.org", epoch, &srv_kx1_pk)
            .unwrap();
    let ghost_start = client
        .send(
            "POST",
            "/kem/v2/auth/login/start",
            Req {
                body: Some(json!({"email": "unknown-pq@example.org", "request": b64(&ghost_req)})),
                peer: Some(next_peer()),
                ..Req::default()
            },
        )
        .await;
    assert_eq!(ghost_start.status, StatusCode::OK);
    assert_eq!(
        unb64(ghost_start.json()["response"].as_str().unwrap()).len(),
        opaque2::LOGIN_RESPONSE_LEN
    );

    // 6. Server rejects `authProtocolVersion: 2 -> 1` downgrade on `credentials/start` and `PUT /account/password`.
    let (_v1_s, v1_req) =
        kemlock_crypto::opaque::client_registration_start(&PASSWORD).expect("v1 reg");
    let downgrade_start = rig
        .authed(
            &client,
            &pq_session,
            "POST",
            "/kem/v1/account/credentials/start",
            Some(json!({
                "request": b64(&v1_req),
                "authProtocolVersion": 1,
            })),
        )
        .await;
    assert_eq!(downgrade_start.status, StatusCode::BAD_REQUEST);

    // 7. `opaque1 -> opaque2` + `sk1 -> sk2` seamless upgrade on `PUT /kem/v1/account/password`
    //    without rotating `key_version` or re-encrypting vault items!
    let legacy_email = "legacy-upgrade@example.org";
    let legacy_session = register_and_sign_in(&client, legacy_email).await;
    let legacy_uid = UserId(legacy_session.user_id.parse().unwrap());
    let pre_leg = client
        .post("/kem/v1/auth/prelogin", json!({"email": legacy_email}))
        .await
        .json();
    assert_eq!(pre_leg["authProtocolVersion"], 1);

    let new_sk2 = ClientSecretKeyV2::generate();
    let new_salt = [0x45u8; 16];
    let new_pw = [0x99u8; 32];
    let new_auth_sec = auth_secret_v3(&new_pw, new_sk2.as_bytes(), &new_salt).unwrap();
    let (up_reg_state, up_reg_req) = opaque2::client_registration_start(
        &new_auth_sec,
        legacy_email.as_bytes(),
        epoch,
        &srv_kx1_pk,
    )
    .unwrap();
    let cred_start = rig
        .authed(
            &client,
            &legacy_session,
            "POST",
            "/kem/v1/account/credentials/start",
            Some(json!({
                "request": b64(&up_reg_req),
                "authProtocolVersion": 2,
            })),
        )
        .await;
    assert_eq!(cred_start.status, StatusCode::OK, "{:?}", cred_start.json());
    let csj = cred_start.json();
    let (up_record, up_export) = opaque2::client_registration_finish(
        up_reg_state,
        &new_auth_sec,
        &unb64(csj["response"].as_str().unwrap()),
    )
    .unwrap();
    let up_wrapped = seal_v3(
        &new_pw,
        new_sk2.as_bytes(),
        &up_export,
        &root_key,
        legacy_uid.as_bytes(),
        1,
    )
    .unwrap();
    let (leg_ls, leg_fin) = rig.reauth(&client, legacy_email, &PASSWORD).await;
    let upgraded = rig
        .authed(
            &client,
            &legacy_session,
            "PUT",
            "/kem/v1/account/password",
            Some(json!({
                "loginState": leg_ls,
                "finalization": leg_fin,
                "upload": b64(&up_record),
                "kdf": default_kdf_json(&new_salt),
                "wrappedRootKey": b64(&up_wrapped),
                "ticket": csj["ticket"],
                "secretKeyVersion": 2,
                "authProtocolVersion": 2,
            })),
        )
        .await;
    assert_eq!(upgraded.status, StatusCode::OK, "{:?}", upgraded.json());
    let upgraded_session = Session::from_tokens(&upgraded.json()["tokens"]);

    // Verify profile reflects authProtocolVersion = 2, secretKeyVersion = 2, and unchanged key_version = 1!
    let up_prof = rig
        .authed(
            &client,
            &upgraded_session,
            "GET",
            "/kem/v1/account/profile",
            None,
        )
        .await
        .json();
    assert_eq!(up_prof["authProtocolVersion"], 2);
    assert_eq!(up_prof["secretKeyVersion"], 2);
    assert_eq!(
        rig.app.store.user(legacy_uid).unwrap().key_version,
        1,
        "root key / vault items did not need re-encryption"
    );

    // 8. Rotate epoch (1 -> 2): existing `opaque2` user logs in on epoch 1, sees `rekeyOpaqueEpoch = 2`,
    //    and migrates online via `/kem/v1/account/opaque-epoch/{start,finish}`!
    let epoch2 = rig.app.crypto.password.rotate_epoch();
    assert_eq!(epoch2, 2);
    let (ls_old, req_old) =
        opaque2::client_login_start(&auth_sec, email.as_bytes(), 1, &srv_kx1_pk).unwrap();
    let s_old = client
        .send(
            "POST",
            "/kem/v2/auth/login/start",
            Req {
                body: Some(json!({"email": email, "request": b64(&req_old)})),
                peer: Some(next_peer()),
                ..Req::default()
            },
        )
        .await
        .json();
    let (mac_old, _, _) = opaque2::client_login_finish(
        ls_old,
        &auth_sec,
        &unb64(s_old["response"].as_str().unwrap()),
    )
    .unwrap();
    let f_old = client
        .send(
            "POST",
            "/kem/v2/auth/login/finish",
            Req {
                body: Some(json!({
                    "email": email,
                    "loginStateToken": s_old["loginStateToken"],
                    "clientMac": b64(&mac_old),
                    "device": test_device(),
                })),
                peer: Some(next_peer()),
                ..Req::default()
            },
        )
        .await
        .json();
    assert_eq!(f_old["rekeyOpaqueEpoch"], 2);
    let sess_ep1 = Session::from_tokens(&f_old["tokens"]);

    let (pk2_bytes, sig2_bytes, _) = rig.app.crypto.opaque2_server_key(2).unwrap();
    let srv_kx1_pk2 = kx1::PublicKey::from_bytes(&pk2_bytes).unwrap();
    verify_server_kx1_public(2, &srv_kx1_pk2, &sig2_bytes, &srv_id_pk).unwrap();
    let (rekey_st, rekey_req) =
        opaque2::client_registration_start(&auth_sec, email.as_bytes(), 2, &srv_kx1_pk2).unwrap();
    let rk_start = rig
        .authed(
            &client,
            &sess_ep1,
            "POST",
            "/kem/v1/account/opaque-epoch/start",
            Some(json!({"request": b64(&rekey_req)})),
        )
        .await
        .json();
    assert_eq!(rk_start["epoch"], 2);
    let (rk_rec, rk_exp) = opaque2::client_registration_finish(
        rekey_st,
        &auth_sec,
        &unb64(rk_start["response"].as_str().unwrap()),
    )
    .unwrap();
    let rk_wrapped = seal_v3(
        &PASSWORD,
        sk2.as_bytes(),
        &rk_exp,
        &root_key,
        uid.as_bytes(),
        1,
    )
    .unwrap();
    // The proof of the password is a second login under the epoch the record still has.
    let (re_state, re_req) =
        opaque2::client_login_start(&auth_sec, email.as_bytes(), 1, &srv_kx1_pk).unwrap();
    let re_started = client
        .send(
            "POST",
            "/kem/v2/auth/login/start",
            Req {
                body: Some(json!({"email": email, "request": b64(&re_req)})),
                peer: Some(next_peer()),
                ..Req::default()
            },
        )
        .await
        .json();
    let (re_mac, _, _) = opaque2::client_login_finish(
        re_state,
        &auth_sec,
        &unb64(re_started["response"].as_str().unwrap()),
    )
    .unwrap();
    let rk_fin = rig
        .authed(
            &client,
            &sess_ep1,
            "PUT",
            "/kem/v1/account/opaque-epoch/finish",
            Some(json!({
                "loginState": re_started["loginStateToken"],
                "finalization": b64(&re_mac),
                "upload": b64(&rk_rec),
                "wrappedRootKey": b64(&rk_wrapped),
                "ticket": rk_start["ticket"],
            })),
        )
        .await;
    assert_eq!(rk_fin.status, StatusCode::OK);
    assert_eq!(rk_fin.json()["epoch"], 2);
}
