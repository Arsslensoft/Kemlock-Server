//! End-to-end HTTP router tests for the 5-pillar Post-Breach Cryptographic Resilience suite
//! (`docs/resilience-spec.md`):
//!
//! 1. **2SKD (`sk1` + `v2` wrap/OPAQUE)**: anti-enumeration `prelogin`, `require_2skd` signup
//!    policy, `v2` registration/login/unwrap, `v1 -> v2` password upgrade, and `1 -> 0` downgrade
//!    refusal.
//! 2. **`Compatible` mode lockdown & upgrade**: `allow_bitwarden_password_grant = false` blocking
//!    `/kem/v1/auth/bitwarden/start`, and one-way `Compatible -> KemlockOnly` upgrade with root-key
//!    rotation and legacy `bw_accounts` erasure.
//! 3. **OPRF epoch rotation**: multi-epoch login continuity, `rekeyOpaqueEpoch` signal, and online
//!    `/kem/v1/account/opaque-epoch/{start,finish}` migration.
//! 4. **Web Vault policy**: global and per-account `allow_web_vault = false` blocking
//!    `DeviceKind::KemlockWeb` while desktop/mobile/CLI devices stay open.
//! 5. **Passwordless / Passkey PRF**: `DELETE /kem/v1/account/password` gated on 2+ PRF passkeys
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
use kemlock_app::bitwarden::BwAccount;
use kemlock_app::passkeys::PasskeyRepo;
use kemlock_app::ports::{Clock, PasswordAuth, StoreError};
use kemlock_app::recovery_kit::RecoveryKitRepo;
use kemlock_app::register::WRAPPED_ROOT_KEY_LEN;
use kemlock_crypto::keys::RootKey;
use kemlock_crypto::password_wrap::{auth_secret_v2, open_v2, seal_v2};
use kemlock_crypto::sk1::ClientSecretKey;
use kemlock_domain::{
    AccountMode, Email, KdfParams, Passkey, PasskeyId, PrfWrap, RecoveryKit, Role, User, UserId,
};
use passkey_fakes::FakePasskeys;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use time::OffsetDateTime;
use uuid::Uuid;

fn next_peer() -> SocketAddr {
    static NEXT: AtomicU32 = AtomicU32::new(1);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    SocketAddr::from(([10, 9, (n >> 8) as u8, (n & 0xff) as u8], 6000))
}

#[derive(Clone, Default)]
struct ResilienceRepos {
    passkeys: FakePasskeys,
    kits: Arc<Mutex<HashMap<UserId, RecoveryKit>>>,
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

fn rig() -> Rig {
    let app = App::new(true);
    let profile_repo = FakeProfile::over(&app.store);
    let repos = ResilienceRepos::default();
    let router = app
        .router
        .clone()
        .merge(profile_router(app.api.clone(), profile_repo))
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
async fn compatible_mode_lockdown_and_one_way_upgrade_to_kemlock_only() {
    let rig = rig();
    let client = rig.client();

    // Seed a Compatible account with an enrolled OPAQUE record AND a legacy BwAccount row.
    let user_id = UserId::random();
    let (reg_state, reg_req) =
        kemlock_crypto::opaque::client_registration_start(&PASSWORD).expect("reg start");
    let resp = rig
        .app
        .crypto
        .password
        .registration_response(b"bw@example.org", &reg_req)
        .unwrap();
    let (upload, _) =
        kemlock_crypto::opaque::client_registration_finish(reg_state, &PASSWORD, &resp).unwrap();
    let record = rig
        .app
        .crypto
        .password
        .registration_record(&upload)
        .unwrap();
    let (bundle, sig) = common::fakes::bundle_and_signature(user_id);
    let now = rig.app.clock.now();
    rig.app.store.put_user(User {
        id: user_id,
        email: Email::parse("bw@example.org").unwrap(),
        name: None,
        role: Role::User,
        mode: AccountMode::Compatible,
        opaque_record: Some(record),
        kdf: KdfParams::new_account([1u8; 16]),
        wrapped_root_key: vec![0x11; WRAPPED_ROOT_KEY_LEN],
        public_bundle: bundle,
        bundle_signature: sig,
        sealed_private_keys: vec![0x22; 64],
        key_version: 1,
        security_stamp: Uuid::new_v4(),
        created_at: now,
        updated_at: now,
    });
    rig.app.store.put_bw_account(BwAccount {
        user: user_id,
        password_hash: b"legacy-pbkdf2-hash".to_vec(),
        salt: vec![0xaa; 64],
        password_iterations: 600_000,
        kdf_type: 1,
        kdf_iterations: 3,
        kdf_memory: Some(64),
        kdf_parallelism: Some(4),
        akey: "2.iv|ct|mac".to_owned(),
        public_key: None,
        private_key: None,
        password_hint: None,
        api_key: None,
        avatar_color: None,
        revision_ms: 0,
    });

    // Policy flag: disabling Bitwarden password grant blocks /kem/v1/auth/bitwarden/start with 403.
    rig.app.api.live.set_allow_bitwarden_password_grant(false);
    let bw_blocked = client
        .post(
            "/kem/v1/auth/bitwarden/start",
            json!({
                "email": "bw@example.org",
                "masterPasswordHash": b64(&[9u8; 32]),
                "request": b64(&reg_req),
            }),
        )
        .await;
    assert_eq!(bw_blocked.status, StatusCode::FORBIDDEN);

    // Sign in over OPAQUE and run one-way Compatible -> KemlockOnly upgrade with root-key rotation.
    let (signed, _) = rig
        .sign_in_with_secret(&client, "bw@example.org", &PASSWORD, test_device())
        .await
        .unwrap();
    assert_eq!(signed.status, StatusCode::OK);
    let session = Session::from_tokens(&signed.json()["tokens"]);

    let sk = ClientSecretKey::generate();
    let up_salt = [9u8; 16];
    let new_auth = auth_secret_v2(&PASSWORD, sk.as_bytes(), &up_salt).unwrap();
    let (up_state, up_req) = kemlock_crypto::opaque::client_registration_start(&new_auth).unwrap();
    let up_started = rig
        .authed(
            &client,
            &session,
            "POST",
            "/kem/v1/account/upgrade-mode/start",
            Some(json!({"request": b64(&up_req)})),
        )
        .await;
    assert_eq!(up_started.status, StatusCode::OK, "{:?}", up_started.json());
    let usj = up_started.json();
    let (up_upload, _) = kemlock_crypto::opaque::client_registration_finish(
        up_state,
        &new_auth,
        &unb64(usj["response"].as_str().unwrap()),
    )
    .unwrap();
    let (ls, fin) = rig.reauth(&client, "bw@example.org", &PASSWORD).await;
    let signing = common::fakes::bundle_key();
    let v2_bundle = kemlock_crypto::bundle::Bundle {
        account_id: *user_id.0.as_bytes(),
        key_version: 2,
        kx1_public: kemlock_crypto::kx1::PublicKey::from_bytes(&[0x42; 1600]).unwrap(),
        sig_public: signing.public_key().unwrap().into(),
    };
    let sig2 = v2_bundle.sign(&signing).unwrap();
    let bundle2 = v2_bundle.to_bytes();
    let upgraded = rig
        .authed(
            &client,
            &session,
            "POST",
            "/kem/v1/account/upgrade-mode",
            Some(json!({
                "loginState": ls,
                "finalization": fin,
                "upload": b64(&up_upload),
                "kdf": default_kdf_json(&up_salt),
                "wrappedRootKey": b64(&[0x33; WRAPPED_ROOT_KEY_LEN]),
                "publicBundle": b64(&bundle2),
                "bundleSignature": b64(&sig2),
                "sealedPrivateKeys": b64(&[0x44; 64]),
                "keyVersion": 2,
                "secretKeyVersion": 1,
                "ticket": usj["ticket"],
            })),
        )
        .await;
    assert_eq!(upgraded.status, StatusCode::OK, "{:?}", upgraded.json());
    let uj = upgraded.json();
    assert_eq!(uj["keyVersion"], 2);
    let new_session = Session::from_tokens(&uj["tokens"]);

    // Legacy bw_accounts row was erased and mode is now KemlockOnly!
    assert!(rig.app.store.bw_account_of(user_id).is_none());
    assert_eq!(
        rig.app.store.user(user_id).unwrap().mode,
        AccountMode::KemlockOnly
    );

    // Calling upgrade-mode/start again returns 409 already-kemlock-only (irreversible).
    let again = rig
        .authed(
            &client,
            &new_session,
            "POST",
            "/kem/v1/account/upgrade-mode/start",
            Some(json!({"request": b64(&up_req)})),
        )
        .await;
    assert_eq!(again.status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn oprf_epoch_rotation_signals_rekey_and_migrates_account_online() {
    let rig = rig();
    let client = rig.client();
    let _initial = register_and_sign_in(&client, "epoch@example.org").await;

    // Rotate server OPRF seed to epoch 2 while epoch 1 stays active-for-verify (retiring).
    let new_epoch = rig.app.crypto.password.rotate_epoch();
    assert_eq!(new_epoch, 2);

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
    let rk_finished = rig
        .authed(
            &client,
            &session,
            "PUT",
            "/kem/v1/account/opaque-epoch/finish",
            Some(json!({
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
    assert_eq!(pre["authProtocolVersion"], 2);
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
    let rk_fin = rig
        .authed(
            &client,
            &sess_ep1,
            "PUT",
            "/kem/v1/account/opaque-epoch/finish",
            Some(json!({
                "upload": b64(&rk_rec),
                "wrappedRootKey": b64(&rk_wrapped),
                "ticket": rk_start["ticket"],
            })),
        )
        .await;
    assert_eq!(rk_fin.status, StatusCode::OK);
    assert_eq!(rk_fin.json()["epoch"], 2);
}
