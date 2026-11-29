//! `POST /api/accounts/password`: a new master password, as Vaultwarden 1.37.5's `post_password`
//! takes it.
//!
//! The body is `masterPasswordHash` (the old password's hash), `newMasterPasswordHash`,
//! `masterPasswordHint` and `key`, the user key wrapped under the new master key. The old hash is
//! checked, the new one is hashed the way registration hashes it, and the account gets the new
//! hash, hint and wrapped key. The security stamp moves, as Vaultwarden's `reset_security_stamp`
//! does: every device's sign-in ends (the refresh tokens go, and the other devices' live
//! connections are told to sign out). The user key itself stays, so nothing in the vault is
//! re-encrypted; Bitwarden clients sign themselves out after a password change, so the calling
//! device's session ending with the others is what they expect.
//!
//! A Compatible account that also enrolled OPAQUE (`/kem/v1/auth/bitwarden/*`) holds a record that
//! still proves the old password, and a wrap of the root key (the Bitwarden user key) under it.
//! Both are dropped, so that the old password no longer signs in on `/kem/v1` or opens the root
//! key, and the Kemlock app enrols again with the new Bitwarden hash at its next sign-in
//! (`kemlock_app::bitwarden::enrol`). The keys the account published stay: they are sealed under
//! the root key, which didn't change. The stamp is the Kemlock API's too, so its sessions end with
//! the Bitwarden ones.

use crate::app::{App, Authed, BwStore};
use crate::env::random_uuid;
use crate::error::{BwError, BwResult};
use crate::events::{Acting, kind};
use crate::password::hash_password;
use kemlock_app::bitwarden::BwAccountRepo;
use kemlock_app::ports::{DeviceRepo, Event, EventLog, TokenRepo, UserRepo};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ChangePasswordData {
    master_password_hash: String,
    new_master_password_hash: String,
    master_password_hint: Option<String>,
    key: String,
}

/// Vaultwarden's `post_password`, with its check and its message.
pub(crate) async fn change_password<S: BwStore>(
    app: &App<S>,
    authed: &Authed,
    data: ChangePasswordData,
) -> BwResult<()> {
    let mut account = authed.account.clone();
    if !app
        .password_matches(&account, &data.master_password_hash, Some(authed.ip))
        .await?
    {
        return Err(BwError::msg("Invalid password"));
    }

    // Vaultwarden's `set_password`: the server's rounds over the new hash, and the new wrapped key.
    account.password_hint = data
        .master_password_hint
        .map(|hint| hint.trim().to_owned())
        .filter(|hint| !hint.is_empty());
    account.password_iterations = app.settings.password_iterations;
    let (secret, salt, iterations) = (
        data.new_master_password_hash.into_bytes(),
        account.salt.clone(),
        account.password_iterations,
    );
    account.password_hash = app
        .hashing(app.who_of(account.user, Some(authed.ip)), move || {
            hash_password(&secret, &salt, iterations)
        })
        .await?;
    account.akey = data.key;
    BwAccountRepo::update(&app.store, &account).await?;

    // The stamp ends every session of the account on both APIs. The record that proved the old
    // password, and the root key's wrap under it, go with it.
    let mut user = authed.user.clone();
    user.security_stamp = random_uuid(app.env.as_ref());
    if user.opaque_record.is_some() {
        user.opaque_record = None;
        user.wrapped_root_key = Vec::new();
    }
    user.updated_at = app.now();
    UserRepo::update(&app.store, &user).await?;
    for device in DeviceRepo::list(&app.store, user.id).await? {
        TokenRepo::revoke_device(&app.store, device.id).await?;
    }
    app.touch(user.id).await?;
    app.sessions_ended(authed);

    crate::events::log_user_event(app, kind::USER_CHANGED_PASSWORD, &Acting::of(authed)).await;
    let event = Event {
        actor: Some(user.id),
        device: Some(authed.device.id),
        action: "account.password_changed",
        target: None,
        at: app.now(),
    };
    if let Err(e) = EventLog::record(&app.store, event).await {
        tracing::warn!(error = %e, "couldn't record a password change");
    }
    Ok(())
}
