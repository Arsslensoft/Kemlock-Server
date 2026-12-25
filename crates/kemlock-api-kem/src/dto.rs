//! The JSON bodies of `/kem/v1`. Binary values are base64url without padding (docs/crypto.md);
//! bodies refuse unknown fields.

use crate::problem::Problem;
use kemlock_app::federation_view::{EarlierRecord, MergedVersion, SiblingSet, VaultServers};
use kemlock_app::{AppError, DeviceInfo, JoinPolicy, ServerBasics, b64url};
use kemlock_domain::spaces::CollectionId;
use kemlock_domain::{
    DeviceId, DeviceKind, Item, ItemFormat, ItemId, ItemKind, ItemWrite, KdfParams, Owner,
    Revision, Sealed, UserId, WriteSignature,
};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use utoipa::ToSchema;
use uuid::Uuid;

/// Decodes a base64url field, naming it when it's bad.
pub fn decode(field: &str, value: &str) -> Result<Vec<u8>, Problem> {
    b64url::decode(value)
        .ok_or_else(|| Problem::bad_request(format!("{field} must be unpadded base64url")))
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ConfigResponse {
    /// Always `"kemlock-server"`: how a client tells this is a Klavidor Server.
    pub server: String,
    /// The API version families served.
    pub api_versions: Vec<String>,
    pub version: String,
    /// The git commit this server was built from; absent when the build did not know it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    /// The licence of the server: always the SPDX identifier `AGPL-3.0-only`.
    pub license: String,
    /// Where the Corresponding Source of this exact version can be had (AGPL-3.0 section 13).
    pub source_url: String,
    pub server_id: Uuid,
    /// The address the server believes it has (`KEMLOCK_DOMAIN`); proofs are checked against it.
    pub domain: String,
    /// `"needs-admin"`, `"pending"` or `"complete"`.
    pub setup: String,
    /// Whether someone without an invitation may register: sign-ups are on, or a domain
    /// whitelist lists domains (which addresses those are isn't said here).
    pub signups_allowed: bool,
    pub features: Vec<String>,
    /// The servers of each federated vault asked for with `?vault=`: the home first, then the
    /// replicas. A vault that isn't federated here is left out, so the answer says nothing about
    /// whether it exists. Empty when none was asked for or the server doesn't federate.
    pub vaults: Vec<VaultServersDto>,
    /// The server's long-term `sig2` public key (2,624 bytes, base64url) signing `opaque2` epoch keys.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub opaque2_identity_key: Option<String>,
}

/// One server a vault is held on.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ServerEntryDto {
    pub server_id: Uuid,
    /// The base URL a device reaches the server at.
    pub address: String,
    /// The server's federation identity key, base64url.
    pub identity_key: String,
    /// `"home"` or `"replica"`.
    pub role: String,
}

/// A promotion before the one a space's vault holds now.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EarlierPromotionDto {
    /// The signed promotion record, base64url.
    pub promotion: String,
    /// The server it made the home.
    pub server_id: Uuid,
    /// That server's identity key, base64url; left out when this server no longer holds one that
    /// verifies the record.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity_key: Option<String>,
}

impl EarlierPromotionDto {
    pub fn from_view(earlier: &EarlierRecord) -> Self {
        EarlierPromotionDto {
            promotion: b64url::encode(&earlier.record),
            server_id: earlier.new_home.0,
            identity_key: earlier.identity_key.as_deref().map(b64url::encode),
        }
    }
}

/// A federated vault's servers in failover order.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VaultServersDto {
    /// `user:<uuid>` or `space:<uuid>`.
    #[schema(value_type = String)]
    pub vault: Owner,
    /// The vault's home epoch, from 1.
    pub epoch: u64,
    pub servers: Vec<ServerEntryDto>,
    /// The signed promotion record that made this epoch, base64url; `null` at epoch 1.
    pub promotion: Option<String>,
    /// For a space: the identity key that verifies `promotion`, base64url. It is the home's, or
    /// one the home has rotated away from since it signed. Left out when this server holds none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub promotion_key: Option<String>,
    /// For a space that moved more than once: the records before `promotion`, oldest first,
    /// which its chain's `fence`s name. Left out when there are none.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub earlier_promotions: Vec<EarlierPromotionDto>,
}

impl VaultServersDto {
    pub fn from_view(servers: &VaultServers) -> Self {
        VaultServersDto {
            vault: servers.vault,
            epoch: servers.epoch,
            servers: servers
                .servers
                .iter()
                .map(|s| ServerEntryDto {
                    server_id: s.server.0,
                    address: s.address.clone(),
                    identity_key: b64url::encode(&s.identity_key),
                    role: s.role.as_str().to_owned(),
                })
                .collect(),
            promotion: servers.promotion.as_deref().map(b64url::encode),
            promotion_key: None,
            earlier_promotions: Vec::new(),
        }
    }
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SetupVerifyRequest {
    pub code: String,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SetupVerifyResponse {
    /// Send it as `setupGrant` when registering the first admin.
    pub grant: String,
    pub expires_in: i64,
}

/// The optional body of `POST /kem/v1/setup/finish`.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SetupFinishRequest {
    /// The "Server basics" the setup screens collected; saved as the settings the admin console
    /// edits.
    pub basics: Option<ServerBasicsDto>,
}

/// The server basics a setup screen sends. The public address is only recorded (the server's
/// `KEMLOCK_DOMAIN` is configuration). The file folder has no setting and is accepted and ignored, so a
/// client may send its whole form.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ServerBasicsDto {
    /// `invite`, `domains` or `anyone`.
    pub join: String,
    /// Comma-separated; needed for `domains`.
    #[serde(default)]
    pub join_domains: String,
    /// The outgoing mail server; empty for no mail.
    #[serde(default)]
    pub mail_host: String,
    #[serde(default = "default_mail_port")]
    pub mail_port: String,
    /// `starttls` or `tls`.
    #[serde(default = "default_mail_security")]
    pub mail_security: String,
    #[serde(default)]
    pub mail_from: String,
    #[serde(default)]
    pub mail_user: String,
    /// The public address chosen at setup; recorded for the console, not applied.
    #[serde(default)]
    pub address: String,
    /// Register with Klavidor's push relay.
    #[serde(default)]
    pub push: bool,
    /// Turn scheduled backups on.
    #[serde(default)]
    pub backups: bool,
    /// `night` or `six-hours`.
    #[serde(default = "default_backup_every")]
    pub backup_every: String,
    /// `7`, `14` or `30`.
    #[serde(default = "default_backup_keep")]
    pub backup_keep: String,
    /// The age recipient the backups are encrypted to.
    #[serde(default)]
    pub backup_recipient: String,
}

fn default_backup_every() -> String {
    "night".to_owned()
}

fn default_backup_keep() -> String {
    "30".to_owned()
}

fn default_mail_port() -> String {
    "587".to_owned()
}

fn default_mail_security() -> String {
    "starttls".to_owned()
}

impl ServerBasicsDto {
    pub fn into_basics(self) -> Result<ServerBasics, AppError> {
        let join = JoinPolicy::parse(&self.join).ok_or(AppError::Invalid(
            "server basics: join must be invite, domains or anyone",
        ))?;
        Ok(ServerBasics {
            join,
            join_domains: self.join_domains,
            mail_host: self.mail_host,
            mail_port: self.mail_port,
            mail_security: self.mail_security,
            mail_from: self.mail_from,
            mail_user: self.mail_user,
            address: self.address,
            push: self.push,
            backups: self.backups.then_some(kemlock_app::BackupBasics {
                every: self.backup_every,
                keep: self.backup_keep,
                recipient: self.backup_recipient,
            }),
        })
    }
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EmailRequest {
    pub email: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KdfDto {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    /// The salt, base64url.
    pub salt: String,
}

impl KdfDto {
    pub fn from_params(kdf: &KdfParams) -> Self {
        KdfDto {
            memory_kib: kdf.memory_kib,
            iterations: kdf.iterations,
            parallelism: kdf.parallelism,
            salt: b64url::encode(&kdf.salt),
        }
    }

    pub fn to_params(&self) -> Result<KdfParams, Problem> {
        Ok(KdfParams {
            memory_kib: self.memory_kib,
            iterations: self.iterations,
            parallelism: self.parallelism,
            salt: decode("kdf.salt", &self.salt)?,
        })
    }
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PreloginResponse {
    pub kdf: KdfDto,
    /// `0` = `v1` password-only, `1` = `v2` 2SKD (`sk1`), `2` = `v3` 2SKD (`sk2` 256-bit).
    pub secret_key_version: u8,
    /// Server OPRF epoch (`opaque_epochs.epoch`).
    pub opaque_epoch: u32,
    /// `1` = `opaque1` (RFC 9807 Ristretto255), `2` = `opaque2` (PQ-KEM AKE + tunneled OPRF).
    pub auth_protocol_version: u8,
    /// `opaque2` OPRF suite (`1` = `ristretto255-sha512`).
    pub oprf_suite: u8,
    /// Server's per-epoch `kx1` public key (1,600 B, base64url) for `opaque2`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_kx1_public: Option<String>,
    /// Server's `sig2` signature (4,691 B, base64url) over `(opaqueEpoch, serverKx1Public)`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_kx1_sig: Option<String>,
    /// Server's `sig2` identity public key (2,624 B, base64url) for TOFU / pinned verification.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_identity_public: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MethodsResponse {
    /// The ways in the server offers for the email: `"password"`, and `"sso"` when single sign-on
    /// is set up for its domain.
    pub methods: Vec<String>,
    /// Present exactly when `methods` has `"sso"`: what the sign-in button says.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sso: Option<SsoOffer>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SsoOffer {
    /// The provider's display name; the issuer's host when the admin left it blank.
    pub provider_name: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegisterStartRequest {
    pub email: String,
    /// OPAQUE's `RegistrationRequest`, base64url.
    pub request: String,
    pub setup_grant: Option<String>,
    /// The token of an invitation link. With sign-ups closed, an invited address registers with
    /// it; the token must be for this email and neither used nor expired.
    pub invite_token: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RegisterStartResponse {
    /// OPAQUE's `RegistrationResponse`, base64url.
    pub response: String,
    /// The server OPRF epoch this answer was made under: send it back with the finish.
    pub opaque_epoch: u32,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegisterFinishRequest {
    /// The account id the client chose; the key bundle and the root-key wrap are bound to it.
    pub user_id: Uuid,
    pub email: String,
    pub name: Option<String>,
    /// OPAQUE's `RegistrationUpload`, base64url.
    pub upload: String,
    pub kdf: KdfDto,
    pub public_bundle: String,
    pub bundle_signature: String,
    pub sealed_private_keys: String,
    pub wrapped_root_key: String,
    pub setup_grant: Option<String>,
    /// The invitation token sent with `register/start`; it is consumed once the account exists.
    pub invite_token: Option<String>,
    /// `0` = `v1` password-only (default), `1` = `v2` 2SKD (`sk1` Secret Key + password).
    #[serde(default)]
    pub secret_key_version: u8,
    /// `opaqueEpoch` of the start's answer. The finish is refused when it is no longer the
    /// server's.
    #[serde(default)]
    pub opaque_epoch: Option<u32>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RegisterFinishResponse {
    pub user_id: Uuid,
    /// Whether the account is the first admin.
    pub admin: bool,
    /// Present (true) only when the server verifies the address of a new account and this one is
    /// held back: it can't sign in until the link mailed to its address is opened.
    #[serde(skip_serializing_if = "is_false")]
    pub email_confirmation_required: bool,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OpaqueStartRequest {
    pub email: String,
    /// OPAQUE's `CredentialRequest`, base64url.
    pub request: String,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OpaqueStartResponse {
    /// OPAQUE's `CredentialResponse`, base64url.
    pub response: String,
    /// Sealed server state: send it back unread with the last message. Valid for 5 minutes.
    pub login_state: String,
}

/// The device a sign-in names. A field it doesn't know is ignored, not refused: apps that are out
/// in the world send fields this server no longer reads, and a sign-in must not fail on them.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DeviceDto {
    /// The id the device kept from an earlier sign-in; omit it on the first.
    pub id: Option<Uuid>,
    pub name: String,
    /// `"kemlock-android"`, `"kemlock-ios"`, `"kemlock-web"`, `"kemlock-browser"` (the browser
    /// extension), `"kemlock-cli"`, `"amethystora"` or `"other"`.
    #[schema(value_type = Option<String>)]
    pub kind: Option<kemlock_domain::DeviceKind>,
    /// With `kind` `"kemlock-browser"`: the browser, by device type: 2 Chrome, 3 Firefox,
    /// 4 Opera, 5 Edge, 20 Safari. The server adds the browser's name to the device's name
    /// when it isn't there. Refused with any other kind.
    pub device_type: Option<i32>,
}

impl DeviceDto {
    /// What the use cases take, refusing a device type that doesn't fit the kind.
    pub fn into_info(self) -> Result<DeviceInfo, Problem> {
        let kind = self.kind.unwrap_or(DeviceKind::Other);
        let mut name = self.name;
        if let Some(device_type) = self.device_type {
            let browser = (kind == DeviceKind::KemlockBrowser)
                .then(|| kemlock_domain::browser_name(device_type))
                .flatten()
                .ok_or_else(|| {
                    Problem::bad_request(
                        "deviceType is 2, 3, 4, 5 or 20 and goes with kind \"kemlock-browser\"",
                    )
                })?;
            if !name
                .to_ascii_lowercase()
                .contains(&browser.to_ascii_lowercase())
            {
                name = format!("{}, {browser}", name.trim_end());
            }
        }
        Ok(DeviceInfo {
            id: self.id.map(DeviceId),
            name,
            kind,
        })
    }
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OpaqueFinishRequest {
    pub email: String,
    pub login_state: String,
    /// OPAQUE's `CredentialFinalization`, base64url.
    pub finalization: String,
    pub device: DeviceDto,
}

const fn default_v2_secret_key_version() -> u8 {
    2
}

/// `POST /kem/v2/auth/register/start`: accepts either decomposed `{ epoch, ctS, sealedOprfReq }`
/// or compact 1,664-byte `request` (`u32be(epoch) ‖ ct_s ‖ sealed_oprf_req`).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Opaque2RegisterStartRequest {
    pub email: String,
    #[serde(default)]
    pub epoch: Option<u32>,
    #[serde(default)]
    pub ct_s: Option<String>,
    #[serde(default)]
    pub sealed_oprf_req: Option<String>,
    #[serde(default)]
    pub request: Option<String>,
    #[serde(default)]
    pub setup_grant: Option<String>,
    #[serde(default)]
    pub invite_token: Option<String>,
}

impl Opaque2RegisterStartRequest {
    pub fn wire_request(&self, default_epoch: u32) -> Result<Vec<u8>, Problem> {
        if let Some(req) = &self.request {
            return decode("request", req);
        }
        let ct_s = self.ct_s.as_deref().ok_or_else(|| {
            Problem::bad_request("either request or (ctS, sealedOprfReq) is required")
        })?;
        let sealed = self
            .sealed_oprf_req
            .as_deref()
            .ok_or_else(|| Problem::bad_request("sealedOprfReq is required with ctS"))?;
        let ct_bytes = decode("ctS", ct_s)?;
        let req_bytes = decode("sealedOprfReq", sealed)?;
        let epoch = self.epoch.unwrap_or(default_epoch);
        let mut out = Vec::with_capacity(4 + ct_bytes.len() + req_bytes.len());
        out.extend_from_slice(&epoch.to_be_bytes());
        out.extend_from_slice(&ct_bytes);
        out.extend_from_slice(&req_bytes);
        Ok(out)
    }
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Opaque2RegisterStartResponse {
    pub epoch: u32,
    /// `AES-256-GCM`-sealed OPRF evaluation element (60 bytes, base64url).
    pub sealed_oprf_resp: String,
    /// Alias of `sealedOprfResp` for compact wire clients.
    pub response: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Opaque2RegisterFinishRequest {
    pub user_id: Uuid,
    pub email: String,
    #[serde(default)]
    pub name: Option<String>,
    /// 1,854-byte `opaque2_record`, base64url.
    #[serde(default)]
    pub opaque2_record: Option<String>,
    /// Alias of `opaque2Record`.
    #[serde(default)]
    pub upload: Option<String>,
    pub kdf: KdfDto,
    pub public_bundle: String,
    pub bundle_signature: String,
    pub sealed_private_keys: String,
    pub wrapped_root_key: String,
    #[serde(default)]
    pub setup_grant: Option<String>,
    #[serde(default)]
    pub invite_token: Option<String>,
    /// `0` = password-only, `1` = `sk1` (`v2`), `2` = `sk2` 256-bit (`v3`, default).
    #[serde(default = "default_v2_secret_key_version")]
    pub secret_key_version: u8,
    /// `epoch` of the start's answer. The finish is refused when it is no longer the server's.
    #[serde(default)]
    pub opaque_epoch: Option<u32>,
}

impl Opaque2RegisterFinishRequest {
    pub fn record_bytes(&self) -> Result<Vec<u8>, Problem> {
        match (&self.opaque2_record, &self.upload) {
            (Some(rec), _) => decode("opaque2Record", rec),
            (None, Some(up)) => decode("upload", up),
            (None, None) => Err(Problem::bad_request("opaque2Record is required")),
        }
    }
}

/// `POST /kem/v2/auth/login/start`: accepts either decomposed `{ epoch, clientNonce, ctS, ephCPk, sealedOprfReq }`
/// or compact 3,296-byte `request`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Opaque2LoginStartRequest {
    pub email: String,
    #[serde(default)]
    pub epoch: Option<u32>,
    #[serde(default)]
    pub client_nonce: Option<String>,
    #[serde(default)]
    pub ct_s: Option<String>,
    #[serde(default)]
    pub eph_c_pk: Option<String>,
    #[serde(default)]
    pub sealed_oprf_req: Option<String>,
    #[serde(default)]
    pub request: Option<String>,
}

impl Opaque2LoginStartRequest {
    pub fn wire_request(&self, default_epoch: u32) -> Result<Vec<u8>, Problem> {
        if let Some(req) = &self.request {
            return decode("request", req);
        }
        let client_nonce = decode(
            "clientNonce",
            self.client_nonce.as_deref().ok_or_else(|| {
                Problem::bad_request("either request or decomposed fields are required")
            })?,
        )?;
        let ct_s = decode(
            "ctS",
            self.ct_s
                .as_deref()
                .ok_or_else(|| Problem::bad_request("ctS is required"))?,
        )?;
        let eph_c_pk = decode(
            "ephCPk",
            self.eph_c_pk
                .as_deref()
                .ok_or_else(|| Problem::bad_request("ephCPk is required"))?,
        )?;
        let sealed = decode(
            "sealedOprfReq",
            self.sealed_oprf_req
                .as_deref()
                .ok_or_else(|| Problem::bad_request("sealedOprfReq is required"))?,
        )?;
        let epoch = self.epoch.unwrap_or(default_epoch);
        let mut out =
            Vec::with_capacity(4 + client_nonce.len() + ct_s.len() + eph_c_pk.len() + sealed.len());
        out.extend_from_slice(&epoch.to_be_bytes());
        out.extend_from_slice(&client_nonce);
        out.extend_from_slice(&ct_s);
        out.extend_from_slice(&eph_c_pk);
        out.extend_from_slice(&sealed);
        Ok(out)
    }
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Opaque2LoginStartResponse {
    pub login_state_token: String,
    pub login_state: String,
    pub server_nonce: String,
    pub ct_e: String,
    pub ct_c: String,
    pub sealed_oprf_and_envelope: String,
    pub server_mac: String,
    /// Compact 3,608-byte wire response (`server_nonce ‖ ct_e ‖ ct_c ‖ sealed_oprf_and_envelope ‖ server_mac`).
    pub response: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Opaque2LoginFinishRequest {
    pub email: String,
    #[serde(default)]
    pub login_state_token: Option<String>,
    #[serde(default)]
    pub login_state: Option<String>,
    #[serde(default)]
    pub client_mac: Option<String>,
    #[serde(default)]
    pub finalization: Option<String>,
    pub device: DeviceDto,
}

impl Opaque2LoginFinishRequest {
    pub fn state_bytes(&self) -> Result<Vec<u8>, Problem> {
        match (&self.login_state_token, &self.login_state) {
            (Some(s), _) => decode("loginStateToken", s),
            (None, Some(s)) => decode("loginState", s),
            (None, None) => Err(Problem::bad_request("loginStateToken is required")),
        }
    }

    pub fn mac_bytes(&self) -> Result<Vec<u8>, Problem> {
        match (&self.client_mac, &self.finalization) {
            (Some(m), _) => decode("clientMac", m),
            (None, Some(m)) => decode("finalization", m),
            (None, None) => Err(Problem::bad_request("clientMac is required")),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TokenResponse {
    /// Always `"DPoP"`: send `Authorization: DPoP <accessToken>` with a proof.
    pub token_type: String,
    pub access_token: String,
    /// Seconds until the access token expires.
    pub expires_in: i64,
    pub refresh_token: String,
    pub refresh_expires_in: i64,
    pub user_id: Uuid,
    pub device_id: Uuid,
    pub admin: bool,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SignInResponse {
    /// `"signed_in"` or `"two_factor_required"`.
    pub status: String,
    pub tokens: Option<TokenResponse>,
    /// With `two_factor_required`: send it to `/auth/two-factor` with the code.
    pub challenge: Option<String>,
    /// With `two_factor_required`: the account's methods, such as `"totp"`.
    pub methods: Option<Vec<String>>,
    /// Present when the account's `opaque_record` was registered under an older OPRF epoch than
    /// the server's active epoch, prompting background re-registration.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rekey_opaque_epoch: Option<u32>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TwoFactorRequest {
    pub challenge: String,
    /// `"totp"`.
    pub method: String,
    pub code: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RefreshRequest {
    /// Must be `"refresh_token"`.
    pub grant_type: String,
    pub refresh_token: String,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TotpEnrolResponse {
    /// The secret in base32, for typing into an authenticator app.
    pub secret: String,
    /// An `otpauth://` URI for a QR code.
    pub uri: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TotpConfirmRequest {
    pub code: String,
    /// A fresh proof: the master password while no second step is on, else a proof of one that is
    /// on, as a removal takes. A session alone can't add a step, since it would sign in without
    /// the password. An account with nothing to prove with needs none.
    pub proof: Option<FreshProof>,
}

/// Asks for the account's recovery code.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecoveryCodeRequest {
    /// A fresh proof that is not the recovery code itself: a code mailed by
    /// `POST /kem/v1/account/two-factor/proof`, a current code of the authenticator app, a security
    /// key's answer, or, while no second step is on, the master password. Always needed; an account with no recovery code gets
    /// one made once it checks.
    pub proof: Option<FreshProof>,
}

/// The account's two-step recovery code.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryCodeResponse {
    /// 32 characters of upper-case base32, or null when the account has never had a second step
    /// (or has spent its code). Entering it as the second step switches every method off.
    pub code: Option<String>,
}

/// An item on the wire (docs/crypto.md, "`kem1`: the item envelope").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ItemDto {
    #[schema(value_type = String)]
    pub id: ItemId,
    /// `user:<uuid>` or `space:<uuid>`.
    #[schema(value_type = String)]
    pub owner: Owner,
    /// 1 to 64 characters of `a-z`, `0-9`, `-` and `_`.
    #[schema(value_type = String)]
    pub kind: ItemKind,
    /// `"kem1"`.
    #[schema(value_type = String)]
    pub format: ItemFormat,
    /// Assigned by the client: 1 for a new item, then the previous revision plus one.
    pub revision: u64,
    pub key_version: u32,
    /// `nonce ‖ ciphertext ‖ tag`, base64url. Absent on a tombstone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ciphertext: Option<String>,
    /// The wrapped item key, base64url. Absent on a tombstone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_key: Option<String>,
    #[serde(default)]
    pub deleted: bool,
    /// The collection an item of a space is in. Required when writing an item whose `owner` is a
    /// space, which needs edit on it; shown on items of spaces that are read; absent for items of
    /// a vault.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collection_id: Option<Uuid>,
    /// When the server recorded the deletion, RFC 3339 in UTC. On a tombstone only, set by the
    /// server: a client may send it back unchanged but the server ignores it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_at: Option<String>,
    /// Set by the server on an item of a space that a key replacement left **held**: stored but
    /// not live, sent to every confirmed member of the space, with the `keyVersion` it had.
    /// It stays held until a write under the collection's current key version, or a delete,
    /// replaces it, and that revision is then served as live (docs/crypto.md, I4). Absent when
    /// false; a client may send it back unchanged but the server ignores it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub held: bool,
    /// The account that wrote this revision and signed it (docs/crypto.md, "Signed item writes").
    /// On a write it must be the signed-in account; `writerKeyVersion` and `writeSignature` come
    /// with it or not at all. Absent on an item written without one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writer: Option<Uuid>,
    /// The key version of the writer's bundle that signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writer_key_version: Option<u32>,
    /// The writer's `sig1` signature of the write, 3373 bytes, base64url.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_signature: Option<String>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// A time as RFC 3339 in UTC.
pub fn rfc3339(time: OffsetDateTime) -> Option<String> {
    time.to_offset(time::UtcOffset::UTC).format(&Rfc3339).ok()
}

impl ItemDto {
    pub fn from_item(item: &Item) -> Self {
        ItemDto {
            id: item.id,
            owner: item.owner,
            kind: item.kind.clone(),
            format: item.format,
            revision: item.revision.0,
            key_version: item.key_version,
            ciphertext: item.ciphertext.as_deref().map(b64url::encode),
            item_key: item.item_key.as_deref().map(b64url::encode),
            deleted: item.is_tombstone(),
            collection_id: None,
            deleted_at: item.deleted_at.and_then(rfc3339),
            held: false,
            writer: item.signature.as_ref().map(|s| s.writer.0),
            writer_key_version: item.signature.as_ref().map(|s| s.key_version),
            write_signature: item
                .signature
                .as_ref()
                .map(|s| b64url::encode(&s.signature)),
        }
    }

    /// The item as shown when it is held: see [`ItemDto::held`].
    pub fn held(mut self, held: bool) -> Self {
        self.held = held;
        self
    }

    /// The item as shown with the collection it is in.
    pub fn in_collection(mut self, collection: Option<CollectionId>) -> Self {
        self.collection_id = collection.map(|c| c.0);
        self
    }

    /// The collection the writer names, if any.
    pub fn collection(&self) -> Option<CollectionId> {
        self.collection_id.map(CollectionId)
    }

    /// The write this body asks for; `expected` comes from `If-Match` or `If-None-Match`.
    pub fn into_write(self, expected: Option<Revision>) -> Result<ItemWrite, Problem> {
        let sealed = if self.deleted {
            if self.ciphertext.is_some() || self.item_key.is_some() {
                return Err(Problem::bad_request(
                    "a deleted item carries no ciphertext or itemKey",
                ));
            }
            None
        } else {
            let ciphertext = self
                .ciphertext
                .as_deref()
                .ok_or_else(|| Problem::bad_request("ciphertext is required"))?;
            let item_key = self
                .item_key
                .as_deref()
                .ok_or_else(|| Problem::bad_request("itemKey is required"))?;
            Some(Sealed {
                ciphertext: decode("ciphertext", ciphertext)?,
                item_key: decode("itemKey", item_key)?,
            })
        };
        let signature = match (
            self.writer,
            self.writer_key_version,
            self.write_signature.as_deref(),
        ) {
            (None, None, None) => None,
            (Some(writer), Some(key_version), Some(signature)) => Some(WriteSignature {
                writer: UserId(writer),
                key_version,
                signature: decode("writeSignature", signature)?,
            }),
            _ => {
                return Err(Problem::bad_request(
                    "writer, writerKeyVersion and writeSignature come together or not at all",
                ));
            }
        };
        Ok(ItemWrite {
            id: self.id,
            owner: self.owner,
            kind: self.kind,
            format: self.format,
            expected,
            revision: Revision(self.revision),
            key_version: self.key_version,
            sealed,
            signature,
        })
    }
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BatchWrite {
    /// The revision the writer last saw; `null` or absent for a new item.
    pub expected_revision: Option<u64>,
    pub item: ItemDto,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BatchRequest {
    pub writes: Vec<BatchWrite>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BatchResponse {
    pub items: Vec<ItemDto>,
}

// The dedup tags ride beside the item in the JSON of a write, and `routes::duplicates` takes them
// out before `ItemDto` (which refuses unknown fields) reads the rest. The types below describe
// that wire form for the OpenAPI document only; nothing reads or writes them.

/// An item write as `PUT /kem/v1/items/{id}` and each entry of `POST /kem/v1/items:batch` take
/// it: the item, and optionally the duplicate cleaner's tags.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ItemWriteDto {
    #[serde(flatten)]
    pub item: ItemDto,
    /// The item's dedup tags, 32 bytes each, base64url. Come with `tagVersion` or not at all
    /// (400 otherwise). Ignored while server matching is off for the owner.
    pub tags: Option<Vec<String>>,
    /// The dedup key version the tags were made under.
    pub tag_version: Option<u32>,
}

/// The answer to `PUT /kem/v1/items/{id}`: the item, and what became of its tags when the write
/// carried some.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ItemWriteAnswerDto {
    #[serde(flatten)]
    pub item: ItemDto,
    /// Present when the write carried tags: whether they were stored.
    pub tags_stored: Option<bool>,
    /// Present when the tags were stored: the other items of the owner that share a tag.
    pub matches: Option<Vec<Uuid>>,
}

/// One write of `POST /kem/v1/items:batch`.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TaggedBatchWriteDto {
    /// The revision the writer last saw; `null` or absent for a new item.
    pub expected_revision: Option<u64>,
    pub item: ItemWriteDto,
}

/// The body of `POST /kem/v1/items:batch`.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TaggedBatchRequest {
    pub writes: Vec<TaggedBatchWriteDto>,
}

/// What became of the tags of one write of a batch.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TagOutcomeDto {
    /// The item the tags were for.
    pub item: Uuid,
    pub stored: bool,
    /// The other items of the owner that share a tag with it.
    pub matches: Vec<Uuid>,
}

/// The answer to `POST /kem/v1/items:batch`.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TaggedBatchResponse {
    pub items: Vec<ItemDto>,
    /// One entry per write that carried tags; absent when none did.
    pub tags: Option<Vec<TagOutcomeDto>>,
}
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SyncQuery {
    /// The cursor of the last sync; absent for a first sync.
    pub since: Option<String>,
    /// The most items to return, up to 500.
    pub limit: Option<u32>,
}

/// The body of `POST /kem/v1/sync`: the same two values as the query of the `GET`.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SyncBody {
    /// The cursor of the last sync; absent for a first sync.
    pub since: Option<String>,
    /// The most items to return, up to 500.
    pub limit: Option<u32>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SyncResponse {
    pub items: Vec<ItemDto>,
    /// Opaque: send it back as `since`.
    pub cursor: String,
    /// Whether another page follows.
    pub more: bool,
    /// Items that two servers wrote apart: the versions held beside the item `items` lists (the
    /// head). Merge them with the item and write the result, then post to
    /// `/items/{id}/siblings/resolve`. Always present; listed on the last page (`more` false) and
    /// empty on the ones before and on a server with no federation. Not every set need be there:
    /// the account's own vault's come first, then each space's, by item, up to 2 MiB of ciphertext
    /// (a larger set goes alone) and what keeps the answer under 8 MiB. A set is whole or absent,
    /// and one of more than 64 versions is never listed. One left out comes with a later answer.
    pub siblings: Vec<SiblingSetDto>,
}

/// The versions of one item held beside its head.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SiblingSetDto {
    #[schema(value_type = String)]
    pub item_id: ItemId,
    pub versions: Vec<ItemDto>,
}

impl SiblingSetDto {
    pub fn from_set(set: &SiblingSet) -> Self {
        SiblingSetDto {
            item_id: set.item,
            versions: set.siblings.iter().map(ItemDto::from_item).collect(),
        }
    }

    /// Names the collection of a space's item on each version, as its head's envelope does.
    #[must_use]
    pub fn in_collection(mut self, collection: Option<CollectionId>) -> Self {
        self.versions = self
            .versions
            .into_iter()
            .map(|version| version.in_collection(collection))
            .collect();
        self
    }
}

/// One version of an item, as a client that merged it names it.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MergedVersionDto {
    pub revision: u64,
    /// SHA-256 of the version's ciphertext, base64url; 32 zero bytes for a tombstone.
    pub hash: String,
}

/// The optional body of a resolve.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResolveRequest {
    /// The versions held beside the head that the device merged: only these are dropped. Left
    /// out, those of a revision below the head's are.
    pub merged: Option<Vec<MergedVersionDto>>,
}

impl ResolveRequest {
    pub fn merged(self) -> Result<Option<Vec<MergedVersion>>, Problem> {
        let Some(named) = self.merged else {
            return Ok(None);
        };
        named
            .into_iter()
            .map(|version| {
                let hash = <[u8; 32]>::try_from(decode("hash", &version.hash)?)
                    .map_err(|_| Problem::bad_request("hash must be 32 bytes"))?;
                Ok(MergedVersion {
                    revision: Revision(version.revision),
                    hash,
                })
            })
            .collect::<Result<_, _>>()
            .map(Some)
    }
}

/// What resolving an item's siblings did.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ResolveResponse {
    /// How many siblings were replaced by the item's head.
    pub resolved: u64,
}

/// A fresh proof that it is the account's owner at a keyboard, not only a session. Either a code
/// (the mailed one, a current code of the authenticator app, or, where the route takes it, the
/// recovery code) as a string, or the answer of a security key or passkey as
/// `{ "webauthn": <PublicKeyCredential.toJSON()> }`, to the options at
/// `POST /kem/v1/account/two-factor/proof/webauthn/options`, or the master password as
/// `{ "password": { "loginState": ..., "finalization": ... } }`, the last two messages of a fresh
/// OPAQUE login (`POST /kem/v1/auth/opaque/start` first, with the same device key). The password
/// is how an account with no mail and no second step proves it. It is a proof only while the account has no second step on (with one on, that step or a
/// mailed code proves it), and routes that ask the password beside a proof of the second step
/// refuse it as that proof.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(untagged)]
pub enum FreshProof {
    /// A code, as typed.
    Code(String),
    /// A security key's or passkey's assertion.
    Assertion(KeyAssertion),
    /// The master password, as the end of a fresh OPAQUE login.
    Password(PasswordProof),
}

/// The master password as a fresh proof.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PasswordProof {
    pub password: PasswordAnswer,
}

/// The last two messages of a fresh OPAQUE login, as the body of a request that proves the
/// password again takes them.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PasswordAnswer {
    /// What `POST /auth/opaque/start` answered, unread.
    pub login_state: String,
    /// The client's OPAQUE `CredentialFinalization`.
    pub finalization: String,
}

/// The answer of a security key or passkey, as the browser makes it.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct KeyAssertion {
    /// The browser's `PublicKeyCredential.toJSON()` from `navigator.credentials.get`.
    #[schema(value_type = Object)]
    pub webauthn: serde_json::Value,
}

impl FreshProof {
    /// Whether it is a code with nothing in it.
    pub fn is_blank(&self) -> bool {
        matches!(self, FreshProof::Code(code) if code.trim().is_empty())
    }
}

/// Whether an owner takes signed writes only.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SignedWritesDto {
    pub required: bool,
}

/// Takes an owner off the signed-only list (docs/crypto.md, "The signed-only flag"): the password
/// again, as erasing the account asks for it, because turning the flag off lets unsigned writes in.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClearSignedWritesRequest {
    /// What `POST /auth/opaque/start` answered, unread. Needed when the account has a password.
    pub login_state: Option<String>,
    /// The client's OPAQUE `CredentialFinalization`. Needed when the account has a password.
    pub finalization: Option<String>,
    /// A fresh proof: beside the password, needed when the account has a second step on; with no
    /// password, the answer of a passkey or security key (an account with neither needs a single
    /// sign-on of the last 10 minutes instead).
    pub proof: Option<FreshProof>,
}

/// An account's public-key bundle at one key version (docs/crypto.md, "Signed item writes").
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BundleAtDto {
    pub key_version: u32,
    /// The bundle, base64url.
    pub public_bundle: String,
    /// The account's own `sig1` signature of the bundle, base64url.
    pub bundle_signature: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use kemlock_domain::{ChangeId, Hlc, ServerId, UserId};
    use time::OffsetDateTime;

    fn item() -> Item {
        Item {
            id: ItemId::random(),
            owner: Owner::User(UserId::random()),
            kind: ItemKind::try_from("login".to_owned()).expect("a valid kind"),
            format: ItemFormat::Kem1,
            revision: Revision(4),
            key_version: 1,
            ciphertext: Some(vec![1; 40]),
            item_key: Some(vec![2; 60]),
            deleted_at: None,
            updated_at: OffsetDateTime::UNIX_EPOCH,
            change: ChangeId {
                origin: ServerId::random(),
                seq: 9,
                hlc: Hlc(1),
            },
            signature: None,
        }
    }

    #[test]
    fn an_item_has_docs_crypto_md_shape() {
        let dto = ItemDto::from_item(&item());
        let json = serde_json::to_value(&dto).expect("serializes");
        assert_eq!(json["format"], "kem1");
        assert_eq!(json["kind"], "login");
        assert_eq!(json["revision"], 4);
        assert_eq!(json["keyVersion"], 1);
        assert_eq!(json["deleted"], false);
        assert!(json.get("deletedAt").is_none());
        assert!(
            json["owner"]
                .as_str()
                .is_some_and(|o| o.starts_with("user:"))
        );
        assert!(json["ciphertext"].is_string());
    }

    #[test]
    fn held_is_written_only_when_true_and_a_write_ignores_it() {
        let plain = serde_json::to_value(ItemDto::from_item(&item())).expect("serializes");
        assert!(plain.get("held").is_none());
        let mut stored = item();
        stored.key_version = 2;
        let held = ItemDto::from_item(&stored).held(true);
        let json = serde_json::to_value(&held).expect("serializes");
        assert_eq!(json["held"], true);
        assert_eq!(json["keyVersion"], 2);
        // A client may send it back: it reads, and the write doesn't depend on it.
        let back: ItemDto = serde_json::from_value(json).expect("reads");
        assert!(back.held);
        let write = back.into_write(Some(Revision(3))).expect("converts");
        assert_eq!(write.key_version, 2);
    }

    #[test]
    fn a_tombstone_omits_ciphertext_and_key() {
        let mut stored = item();
        stored.ciphertext = None;
        stored.item_key = None;
        stored.deleted_at = Some(OffsetDateTime::UNIX_EPOCH);
        let json = serde_json::to_value(ItemDto::from_item(&stored)).expect("serializes");
        assert_eq!(json["deleted"], true);
        assert_eq!(json["deletedAt"], "1970-01-01T00:00:00Z");
        assert!(json.get("ciphertext").is_none());
        assert!(json.get("itemKey").is_none());
    }

    #[test]
    fn a_dto_round_trips_into_a_write() {
        let stored = item();
        let write = ItemDto::from_item(&stored)
            .into_write(Some(Revision(3)))
            .expect("converts");
        assert_eq!(write.id, stored.id);
        assert_eq!(write.expected, Some(Revision(3)));
        assert_eq!(write.revision, Revision(4));
        assert_eq!(
            write.sealed.expect("sealed").ciphertext,
            stored.ciphertext.expect("ciphertext")
        );
    }

    #[test]
    fn bad_base64_and_missing_values_are_refused() {
        let mut dto = ItemDto::from_item(&item());
        dto.ciphertext = Some("not base64!".to_owned());
        assert!(dto.clone().into_write(None).is_err());
        dto.ciphertext = None;
        assert!(dto.clone().into_write(None).is_err());
        dto.deleted = true;
        dto.item_key = Some("AAAA".to_owned());
        assert!(dto.into_write(None).is_err(), "a tombstone carries no key");
    }

    #[test]
    fn unknown_fields_are_refused() {
        let json = r#"{"id":"00000000-0000-0000-0000-000000000001","owner":"user:00000000-0000-0000-0000-000000000002","kind":"login","format":"kem1","revision":1,"keyVersion":1,"extra":true}"#;
        assert!(serde_json::from_str::<ItemDto>(json).is_err());
    }

    #[test]
    fn a_device_with_a_field_this_server_does_not_know_is_read() {
        let json = r#"{"name":"Pixel","kind":"kemlock-android","somethingOlderAppsSend":"x"}"#;
        let device = serde_json::from_str::<DeviceDto>(json).expect("unknown fields are ignored");
        assert_eq!(device.name, "Pixel");
        assert_eq!(
            device.kind,
            Some(kemlock_domain::DeviceKind::KemlockAndroid)
        );
    }

    #[test]
    fn a_kdf_round_trips() {
        let kdf = KdfParams::new_account([9; 16]);
        let dto = KdfDto::from_params(&kdf);
        assert_eq!(dto.to_params().expect("converts"), kdf);
    }
}
