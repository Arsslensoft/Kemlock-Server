//! Push: the device tokens a mobile app registers, the installation the server may hold with
//! Klavidor's optional push relay, and the small log replicas read to nudge each other's sockets.
//!
//! A push carries nothing but its type: `sync`, or `approval` when a new device asks to sign in.
//! The server sends it itself: to Apple's push service with the operator's own key, and to a
//! UnifiedPush endpoint on the phone's distributor. A distributor gets the type only inside an
//! encrypted Web Push body (RFC 8291), and both types look the same from outside; an endpoint
//! registered with no keys gets an empty body for both. Apple's push names the type. Only an
//! operator who opts in to the hosted relay (a fallback for iPhones when the server has no Apple
//! key) sends a device's token through it, with the server's installation id and "sync now"; the
//! relay never sees an email, an account id or an item.

use crate::authenticate::Actor;
use crate::b64url;
use crate::error::AppError;
use crate::ports::{Clock, DeviceRepo, StoreError};
use kemlock_domain::{DeviceId, Owner, UserId};
use std::future::Future;
use time::OffsetDateTime;

/// The longest push token stored. APNs tokens are 64 hex digits and UnifiedPush endpoints are
/// URLs; the cap leaves room without letting a client fill the table.
pub const MAX_PUSH_TOKEN_LEN: usize = 512;

/// The most UnifiedPush endpoints one account may register (one per device).
pub const MAX_UNIFIEDPUSH_PER_USER: usize = 20;

/// Which service a push token is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PushKind {
    /// Firebase Cloud Messaging. Klavidor does not use it: no new token of this kind is accepted
    /// and none is sent to. The variant stays so rows an older server stored still read.
    Fcm,
    /// Apple Push Notification service (iOS).
    Apns,
    /// UnifiedPush (Android): the token is the endpoint URL the phone's distributor gave.
    UnifiedPush,
}

impl PushKind {
    pub fn as_str(self) -> &'static str {
        match self {
            PushKind::Fcm => "fcm",
            PushKind::Apns => "apns",
            PushKind::UnifiedPush => "unifiedpush",
        }
    }

    /// Reads a stored or sent kind. `fcm` parses (old rows still read) but is not
    /// [`registrable`](PushKind::registrable).
    pub fn parse(text: &str) -> Option<PushKind> {
        match text {
            "fcm" => Some(PushKind::Fcm),
            "apns" => Some(PushKind::Apns),
            "unifiedpush" => Some(PushKind::UnifiedPush),
            _ => None,
        }
    }

    /// Whether a device may register a token of this kind now.
    pub fn registrable(self) -> bool {
        !matches!(self, PushKind::Fcm)
    }
}

/// Checks the endpoint URL a UnifiedPush distributor gave: `https`, a host, no credentials, port
/// 443 (the default) or 8443 so the server can't be pointed at other services on a public host,
/// at most [`MAX_PUSH_TOKEN_LEN`] characters. Whether the host is a public address is checked when
/// sending, because a name can resolve differently later.
pub fn check_unifiedpush_endpoint(endpoint: &str) -> Result<url::Url, &'static str> {
    if endpoint.len() > MAX_PUSH_TOKEN_LEN {
        return Err("the UnifiedPush endpoint is too long");
    }
    let url = url::Url::parse(endpoint).map_err(|_| "the UnifiedPush endpoint is not a URL")?;
    if url.scheme() != "https" {
        return Err("the UnifiedPush endpoint must be an https URL");
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err("the UnifiedPush endpoint has no host");
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("the UnifiedPush endpoint must not carry a user name or password");
    }
    // `https` with no port means 443, which the parser leaves out.
    if url.port().is_some_and(|port| port != 8443) {
        return Err("the UnifiedPush endpoint must use port 443 or 8443");
    }
    Ok(url)
}

/// What a push is for. The order matters: of two nudges gathered for one account, the greater is
/// sent, so a sign-in request is not lost beside a sync, and the later of two requests counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Nudge {
    /// Something changed: sync.
    Sync,
    /// A new device asks to sign in, until `expires_at`.
    Approval { expires_at: OffsetDateTime },
}

impl Nudge {
    /// The type as a push names it.
    pub fn kind(self) -> &'static str {
        match self {
            Nudge::Sync => "sync",
            Nudge::Approval { .. } => "approval",
        }
    }
}

/// The length of a Web Push public key: an uncompressed P-256 point.
pub const PUSH_P256DH_LEN: usize = 65;

/// The length of a Web Push authentication secret.
pub const PUSH_AUTH_LEN: usize = 16;

/// The Web Push keys of a UnifiedPush endpoint (RFC 8291), with which the server seals what the
/// push says so that the distributor can't read it.
#[derive(Clone, PartialEq, Eq)]
pub struct PushKeys {
    /// The phone's public key, [`PUSH_P256DH_LEN`] bytes.
    pub p256dh: Vec<u8>,
    /// The subscription's secret, [`PUSH_AUTH_LEN`] bytes.
    pub auth: Vec<u8>,
}

impl PushKeys {
    /// Reads the two keys as a client sends them: base64url without padding. Whether the point is
    /// on the curve is found when a push is sealed for it.
    pub fn parse(p256dh: &str, auth: &str) -> Result<PushKeys, &'static str> {
        let p256dh = b64url::decode(p256dh)
            .filter(|key| key.len() == PUSH_P256DH_LEN && key.first() == Some(&4))
            .ok_or("p256dh must be an uncompressed P-256 point in base64url without padding")?;
        let auth = b64url::decode(auth)
            .filter(|secret| secret.len() == PUSH_AUTH_LEN)
            .ok_or("auth must be 16 bytes in base64url without padding")?;
        Ok(PushKeys { p256dh, auth })
    }
}

impl std::fmt::Debug for PushKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PushKeys")
            .field("auth", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// A device's push token.
#[derive(Clone, PartialEq, Eq)]
pub struct PushRegistration {
    pub device: DeviceId,
    pub user: UserId,
    pub kind: PushKind,
    pub token: String,
    /// The keys of a UnifiedPush endpoint, when the app gave them: an older app gives none.
    pub keys: Option<PushKeys>,
    pub updated_at: OffsetDateTime,
}

impl std::fmt::Debug for PushRegistration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The token is a bearer credential for the device's pushes.
        f.debug_struct("PushRegistration")
            .field("device", &self.device)
            .field("user", &self.user)
            .field("kind", &self.kind)
            .field("token", &"<redacted>")
            .field("keys", &self.keys)
            .finish_non_exhaustive()
    }
}

/// What the server holds from registering with the optional relay: its installation id, and the
/// installation key sealed under `server.key` (purpose `push-installation-key`).
#[derive(Clone, PartialEq, Eq)]
pub struct PushInstallation {
    pub id: String,
    pub sealed_key: Vec<u8>,
}

impl std::fmt::Debug for PushInstallation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PushInstallation")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// The seal purpose of the installation key.
pub const PURPOSE_PUSH_INSTALLATION_KEY: &str = "push-installation-key";

/// An account already holds the most push tokens of a kind it may.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PushCapReached;

pub trait PushRepo: Send + Sync {
    /// Stores or replaces the device's token. `NotFound` when the device doesn't exist.
    fn put_registration(
        &self,
        registration: &PushRegistration,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Stores or replaces the device's token unless the account already holds `cap` tokens of
    /// the same kind on other devices, in which case it stores nothing and says so. A store makes
    /// the count and the write one step, so registrations that arrive together can't each see
    /// room that only one of them may take. The provided method does them one after the other,
    /// which only a store with no concurrent callers may use.
    fn put_registration_within_cap(
        &self,
        registration: &PushRegistration,
        cap: usize,
    ) -> impl Future<Output = Result<Result<(), PushCapReached>, StoreError>> + Send {
        async move {
            let held = self
                .registrations_for(&[registration.user])
                .await?
                .iter()
                .filter(|r| r.kind == registration.kind && r.device != registration.device)
                .count();
            if held >= cap {
                return Ok(Err(PushCapReached));
            }
            self.put_registration(registration).await?;
            Ok(Ok(()))
        }
    }

    /// Forgets the device's token, if it has one.
    fn remove_registration(
        &self,
        device: DeviceId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// The tokens of these accounts' devices.
    fn registrations_for(
        &self,
        users: &[UserId],
    ) -> impl Future<Output = Result<Vec<PushRegistration>, StoreError>> + Send;

    /// The server's installation with the relay, once it has registered.
    fn installation(
        &self,
    ) -> impl Future<Output = Result<Option<PushInstallation>, StoreError>> + Send;

    fn set_installation(
        &self,
        installation: &PushInstallation,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Forgets the installation and its relay's address (the admin turned the relay off).
    fn clear_installation(&self) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// The address of the relay that issued the installation, when it was recorded. Its key goes
    /// to that relay only.
    fn installation_relay(
        &self,
    ) -> impl Future<Output = Result<Option<String>, StoreError>> + Send {
        async { Ok(None) }
    }

    fn set_installation_relay(
        &self,
        url: &str,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let _ = url;
        async { Ok(()) }
    }
}

/// One entry of the nudge log: a change reached `owner`'s vault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NudgeEntry {
    pub id: i64,
    pub owner: Owner,
}

/// A small table every replica appends to and polls, for a database with no notification
/// channel (MySQL). It carries only the owner, never what changed.
pub trait NudgeLog: Send + Sync {
    /// Appends an entry and returns its id.
    fn append_nudge(&self, owner: Owner) -> impl Future<Output = Result<i64, StoreError>> + Send;

    /// Entries after `after`, oldest first, at most `limit`.
    fn nudges_since(
        &self,
        after: i64,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<NudgeEntry>, StoreError>> + Send;

    /// The newest entry's id, 0 for an empty log: where a replica starts listening.
    fn latest_nudge(&self) -> impl Future<Output = Result<i64, StoreError>> + Send;

    /// Deletes entries older than `before`. Returns how many went.
    fn prune_nudges(
        &self,
        before: OffsetDateTime,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send;
}

/// `POST /kem/v1/devices/push-token`: the signed-in device's push token.
#[derive(Debug)]
pub struct RegisterPushToken<D, R, C> {
    pub devices: D,
    pub push: R,
    pub clock: C,
}

impl<D: DeviceRepo, R: PushRepo, C: Clock> RegisterPushToken<D, R, C> {
    /// Stores the token for the device the access token names, with no Web Push keys.
    pub async fn register(
        &self,
        actor: &Actor,
        kind: PushKind,
        token: &str,
    ) -> Result<(), AppError> {
        self.register_with_keys(actor, kind, token, None, None)
            .await
    }

    /// [`register`](Self::register), with the Web Push keys a UnifiedPush endpoint may bring:
    /// both or neither. A registration replaces the one before it, keys and all.
    pub async fn register_with_keys(
        &self,
        actor: &Actor,
        kind: PushKind,
        token: &str,
        p256dh: Option<&str>,
        auth: Option<&str>,
    ) -> Result<(), AppError> {
        if !kind.registrable() {
            return Err(AppError::Invalid("the push kind is not accepted"));
        }
        let token = token.trim();
        if token.is_empty() || token.len() > MAX_PUSH_TOKEN_LEN {
            return Err(AppError::Invalid(
                "the push token must be 1 to 512 characters",
            ));
        }
        if token.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(AppError::Invalid(
                "the push token has a space or control character",
            ));
        }
        if kind == PushKind::UnifiedPush {
            check_unifiedpush_endpoint(token).map_err(AppError::Invalid)?;
        }
        let keys = match (p256dh, auth) {
            (None, None) => None,
            (Some(p256dh), Some(auth)) if kind == PushKind::UnifiedPush => {
                Some(PushKeys::parse(p256dh, auth).map_err(AppError::Invalid)?)
            }
            (Some(_), Some(_)) => {
                return Err(AppError::Invalid(
                    "only a UnifiedPush endpoint takes p256dh and auth",
                ));
            }
            _ => return Err(AppError::Invalid("p256dh and auth go together")),
        };
        // The token names a device; the device may have been signed out since.
        let device = self
            .devices
            .get(actor.device)
            .await?
            .filter(|d| d.user == actor.user)
            .ok_or(AppError::NotFound)?;
        let registration = PushRegistration {
            device: device.id,
            user: device.user,
            kind,
            token: token.to_owned(),
            keys,
            updated_at: self.clock.now(),
        };
        if kind == PushKind::UnifiedPush {
            // Each endpoint is a connection the server makes on every nudge, so an account may
            // hold only so many. A device replacing its own endpoint doesn't count twice. The
            // store counts and writes in one step, so registrations that arrive together can't
            // each find room for one more.
            self.push
                .put_registration_within_cap(&registration, MAX_UNIFIEDPUSH_PER_USER)
                .await?
                .map_err(|PushCapReached| {
                    AppError::Invalid(
                        "the account already has 20 UnifiedPush endpoints; sign out of a device \
                         first",
                    )
                })?;
        } else {
            self.push.put_registration(&registration).await?;
        }
        Ok(())
    }

    /// Forgets the token (the app turned notifications off). Fine when there is none.
    pub async fn unregister(&self, actor: &Actor) -> Result<(), AppError> {
        self.push.remove_registration(actor.device).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kemlock_domain::{Device, DeviceKind};
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use time::macros::datetime;

    #[derive(Clone, Default)]
    struct Devices(Arc<Mutex<HashMap<DeviceId, Device>>>);

    impl DeviceRepo for Devices {
        async fn get(&self, id: DeviceId) -> Result<Option<Device>, StoreError> {
            Ok(self.0.lock().expect("lock").get(&id).cloned())
        }
        async fn upsert(&self, device: &Device) -> Result<(), StoreError> {
            self.0
                .lock()
                .expect("lock")
                .insert(device.id, device.clone());
            Ok(())
        }
        async fn list(&self, _user: UserId) -> Result<Vec<Device>, StoreError> {
            Ok(Vec::new())
        }
        async fn remove(&self, id: DeviceId) -> Result<(), StoreError> {
            self.0.lock().expect("lock").remove(&id);
            Ok(())
        }
    }

    #[derive(Clone, Default)]
    struct Pushes(Arc<Mutex<HashMap<DeviceId, PushRegistration>>>);

    impl PushRepo for Pushes {
        async fn put_registration(&self, r: &PushRegistration) -> Result<(), StoreError> {
            self.0.lock().expect("lock").insert(r.device, r.clone());
            Ok(())
        }
        async fn remove_registration(&self, device: DeviceId) -> Result<(), StoreError> {
            self.0.lock().expect("lock").remove(&device);
            Ok(())
        }
        async fn registrations_for(
            &self,
            users: &[UserId],
        ) -> Result<Vec<PushRegistration>, StoreError> {
            Ok(self
                .0
                .lock()
                .expect("lock")
                .values()
                .filter(|r| users.contains(&r.user))
                .cloned()
                .collect())
        }
        async fn installation(&self) -> Result<Option<PushInstallation>, StoreError> {
            Ok(None)
        }
        async fn set_installation(&self, _: &PushInstallation) -> Result<(), StoreError> {
            Ok(())
        }
        async fn clear_installation(&self) -> Result<(), StoreError> {
            Ok(())
        }
    }

    struct Now;
    impl Clock for Now {
        fn now(&self) -> OffsetDateTime {
            datetime!(2026-11-23 12:00 UTC)
        }
    }

    fn setup() -> (RegisterPushToken<Devices, Pushes, Now>, Actor, Pushes) {
        let devices = Devices::default();
        let push = Pushes::default();
        let user = UserId::random();
        let device = Device {
            id: DeviceId::random(),
            user,
            name: "Pixel".to_owned(),
            kind: DeviceKind::KemlockAndroid,
            dpop_jkt: None,
            created_at: datetime!(2026-11-01 00:00 UTC),
            last_seen_at: datetime!(2026-11-01 00:00 UTC),
        };
        devices
            .0
            .lock()
            .expect("lock")
            .insert(device.id, device.clone());
        let actor = Actor {
            user,
            device: device.id,
            admin: false,
        };
        (
            RegisterPushToken {
                devices,
                push: push.clone(),
                clock: Now,
            },
            actor,
            push,
        )
    }

    #[tokio::test]
    async fn a_device_registers_and_replaces_its_token() {
        let (case, actor, push) = setup();
        case.register(&actor, PushKind::Apns, "token-one")
            .await
            .expect("registers");
        case.register(&actor, PushKind::Apns, " token-two ")
            .await
            .expect("replaces");
        let all = push.registrations_for(&[actor.user]).await.expect("lists");
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].token, "token-two");
        assert_eq!(all[0].updated_at, datetime!(2026-11-23 12:00 UTC));
    }

    #[tokio::test]
    async fn bad_tokens_are_refused() {
        let (case, actor, _) = setup();
        let long = "x".repeat(513);
        for bad in ["", "   ", "has space", "tab\there", long.as_str()] {
            assert!(
                matches!(
                    case.register(&actor, PushKind::Apns, bad).await,
                    Err(AppError::Invalid(_))
                ),
                "{bad:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_unifiedpush_endpoint_registers_when_it_is_an_https_url() {
        let (case, actor, push) = setup();
        case.register(
            &actor,
            PushKind::UnifiedPush,
            "https://ntfy.example.org/upABC123?up=1",
        )
        .await
        .expect("registers");
        let all = push.registrations_for(&[actor.user]).await.expect("lists");
        assert_eq!(all[0].kind, PushKind::UnifiedPush);
        assert_eq!(all[0].token, "https://ntfy.example.org/upABC123?up=1");
    }

    #[test]
    fn only_ports_443_and_8443_are_accepted_for_an_endpoint() {
        for good in [
            "https://ntfy.example.org/up",
            "https://ntfy.example.org:443/up",
            "https://ntfy.example.org:8443/up",
        ] {
            assert!(check_unifiedpush_endpoint(good).is_ok(), "{good}");
        }
        for bad in [
            "https://ntfy.example.org:80/up",
            "https://ntfy.example.org:1/up",
        ] {
            assert_eq!(
                check_unifiedpush_endpoint(bad).map(|_| ()),
                Err("the UnifiedPush endpoint must use port 443 or 8443"),
                "{bad}"
            );
        }
    }

    #[tokio::test]
    async fn bad_unifiedpush_endpoints_are_refused() {
        let (case, actor, push) = setup();
        let long = format!("https://example.org/{}", "x".repeat(500));
        for bad in [
            "http://ntfy.example.org/up",
            "ftp://ntfy.example.org/up",
            "not a url",
            "no-scheme.example.org/up",
            "https://",
            "https://user:pw@ntfy.example.org/up",
            "https://ntfy.example.org:22/up",
            "https://ntfy.example.org:8080/up",
            "https://ntfy.example.org:6379/up",
            "https://ntfy.example.org:444/up",
            long.as_str(),
        ] {
            assert!(
                matches!(
                    case.register(&actor, PushKind::UnifiedPush, bad).await,
                    Err(AppError::Invalid(_))
                ),
                "{bad:?}"
            );
        }
        assert!(
            push.registrations_for(&[actor.user])
                .await
                .expect("lists")
                .is_empty()
        );
    }

    #[tokio::test]
    async fn an_endpoint_keeps_its_keys_until_one_without_them_replaces_it() {
        let (case, actor, push) = setup();
        let endpoint = "https://ntfy.example.org/up";
        let mut point = [7u8; PUSH_P256DH_LEN];
        point[0] = 4;
        let p256dh = crate::b64url::encode(&point);
        let auth = crate::b64url::encode(&[9; PUSH_AUTH_LEN]);
        case.register_with_keys(
            &actor,
            PushKind::UnifiedPush,
            endpoint,
            Some(&p256dh),
            Some(&auth),
        )
        .await
        .expect("registers");
        let all = push.registrations_for(&[actor.user]).await.expect("lists");
        assert_eq!(
            all[0].keys,
            Some(PushKeys {
                p256dh: point.to_vec(),
                auth: vec![9; PUSH_AUTH_LEN],
            })
        );
        case.register(&actor, PushKind::UnifiedPush, endpoint)
            .await
            .expect("registers without keys");
        let all = push.registrations_for(&[actor.user]).await.expect("lists");
        assert_eq!(all[0].keys, None);
    }

    #[tokio::test]
    async fn keys_that_are_not_web_push_keys_are_refused() {
        let (case, actor, push) = setup();
        let mut point = [7u8; PUSH_P256DH_LEN];
        point[0] = 4;
        let good = crate::b64url::encode(&point);
        let auth = crate::b64url::encode(&[9; PUSH_AUTH_LEN]);
        let compressed = {
            let mut other = point;
            other[0] = 2;
            crate::b64url::encode(&other)
        };
        let short = crate::b64url::encode(&point[..64]);
        let long = crate::b64url::encode(&[9; 17]);
        let padded = format!("{auth}==");
        for (p256dh, secret) in [
            (Some(good.as_str()), None),
            (None, Some(auth.as_str())),
            (Some(compressed.as_str()), Some(auth.as_str())),
            (Some(short.as_str()), Some(auth.as_str())),
            (Some(good.as_str()), Some(long.as_str())),
            (Some(good.as_str()), Some(padded.as_str())),
            (Some(""), Some("")),
        ] {
            assert!(
                matches!(
                    case.register_with_keys(
                        &actor,
                        PushKind::UnifiedPush,
                        "https://ntfy.example.org/up",
                        p256dh,
                        secret,
                    )
                    .await,
                    Err(AppError::Invalid(_))
                ),
                "{p256dh:?} {secret:?}"
            );
        }
        // An iPhone has no Web Push keys.
        assert!(matches!(
            case.register_with_keys(&actor, PushKind::Apns, "aa01", Some(&good), Some(&auth))
                .await,
            Err(AppError::Invalid(_))
        ));
        assert!(
            push.registrations_for(&[actor.user])
                .await
                .expect("lists")
                .is_empty()
        );
    }

    #[test]
    fn a_sign_in_request_outweighs_a_sync_and_the_later_one_counts() {
        let early = Nudge::Approval {
            expires_at: datetime!(2026-11-23 12:00 UTC),
        };
        let late = Nudge::Approval {
            expires_at: datetime!(2026-11-23 12:05 UTC),
        };
        assert_eq!(Nudge::Sync.max(early), early);
        assert_eq!(early.max(Nudge::Sync), early);
        assert_eq!(early.max(late), late);
        assert_eq!((Nudge::Sync.kind(), late.kind()), ("sync", "approval"));
    }

    #[tokio::test]
    async fn an_account_holds_at_most_twenty_unifiedpush_endpoints() {
        let (case, actor, push) = setup();
        // Nineteen other devices of the account already have one, and an iPhone doesn't count.
        for i in 0..MAX_UNIFIEDPUSH_PER_USER - 1 {
            push.put_registration(&PushRegistration {
                device: DeviceId::random(),
                user: actor.user,
                kind: PushKind::UnifiedPush,
                token: format!("https://ntfy.example.org/up{i}"),
                keys: None,
                updated_at: datetime!(2026-11-23 12:00 UTC),
            })
            .await
            .expect("stores");
        }
        push.put_registration(&PushRegistration {
            device: DeviceId::random(),
            user: actor.user,
            kind: PushKind::Apns,
            token: "aa01".to_owned(),
            keys: None,
            updated_at: datetime!(2026-11-23 12:00 UTC),
        })
        .await
        .expect("stores");
        let endpoint = |name: &str| format!("https://ntfy.example.org/{name}");
        // The twentieth goes in, and this device may replace its own.
        case.register(&actor, PushKind::UnifiedPush, &endpoint("mine"))
            .await
            .expect("the twentieth");
        case.register(&actor, PushKind::UnifiedPush, &endpoint("mine2"))
            .await
            .expect("a replacement");
        // The twenty-first is refused, for another device of the account.
        let mut other = actor;
        other.device = DeviceId::random();
        case.devices
            .upsert(&Device {
                id: other.device,
                user: actor.user,
                name: "Tablet".to_owned(),
                kind: DeviceKind::KemlockAndroid,
                dpop_jkt: None,
                created_at: datetime!(2026-11-01 00:00 UTC),
                last_seen_at: datetime!(2026-11-01 00:00 UTC),
            })
            .await
            .expect("stores");
        assert!(matches!(
            case.register(&other, PushKind::UnifiedPush, &endpoint("tablet"))
                .await,
            Err(AppError::Invalid(_))
        ));
        // An iPhone token is no UnifiedPush endpoint.
        case.register(&other, PushKind::Apns, "aa02")
            .await
            .expect("an iPhone");
    }

    #[tokio::test]
    async fn fcm_is_no_longer_accepted() {
        let (case, actor, push) = setup();
        assert_eq!(
            case.register(&actor, PushKind::Fcm, "token").await,
            Err(AppError::Invalid("the push kind is not accepted"))
        );
        assert!(
            push.registrations_for(&[actor.user])
                .await
                .expect("lists")
                .is_empty()
        );
        // Old rows still read: the kind parses, it just can't be registered.
        assert_eq!(PushKind::parse("fcm"), Some(PushKind::Fcm));
        assert!(!PushKind::Fcm.registrable());
        assert!(PushKind::Apns.registrable() && PushKind::UnifiedPush.registrable());
    }

    #[test]
    fn kinds_keep_their_wire_names() {
        for kind in [PushKind::Fcm, PushKind::Apns, PushKind::UnifiedPush] {
            assert_eq!(PushKind::parse(kind.as_str()), Some(kind));
        }
        assert_eq!(PushKind::UnifiedPush.as_str(), "unifiedpush");
    }

    #[tokio::test]
    async fn a_signed_out_device_cannot_register() {
        let (case, actor, _) = setup();
        case.devices.remove(actor.device).await.expect("removes");
        assert_eq!(
            case.register(&actor, PushKind::Apns, "t").await,
            Err(AppError::NotFound)
        );
    }

    #[tokio::test]
    async fn another_accounts_device_is_not_found() {
        let (case, mut actor, _) = setup();
        actor.user = UserId::random();
        assert_eq!(
            case.register(&actor, PushKind::Apns, "t").await,
            Err(AppError::NotFound)
        );
    }

    #[tokio::test]
    async fn unregistering_forgets_the_token() {
        let (case, actor, push) = setup();
        case.register(&actor, PushKind::Apns, "t")
            .await
            .expect("registers");
        case.unregister(&actor).await.expect("unregisters");
        assert!(
            push.registrations_for(&[actor.user])
                .await
                .expect("lists")
                .is_empty()
        );
        // Twice is fine.
        case.unregister(&actor).await.expect("unregisters again");
    }

    #[test]
    fn a_token_stays_out_of_debug_output() {
        let r = PushRegistration {
            device: DeviceId::random(),
            user: UserId::random(),
            kind: PushKind::Fcm,
            token: "secret-token".to_owned(),
            keys: Some(PushKeys {
                p256dh: vec![4; PUSH_P256DH_LEN],
                auth: b"sixteen-byte-key".to_vec(),
            }),
            updated_at: datetime!(2026-11-23 12:00 UTC),
        };
        assert!(!format!("{r:?}").contains("secret-token"));
        // Neither the text of the secret nor its bytes.
        assert!(!format!("{r:?}").contains("115, 105, 120"));
        assert_eq!(PushKind::parse("apns"), Some(PushKind::Apns));
        assert_eq!(PushKind::parse("sms"), None);
    }
}

/// Whether `text` is an address a push relay may be reached at. The installation key goes to it
/// with every request, so it must be `https`, or `http` only for the loopback host itself
/// (`localhost`, `127.0.0.1` or `[::1]`, for tests and a relay behind a local proxy), and carry no
/// user name or password. The host is read from the parsed address: `http://localhost.evil.org`
/// and `http://127.0.0.1@evil.org` are other hosts, and refused.
pub fn is_relay_url(text: &str) -> bool {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use url::Host;
    let Ok(url) = url::Url::parse(text.trim()) else {
        return false;
    };
    if !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    match (url.scheme(), url.host()) {
        ("https", Some(_)) => true,
        ("http", Some(Host::Domain("localhost"))) => true,
        ("http", Some(Host::Ipv4(ip))) => ip == Ipv4Addr::LOCALHOST,
        ("http", Some(Host::Ipv6(ip))) => ip == Ipv6Addr::LOCALHOST,
        _ => false,
    }
}

#[cfg(test)]
mod relay_url_tests {
    use super::is_relay_url;

    #[test]
    fn https_and_the_loopback_host_are_allowed() {
        for ok in [
            "https://push.example.org",
            "https://push.example.org/base/",
            "http://localhost:9000",
            "http://127.0.0.1:9000",
            "http://[::1]:9000",
            " https://push.example.org ",
        ] {
            assert!(is_relay_url(ok), "{ok}");
        }
    }

    #[test]
    fn look_alike_hosts_user_info_and_other_schemes_are_refused() {
        for bad in [
            "http://localhost.evil.org",
            "http://127.0.0.1.evil.org",
            "http://127.0.0.1@evil.org",
            "http://localhost@evil.org",
            "https://user:pw@push.example.org",
            "http://push.example.org",
            "http://127.0.0.2",
            "ftp://push.example.org",
            "https://",
            "push.example.org",
            "",
        ] {
            assert!(!is_relay_url(bad), "{bad}");
        }
    }
}
