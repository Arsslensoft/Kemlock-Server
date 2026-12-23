//! The two values the server hands to a client sealed instead of keeping state: the OPAQUE login
//! state and the two-step challenge. Each carries its own expiry, is sealed under `server.key`
//! with its own purpose, and is checked when it comes back.

use crate::error::AppError;
use crate::ports::{CryptoError, SecretSeal, Zeroizing};
use kemlock_crypto::hash;
use kemlock_domain::{DeviceId, DeviceKind, User, UserId};
use uuid::Uuid;

/// `SecretSeal` purpose of the OPAQUE login state (`opaque1`).
pub const PURPOSE_LOGIN: &str = "opaque-login";
/// `SecretSeal` purpose of the `opaque2` PQ-KEM AKE login state.
pub const PURPOSE_LOGIN_V2: &str = "opaque2-login";
/// `SecretSeal` purpose of the two-step challenge.
pub const PURPOSE_CHALLENGE: &str = "two-factor-challenge";
/// `SecretSeal` purpose of a stored TOTP secret.
pub const PURPOSE_TOTP: &str = "totp";

/// The `settings` key that says the stored per-account secrets were sealed again, bound
/// ([`bound_purpose`]), by the start-up pass. The pass runs once, for the migration it exists for, and
/// does nothing once this is recorded: a bare-sealed blob that turns up later is not sealed to an
/// account.
pub const SECRETS_BOUND_KEY: &str = "secrets_bound";

/// Whether [`open_bound`] still falls back to the bare purpose. On until the server has sealed every
/// stored secret again, bound: a fallback that stays on for good lets someone who can write the
/// database keep a copy of a secret sealed the old way (their own, say) and paste it into any
/// account's row later.
static BARE_FALLBACK: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

/// Turns the fallback to the bare purpose on or off (the server turns it off once its start-up
/// pass has sealed every stored secret again, bound).
pub fn allow_bare_secrets(allowed: bool) {
    BARE_FALLBACK.store(allowed, std::sync::atomic::Ordering::Relaxed);
}

/// Whether [`open_bound`] falls back to the bare purpose now.
pub fn bare_secrets_allowed() -> bool {
    BARE_FALLBACK.load(std::sync::atomic::Ordering::Relaxed)
}

/// The purpose a per-account secret is sealed under: the secret's own purpose and the account's
/// id, so a sealed value copied into another account's row (by someone who can write the database
/// but doesn't hold `server.key`) doesn't open there. The purpose is the key's HKDF input and the
/// seal's associated data, so the binding needs no change to the seal.
pub fn bound_purpose(purpose: &str, user: UserId) -> String {
    format!("{purpose}:{user}")
}

/// Seals a per-account secret under [`bound_purpose`].
pub fn seal_bound<S: SecretSeal + ?Sized>(
    seal: &S,
    purpose: &str,
    user: UserId,
    value: &[u8],
) -> Vec<u8> {
    seal.seal(&bound_purpose(purpose, user), value)
}

/// A per-account secret as [`open_bound`] read it.
pub struct OpenedBound {
    pub value: Zeroizing<Vec<u8>>,
    /// Whether it was sealed the old way, under the bare purpose: the caller seals it again with
    /// [`seal_bound`] where it can write the row back.
    pub legacy: bool,
}

impl std::fmt::Debug for OpenedBound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The value is a secret.
        f.debug_struct("OpenedBound")
            .field("legacy", &self.legacy)
            .finish_non_exhaustive()
    }
}

/// Opens a per-account secret: sealed for this account, or, for what was stored before secrets
/// were bound to accounts, under the bare purpose (`legacy` is then set) while
/// [`bare_secrets_allowed`].
pub fn open_bound<S: SecretSeal + ?Sized>(
    seal: &S,
    purpose: &str,
    user: UserId,
    sealed: &[u8],
) -> Result<OpenedBound, CryptoError> {
    match seal.open(&bound_purpose(purpose, user), sealed) {
        Ok(value) => Ok(OpenedBound {
            value,
            legacy: false,
        }),
        Err(_) if bare_secrets_allowed() => seal.open(purpose, sealed).map(|value| OpenedBound {
            value,
            legacy: true,
        }),
        Err(error) => Err(error),
    }
}

struct Writer(Vec<u8>);

impl Writer {
    fn new() -> Self {
        Writer(Vec::new())
    }
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn raw(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }
    fn lp(&mut self, bytes: &[u8]) {
        // Values here are short (emails, names, one OPAQUE state), well inside u32.
        self.0
            .extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        self.0.extend_from_slice(bytes);
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Some(head)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    fn u64(&mut self) -> Option<u64> {
        let b = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Some(u64::from_be_bytes(a))
    }
    fn lp(&mut self) -> Option<&'a [u8]> {
        let b = self.take(4)?;
        let mut a = [0u8; 4];
        a.copy_from_slice(b);
        let n = u32::from_be_bytes(a) as usize;
        self.take(n)
    }
    fn uuid(&mut self) -> Option<Uuid> {
        let b = self.take(16)?;
        let mut a = [0u8; 16];
        a.copy_from_slice(b);
        Some(Uuid::from_bytes(a))
    }
    fn done(&self) -> bool {
        self.0.is_empty()
    }
}

/// What a login is started against: the account's security stamp and password record. A new
/// password, or a sign-out of every device, changes it, and so ends the logins in progress.
pub(crate) fn account_mark(user: &User) -> [u8; 32] {
    let mut data = user.security_stamp.as_bytes().to_vec();
    data.extend_from_slice(user.opaque_record.as_deref().unwrap_or_default());
    hash::sha256(&data)
}

/// The mark of a login no account stands behind: it matches nothing.
pub(crate) const NO_ACCOUNT_MARK: [u8; 32] = [0; 32];

/// The server's half of an OPAQUE login between `start` and `finish`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct LoginState {
    pub(crate) expires_at: i64,
    pub(crate) credential_id: String,
    /// The thumbprint of the DPoP key that asked for this login; only that key may finish it.
    pub(crate) jkt: String,
    /// [`account_mark`] of the account the login was started for, [`NO_ACCOUNT_MARK`] for one
    /// with none: the same length either way, so a sealed state says nothing about the account.
    pub(crate) account: [u8; 32],
    /// The OPAQUE state: wiped when dropped, like the encoding made from it.
    pub(crate) opaque: Zeroizing<Vec<u8>>,
}

impl LoginState {
    pub(crate) fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut w = Writer::new();
        w.u8(2);
        w.u64(self.expires_at.max(0) as u64);
        w.lp(self.credential_id.as_bytes());
        w.lp(self.jkt.as_bytes());
        w.raw(&self.account);
        w.lp(&self.opaque);
        Zeroizing::new(w.0)
    }

    pub(crate) fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader(bytes);
        if r.u8()? != 2 {
            return None;
        }
        let expires_at = i64::try_from(r.u64()?).ok()?;
        let credential_id = String::from_utf8(r.lp()?.to_vec()).ok()?;
        let jkt = String::from_utf8(r.lp()?.to_vec()).ok()?;
        let account = r.take(32)?.try_into().ok()?;
        let opaque = Zeroizing::new(r.lp()?.to_vec());
        r.done().then_some(LoginState {
            expires_at,
            credential_id,
            jkt,
            account,
            opaque,
        })
    }
}

/// The SSO identity whose sign-in a challenge belongs to. Sealed with the challenge, so the second
/// step that finishes it records the session under the issuer, subject and `sid` the ID token
/// had, and a client can't name another.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SsoOrigin {
    pub(crate) issuer: String,
    pub(crate) subject: String,
    pub(crate) session_id: Option<String>,
}

/// What a two-step challenge remembers: who passed the password (or the provider), on which device
/// and key.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Challenge {
    pub(crate) expires_at: i64,
    pub(crate) user: UserId,
    pub(crate) device: DeviceId,
    pub(crate) device_name: String,
    pub(crate) device_kind: DeviceKind,
    pub(crate) jkt: String,
    /// The account's security stamp when the first step passed; nil for a challenge sealed
    /// before it was kept, which is refused.
    pub(crate) stamp: Uuid,
    /// Whether the first step was the identity provider (SSO) and not the password: Require SSO
    /// blocks the other first steps, so the second step of an SSO sign-in is not held to it.
    pub(crate) via_sso: bool,
    /// The identity of that SSO sign-in, which the second step records its session under. Only
    /// ever set together with `via_sso`; a challenge sealed before the origin was kept has none.
    pub(crate) sso: Option<SsoOrigin>,
}

fn kind_code(kind: DeviceKind) -> u8 {
    match kind {
        DeviceKind::KemlockAndroid => 1,
        DeviceKind::KemlockIos => 2,
        DeviceKind::KemlockWeb => 3,
        DeviceKind::KemlockCli => 4,
        DeviceKind::Amethystora => 5,
        DeviceKind::Other => 7,
        DeviceKind::KemlockBrowser => 8,
    }
}

fn kind_from_code(code: u8) -> Option<DeviceKind> {
    Some(match code {
        1 => DeviceKind::KemlockAndroid,
        2 => DeviceKind::KemlockIos,
        3 => DeviceKind::KemlockWeb,
        4 => DeviceKind::KemlockCli,
        5 => DeviceKind::Amethystora,
        7 => DeviceKind::Other,
        8 => DeviceKind::KemlockBrowser,
        _ => return None,
    })
}

impl Challenge {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        // Version 3 keeps the account's stamp after the key. Version 2 ends with whether the first step was SSO, and for an SSO sign-in the issuer,
        // subject and `sid` it came from; version 1 (a challenge sealed before that, good for five
        // minutes at most) has no such byte and is read as a password's. A version 2 challenge
        // that ends after the flag (sealed before the origin was kept) has no origin.
        w.u8(3);
        w.u64(self.expires_at.max(0) as u64);
        w.raw(self.user.as_bytes());
        w.raw(self.device.as_bytes());
        w.lp(self.device_name.as_bytes());
        w.u8(kind_code(self.device_kind));
        w.lp(self.jkt.as_bytes());
        w.raw(self.stamp.as_bytes());
        w.u8(u8::from(self.via_sso || self.sso.is_some()));
        if let Some(sso) = &self.sso {
            w.lp(sso.issuer.as_bytes());
            w.lp(sso.subject.as_bytes());
            match &sso.session_id {
                Some(sid) => {
                    w.u8(1);
                    w.lp(sid.as_bytes());
                }
                None => w.u8(0),
            }
        }
        w.0
    }

    pub(crate) fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader(bytes);
        let version = r.u8()?;
        if !matches!(version, 1..=3) {
            return None;
        }
        let expires_at = i64::try_from(r.u64()?).ok()?;
        let user = UserId(r.uuid()?);
        let device = DeviceId(r.uuid()?);
        let device_name = String::from_utf8(r.lp()?.to_vec()).ok()?;
        let device_kind = kind_from_code(r.u8()?)?;
        let jkt = String::from_utf8(r.lp()?.to_vec()).ok()?;
        let stamp = if version == 3 {
            r.uuid()?
        } else {
            Uuid::nil()
        };
        let via_sso = if version >= 2 {
            match r.u8()? {
                0 => false,
                1 => true,
                _ => return None,
            }
        } else {
            false
        };
        // The origin follows the flag when there is one; it never comes without the flag.
        let sso = if via_sso && !r.done() {
            let issuer = String::from_utf8(r.lp()?.to_vec()).ok()?;
            let subject = String::from_utf8(r.lp()?.to_vec()).ok()?;
            let session_id = match r.u8()? {
                0 => None,
                1 => Some(String::from_utf8(r.lp()?.to_vec()).ok()?),
                _ => return None,
            };
            Some(SsoOrigin {
                issuer,
                subject,
                session_id,
            })
        } else {
            None
        };
        r.done().then_some(Challenge {
            expires_at,
            user,
            device,
            device_name,
            device_kind,
            jkt,
            stamp,
            via_sso,
            sso,
        })
    }

    /// Refuses a challenge whose account has ended its sessions, or changed its password with
    /// "sign out my other devices", since the first step passed.
    pub(crate) fn require_current(&self, user: &User) -> Result<(), AppError> {
        if self.stamp != user.security_stamp {
            return Err(AppError::Invalid("the challenge has expired"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestSeal(kemlock_crypto::seal::ServerSeal);

    impl SecretSeal for TestSeal {
        fn seal(&self, purpose: &str, value: &[u8]) -> Vec<u8> {
            self.0.seal(purpose, value)
        }
        fn open(&self, purpose: &str, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
            self.0
                .open(purpose, sealed)
                .map_err(|_| CryptoError::Invalid)
        }
    }

    fn seal() -> TestSeal {
        TestSeal(kemlock_crypto::seal::ServerSeal::new(&[9u8; 32]))
    }

    #[test]
    fn a_bound_secret_opens_for_its_account_only() {
        let (sam, kim) = (UserId::random(), UserId::random());
        let sealed = seal_bound(&seal(), PURPOSE_TOTP, sam, b"seed");
        let opened = open_bound(&seal(), PURPOSE_TOTP, sam, &sealed).expect("opens");
        assert_eq!(opened.value.as_slice(), b"seed");
        assert!(!opened.legacy);
        // Copied into another account's row, it doesn't open there, bare or bound.
        assert!(open_bound(&seal(), PURPOSE_TOTP, kim, &sealed).is_err());
    }

    #[test]
    fn a_secret_sealed_under_the_bare_purpose_still_opens_and_says_so() {
        let sam = UserId::random();
        let sealed = seal().seal(PURPOSE_TOTP, b"seed");
        let opened = open_bound(&seal(), PURPOSE_TOTP, sam, &sealed).expect("opens");
        assert_eq!(opened.value.as_slice(), b"seed");
        assert!(opened.legacy);
    }

    #[test]
    fn login_state_round_trips_and_refuses_trailing_bytes() {
        let s = LoginState {
            expires_at: 1_700_000_000,
            credential_id: "a@b.co".into(),
            jkt: "thumbprint".into(),
            account: [7; 32],
            opaque: Zeroizing::new(vec![1, 2, 3]),
        };
        let mut bytes = s.encode();
        assert_eq!(LoginState::decode(&bytes), Some(s));
        bytes.push(0);
        assert_eq!(LoginState::decode(&bytes), None);
    }

    #[test]
    fn a_browser_extensions_challenge_keeps_its_kind() {
        for kind in [DeviceKind::KemlockBrowser, DeviceKind::KemlockWeb] {
            let c = Challenge {
                expires_at: 5,
                user: UserId::random(),
                device: DeviceId::random(),
                device_name: "Kemlock for browsers, Chrome".into(),
                device_kind: kind,
                jkt: "abc".into(),
                stamp: Uuid::from_u128(5),
                via_sso: kind == DeviceKind::KemlockBrowser,
                sso: None,
            };
            assert_eq!(Challenge::decode(&c.encode()), Some(c));
        }
    }

    #[test]
    fn challenge_round_trips_and_refuses_truncation() {
        let c = Challenge {
            expires_at: 5,
            user: UserId::random(),
            device: DeviceId::random(),
            device_name: "Pixel".into(),
            device_kind: DeviceKind::KemlockAndroid,
            jkt: "abc".into(),
            stamp: Uuid::from_u128(5),
            via_sso: false,
            sso: None,
        };
        let bytes = c.encode();
        assert_eq!(Challenge::decode(&bytes), Some(c));
        assert_eq!(Challenge::decode(&bytes[..bytes.len() - 1]), None);
    }

    #[test]
    fn a_challenge_remembers_an_sso_first_step_and_still_reads_the_old_form() {
        let c = Challenge {
            expires_at: 5,
            user: UserId::random(),
            device: DeviceId::random(),
            device_name: "Pixel".into(),
            device_kind: DeviceKind::KemlockAndroid,
            jkt: "abc".into(),
            stamp: Uuid::from_u128(5),
            via_sso: true,
            sso: None,
        };
        assert_eq!(Challenge::decode(&c.encode()), Some(c));
        // A challenge sealed before the flag existed has version 1 and no last byte: a password's.
        let sso = Challenge {
            expires_at: 5,
            user: UserId::random(),
            device: DeviceId::random(),
            device_name: "Pixel".into(),
            device_kind: DeviceKind::KemlockAndroid,
            jkt: "abc".into(),
            stamp: Uuid::from_u128(5),
            via_sso: true,
            sso: None,
        };
        let mut old = sso.encode();
        old[0] = 1;
        old.pop();
        // Nor did it keep the account's stamp, the 16 bytes before the flag.
        old.truncate(old.len() - 16);
        let read = Challenge::decode(&old).expect("the old form reads");
        assert!(!read.via_sso);
        assert_eq!(read.jkt, "abc");
        // A flag that is neither 0 nor 1 is refused.
        let mut odd = sso.encode();
        let last = odd.len() - 1;
        odd[last] = 7;
        assert_eq!(Challenge::decode(&odd), None);
    }

    #[test]
    fn a_challenge_keeps_the_identity_of_its_sso_sign_in() {
        let with_sid = Challenge {
            expires_at: 5,
            user: UserId::random(),
            device: DeviceId::random(),
            device_name: "Pixel".into(),
            device_kind: DeviceKind::KemlockAndroid,
            jkt: "abc".into(),
            stamp: Uuid::from_u128(5),
            via_sso: true,
            sso: Some(SsoOrigin {
                issuer: "https://idp.example".into(),
                subject: "sub-1".into(),
                session_id: Some("sid-1".into()),
            }),
        };
        let bytes = with_sid.encode();
        assert_eq!(bytes[0], 2);
        assert_eq!(Challenge::decode(&bytes), Some(with_sid));
        assert_eq!(Challenge::decode(&bytes[..bytes.len() - 1]), None);

        let without_sid = Challenge {
            expires_at: 5,
            user: UserId::random(),
            device: DeviceId::random(),
            device_name: "Pixel".into(),
            device_kind: DeviceKind::KemlockAndroid,
            jkt: "abc".into(),
            stamp: Uuid::from_u128(5),
            via_sso: true,
            sso: Some(SsoOrigin {
                issuer: "https://idp.example".into(),
                subject: "sub-1".into(),
                session_id: None,
            }),
        };
        assert_eq!(Challenge::decode(&without_sid.encode()), Some(without_sid));

        // A version 2 challenge that ends after the flag has no origin but is still an SSO one.
        let flag_only = Challenge {
            expires_at: 5,
            user: UserId::random(),
            device: DeviceId::random(),
            device_name: "Pixel".into(),
            device_kind: DeviceKind::KemlockAndroid,
            jkt: "abc".into(),
            stamp: Uuid::from_u128(5),
            via_sso: true,
            sso: None,
        };
        assert_eq!(Challenge::decode(&flag_only.encode()), Some(flag_only));
    }
}
