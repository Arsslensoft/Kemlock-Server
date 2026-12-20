//! Settings the use cases read. The server fills them from its configuration.

use kemlock_domain::ItemLimits;
use time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthConfig {
    /// `KEMLOCK_SIGNUPS_ALLOWED`: whether anyone may register. The first admin registers with a setup
    /// grant whatever this says.
    pub signups_allowed: bool,
    /// "Verify the email of a new account" (`KEMLOCK_SIGNUPS_VERIFY`) while the server can send mail: an
    /// account held for its address can't sign in or be used, and single sign-on doesn't link to
    /// it. With it off a hold does nothing, so turning the setting off (or losing SMTP) releases
    /// held accounts.
    pub signups_verify: bool,
    /// Access tokens live 10 minutes (design, "API and sync").
    pub access_ttl: Duration,
    /// Refresh tokens live 30 days and rotate at every use.
    pub refresh_ttl: Duration,
    /// How long a sealed OPAQUE login state or two-step challenge stays valid.
    pub challenge_ttl: Duration,
    /// How long a setup grant stays valid after the setup code is accepted.
    pub grant_ttl: Duration,
    pub item_limits: ItemLimits,
    /// Whether new `/kem/v1/accounts/register/finish` sign-ups must enrol a `v2` Secret Key (2SKD).
    pub require_2skd: bool,
    /// Whether browser web-vault sessions (`DeviceKind::KemlockWeb`) are permitted server-wide.
    pub allow_web_vault: bool,
    /// `KEMLOCK_MAX_DEVICES_PER_ACCOUNT`: how many devices one account may have. A device never
    /// expires, so past the cap a new sign-in signs out the device used longest ago instead of
    /// being refused (private windows and cleared storage would otherwise lock an account out of
    /// new devices). 0 is no limit.
    pub max_devices: usize,
}

/// How many devices one account may have unless `KEMLOCK_MAX_DEVICES_PER_ACCOUNT` says otherwise.
pub const DEFAULT_MAX_DEVICES_PER_ACCOUNT: usize = 64;

impl Default for AuthConfig {
    fn default() -> Self {
        AuthConfig {
            signups_allowed: false,
            signups_verify: false,
            access_ttl: Duration::minutes(10),
            refresh_ttl: Duration::days(30),
            challenge_ttl: Duration::minutes(5),
            grant_ttl: Duration::minutes(15),
            item_limits: ItemLimits::default(),
            require_2skd: false,
            allow_web_vault: true,
            max_devices: DEFAULT_MAX_DEVICES_PER_ACCOUNT,
        }
    }
}
