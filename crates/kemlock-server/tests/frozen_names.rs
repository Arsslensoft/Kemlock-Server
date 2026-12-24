//! The product is called Klavidor, but the names below are stored, signed or sent between
//! programs under the old one. Changing one breaks existing vaults, sign-ins, pairings or updates.
//! `OLD` is put together from two halves so that a search and replace can't rewrite what is
//! expected along with what is checked.

use kemlock_app::admin::settings::DEFINITIONS;
use kemlock_app::register::{BUNDLE_PREFIX, BUNDLE_V2_PREFIX};
use kemlock_app::sso::config::APP_REDIRECT;
use kemlock_crypto::keys;
use kemlock_domain::DeviceKind;

const OLD: &str = concat!("kem", "lock");
const OLD_TITLE: &str = concat!("Kem", "lock");
const OLD_UPPER: &str = concat!("KEM", "LOCK");

#[test]
fn key_derivation_and_signing_labels() {
    assert_eq!(keys::USER_LABEL, format!("{OLD}/v1/user"));
    assert_eq!(keys::ITEM_WRAP_LABEL, format!("{OLD}/v1/item-wrap"));
    assert_eq!(keys::PRIVATE_KEYS_LABEL, format!("{OLD}/v1/private-keys"));
    assert_eq!(keys::MANIFEST_LABEL, format!("{OLD}/v1/manifest"));
    assert_eq!(BUNDLE_PREFIX, format!("{OLD}/v1/bundle").as_bytes());
    assert_eq!(BUNDLE_V2_PREFIX, format!("{OLD}/v2/bundle").as_bytes());
}

#[test]
fn what_clients_and_peers_send() {
    assert_eq!(APP_REDIRECT, format!("{OLD}://sso"));
    assert_eq!(kemlock_api_fed::HOME_HEADER, format!("x-{OLD}-home"));
    assert_eq!(
        kemlock_federation::manifests::MANIFESTS_CAPABILITY,
        format!("x-{OLD}-manifests1")
    );
    assert_eq!(
        kemlock_notify::push::DEFAULT_TOPIC,
        format!("com.arsslensoft.{OLD}")
    );
    // Signed in the descriptor, and compared by both servers of a pairing.
    assert_eq!(
        kemlock_server::federation::DEFAULT_OPERATOR,
        format!("{OLD_TITLE} Server")
    );
    for (kind, name) in [
        (DeviceKind::KemlockAndroid, "android"),
        (DeviceKind::KemlockIos, "ios"),
        (DeviceKind::KemlockWeb, "web"),
        (DeviceKind::KemlockBrowser, "browser"),
        (DeviceKind::KemlockCli, "cli"),
    ] {
        assert_eq!(
            serde_json::to_value(kind).expect("serialises"),
            format!("{OLD}-{name}")
        );
    }
    for setting in DEFINITIONS {
        assert!(
            setting.env.starts_with(&format!("{OLD_UPPER}_")),
            "{}",
            setting.env
        );
    }
}

/// Names that no crate exports: the line that declares each one is looked for in its source.
#[test]
fn private_and_web_vault_names() {
    let kem1 = include_str!("../../kemlock-crypto/src/kem1.rs");
    let routes = include_str!("../../kemlock-api-fed/src/routes.rs");
    let items = include_str!("../../kemlock-api-kem/src/routes/items.rs");
    let export = include_str!("../../kemlock-import/src/bitwarden_export.rs");
    let session = include_str!("../../../web/src/app/session.ts");
    let device = include_str!("../../../web/src/lib/device.ts");
    let keystore = include_str!("../../../web/src/crypto/keystore.ts");
    let refresh = include_str!("../../kemlock-app/src/refresh.rs");
    let prelogin = include_str!("../../kemlock-app/src/prelogin.rs");
    let domains = include_str!("../../kemlock-app/src/sso/domains.rs");
    let writes = include_str!("../../kemlock-federation/src/writes.rs");
    let sends = include_str!("../../kemlock-federation/src/sendsync.rs");
    let fanout = include_str!("../../kemlock-store-sql/src/fanout.rs");
    let backups = include_str!("../src/backups.rs");
    for (source, line) in [
        (kem1, format!("b\"{OLD}/v1/item\";")),
        (kem1, format!("b\"{OLD}/v1/item-key\";")),
        (routes, format!("\"/.well-known/{OLD}-federation\"")),
        (items, format!("\"{OLD}-sync-cursor\"")),
        (export, format!("{OLD}: Option<{OLD_TITLE}Out>,")),
        (session, format!("'{OLD}.session.tokens'")),
        (session, format!("'{OLD}.session.root'")),
        (device, format!("'{OLD}.deviceId.'")),
        (keystore, format!("'{OLD}-crypto'")),
        (refresh, format!("b\"{OLD} refresh successor v1\";")),
        (prelogin, format!("b\"{OLD}/v1/prelogin-salt\";")),
        (domains, format!("\"{OLD}-verification=\";")),
        (writes, format!("\"x-{OLD}-signed-writes1\";")),
        (writes, format!("\"x-{OLD}-past-bundles1\";")),
        (sends, format!("\"x-{OLD}-sends1\";")),
        (fanout, format!("\"{OLD}_nudge\";")),
        (backups, format!("b\"{OLD}/v1/backup-manifest-mac\";")),
    ] {
        assert!(source.contains(&line), "{line} is gone");
    }
}

/// The database and the federation write a device's kind through tables of their own, and read it
/// back through a second one.
#[test]
fn device_kinds_in_the_database_and_between_servers() {
    for source in [
        include_str!("../../kemlock-store-sql/src/tables/devices.rs"),
        include_str!("../../kemlock-store-sql/src/tables/auth_requests.rs"),
        include_str!("../../kemlock-federation/src/members.rs"),
    ] {
        for name in ["android", "ios", "web", "browser", "cli"] {
            let written = format!("=> \"{OLD}-{name}\",");
            let read = format!("\"{OLD}-{name}\" => ");
            assert!(source.contains(&written), "{written} is gone");
            assert!(source.contains(&read), "{read} is gone");
        }
    }
}
