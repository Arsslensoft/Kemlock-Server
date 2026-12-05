//! The lists bundled in the release: byte-identical copies of kemlock-core's `data/reports`
//! (see `assets/reports/README.md`).

use kemlock_app::reports::{ListBody, ReportList};
use std::sync::Arc;

const BREACHES: &[u8] = include_bytes!("../assets/reports/breaches.json");
const TWO_FACTOR: &[u8] = include_bytes!("../assets/reports/two_factor.json");
const PASSKEYS: &[u8] = include_bytes!("../assets/reports/passkeys.json");

/// The raw bytes of a bundled list.
pub(crate) fn bytes(list: ReportList) -> &'static [u8] {
    match list {
        ReportList::Breaches => BREACHES,
        ReportList::TwoFactor => TWO_FACTOR,
        ReportList::Passkeys => PASSKEYS,
    }
}

/// The bundled copy of `list`, ready to serve.
pub(crate) fn body(list: ReportList) -> ListBody {
    let bytes = bytes(list);
    ListBody {
        etag: crate::lists::etag_of(bytes),
        bytes: Arc::from(bytes),
        fetched: false,
    }
}

/// How many entries the bundled copy of `list` has: the rows of the breaches, the sites of the
/// others. An upstream list with fewer than half of them is not believed.
pub(crate) fn entries(list: ReportList) -> usize {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(bytes(list)) else {
        return 0;
    };
    let key = match list {
        ReportList::Breaches => "rows",
        ReportList::TwoFactor | ReportList::Passkeys => "sites",
    };
    match value.get(key) {
        Some(serde_json::Value::Array(rows)) => rows.len(),
        Some(serde_json::Value::Object(sites)) => sites.len(),
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [ReportList; 3] = [
        ReportList::Breaches,
        ReportList::TwoFactor,
        ReportList::Passkeys,
    ];

    /// The copies are the files of kemlock-core's `data/reports`: they parse, say where they come
    /// from and under what licence, and are not empty, so a placeholder or a cut file fails here.
    #[test]
    fn the_bundled_copies_parse_and_are_whole() {
        for list in ALL {
            let value: serde_json::Value = serde_json::from_slice(bytes(list))
                .unwrap_or_else(|e| panic!("{} doesn't parse: {e}", list.as_str()));
            for field in ["generated", "source", "licence"] {
                assert!(
                    value[field].as_str().is_some_and(|s| !s.is_empty()),
                    "{} has no {field}",
                    list.as_str()
                );
            }
            let generated = value["generated"].as_str().unwrap_or_default();
            assert_eq!(
                generated.len(),
                10,
                "{}: generated is YYYY-MM-DD",
                list.as_str()
            );
            assert!(
                entries(list) > 100,
                "{} has {} entries: it looks like a placeholder",
                list.as_str(),
                entries(list)
            );
        }
    }

    #[test]
    fn the_copies_name_their_sources() {
        let source = |list| {
            let value: serde_json::Value = serde_json::from_slice(bytes(list)).expect("JSON");
            value["source"].as_str().unwrap_or_default().to_owned()
        };
        assert_eq!(
            source(ReportList::Breaches),
            "haveibeenpwned.com/api/v3/breaches"
        );
        assert_eq!(
            source(ReportList::TwoFactor),
            "api.2fa.directory/v4/totp.json"
        );
        assert_eq!(
            source(ReportList::Passkeys),
            "passkeys-api.2fa.directory/v1/supported.json"
        );
    }

    #[test]
    fn a_documentation_link_in_a_bundled_list_is_https() {
        for list in [ReportList::TwoFactor, ReportList::Passkeys] {
            let value: serde_json::Value = serde_json::from_slice(bytes(list)).expect("JSON");
            let sites = value["sites"].as_object().expect("sites");
            for (domain, site) in sites {
                if let Some(link) = site["documentation"].as_str() {
                    assert!(
                        link.starts_with("https://"),
                        "{}: {domain} links {link}",
                        list.as_str()
                    );
                }
            }
        }
    }
}
