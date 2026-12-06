//! The lists in core's processed shape (`data/reports`, kemlock-core's `docs/security-reports.md`
//! section 8), made from the sources' own JSON the way core's `tool/data/update.dart` makes them
//! (`BreachesFile.fromHibp`, `SitesFile.fromUpstream` in `report_lists.dart`, and
//! `Breach.fromHibp` in `breach_list.dart`), down to the bytes of the file, so a file made here
//! equals the one the tool writes from the same answer.
//!
//! The same parsers read the bundled files back (`parse_breaches`, `parse_sites`), which is how the
//! tests check the copies and the writer against each other.

use kemlock_app::reports::ReportList;
use serde_json::Value;
use std::collections::BTreeMap;

/// Where each list comes from, and under what licence, as its file says.
pub(crate) fn source_of(list: ReportList) -> (&'static str, &'static str) {
    match list {
        ReportList::Breaches => (
            "haveibeenpwned.com/api/v3/breaches",
            "CC BY 4.0, Have I Been Pwned",
        ),
        ReportList::TwoFactor => (
            "api.2fa.directory/v4/totp.json",
            "MIT, 2FA Directory by 2factorauth",
        ),
        ReportList::Passkeys => (
            "passkeys-api.2fa.directory/v1/supported.json",
            "CC BY 4.0, 2FA Directory by 2factorauth",
        ),
    }
}

/// One breach row: `[name, title, domain, breachDate, addedDate, pwnCount, passwords]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Row {
    pub(crate) name: String,
    pub(crate) title: String,
    pub(crate) domain: String,
    pub(crate) breach_date: String,
    pub(crate) added_date: String,
    pub(crate) pwn_count: i64,
    pub(crate) passwords: bool,
}

/// A breaches file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BreachesFile {
    pub(crate) generated: String,
    pub(crate) source: String,
    pub(crate) licence: String,
    pub(crate) rows: Vec<Row>,
}

/// A 2FA Directory file: each domain with its `https://` documentation address, or none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SitesFile {
    pub(crate) generated: String,
    pub(crate) source: String,
    pub(crate) licence: String,
    pub(crate) sites: BTreeMap<String, Option<String>>,
}

/// `yyyy-mm-dd`, with a month and a day in range.
fn is_day(text: &str) -> bool {
    let b = text.as_bytes();
    if b.len() != 10
        || !b.iter().enumerate().all(|(i, c)| {
            if i == 4 || i == 7 {
                *c == b'-'
            } else {
                c.is_ascii_digit()
            }
        })
    {
        return false;
    }
    let month: u32 = text[5..7].parse().unwrap_or(0);
    let day: u32 = text[8..10].parse().unwrap_or(0);
    (1..=12).contains(&month) && (1..=31).contains(&day)
}

/// Core's `_domainForm`: `^[a-z0-9]([a-z0-9._-]*[a-z0-9])?\.[a-z0-9-]+$`.
fn is_domain(text: &str) -> bool {
    let Some((head, tld)) = text.rsplit_once('.') else {
        return false;
    };
    let alnum = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
    let (Some(first), Some(last)) = (head.chars().next(), head.chars().last()) else {
        return false;
    };
    alnum(first)
        && alnum(last)
        && head
            .chars()
            .all(|c| alnum(c) || matches!(c, '.' | '_' | '-'))
        && !tld.is_empty()
        && tld.chars().all(|c| alnum(c) || c == '-')
}

/// Core's `isHttpsUrl`: `https://` and a host, at most 2048 characters, no space or control character.
fn is_https_url(url: &str) -> bool {
    let bad = |c: char| c.is_whitespace() || c.is_control();
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    url.chars().count() <= 2048
        && !url.chars().any(bad)
        && rest
            .chars()
            .next()
            .is_some_and(|c| !matches!(c, '/' | '?' | '#'))
}

/// The number a breach row holds as `pwnCount`: any JSON number, rounded.
#[allow(clippy::cast_possible_truncation)]
fn count_of(value: &Value) -> Option<i64> {
    let number = value.as_number()?;
    if let Some(n) = number.as_i64() {
        return Some(n);
    }
    // The cast is exact for what a count can be.
    Some(number.as_f64()?.round() as i64)
}

/// Core's `Breach.fromRow` on the parts of a row.
fn row_of(
    name: &Value,
    title: &Value,
    domain: &Value,
    breach_date: &Value,
    added_date: &Value,
    count: &Value,
    passwords: bool,
) -> Option<Row> {
    let (name, title, domain) = (name.as_str()?, title.as_str()?, domain.as_str()?);
    let (breach_date, added_date) = (breach_date.as_str()?, added_date.as_str()?);
    if name.is_empty() || domain.is_empty() || !is_day(breach_date) || !is_day(added_date) {
        return None;
    }
    Some(Row {
        name: name.to_owned(),
        title: if title.is_empty() { name } else { title }.to_owned(),
        domain: domain.to_owned(),
        breach_date: breach_date.to_owned(),
        added_date: added_date.to_owned(),
        pwn_count: count_of(count)?,
        passwords,
    })
}

/// Core's `Breach.fromHibp`: a breach as Have I Been Pwned gives it, or none for one the list leaves
/// out (unverified, fabricated, retired, a spam list, malware, a stealer log, or of no domain).
fn row_from_hibp(json: &Value) -> Option<Row> {
    let object = json.as_object()?;
    if object.get("IsVerified") != Some(&Value::Bool(true)) {
        return None;
    }
    for flag in [
        "IsFabricated",
        "IsRetired",
        "IsSpamList",
        "IsMalware",
        "IsStealerLog",
    ] {
        if object.get(flag) == Some(&Value::Bool(true)) {
            return None;
        }
    }
    let null = Value::Null;
    let get = |key: &str| object.get(key).unwrap_or(&null);
    let domain = match get("Domain") {
        Value::String(d) => Value::String(d.trim().to_lowercase()),
        _ => Value::Null,
    };
    // "2013-12-04T00:00:00Z": the day is enough.
    let added = match get("AddedDate") {
        Value::String(a) if a.chars().count() >= 10 => Value::String(a.chars().take(10).collect()),
        _ => Value::Null,
    };
    let passwords = get("DataClasses")
        .as_array()
        .is_some_and(|classes| classes.iter().any(|c| c.as_str() == Some("Passwords")));
    row_of(
        get("Name"),
        get("Title"),
        &domain,
        get("BreachDate"),
        &added,
        get("PwnCount"),
        passwords,
    )
}

impl BreachesFile {
    /// Core's `BreachesFile.fromHibp`: the answer of `/api/v3/breaches` read on `generated`, through
    /// the breach list's filter, in the source's order, the first of a name kept. `None` when the
    /// answer is not a list.
    pub(crate) fn from_hibp(json: &Value, generated: &str) -> Option<BreachesFile> {
        let breaches = json.as_array()?;
        let (source, licence) = source_of(ReportList::Breaches);
        let mut names: Vec<String> = Vec::new();
        let mut rows = Vec::new();
        for breach in breaches {
            let Some(row) = row_from_hibp(breach) else {
                continue;
            };
            if names.contains(&row.name) {
                continue;
            }
            names.push(row.name.clone());
            rows.push(row);
        }
        Some(BreachesFile {
            generated: generated.to_owned(),
            source: source.to_owned(),
            licence: licence.to_owned(),
            rows,
        })
    }

    /// The file as core's tool writes it: a breach to a line.
    pub(crate) fn to_file_text(&self) -> String {
        let lines: Vec<String> = self
            .rows
            .iter()
            .map(|r| {
                Value::Array(vec![
                    Value::from(r.name.as_str()),
                    Value::from(r.title.as_str()),
                    Value::from(r.domain.as_str()),
                    Value::from(r.breach_date.as_str()),
                    Value::from(r.added_date.as_str()),
                    Value::from(r.pwn_count),
                    Value::from(u8::from(r.passwords)),
                ])
                .to_string()
            })
            .collect();
        format!(
            "{{\"generated\":{},\"source\":{},\"licence\":{},\"rows\":[\n{}\n]}}\n",
            json_text(&self.generated),
            json_text(&self.source),
            json_text(&self.licence),
            lines.join(",\n")
        )
    }
}

fn json_text(text: &str) -> String {
    Value::from(text).to_string()
}

#[cfg(test)]
fn text_field(map: &serde_json::Map<String, Value>, key: &str) -> Option<String> {
    map.get(key)?
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Core's `BreachesFile.fromJson`: a processed breaches file, strictly.
#[cfg(test)]
pub(crate) fn parse_breaches(bytes: &[u8]) -> Option<BreachesFile> {
    let value: Value = serde_json::from_slice(bytes).ok()?;
    let map = value.as_object()?;
    let mut rows = Vec::new();
    for row in map.get("rows")?.as_array()? {
        let cells = row.as_array().filter(|c| c.len() == 7)?;
        let passwords = match &cells[6] {
            Value::Number(n) if n.as_i64() == Some(1) => true,
            Value::Number(n) if n.as_i64() == Some(0) => false,
            _ => return None,
        };
        rows.push(row_of(
            &cells[0], &cells[1], &cells[2], &cells[3], &cells[4], &cells[5], passwords,
        )?);
    }
    let generated = text_field(map, "generated").filter(|d| is_day(d))?;
    Some(BreachesFile {
        generated,
        source: text_field(map, "source")?,
        licence: text_field(map, "licence")?,
        rows,
    })
}

impl SitesFile {
    /// Core's `SitesFile.fromUpstream`: a 2FA Directory answer, an object of `domain: entry` or a
    /// list of `[domain, entry]` pairs, read on `generated`. A domain is lower-cased; a
    /// `documentation` that is not an `https://` address is dropped. `None` for anything else.
    pub(crate) fn from_upstream(
        json: &Value,
        generated: &str,
        list: ReportList,
    ) -> Option<SitesFile> {
        let pairs: Vec<(Option<&str>, &Value)> = match json {
            Value::Object(map) => map.iter().map(|(k, v)| (Some(k.as_str()), v)).collect(),
            Value::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    let pair = item.as_array().filter(|p| p.len() == 2)?;
                    out.push((pair[0].as_str(), &pair[1]));
                }
                out
            }
            _ => return None,
        };
        let mut found: BTreeMap<String, Option<String>> = BTreeMap::new();
        for (key, value) in pairs {
            let domain = key?.trim().to_lowercase();
            if !is_domain(&domain) {
                return None;
            }
            let documentation = value
                .as_object()?
                .get("documentation")
                .and_then(Value::as_str)
                .filter(|d| is_https_url(d))
                .map(str::to_owned);
            match found.get(&domain) {
                // The first of a domain stays, unless it has no address and this one has.
                Some(held) if !(held.is_none() && documentation.is_some()) => {}
                _ => {
                    found.insert(domain, documentation);
                }
            }
        }
        let (source, licence) = source_of(list);
        Some(SitesFile {
            generated: generated.to_owned(),
            source: source.to_owned(),
            licence: licence.to_owned(),
            sites: found,
        })
    }

    /// The file as core's tool writes it: a site to a line, sorted by domain.
    pub(crate) fn to_file_text(&self) -> String {
        let lines: Vec<String> = self
            .sites
            .iter()
            .map(|(domain, documentation)| {
                let entry = match documentation {
                    Some(d) => format!("{{\"documentation\":{}}}", json_text(d)),
                    None => "{}".to_owned(),
                };
                format!("{}:{entry}", json_text(domain))
            })
            .collect();
        format!(
            "{{\"generated\":{},\"source\":{},\"licence\":{},\"sites\":{{\n{}\n}}}}\n",
            json_text(&self.generated),
            json_text(&self.source),
            json_text(&self.licence),
            lines.join(",\n")
        )
    }
}

/// Core's `SitesFile.fromJson`: a processed sites file, strictly.
#[cfg(test)]
pub(crate) fn parse_sites(bytes: &[u8]) -> Option<SitesFile> {
    let value: Value = serde_json::from_slice(bytes).ok()?;
    let map = value.as_object()?;
    let mut sites = BTreeMap::new();
    for (domain, entry) in map.get("sites")?.as_object()? {
        if !is_domain(domain) {
            return None;
        }
        let documentation = match entry.as_object()?.get("documentation") {
            None | Some(Value::Null) => None,
            Some(Value::String(d)) if is_https_url(d) => Some(d.clone()),
            Some(_) => return None,
        };
        sites.insert(domain.clone(), documentation);
    }
    Some(SitesFile {
        generated: text_field(map, "generated").filter(|d| is_day(d))?,
        source: text_field(map, "source")?,
        licence: text_field(map, "licence")?,
        sites,
    })
}

/// The processed file for a source's answer, read on `generated`: its bytes and how many entries it
/// holds (rows or sites). `None` when the answer is not what the source gives.
pub(crate) fn processed(
    list: ReportList,
    upstream: &[u8],
    generated: &str,
) -> Option<(Vec<u8>, usize)> {
    let json: Value = serde_json::from_slice(upstream).ok()?;
    match list {
        ReportList::Breaches => {
            let file = BreachesFile::from_hibp(&json, generated)?;
            Some((file.to_file_text().into_bytes(), file.rows.len()))
        }
        ReportList::TwoFactor | ReportList::Passkeys => {
            let file = SitesFile::from_upstream(&json, generated, list)?;
            Some((file.to_file_text().into_bytes(), file.sites.len()))
        }
    }
}

/// Today, UTC, as `yyyy-mm-dd`.
pub(crate) fn today() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    day_of(i64::try_from(secs / 86_400).unwrap_or(0))
}

/// The civil date of a day count since 1970-01-01 (Howard Hinnant's algorithm).
fn day_of(days: i64) -> String {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    format!("{year:04}-{month:02}-{day:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: &str = "2026-12-06";

    fn breach(name: &str, extra: &str) -> String {
        format!(
            r#"{{"Name":"{name}","Title":"{name} T","Domain":" {name}.Example ","BreachDate":"2020-02-02","AddedDate":"2020-03-04T10:11:12Z","PwnCount":1500,"DataClasses":["Email addresses","Passwords"],"IsVerified":true{extra}}}"#
        )
    }

    #[test]
    fn a_hibp_answer_becomes_core_s_rows_and_bytes() {
        let answer = format!(
            r#"[{},{},{},{},{},{},{},{}]"#,
            breach("Alpha", ""),
            // The same name again: the first stays.
            breach("Alpha", "").replace("Alpha T", "Other"),
            breach("Fab", r#","IsFabricated":true"#),
            breach("Old", r#","IsRetired":true"#),
            breach("Stealer", r#","IsStealerLog":true"#),
            r#"{"Name":"NoDomain","Title":"x","Domain":"","BreachDate":"2020-02-02","AddedDate":"2020-03-04","PwnCount":1,"DataClasses":[],"IsVerified":true}"#,
            r#"{"Name":"Unverified","Title":"x","Domain":"u.example","BreachDate":"2020-02-02","AddedDate":"2020-03-04","PwnCount":1,"DataClasses":[],"IsVerified":false}"#,
            // No Passwords, an empty title (the name), a count with a fraction.
            r#"{"Name":"Beta","Title":"","Domain":"beta.example","BreachDate":"2019-01-31","AddedDate":"2019-02-01T00:00:00Z","PwnCount":99.6,"DataClasses":["Email addresses"],"IsVerified":true,"IsSpamList":false}"#,
        );
        let (bytes, count) =
            processed(ReportList::Breaches, answer.as_bytes(), DAY).expect("a file");
        assert_eq!(count, 2);
        let expected = "{\"generated\":\"2026-12-06\",\"source\":\"haveibeenpwned.com/api/v3/breaches\",\"licence\":\"CC BY 4.0, Have I Been Pwned\",\"rows\":[\n\
            [\"Alpha\",\"Alpha T\",\"alpha.example\",\"2020-02-02\",\"2020-03-04\",1500,1],\n\
            [\"Beta\",\"Beta\",\"beta.example\",\"2019-01-31\",\"2019-02-01\",100,0]\n\
            ]}\n";
        assert_eq!(String::from_utf8(bytes).expect("text"), expected);
    }

    #[test]
    fn something_that_is_not_a_list_of_breaches_is_refused() {
        for body in ["{}", "42", "not json", "\"x\""] {
            assert_eq!(
                processed(ReportList::Breaches, body.as_bytes(), DAY),
                None,
                "{body}"
            );
        }
    }

    #[test]
    fn the_directories_become_sorted_sites_with_https_documentation_only() {
        let pairs = r#"[
            ["B.example.com",{"documentation":"https://b.example.com/2fa","recovery":"x"}],
            ["a.example.org",{"documentation":"http://a.example.org/2fa"}],
            ["c.example.net",{}],
            ["c.example.net",{"documentation":"https://c.example.net/help"}],
            ["a.example.org",{}],
            ["d.example.io",{"documentation":"https://has space.example/"}]
        ]"#;
        let object = r#"{"a.example.org":{"documentation":"http://a.example.org/2fa"},"x.example.com":{"documentation":"https://x.example.com/p"}}"#;
        let expected = "{\"generated\":\"2026-12-06\",\"source\":\"api.2fa.directory/v4/totp.json\",\"licence\":\"MIT, 2FA Directory by 2factorauth\",\"sites\":{\n\
            \"a.example.org\":{},\n\
            \"b.example.com\":{\"documentation\":\"https://b.example.com/2fa\"},\n\
            \"c.example.net\":{\"documentation\":\"https://c.example.net/help\"},\n\
            \"d.example.io\":{}\n\
            }}\n";
        let (bytes, count) =
            processed(ReportList::TwoFactor, pairs.as_bytes(), DAY).expect("a file");
        assert_eq!(count, 4);
        assert_eq!(String::from_utf8(bytes).expect("text"), expected);

        // An object of domain to entry is the passkey list's shape, with its own source.
        let (bytes, count) =
            processed(ReportList::Passkeys, object.as_bytes(), DAY).expect("a file");
        assert_eq!(count, 2);
        let text = String::from_utf8(bytes).expect("text");
        assert!(text.contains("\"source\":\"passkeys-api.2fa.directory/v1/supported.json\""));
        assert!(text.contains("\"a.example.org\":{},\n\"x.example.com\":{\"documentation\":\"https://x.example.com/p\"}\n}}\n"));
    }

    #[test]
    fn a_directory_with_a_bad_domain_or_entry_is_refused() {
        for body in [
            r#"[["not a domain",{}]]"#,
            r#"[["nodots",{}]]"#,
            r#"[["a.example.org","x"]]"#,
            r#"[["a.example.org"]]"#,
            r#"[[1,{}]]"#,
            r#"{"a.example.org":5}"#,
            "42",
        ] {
            assert_eq!(
                processed(ReportList::TwoFactor, body.as_bytes(), DAY),
                None,
                "{body}"
            );
        }
    }

    #[test]
    fn the_bundled_files_read_back_and_write_the_same_bytes() {
        for list in [
            ReportList::Breaches,
            ReportList::TwoFactor,
            ReportList::Passkeys,
        ] {
            let bytes = crate::bundled::bytes(list);
            let text = std::str::from_utf8(bytes).expect("text");
            let again = match list {
                ReportList::Breaches => parse_breaches(bytes).expect("parses").to_file_text(),
                _ => parse_sites(bytes).expect("parses").to_file_text(),
            };
            assert_eq!(again, text, "{} doesn't round-trip", list.as_str());
            let file_source = match list {
                ReportList::Breaches => parse_breaches(bytes).expect("parses").source,
                _ => parse_sites(bytes).expect("parses").source,
            };
            assert_eq!(file_source, source_of(list).0);
        }
    }

    #[test]
    fn the_day_is_a_civil_date() {
        assert_eq!(day_of(0), "1970-01-01");
        assert_eq!(day_of(19_723), "2024-01-01");
        assert_eq!(day_of(20_427), "2025-12-05");
        assert_eq!(day_of(19_782), "2024-02-29");
        assert_eq!(today().len(), 10);
    }

    #[test]
    fn the_checks_follow_core() {
        assert!(is_domain("a.example.com") && is_domain("a-b_c.d.co") && is_domain("1.io"));
        for bad in [
            "a", ".com", "a..", "-a.com", "a-.com", "a.com.", "A.com", "a.c_m", "a b.com",
        ] {
            assert!(!is_domain(bad), "{bad}");
        }
        assert!(is_https_url("https://a.example/x"));
        for bad in [
            "http://a.example",
            "https://",
            "https:///x",
            "https://a b",
            "ftp://a",
        ] {
            assert!(!is_https_url(bad), "{bad}");
        }
        assert!(!is_https_url(&format!(
            "https://a.example/{}",
            "x".repeat(2048)
        )));
    }
}
