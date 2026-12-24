# Bundled report lists

These three files are the lists the security reports compare a vault with, bundled in the release
so the server can serve them when it may not, or can not, fetch them (`report_lists_fetch` off, a
failed fetch, an offline server):

- `breaches.json`: Have I Been Pwned's breaches, filtered (CC BY 4.0, Have I Been Pwned).
- `two_factor.json`: sites with two-factor authentication (MIT, 2FA Directory by 2factorauth).
- `passkeys.json`: sites with passkeys (CC BY 4.0, 2FA Directory by 2factorauth).

They are **copied, byte for byte, from kemlock-core's `data/reports/`** at the commit the Klavidor
app, the browser extension and this repository pin. Do not edit them here: refresh them in
kemlock-core (`tool/data/update.dart`), then copy:

```sh
for f in breaches two_factor passkeys; do cp ../kemlock-core/data/reports/$f.json crates/kemlock-reports/assets/reports/; done
sha256sum crates/kemlock-reports/assets/reports/*.json ../kemlock-core/data/reports/{breaches,two_factor,passkeys}.json
```

`cargo test -p kemlock-reports` checks that each file parses, names its source and licence, and
has entries, so a placeholder or a truncated copy fails CI.
