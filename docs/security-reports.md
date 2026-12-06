# Security reports

The security reports (weak, reused and exposed passwords, breached sites, sites that offer two-factor
authentication or passkeys, and so on) run **on the device**, over the unlocked vault. The server never
sees vault content, a password, a domain or a finding. It does three things for them, under
`/kem/v1/reports`, all behind the usual sign-in and all `Cache-Control: no-store`.

The contract is kemlock-core's `docs/security-reports.md`, section 9.

## Routes

| Route | What it does |
|---|---|
| `GET /kem/v1/reports/config` | `{"breachedAccount": {"enabled", "vaultEmails", "proofRequired", "proven"}, "lists": {"fetch"}}` |
| `POST /kem/v1/reports/breached-account` | `{"email"}` to `{"breaches": [{"name", "title", "domain", "breachDate", "dataClasses", "isVerified"}]}` |
| `POST /kem/v1/reports/email-proof/start` | mails a code to the account's email (`204`, or `409 no-mail`) |
| `POST /kem/v1/reports/email-proof/finish` | `{"code"}`, `204`: the account's email is proven |
| `GET /kem/v1/reports/data/{list}` | `breaches`, `two-factor` or `passkeys` |

### The breached-account lookup

It asks Have I Been Pwned about **one email address the person chose**, with the operator's own API
key, through this server. It is off until an admin turns it on and sets a key. The refusals come in this
order, each before it costs an outbound call:

1. `400` the body or the address is not one;
2. `503 breach-lookup-off` the lookup is off or has no key;
3. `403 email-not-allowed` an address other than the account's own, while `breach_lookup_vault_emails` is
   off (the comparison is trimmed and without case);
4. `409 email-proof-required` the account's own address, while the server can send mail (the mailer is
   set up at this moment, whatever `KEMLOCK_EMAIL_2FA` says) and the address isn't proven;
5. `429` with `Retry-After`: the account's 20 a day, or the server's 10 a minute (the lowest Have I Been
   Pwned tier), and Have I Been Pwned's own 429, passed on with its `Retry-After`.

The account's 20 a day are counted in the database (`report_quotas`), so every replica and every
restart sees them; the server's 10 a minute are counted in the memory of each replica, so a deployment
of several replicas allows 10 a minute from each. A lookup that Have I Been Pwned couldn't answer
(`502`) gives the account's try back. Each lookup that is made is in the event log as
`reports.breach-lookup`, with the account and no address.

An answer that can't be had is `502 breach-lookup-unavailable`. A 404 from the source is `200` with an
empty list.

The outbound call is `GET https://haveibeenpwned.com/api/v3/breachedaccount/{email}?truncateResponse=false`
with the key in `hibp-api-key` and `User-Agent: Kemlock-Server/<version>`. The address is
percent-encoded strictly, no redirect is followed, the call stops after 10 seconds and the answer is
read to at most 1 MiB. The answer is cut down to the six fields above.

**The address is never logged, stored, cached, traced or put in an error.** A body that doesn't parse
is refused with a fixed sentence, not the parser's, which can quote what it was given. The types that
hold it print nothing of it.

### The proof of the account's email

When the server can send mail (the mailer is set up at this moment; the emailed-code switch
`KEMLOCK_EMAIL_2FA` doesn't matter, as the proof doesn't use that method), the account's own address is
looked up only after the owner proved they
read that mailbox: a one-time code of the emailed-code kind (the same lifetime, attempts limit, and 30
seconds between mails as a protected action's, in a slot of its own, with its own mail). What is kept
is a **keyed hash** of the address and the time (`report_email_proofs`), never the address, so changing
the account's email voids the proof, and a code is good only for the address it was mailed to (a hash
of it is in the code's sealed state), so an address changed after the mail can't be proven with it. A
wrong code counts against the account like a wrong step-up proof. An account may ask for 10 mails a day
(`report_quotas`, in the database).

Without mail the proof can't be had, so the account's own address is allowed without one. That is the
case the admin console warns about when the lookup is on: on a server anyone can sign up to, anyone
could have addresses sent to Have I Been Pwned through the operator's key.

### The lists

`GET /kem/v1/reports/data/{list}` serves the breach, 2FA and passkey lists the web vault compares with.
`{list}` is checked against the three names; the upstream addresses are written in the code, not given.

- With `report_lists_fetch` on, the server fetches a list at most once an hour, with no redirects, a
  15-second timeout, a cap of 8 MiB on the body and a check of its shape (it parses, it has the shape
  its source gives, and, made into core's file, it has at least half as many entries as the bundled copy). It keeps the last good
  fetch for a day.
- Otherwise, and whenever a fetch fails any of that, it serves the copy bundled in the release.

The body is **always core's processed file** (section 8 of the contract): `{"generated", "source",
"licence", "rows"}` for the breaches, `{"generated", "source", "licence", "sites"}` for the other two.
A fetched answer is converted the way core's `tool/data/update.dart` does it (`BreachesFile.fromHibp`
with the breach list's filter, `SitesFile.fromUpstream`), to the same bytes: breaches keep the source's
order, a verified breach with a domain and none of the fabricated, retired, spam, malware or stealer
flags becomes `[name, title, domain, breachDate, addedDate, pwnCount, passwords]`; the directories become
sorted `{domain: {documentation}}` with `https://` addresses only. `generated` is the day of the fetch.

The response carries an `ETag` (and answers `304` to `If-None-Match`) and `X-Kemlock-List-Source`,
`upstream` or `bundled`, which only says where the file came from.

Attribution, shown by clients under the reports: "Breach data: Have I Been Pwned (CC BY 4.0)" and
"Data sourced from 2FA Directory by 2factorauth".

## Settings

The `reports` group of the admin settings (each also an environment variable, and a key of the config
file). Changes are audited **by name only**.

| Setting | Environment | Default | |
|---|---|---|---|
| `breach_lookup_enabled` | `KEMLOCK_BREACH_LOOKUP_ENABLED` | `false` | the lookup |
| `hibp_api_key` | `KEMLOCK_HIBP_API_KEY` | unset | the operator's key; sealed, never shown again |
| `breach_lookup_vault_emails` | `KEMLOCK_BREACH_LOOKUP_VAULT_EMAILS` | `false` | allow an address other than the account's own |
| `report_lists_fetch` | `KEMLOCK_REPORT_LISTS_FETCH` | `false` | fetch the lists from their sources |

The settings response (`GET /admin/v1/settings`) also carries `smtpConfigured` and
`breachLookupWarning` (the lookup is on while no mail is set up), for the console's warning.

## The bundled lists

`crates/kemlock-reports/assets/reports/` holds byte-identical copies of kemlock-core's `data/reports`
(`breaches.json`, `two_factor.json`, `passkeys.json`) at the commit the apps pin; see the README there.
`cargo test -p kemlock-reports` fails on a placeholder or a cut file.

## For tests

The Have I Been Pwned address and the list addresses are fixed. The test constructors
(`Hibp::with_base_url`, `Lists::with_urls`) are hidden from the docs and called by nothing in the
server: a test plays the sources on a local port.
