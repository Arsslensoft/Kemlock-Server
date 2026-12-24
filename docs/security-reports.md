# Security reports

The security reports (weak, reused and exposed passwords, breached sites, sites that offer two-factor
authentication or passkeys, and so on) run **on the device**, over the unlocked vault. The server never
sees vault content, a password, a domain or a finding. It does three things for them, under
`/kem/v1/reports`, all behind the usual sign-in and all `Cache-Control: no-store`. For spaces and
admins it also keeps a few things of its own: see "Space reports" below.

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
with the key in `hibp-api-key` and `User-Agent: Klavidor-Server/<version>`. The address is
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

## Space reports

The space report, "the same reports for the people who manage a space", runs on clients over the
space's items, like the personal ones. The server keeps three things for it, none of which it can
read, and is told nothing of any item: the sealed list of the space's critical sites, the requests
that ask the editors of an item to change its password, and (in the admin console) a report of the
accounts that lack two-step sign-in or a Recovery Kit. The first two are in `/kem/v1`, behind the
usual sign-in; times are Unix seconds, ids are UUIDs, binary values are unpadded base64url. The
contract for the space reports is section 13 of kemlock-core's `docs/security-reports.md`.

Who is "a space manager": an Owner or Admin of the space, or, for the items of one collection, a
member with `manage` on it. The server has no other manager role.

### Change-password requests

A manager asks the editors of one item to change its password. The server keeps one row per live
request, `{id, space, item, requestedBy, requestedAt}`, and nothing else: not why, not the item's
name. It is gone when someone clears it; it never expires.

| Route | Who | Answer |
|---|---|---|
| `POST /kem/v1/spaces/{id}/items/{item}/change-password-request` | an Owner or Admin of the space, or a member with `manage` on the item's collection | `201` with the request when it is new, `200` with the one that stands when the item had one |
| `DELETE /kem/v1/spaces/{id}/items/{item}/change-password-request` | those who may `POST`, and members with `edit` on the item's collection; for an item that is gone, see below | `204`, whether or not there was a request |
| `GET /kem/v1/spaces/{id}/change-password-requests` | any confirmed member | `200 {"requests": [{"itemId", "requestedAt", "requestedBy"}]}`, oldest first |

Neither write takes a body. A request is `{"itemId", "requestedAt", "requestedBy"}`.

- **The list** gives a member the requests on items of the collections they hold (any grant). An
  Owner or Admin sees every request of the space, because they may make and clear any. A request
  whose item was deleted, or isn't in the space any more, is left out.
- **The item** of a `POST`, and of a `DELETE` while the item is live, must be a live item of that
  space, in one of its collections (the server knows an item's collection, as `put_item` does). For
  a `POST`, an item of another space, a deleted one and one that isn't there are all `404`, the same
  as someone who isn't a confirmed member of the space. `403` is a member who may neither ask nor
  clear, `400` an id that isn't a UUID.
- **A request never outlives its item.** The store deletes it in the transaction that deletes the
  item (a tombstone, by `PUT /kem/v1/items/{id}` or a batch), and in the one that deletes the item's
  collection. A `DELETE` for an item that is no longer a live item of the space (deleted, in no
  collection, or not of this space at all) has no collection to check the caller against, so it is
  `204` for the least that lets the right people tidy up what a deletion or a race left: a confirmed
  member who is the request's requester, or an Owner or Admin, or has `edit` or `manage` on any
  collection of the space. Anyone else who is a member gets `403`, a non-member `404`. It answers
  the same whether or not the item or a request exists, so it tells the caller nothing about them.
- **Cap**: a space holds at most 1000 open requests. A `POST` for an item that has none, with the
  space at the cap, is `409` with the problem `urn:kemlock:problem:too-many-change-password-requests`
  and `limit`; clear some and ask again. A second `POST` for an item that has one is not a new
  request and is never refused for it. The check is a read before the write, so requests made at the
  same moment can overshoot it by a few.
- **A second `POST` keeps the first**: the same `requestedAt` and `requestedBy` come back, nobody is
  nudged again and no event is written, whoever asks. After a `DELETE` a new `POST` makes a new one.
- **The notice** is the content-free "sync now" push and socket message a sync gets, sent once, when
  a request is made, to each confirmed member with `edit` on the item's collection other than the
  asker. It carries no title, no reason and no item name, and it names no request: a client that
  gets one reads `GET .../change-password-requests` (it should do so after every sync of a space it
  manages or edits anyway), and shows a banner on the item while the request is there.
- **Clearing**: when an editor changes the password their client sends `DELETE`. The server does not
  compare times: `passwordChangedAt` is the client's clock and `requestedAt` the server's. A client
  that sees `passwordChangedAt` after `requestedAt` for an item with a request may send the `DELETE`
  itself, as a fallback for a delete a client missed.
- **Limits**: 120 writes an hour per account, then `429` with `Retry-After`. The `POST`s and
  `DELETE`s here and the `PUT` of the space's report data below share that one budget, under one
  limiter key.
- **Replicated spaces**: the requests live at the home only. Nothing replicates them, so the two
  writes and `GET .../change-password-requests` are all `409 home-only` at a replica, with the
  home's address in the problem and in `X-Kemlock-Home`, as members, grants and policies are. A
  client reads and writes them at the home. They don't survive a promotion: a server promoted to
  home starts with none, and the managers ask again.
- **Events**: `space.change-password-request` when one is made, `space.change-password-clear` when
  a request is removed, each with the account and the target `<space id>/<item id>`; nothing else.

The table `change_password_requests` is in backups, goes with a deleted space, and the requests an
erased account made go with the account.

### The space's sealed report data

Spaces have no sealed slot for it: the only sealed field of a space is its name, and an item needs
a collection its writer has `edit` on, which an Owner or Admin need not have. So the server keeps one
opaque blob per space, `space_report_meta`, for the settings of the space report (the list of
critical sites). A client seals it under the space key; the server never opens it.

| Route | Who | Answer |
|---|---|---|
| `GET /kem/v1/spaces/{id}/report-meta` | any confirmed member | `200 {"sealed", "keyVersion", "revision", "updatedAt"}`; a space with none reads `{"revision": 0}` with the other three `null` |
| `PUT /kem/v1/spaces/{id}/report-meta` | an Owner or Admin | `200`, the same shape, as a new revision |

`PUT` takes `{"sealed", "keyVersion", "expectedRevision"}` and refuses unknown fields. `sealed` is
unpadded base64url of 1 byte to 64 KiB; `keyVersion` is the version of the space key it is sealed
under and must be the space's current one; `expectedRevision` is `0` for the first write and else the
`revision` last read. The refusals: `400` (not base64url, empty, over 64 KiB, an unknown field),
`403` (not an Owner or Admin), `404` (not a confirmed member), `409 stale-revision` with
`currentRevision`, `409 stale-key-version` with `currentKeyVersion`, `409 home-only` in a replicated
space (at a replica, reads and writes both), `423 space-keys-pending` while the space waits for new
keys. After a
key replacement a client reads the blob, opens it with the old key, and writes it again under the new
one. A write is the event `space.report-meta.put` with the space as target. It counts against the
same 120 writes an hour as the requests. The blob is in backups and goes with a deleted space. Like
the requests, it lives at the home only and is not replicated: a replica answers `409 home-only` for
`GET` too, and a server promoted to home starts with none, so the Owners and Admins set the critical
sites again.

### The admin account report

For the server's admins, in the console's API (`/admin/v1`, documented in its own OpenAPI document),
from metadata the server already holds:

| Route | Step-up | Answer |
|---|---|---|
| `GET /admin/v1/reports/accounts` | no | `200`, a page of accounts, `Cache-Control: no-store` |
| `GET /admin/v1/reports/accounts.csv` | yes (`Step-Up-Token`) | the same accounts as CSV, `Cache-Control: no-store` |

Query: `missing` (repeat it), `staleDays`, and for the page `limit` (at most 200, default 50) and
`offset`. `missing` is `twoStep` (no second-step method and no passkey), `recoveryKit` or `stale`
(some device with no activity for `staleDays` days); an account is listed when it lacks **any** of
the named things, and every account is when none is named. `staleDays` defaults to 90 and is kept
between 1 and 3650. A value that isn't one of these is `400`; other keys are ignored.

The page is `{"accounts": [...], "total", "summary", "staleDays"}`, accounts in email order. An
account is `{"userId", "email", "createdAt", "disabled", "twoStep", "securityKey", "recoveryKit",
"devices", "lastDeviceActivity", "staleDevice"}` (`twoStep` is a confirmed second-step method,
`securityKey` at least one passkey, `lastDeviceActivity` is `null` with no device). `total` counts the
accounts that match, and `summary` is `{"accounts", "missingTwoStep", "missingRecoveryKit", "stale"}`
over all accounts, whatever the filter.

The CSV has the columns `user_id, email, created_at, two_step, security_key, recovery_kit, devices,
last_device_activity, stale_device, disabled` (times in RFC 3339, flags `true` or `false`), at most
100,000 rows (`X-Export-Truncated: true` when cut). A cell that starts with `=`, `+`, `-`, `@`, a tab
or a return gets a `'` in front, inside quotes, and a cell with a comma, a quote or a line break is
quoted, so opening the file runs nothing.

Viewing the page is the event `admin.reports.accounts.view`; the export is `admin.reports.accounts.
export`, and is mailed to the other admins like the event log's export. Neither carries any account.

"Accounts whose email was never verified" is not in the report: the server keeps no verification
state for an account's email (only SSO domains have a `verified_at`), so there is nothing to report.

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
