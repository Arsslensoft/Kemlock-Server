# Self-hosting Klavidor Server

Klavidor Server is one static binary and one multi-arch image. Only the container and its `/data`
volume are required. This page installs it on each platform, covers reverse proxies and checks
what you downloaded.

The image is `ghcr.io/arsslensoft/klavidor-server` (also on docker.io and quay.io when those
mirrors are enabled). It runs as user 65532 on port 8080 with a read-only root filesystem, and
writes only to `/data`.

Images up to 0.4.1 are at `ghcr.io/arsslensoft/kemlock-server`. New releases are still published
there too, for now, with the same digest: move to `klavidor-server` when convenient. Your data and
`KEMLOCK_*` settings stay as they are.

| Tag | Moves | Use it for |
|---|---|---|
| `1.4.2` | never | pinning |
| `1.4` | patches | careful updates |
| `1` | new minor releases | auto-updaters such as Watchtower, from 1.0 on |
| `latest` | the newest stable release, across majors | trying it out |
| `edge` | every push to `main` | trying the next release |
| `testing` | follows `main` (same image as `edge`) | testing |
| `1.4.2-fips`, `1-fips`, ... | as above | the FIPS image (amd64 and arm64), once published |

Before 1.0 a minor release may change things (0.3.0 dropped the Bitwarden API), and there is no `1`
tag. The deploy files here use the minor series (`0.5`), which takes patches only; moving to the
next minor is a change you make when you have read its release notes. The `0` tag follows every
0.x release.

## First start

There is no admin token. On its first run the server prints a one-time setup code in its log; its
setup page asks for that code before it creates the first admin account. Look for it in the
container log (`docker compose logs kemlock`, `journalctl -u kemlock`, the app's log in Unraid or
TrueNAS).

Set `KEMLOCK_DOMAIN` to the address clients use, for example `https://vault.example.com`. Sign-in proofs
are checked against it, and browsers tie every passkey and security key to it. **Before you move a server
to another address, turn on an authenticator app and save a recovery code in every account:** keys made at
the old address don't work at the new one, and an account whose only second step is such a key can't sign
in any more. Devices sign in again after the move, and keys are added again. The settings read from the environment are `KEMLOCK_DOMAIN`, `KEMLOCK_DATABASE_URL`,
`KEMLOCK_DATA_FOLDER`, `KEMLOCK_LOG_LEVEL`, `KEMLOCK_ADDRESS`, `KEMLOCK_PORT` and `KEMLOCK_IP_HEADER`, plus
`KEMLOCK_TRUSTED_PROXIES` (addresses or blocks such as `10.0.0.0/8`), `KEMLOCK_LOG_FORMAT`, `KEMLOCK_BROWSER_EXTENSION_IDS` (see below) and
`KEMLOCK_SERVER_KEY`, and the settings of the admin console, which all start with `KEMLOCK_`.

`KEMLOCK_OPERATOR_NAME` is who runs this server, at most 128 bytes, read from the environment. It names
you in the data-processing summary, and a paired server shows it: a server whose name differs from its
peer's is shown as run by another organization, and its admin acknowledges what that means when pairing.
Two servers with no name are taken to have the same operator.

`KEMLOCK_MAX_DEVICES_PER_ACCOUNT` (default 64, `max_devices_per_account` in `kemlock.toml`, 0 for no
limit) is how many devices one account may have. A device never expires, so at the limit a new
sign-in signs out the device the account used longest ago instead of being refused.

The web vault and `/kem/v1/config` offer every user the source of the version running, and anyone
running a modified server must set `KEMLOCK_SOURCE_URL` (or `source_url` in `kemlock.toml`) to where
their own source is, per AGPL-3.0 section 13.

An image built locally needs the licence notices first: run `tools/third-party-notices.sh` (it
needs `cargo-about` and the web vault's `npm ci --omit=dev`) before `docker build`, which stops
with that hint otherwise. `--target binaries` does not need it.

Two-step login offers an authenticator app, security keys (WebAuthn and the older U2F) and emailed
codes. Emailed codes are offered when `KEMLOCK_SMTP_HOST` is set (`KEMLOCK_EMAIL_2FA`,
`KEMLOCK_EMAIL_TOKEN_SIZE`, `KEMLOCK_EMAIL_EXPIRATION_TIME` and `KEMLOCK_EMAIL_ATTEMPTS_LIMIT` tune them). A sign-in
that may use an emailed code waits for it for twice as long as a code lives, and mails no new code
in the second half: the person signs in again instead. Yubico cloud OTP
and Duo are not supported. Use a YubiKey as a security key (FIDO2) instead.

### Browser extension sign-in (`KEMLOCK_BROWSER_EXTENSION_IDS`)

Single sign-on for the Klavidor browser extension ends at the extension's own address, which only
that extension can read: Chrome, Edge and Opera give it `https://<extension id>.chromiumapp.org/`
(checked on Opera 142), Firefox `https://<hash>.extensions.allizom.org/`. The server hands a sign-in code to that address only for
an extension it knows, because any other installed extension could otherwise read the code. The
published Klavidor extension works with nothing set: its ids are
`eieocdgmhbhleacehkcaabheebbppfke` in the Chrome Web Store and
`830286ceedcd7c05f6a7bdb1d964658b3a4b882c` for Firefox, the same on every computer.

Set `KEMLOCK_BROWSER_EXTENSION_IDS` (or `browser_extension_ids` in `kemlock.toml`) only for an
extension of another id, such as one you build yourself. It takes comma-separated ids and replaces
the default, so list the published ids too if your people use them, for example
`KEMLOCK_BROWSER_EXTENSION_IDS=abcdefghijklmnopabcdefghijklmnop,0123456789abcdef0123456789abcdef01234567`:
a Chrome, Edge or Opera extension's id, and for Firefox the hash its redirect address starts with. An
install from Opera Add-ons has its own id, different from the Chrome Web Store's, so list both. An
Opera user who installed from the Chrome Web Store has the Chrome id. `none` (or an empty list in
the file) allows no extension. Letters and digits only; the server refuses to start on anything else.

An address is accepted only when it is exactly `https://<id>.chromiumapp.org/` or
`https://<hash>.extensions.allizom.org/` with the path `/` or `/sso`, the id is on the list, and
the sign-in began as a `kemlock-browser` device, which `finish` then requires too. The setting is
read at start and is not in the admin console. Sign-in with a passkey or a security key from the
extension runs on the server's own page, `/kem/v1/webauthn`, which answers only the extensions on the same
list: without the id it says it was opened without a valid way back. The same page
also makes a security key or an account passkey for the extension (`mode=create` in the fragment
beside `options`, `state` and `redirect`; `prf=0` for a security key): WebAuthn binds a new
credential to the origin of the page that makes it, so an extension page could not make one for
this server. The page refuses creation options that name a relying party id other than this
server's host, and answers only the extension addresses above and the Klavidor app's own callback.

The Klavidor app opens the same page to make a passkey or a security key, in the system's auth
session (an `ASWebAuthenticationSession` on iOS, a Custom Tab on Android), with `redirect=kemlock://sso`
and `mode=create`. That one address is accepted as exact text, with no setting: a different case, a
path, a query or a fragment on it is refused. The answer goes to it in the query, not the fragment,
because the app's native sheets read the callback's `state` from the query as they do for single
sign-on, and it is sealed (below): `kemlock://sso?epk=...&result=...&state=...`.

On Android any app can claim the `kemlock` scheme, so the callback could be read by another app, and
the answer of creating a credential holds the attestation and the PRF output that opens the vault.
The app therefore makes a one-time ECDH P-256 key pair for each request and puts its public key in
the fragment as `rk` (base64url of the 65-byte uncompressed point). **The page refuses
`redirect=kemlock://sso` without a well-formed `rk`**: it does nothing and shows no prompt. With it, the page
encrypts the whole answer body (`{state, credential, prf?}` or `{state, error}`) and sends only
`epk` (its own one-time public key, 65 bytes, base64url), `result` (base64url of the 12-byte nonce
followed by the AES-256-GCM ciphertext and tag) and the plain `state`. The key is ECDH P-256 of the
page's one-time private key and `rk` (the shared x coordinate), through HKDF-SHA-256 with salt
`epk || rk` (both 65-byte points) and info `kemlock-webauthn-result-v1`; the AES-GCM additional data
is the UTF-8 `state`. Only the app, which holds the private half of `rk`, can open it. If sealing
fails the page sends nothing. The extension's addresses are not sealed: they are https addresses of
an extension on the allowlist that no other app can claim.

That address only ever carries the result of creating a credential. On iOS the callback reaches only
the session that opened the page, but on Android any app can claim the `kemlock` scheme, and an
assertion (a sign-in answer) plus the PRF output that opens the vault would let it sign in and
decrypt. So the page refuses `mode=get` (and a missing `mode`) for `kemlock://sso` as `invalid`, before
it reads the options or shows a prompt, never evaluates PRF for it, and drops any assertion from an
answer bound for it. Signing in with a passkey through this page is for the extension's
address only. For a new credential, the app also takes a callback only with the `state` it made. Once the page has sent the
answer it takes the fallback link, which holds the result, out of the page after a minute or when the
page is left. If the authenticator already holds a credential the options excluded, the answer is
`{state, error: "exists"}` instead of `unavailable`.

## Mail, push and live sync

None of this is required. Without `KEMLOCK_SMTP_HOST` the server only logs that a mail would have gone out
(the subject, never the body or the address), and without a push key an app with an open
connection still updates at once, and the others when they next sync.

### Mail (`KEMLOCK_SMTP_*`)

Read from the environment. Mail covers emailed two-step codes, the notice
that a device signed in for the first time, device approval requests, emergency access, space
invitations (with a link to sign in and accept) and the admin console's alerts and invitations to
the server. Notice mails say enough to recognise your own activity and never carry a key, an item
name or a link that opens anything without signing in.

| Setting | Default | Meaning |
|---|---|---|
| `KEMLOCK_SMTP_HOST` | unset | the SMTP server; mail is on only when it is set |
| `KEMLOCK_SMTP_FROM` | required with the host | the sender address |
| `KEMLOCK_SMTP_FROM_NAME` | `Klavidor` | the sender's name |
| `KEMLOCK_SMTP_SECURITY` | `starttls` | `starttls` (port 587), `force_tls` (port 465) or `off` (port 25, for a relay on your own network) |
| `KEMLOCK_SMTP_PORT` | by `KEMLOCK_SMTP_SECURITY` | the port, if not the usual one |
| `KEMLOCK_SMTP_USERNAME`, `KEMLOCK_SMTP_PASSWORD` | unset | the login; set both or neither |
| `KEMLOCK_SMTP_TIMEOUT` | `15` | seconds to wait for the server |
| `KEMLOCK_SMTP_ACCEPT_INVALID_CERTS` | `false` | accept a certificate that does not check out (a lab, never production) |
| `KEMLOCK_SMTP_ACCEPT_INVALID_HOSTNAMES` | `false` | accept a certificate for another name |

Without mail, a request for emergency access opens only after one of the account owner's signed-in
devices has shown it, and 23 hours have passed since, as well as the wait. An owner who uses none of
their devices is never warned, so their contact gets no access by the timer. Set up mail if
emergency access has to work for people who are away from their devices.

A bad value stops the start and names the setting. The admin console shows whether mail is set up.
The Klavidor API mails from a task of its own, so a slow SMTP server does not hold up a sign-in.

### Open sign-ups tell whether an address has an account (`KEMLOCK_SIGNUPS_ALLOWED`)

While anyone may sign up, anyone can find out whether an address has an account: making one for an
address that is taken is answered `already-exists`. Signing in and prelogin do not tell, and
verifying the email of a new account (below) does not change this answer. What limits it:

- `KEMLOCK_SIGNUPS_ALLOWED=false` closes it: a sign-up is refused before the address is looked up.
  An invitation answers only for the address it was sent to.
- `KEMLOCK_SIGNUPS_DOMAINS_WHITELIST` narrows it to the listed domains, which stay open to sign-ups
  even with `KEMLOCK_SIGNUPS_ALLOWED=false`.
- One client address (an IPv4 address or an IPv6 /56) gets 10 sign-ups an hour
  (`KEMLOCK_RATE_REGISTER_PER_HOUR`), counted by each replica. Someone with many addresses gets that
  many times more, so this slows the question and does not stop it. Behind a reverse proxy it needs
  the real client address (see "Reverse proxies").
- Asking about a free address makes the account, so it can't be done without leaving a trace.

If who has an account is private, keep sign-ups closed and invite people.

### Turning the web vault off (`KEMLOCK_ALLOW_WEB_VAULT`)

On by default. With "Allow the web vault" off in the console, or `KEMLOCK_ALLOW_WEB_VAULT=false`, nobody can
sign in to this server from a browser; the phone app and the browser extension go on working. That
covers admins too, and the admin console is part of the same pages: whoever is signed in stays signed
in, but nobody new gets in.

To open it again after the last admin signed out, start the server with `KEMLOCK_ALLOW_WEB_VAULT=true`. The
variable wins over what the console saved, so the web vault stays on for as long as it is set.

### Verifying the email of a new account (`KEMLOCK_SIGNUPS_VERIFY`)

Off by default. When it is on and the server can send mail (`KEMLOCK_SMTP_HOST` is set), an account made on
a sign-up is held back until the link mailed to its address is opened: it can't sign in or be used,
the Klavidor API answers `email-not-confirmed` (403), and single sign-on does not link to it by
email. The link opens a page with a Confirm button (a mail scanner that fetches the link spends nothing; the button posts the token); it works once and runs out in 24 hours; `POST /kem/v1/accounts/confirm-email/resend`
(the sign-in screen's "send it again") mails a new one, at most one in five minutes. An account made
from an invitation (its token was mailed to the address) or as the first admin is not held, and
accounts that existed before the setting was turned on are confirmed. The hold only counts while the setting is on and mail works: turning it off (or losing `KEMLOCK_SMTP_HOST`) releases every held account. The Klavidor API's
`register/finish` answer then carries `"emailConfirmationRequired": true`; with the setting off it
is the answer it always was.

Without a mail server the setting can't work, so the console refuses to turn it on until a mail server (an SMTP host and a sender address, with a
user name only together with its password) is saved, and a server started with `KEMLOCK_SIGNUPS_VERIFY=true` and no `KEMLOCK_SMTP_HOST` logs a warning and
holds no one back. Without it anyone can register any address first: with sign-ups limited to
`@corp.com`, someone could take `ceo@corp.com` before its owner does. Turn it on whenever sign-ups
are open to people you don't know, or limited to a domain.

### Single sign-on and linking by email (`KEMLOCK_SSO_*`)

`KEMLOCK_SSO_SIGNUPS_MATCH_EMAIL` (default `false` for a new install) lets a
person's first sign-in with the provider link to the account that already has the email the provider
vouches for. A new install also asks for a proven domain (`KEMLOCK_SSO_REQUIRE_VERIFIED_DOMAIN`, default
`true`; the console's "Only accept people whose email domain is verified here"). A server whose settings
are stored already keeps the values it has. That is the risk to weigh: whoever controls an address at the provider (an open sign-up, an alias, a mail domain the
provider doesn't check) gets the Klavidor account of that address. Klavidor narrows it:

- the provider's `email_verified` must be true (`KEMLOCK_SSO_ALLOW_UNKNOWN_EMAIL_VERIFICATION` accepts a
  token with no such claim only where the domain is proven by DNS in the console);
- an account whose email was never confirmed (see `KEMLOCK_SIGNUPS_VERIFY`) is never linked;
- an account that has a second step is not linked at all: its own second step is asked at every
  sign-in the provider makes by email, whatever the provider's `amr` says, and nothing is stored
  that an abandoned challenge could leave behind. The `amr` skip ("Via SSO") applies only to
  identities of accounts SSO made and links made while the account had no second step. Links of
  accounts with a second step that were stored before this rule are unconfirmed from the update on,
  so their second step is asked at each sign-in too. An administrator's account counts as an admin
  only with a second step turned on, so linking to one by email asks for it before any token is
  issued;
- a back-channel logout ends only the devices that identity (or that provider session, `sid`)
  signed in (a device that passed the account's second step after SSO included), never the
  account's other devices. Devices SSO signed in before the update have no record and are not ended
  by a logout. Signing a device in some other way takes its record away.

To restore the old defaults of a server whose settings you want to behave like before this change
(link by email on, no proven domain needed), set `KEMLOCK_SSO_SIGNUPS_MATCH_EMAIL=true` and
`KEMLOCK_SSO_REQUIRE_VERIFIED_DOMAIN=false` for a new install, or tick the same two settings in the
console (a stored setting is never changed by an update).

Safer settings: set `KEMLOCK_SSO_SIGNUPS_MATCH_EMAIL=false` and let SSO make its own accounts (an existing
account then stays out of SSO and the sign-in answers `sso-linking-off`); or keep it on, require a
proven domain (the console's "Only accept people whose email domain is verified here") and turn `KEMLOCK_SIGNUPS_VERIFY` on.

**A provider with a certificate of your own authority.** The server trusts the public authorities and
those of the machine it runs on. In a container, mount a file that holds both the public authorities
and yours, and set `SSL_CERT_FILE` to its path: the file replaces the image's own. Push over
UnifiedPush reads the same file.

**Leave the DNS record of a verified domain in place.** The server looks for the `kemlock-verification=`
TXT record again about once a week. When it is gone, every admin gets a mail and the event log names the
domain; if it is still gone three days later, the domain stops counting as verified. Where a verified
domain is required, people at that domain then can't sign in with SSO until the record is published again
and the domain is checked in the console. Accounts that SSO made have no master password to use instead.

### Push to phones

The server wakes the Klavidor apps itself, with a push that says only its type: `sync`, or
`approval` when a new device asks to sign in, so a locked phone can show a notification. It carries
no email, account id, item or name, and nothing passes through Klavidor. An account with a sign-in
request among the changes of one second gets one `approval` push and no `sync` beside it. The admin
console's Push card shows where each stands.

Only the first three sign-in requests an account gets in an hour ring a locked phone and send a
mail, and any from an address the account approved within that hour. Later ones ring nothing, so that
someone who knows an email can't keep that phone ringing. They show as soon as Klavidor is opened. On
Android a request that comes while the notification of another still stands makes no new sound.

**iPhone (Apple push), `KEMLOCK_APNS_*`.** Make a key for the Apple Push Notification service in
your own Apple developer account (Certificates, Identifiers & Profiles, Keys, with "Apple Push
Notifications service (APNs)" ticked), download the `.p8` file once, and note the key's id and your
team id. The server signs a short-lived token with it and posts to Apple's HTTP/2 API. Set all of
`KEMLOCK_APNS_KEY_FILE`, `KEMLOCK_APNS_KEY_ID` and `KEMLOCK_APNS_TEAM_ID`, or none. A bad value
stops the start and names the setting; the key never appears in logs. A server with no Apple key
sends no push to iPhones unless you turn on the relay below.

An iPhone's push is a background push with the type beside `aps`, so Apple can read the type, and so
can tell that an account is asked to approve a sign-in. An iPhone shows the notification only while
the app is still in the background (not one that iOS has closed or that was swiped away), and iOS
may hold a background push back; through the relay it shows none.

| Setting | Default | Meaning |
|---|---|---|
| `KEMLOCK_APNS_KEY_FILE` | unset | path to the `.p8` file |
| `KEMLOCK_APNS_KEY_ID` | unset | the key's id (10 letters and digits) |
| `KEMLOCK_APNS_TEAM_ID` | unset | your Apple developer team id |
| `KEMLOCK_APNS_TOPIC` | `com.arsslensoft.kemlock` | the app's bundle id |
| `KEMLOCK_APNS_SANDBOX` | `false` | `true` pushes through Apple's sandbox, for development builds of the app |

Apple answers `BadDeviceToken` to a token from the wrong environment, so a wrong
`KEMLOCK_APNS_SANDBOX` fails every push and logs one warning per send. The tokens are kept; fix the
setting. Only a token Apple calls unregistered (410) is forgotten.

**Android (UnifiedPush).** Klavidor uses no Firebase. A phone with a UnifiedPush distributor (ntfy,
Gotify, NextPush and others) registers the endpoint URL the distributor gave it, with the
endpoint's Web Push keys, and the server posts to it (RFC 8030) a body encrypted for those keys
(RFC 8291). Only the app can read the type in it, and the distributor sees the same headers and the
same length for a sync and a sign-in request. An app from before this release gives no keys and gets
an empty body for both, so it only syncs. The endpoint must be `https` on port 443 (the default) or
8443, so a client can't aim the server at other services. The server resolves the name itself and
refuses any address that is not public (loopback, private, link-local and the like), follows no
redirect, ignores `HTTPS_PROXY` and `ALL_PROXY`, and gives up on a push after a few seconds, so an
endpoint can't be used to reach your own network. Slow endpoints are pushed to in a task of their
own and never delay other pushes. Without a distributor, the app keeps its live connection while it
is open and syncs when opened.

| Setting | Default | Meaning |
|---|---|---|
| `KEMLOCK_UNIFIEDPUSH_ALLOW_PRIVATE` | `false` | `true` also pushes to endpoints on a private network (10/8, 172.16/12, 192.168/16, fc00::/7), for a ntfy or Gotify on your LAN. Loopback, link-local, unspecified and multicast addresses are never reached |

A name that resolves to an address the server won't reach is not forgotten: the push fails (and is
logged), and the next one looks the name up again. An endpoint written as an address that is not
allowed is forgotten. An account may register at most 20 UnifiedPush endpoints; the 21st is refused
with a 400.

**A push relay, optional, `KEMLOCK_PUSH_RELAY*`.** A fallback for iPhones on a server that has no
Apple key. There is no public relay and no default address: you can run your own by the contract in
`docs/push-relay.md`. It is off unless you set its address and turn it on, and a server with an Apple
key never uses it. It receives only a device's push token, this server's installation id and the
nudge. With an address set, turn it on or off in the admin console's Push card (or
`POST /admin/v1/push-relay/enable` and `/disable`, behind the same password or code check as other
changes), or set `KEMLOCK_PUSH_RELAY=true` so the server registers at its next start. Turning it off
erases the installation at the relay and here, and works even when the relay can't be reached.

| Setting | Default | Meaning |
|---|---|---|
| `KEMLOCK_PUSH_RELAY` | `false` | `true` registers this server with the relay at start when it hasn't yet; with no `KEMLOCK_PUSH_RELAY_URL` it only logs a warning |
| `KEMLOCK_PUSH_RELAY_URL` | unset | the relay's address, such as your own relay; with none the server contacts no relay; it must be `https`, because the installation key goes with every send, and its name must resolve to public addresses only (the server looks it up before each request and refuses a private or loopback answer); the relay is dialled directly, and `HTTPS_PROXY` and `ALL_PROXY` are ignored for it as for push endpoints, so a server that can only reach the internet through a proxy can't use the relay |

### Push and backups are settings too

Every `KEMLOCK_PUSH_RELAY*` and `KEMLOCK_BACKUP_*` variable above (schedule, count, folder,
recipient) is also a setting in the admin console (Settings, Push and Backups), and the first-run
setup saves the push switch and the backups. The relay's installation id and key are kept sealed
under `server.key`. A saved value takes effect without a restart: the server rebuilds the relay and the
backup schedule looks again every 30 seconds. A variable that is set wins and the console shows it
read-only. A backup folder saved in the console must be inside the data folder; the variable may
name any folder or a bucket. `KEMLOCK_DOMAIN` and `KEMLOCK_DATA_FOLDER` are not settings: sign-in proofs are
checked against `KEMLOCK_DOMAIN` and the store lives in `KEMLOCK_DATA_FOLDER`, so they change only in the
environment, with a restart. Setup records the address it was given, and the console shows it
beside `KEMLOCK_DOMAIN` with a warning when they differ.

### Security reports (`KEMLOCK_BREACH_LOOKUP_*`, `KEMLOCK_HIBP_API_KEY`, `KEMLOCK_REPORT_LISTS_FETCH`)

The reports run on the device. The server can also check one email address in Have I Been Pwned for a
signed-in person, with your own API key, and serve the breach, 2FA and passkey lists. Both are off by
default; they are settings in the admin console (Settings, Reports) and variables. Turn the lookup on
only with mail set up (`KEMLOCK_SMTP_*`): the account's own address is then proven by a mailed code
first, and without mail the console warns that anyone who can sign up could have addresses sent to
Have I Been Pwned through your key. See [security-reports.md](security-reports.md).

### Several replicas

Live sync between replicas needs no setting: the server picks what the database offers. On SQLite
(one process) a change goes straight to the open sockets. On PostgreSQL every replica listens on a
`NOTIFY` channel, and the replica that took the write nudges its own sockets through it. On MySQL
each replica appends the owner to a small table and polls it every second. A nudge carries only the
owner, never what changed, and a replica that loses its connection nudges every socket once when it
is back. Only the replica that took a write pushes to phones, so a phone is woken once.

Password guesses per account. A client learns from the answer to its first message whether the
password is right, so every sign-in that is started counts as a guess for that account from that
address until a right password follows: 10 in 15 minutes, then waits that double (the console's
"Wrong passwords in 15 minutes, per account"). A stranger's guesses count for their address alone
and never keep the owner out.

Password checks per account. The second message costs the server a check. However many addresses
these come from, one account has at most one password check in flight on a replica, and the next
starts a second after the last ended; the others wait their turn in order (up to 16 waiting, past
which a request skips the line and is held back 3 seconds). A wrong password that gets this far
slows the account (a few seconds, once 10 wrong in 15 minutes or 100 an hour have come from
anywhere). The right password is only ever later, and no number of guesses from other addresses
refuses it.

Rate limits and replay checks. Each replica keeps these in its own memory: the per-address limits
(sign-in starts, DPoP proofs, registration, device-approval requests), the per-address-and-account
limit on wrong passwords, and the replay sets of DPoP proofs and spent login states. With several
replicas behind one load balancer every per-address limit therefore multiplies by the number of
replicas (a client that spreads its tries over all of them gets that many), and a proof or login
state replayed against a different replica than the one that first saw it is not recognised there.
That is acceptable because none of them is the only thing standing in the way: a login state and a
second-step challenge are sealed with the shared server key and bound to the DPoP key of the device
that asked for them, an access token is bound to its device's key too, so a captured proof or state
is no use without that key, and the part that decides whether a guess may be made is shared. The
count of second-step attempts (authenticator codes, security keys, recovery codes, and the proofs
for changing a method) is kept in the database, per account: an attempt is reserved there before
the code is checked, so the limit (5 in 15 minutes by default, then doubling waits) holds across
replicas and restarts and parallel guesses can't all pass it. Open second-step challenges per
account, the admin console's step-up, mailed setup codes, and the slowdown after many wrong
passwords for one account are per replica. To keep a per-address limit as set, send each client
address to one replica (a load balancer's source-address affinity) or divide the limit by the
number of replicas in the console. Prefer the affinity: a sign-in is counted by the replica that
takes its first message, and given back by the one that takes the second, so without it a person
who signs in more than 10 times in 15 minutes may have to wait.

Key files. `server.key` seals the other keys of the data folder (`*.sealed`, and
`federation-suites.txt`), and the database keeps a copy of each of those, so that every replica and
a replaced pod use the same ones. The copy and the file are kept the same: a file that is deleted
or only behind is written again from the copy. To put a file of your own in its place, stop the
server, replace the file and start it: a file that changed while the database did not is stored.
To have the copy dropped, stop every server and run
`kemlock-cli forget-key-copy <file> --yes`; the next start stores the file it finds, or makes a new
key when there is none. A new token signing key signs everybody out and a new federation identity
unpairs every peer. Never make `opaque-setup.sealed` or the `opaque2` files anew on a server with
accounts: no password would work again. Get those back from a backup.

## Docker and Compose

```bash
curl -fsSLO https://raw.githubusercontent.com/arsslensoft/klavidor-server/main/compose.yaml
mkdir -p kemlock-data && sudo chown 65532:65532 kemlock-data   # the container's user writes here
$EDITOR compose.yaml                                            # set KEMLOCK_DOMAIN
docker compose up -d
docker compose logs kemlock                                     # the setup code
```

The container runs as non-root and listens on 8080.

The port is bound to `127.0.0.1` for a reverse proxy on the same host. A named volume
(`volumes: [kemlock-data:/data]`) needs no `chown`.

## Podman (Quadlet)

```bash
mkdir -p ~/.config/containers/systemd
cp deploy/podman/kemlock.container deploy/podman/kemlock-data.volume ~/.config/containers/systemd/
$EDITOR ~/.config/containers/systemd/kemlock.container          # set KEMLOCK_DOMAIN
systemctl --user daemon-reload && systemctl --user start kemlock
loginctl enable-linger "$USER"
journalctl --user -u kemlock                                      # the setup code
```

## Kubernetes (Helm)

One replica on SQLite with a PersistentVolumeClaim, or several on PostgreSQL and S3.

```bash
helm install kemlock deploy/helm/kemlock-server \
  --set domain=https://vault.example.com \
  --set ingress.enabled=true --set ingress.className=nginx \
  --set 'ingress.hosts[0].host=vault.example.com' --set 'ingress.hosts[0].paths[0].path=/' \
  --set 'ingress.hosts[0].paths[0].pathType=Prefix'
kubectl logs deploy/kemlock-kemlock-server | grep -i "setup code"
```

Probes: `/alive` for liveness, `/health` for readiness (it also checks the database, migrations and
file storage and answers 503 naming what failed). The chart refuses `replicaCount > 1` unless the
database is PostgreSQL, attachments are in S3 (`blob.type=s3`, settings in `extraEnv`), every
replica shares one server key (`serverKey.existingSecret`) and persistence is off, because a
SQLite file and a local folder can't be shared. The PVC is kept when the release is deleted.

The other keys (token signing, OPAQUE, the `opaque2` identity and the federation identity) are
files sealed under the server key, with a copy in the database that every replica takes, so they
agree and survive a pod's replacement. A server that already has the files stores them when it
first starts with this release. A release before this one made new ones in every pod: a phone that
signed in to such a pod may have pinned an identity key that no longer exists, and refuse the one
the replicas now share.

### Kubernetes without a volume

With `persistence.enabled=false`, `/data` goes with the pod, so the chart also needs
`serverKey.existingSecret` and `blob.type=s3`. A release that already runs without them has its
only `server.key` inside the running pod. Copy it out **before anything restarts that pod** (the
image has no shell, so attach a debug container, which prints the key in hex):

```bash
kubectl debug -it <pod> --image=busybox --target=kemlock -- \
  sh -c "od -An -v -tx1 /proc/1/root/data/server.key | tr -d ' \n'; echo"
kubectl create secret generic kemlock-server-key --from-literal=server-key=<the 64 characters>
helm upgrade kemlock deploy/helm/kemlock-server --reset-then-reuse-values \
  --set serverKey.existingSecret=kemlock-server-key
```

`--reset-then-reuse-values` (Helm 3.14 or later) keeps what you set and takes the new chart's other
defaults, among them the longer startup probe an upgrade needs. Plain `--reuse-values` keeps the
old probe, which can kill the pod in the middle of its migrations; with an older Helm, add
`--set probes.startup.failureThreshold=1800`.

Attachments kept in that pod's `/data/attachments` have to be copied to the bucket the same way
before the upgrade. The other key files are stored in the database by the new release as it first
starts; the pod that replaces the old one makes new ones, and phones that signed in before may
refuse the new identity key, as after any replacement of that pod until now.

## Unraid

Add `deploy/unraid/kemlock-server.xml` as a template (Docker, Add Container, Template
repositories), or install it from Community Apps once listed. Set Domain, apply, and read the
container's log for the setup code. The template runs the container as `99:100` so it can write
the appdata folder.

## TrueNAS

`deploy/truenas/kemlock-server/` is the app in the apps catalog's layout. Until it is in the
catalog, add it to a catalog of your own or use Custom App with the image,
`ghcr.io/arsslensoft/klavidor-server:0.5`, port 8080, a dataset mounted at `/data` that user 568
can write, and `KEMLOCK_DOMAIN` set.

## Proxmox VE

On the Proxmox host, as root:

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/arsslensoft/klavidor-server/main/deploy/proxmox/kemlock-lxc.sh)" \
  -- --domain https://vault.example.com
```

It makes an unprivileged Debian 12 container, installs the release binary and runs it as the
systemd unit in `deploy/systemd/`. Before it installs anything it checks the archive's `SHA256SUMS`
and its cosign signature against this repository's `release.yml` at the release tag; a signature
that is missing or does not verify stops the install. cosign is in no Debian package, so the script
downloads a pinned cosign release from Sigstore and checks it against that release's checksum file
(`/usr/local/lib/kemlock` in the container). Update later with `kemlock-lxc.sh --update <ctid>`,
which checks the same way. A copy of `kemlock-lxc.sh` saved before 0.5.0 refuses releases after
0.4.1, because their signature names the renamed repository: download the script again. The
community-scripts version (`deploy/proxmox/`, see its README) does
the same check, with the same pinned cosign, on install and on update.

## Home Assistant

Add `https://github.com/arsslensoft/klavidor-server` under Settings, Add-ons, Add-on Store, Repositories (the
add-on repository is `deploy/home-assistant/`). Install Klavidor Server, set the `domain` option and
start it. Stop the add-on while taking a backup (the add-on sets `backup: cold`).

If you added the repository as `https://github.com/arsslensoft/kemlock-server`, leave that entry as
it is: GitHub forwards it, and Home Assistant treats an add-on from a different repository address
as a new add-on, which starts without your data.

The add-on starts as root only to read its options and take ownership of its data, then runs the
server as an unprivileged user (uid 10001) that owns `/data/kemlock`. On every start it gives any
file in that folder that someone else owns (a restored backup, or data an earlier version wrote as
root) to that user. Everything the server writes must be inside `/data/kemlock`: if you set
`database_url` to a SQLite file, put the file in that folder.

## Synology Container Manager

1. Container Manager, Project, Create. Name it `kemlock`, and choose a path such as
   `/volume1/docker/kemlock`.
2. Paste `compose.yaml`. Change the volume to `/volume1/docker/kemlock/data:/data`, and add
   `user: "1026:100"` (your DSM user's id and the `users` group) under the service so it can write
   that folder. Set `KEMLOCK_DOMAIN`. Keep the port as `127.0.0.1:8080:8080`: DSM's reverse proxy
   (Control Panel, Login Portal, Reverse Proxy) runs on the NAS and reaches it as `localhost:8080`.
   Only for a proxy on another machine, publish on the network, and then set
   `KEMLOCK_TRUSTED_PROXIES` to that proxy's address alone: with the sample's `172.16.0.0/12`, a
   client that reaches the port directly may be able to name any address as its own.
3. Build and start. Open Container Manager, Container, `kemlock`, Log for the setup code.
4. In Control Panel, Login Portal, Reverse Proxy, add a rule from `https://vault.example.com` to
   `localhost:8080`. Add the custom headers `Upgrade: $http_upgrade` and
   `Connection: $connection_upgrade` (the Create, Custom Header, WebSocket shortcut does both) so
   `/kem/v1/live` and `/notifications/hub` work.

## QNAP Container Station

1. Container Station, Applications, Create. Name it `kemlock` and paste `compose.yaml`.
2. Change the volume to a shared folder such as `/share/Container/kemlock:/data` and set
   `user: "1000:100"` (an admin user and group that can write it). Set `KEMLOCK_DOMAIN`.
3. Create. Read the container's log for the setup code.
4. Put QNAP's reverse proxy (Control Panel, Applications, Reverse Proxy) or a proxy container in
   front of port 8080, with WebSocket upgrades on.

## systemd, Debian and Ubuntu

Release downloads (below) carry a static binary for Linux. `deploy/systemd/kemlock.service` runs
it with systemd's sandboxing, as user `kemlock`, settings from `/etc/kemlock/kemlock.env` and data
in `/var/lib/kemlock`. A signed apt repository and RPMs built on the Open Build Service are on the
packages list but not published yet.

## Release binaries

Each release attaches `kemlock-<version>-<target>.tar.gz` (a `.zip` on Windows) for these targets,
with a `SHA256SUMS` file, one cosign bundle per file, SLSA provenance and the SBOMs.

| Level | Targets |
|---|---|
| First class | `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`, `armv7-unknown-linux-musleabihf`, `arm-unknown-linux-musleabihf` (ARMv6) |
| Best effort | `i686`, `powerpc64le`, `riscv64gc` on Linux musl; `x86_64-unknown-freebsd`; `aarch64-apple-darwin`, `x86_64-apple-darwin`; `x86_64-pc-windows-msvc` |

There is no `s390x` build: Rust ships no prebuilt standard library for `s390x-unknown-linux-musl`
(a Tier 3 target), and building one needs a nightly toolchain.

## Reverse proxies

`deploy/proxy/` has examples for Caddy, Traefik, nginx and HAProxy, each tested in CI by opening a
WebSocket through it. Klavidor serves the API, the web vault and both WebSocket routes,
`/notifications/hub` and `/kem/v1/live`, on one port.

| Proxy | What it needs |
|---|---|
| Caddy | `reverse_proxy kemlock:8080`; WebSocket upgrades pass by default |
| Traefik | A router and a service on port 8080; WebSocket upgrades pass by default |
| nginx | `proxy_http_version 1.1` and the `Upgrade` and `Connection` headers on the two WebSocket routes; `client_max_body_size` at the file limit |
| HAProxy | A long `timeout tunnel`, such as `1h`, so idle WebSockets stay open |

- Real client IPs. The header named by `KEMLOCK_IP_HEADER` is trusted only from the addresses in
  `KEMLOCK_TRUSTED_PROXIES`, so rate limits and connection caps see the real client. Set both:
  without them every client looks like the proxy and shares one budget, so a few slow requests
  from one person can lock everyone out. `KEMLOCK_TRUSTED_PROXIES` takes addresses and blocks of
  them (`10.0.0.1, 10.244.0.0/16, fd00::/8`; `/0` is refused), and when
  `KEMLOCK_IP_HEADER` is set with no trusted proxy, Klavidor still starts but ignores the header and logs a warning at start . `compose.yaml` trusts `X-Forwarded-For` from
  `172.16.0.0/12`, the Docker bridge networks the host's proxy arrives from; the Helm chart does
  the same from the private ranges when the ingress is on (set `ipHeader` and `trustedProxies` to
  narrow it to your controller). Klavidor reads every line of the header and takes
  the right-most address that is not a trusted proxy; have the outermost proxy drop any
  `X-Forwarded-For` the client sent (the HAProxy example does).
- Private only. Bind the port to a Tailscale or WireGuard address, or run Tailscale as a sidecar
  with `tailscale serve`, and nothing is open to the internet. A Cloudflare Tunnel needs no open
  port either, but Cloudflare then sees decrypted requests: vault data stays end-to-end encrypted
  and OPAQUE never sends the password.
- No TLS of its own. Klavidor listens on plain HTTP only and gets no certificate itself, so put one
  of the proxies above, or a tunnel, in front of any address that isn't on a network you trust.
  A `KEMLOCK_DOMAIN` that starts with `http://` and isn't `localhost` or a loopback address makes the
  server log a warning at start-up.
- Slow clients and floods. A connection that hasn't delivered the head of its first request
  within 10 seconds is dropped, even if it sent nothing at all, and so is one whose write makes no
  progress for 60 seconds (a client that never reads its response). The head of a later request on
  a kept-alive connection may take 125 seconds, which is also how long such a connection may sit
  idle: set above what a proxy keeps an idle upstream connection for, so the proxy closes it
  first (Caddy's `reverse_proxy` keeps one for 2 minutes, nginx's `keepalive_timeout` in an
  `upstream` block defaults to 60 seconds; if you raise those past 125 seconds, a request can be
  sent down a connection that is closing and fail with a 502). One client address may hold
  `KEMLOCK_MAX_CONNECTIONS_PER_IP` connections at once (default 64, `max_connections_per_ip` in
  `kemlock.toml`, 0 for no limit; an IPv6 address counts by its /48), and further connections from
  it are closed. The addresses in `KEMLOCK_TRUSTED_PROXIES` are exempt, because behind a proxy
  every connection comes from the proxy. `KEMLOCK_MAX_CONNECTIONS` caps all connections together
  (default 4096, and never more than three quarters of the open-file limit the server runs under,
  read at start from `/proc/self/limits`; 0 for no limit): further clients wait in the operating
  system's queue until one ends, so a client that holds many connections can fill it, which is why
  the per-address limit is there too. Both count WebSockets for as long as their socket is open.
  Raise the open-file limit if you raise them (`LimitNOFILE` in systemd, `--ulimit nofile` in
  Docker). An HTTP/2 connection is pinged every 30 seconds and dropped when the peer doesn't
  answer within 20, is held to 100 streams and 32 KiB of request headers, and is ended gracefully
  once it has had no request in flight for 125 seconds.
- IPv6. Klavidor listens dual-stack on `[::]` by default. Rate limits count an IPv6 client by its
  /56 (the failed-password limit per account counts by /64), so a host that rotates through the
  /64s of its site shares one count.

## The web vault on a shared computer

The web vault keeps the person signed in, with the vault open, across a reload of the tab, and only
that. What it keeps lives in the tab's session storage: the tokens and the root key, both sealed
in a Web Worker under a key that belongs to that tab alone (non-extractable, in IndexedDB), and
honoured only for a reload within 10 seconds of the page leaving. A tab that was closed and restored,
or duplicated, has to sign in again. Every page of the vault stamps its tab's key every few seconds
and deletes the keys of tabs that have been silent for longer than a reload takes, on each load and on
each stamp, so what a closed tab left behind stops opening within about 14 seconds of anyone using
the vault again on that computer.

What this does not cover: a person with the browser's developer tools open on the vault's own
origin, and a tab closed a moment ago. They can keep stamping a closed tab's key from any page of the
origin and open the tab's storage with the vault's script blocked; the key then opens what it sealed.
The seal protects against someone who only has the browser profile's files, or the browser's session
restore, not against a script running on the origin. On a computer that other people use, give each
person their own browser profile or account, sign out when you leave, and lock the vault. A vault
locks by itself after 15 minutes idle and 5 hidden, sooner when a space's session timeout policy says
so, and a sign-out ends the session on the server too (the device and its trusted-device copy stay).

Tabs closed under an earlier version of the web vault are a remaining risk. That version kept the
tokens in the clear in the tab's session storage and sealed the open vault's root key under the
browser's shared trusted-device key. The first time a browser that was in use before signs in or
restores a tab on this version, the vault asks the server to end the device's other sessions and
keep the current one, so the tokens in old closed tabs stop working. The trusted-device key is not
reset, since other accounts that sign in on the same browser may depend on it. A root key sealed
under it in an old closed tab can still be opened by someone who runs script on the vault's origin,
but with no live token it can fetch nothing, and the web vault keeps no vault data in the browser to
decrypt instead: there is no service worker, no Cache API and no stored query cache, and IndexedDB
holds keys only.

## Operations

- Health: `/alive` is 200 while the process serves requests; `/health` also checks the database,
  migrations and file storage. The image's `HEALTHCHECK` runs `kemlock-server healthcheck`, because
  the image has no shell or curl.
- Logs: text, or `KEMLOCK_LOG_FORMAT=json`.
- Direct uploads to a bucket are off. `KEMLOCK_ATTACHMENT_PRESIGN` and
  `KEMLOCK_ATTACHMENT_PRESIGN_TTL` are still accepted but ignored (one warning at start when it is
  `true`), and every file goes through the server, which holds the size announced and the quota: a
  pre-signed `PUT` can't be bound to that length. A POST policy with `content-length-range` could
  bring direct uploads back (future work). Objects an earlier version left under `staging/` are
  deleted by the orphan purge once they are older than the orphan grace period.
- File permissions. On Unix a data folder the server creates is `0700`, and the SQLite database
  (with its `-wal` and `-shm` files and the copy made before a migration) and `server.key` are
  `0600`. A data folder that already exists keeps its mode, and the server warns at start-up when
  other users can read it: `chmod 700` it. SQLite runs with `secure_delete`, so deleted rows are
  overwritten with zeros rather than left in free pages.
- Reports of problems: the server answers `/.well-known/security.txt` (RFC 9116). Set who should
  hear about a problem with your server in the console (Settings, Security) or with
  `KEMLOCK_SECURITY_CONTACT` (an email address, or a `mailto:`, `tel:` or `https:` address)
  and, if you have a PGP key, `KEMLOCK_SECURITY_ENCRYPTION` (an `https:` or `openpgp4fpr:`
  address). The file always also lists where flaws in Klavidor Server itself are reported, and its
  `Expires` is always 180 days ahead.
- Upgrades: migrations run forward at start-up and can't be undone. An older release does not
  start on a database a newer one has migrated, so putting the previous image tag back is not
  enough. On SQLite the server first copies the database to `/data/backups/pre-<version>.sqlite3`
  and keeps the last three such copies (each is a plaintext copy of the whole database, so older
  ones are deleted). On PostgreSQL and MySQL it first writes a backup archive, when a backup
  recipient is set; without one it only warns, so take a dump yourself before upgrading.
- Going back to the release before: stop the server, then on SQLite run
  `kemlock-cli restore --pre-migration <the version you upgraded to> --yes`, which puts that
  version's copy back and keeps the database it replaces; on PostgreSQL or MySQL restore the dump
  or the archive written before the upgrade into an empty database (see `docs/backups.md`). Then
  start the previous release. What was written since the upgrade is not in the copy. Do not roll
  an upgrade back one pod at a time: an old pod can't start beside a new one that has migrated.
- Several replicas need PostgreSQL or MySQL, S3-compatible storage and one shared server key.

## Retention and the trash

The server deletes what has outlived its retention period once a day, on one replica at a time
(the Retention table of the privacy settings in the admin console sets the periods).

The trash needs one rule stated plainly: the trash flag and date are inside the item's ciphertext,
which the server cannot open. It sees a live item, so it **never purges an item's trash**. The
Klavidor apps empty their own trash on their own schedule; the server only ever sees that as an
ordinary delete. An operator who must delete items on a schedule has to rely on the apps, or on the
person erasing their account.

Erasing an account deletes everything of it at once: its items and the tombstones of its deleted
items (they are not left for the 180-day tombstone purge), files, Sends, devices, tokens and
sign-in log. The stored files of a large vault, and any the storage refused to delete, go with the
hourly file job. Backups age out under the backup setting.

A person who deletes their own account may be given a grace period (the retention setting
"Deleted accounts", 0 to 30 days; 0 erases at once). While it runs the account is refused at
sign-in, with an answer that says the account is being deleted (the Klavidor API's
`account-being-deleted` problem, 403), and only
to someone who proved the password, so a stranger learns nothing. Signing in does not undo the
deletion. Only an admin can: `POST /admin/v1/users/{id}/cancel-erasure` takes the account off the
schedule (its sessions stay ended, so its owner signs in again). When the period ends the daily
retention job erases the account. An erasure also deletes the account's Sends and their files.

## Backups and restore

Keep `server.key` apart from the backups: a restore needs it to unseal the server's secrets, and
it is never inside a backup archive. [backups.md](backups.md) says how to turn scheduled backups
on, take one, check that it restores and restore it. The image carries only the server; the
command-line tool is in the release archives.

A backup archive is age-encrypted to a public recipient, so the encryption says nobody else can read
it, not who wrote it: anyone who can write to the backup destination can plant an archive. Each
archive therefore carries `manifest.mac`, right after `manifest.json`: the hex HMAC-SHA-256 of the
manifest's bytes, under a key derived from `server.key` (HMAC-SHA-256 of the label
`kemlock/v1/backup-manifest-mac` under the server key). The manifest lists every file's SHA-256, so
the code authenticates the whole archive. A restore (and the drill, `restore --check`) checks the
code with the `server.key` it is given, with `--server-key` or the data folder's own, and refuses
an archive whose code is missing or wrong, or that it has no key to check. For an archive you
made yourself before archives carried a code, check it with the drill and restore it with
`--allow-unauthenticated`; the restore then says in its notes that it did not authenticate the
archive. A server with no `server.key` at hand writes archives with no code and logs a warning.

A restore also limits what an archive can do. It refuses an archive that names `server.key` or a
database file, and installs only the sealed secrets (`*.sealed`) and `config.json` from the data
folder, and a `config/<name>.toml` (put beside an existing configuration file as
`.from-backup`, never over it); it says what it skipped. Every file it writes is readable by its
owner only.
It unpacks at most 16 GiB for one file, 50 times the archive's own size in total
(between 1 GiB and 4 TiB) and 2 million files.

The manifest, and with it the authentication code, is the last entry of an archive, so a restore
unpacks the whole archive into a scratch folder in the data folder before it can check the code.
The limits above are what bounds that: an archive somebody planted can use up to 50 times its own
size (at least 1 GiB) of disk until the check fails and the scratch folder is removed. Keep the
free space of the data folder's disk above that when the backup destination isn't one only you
write to.

## Verify what you downloaded

Every image is signed with cosign's keyless flow by digest: a short-lived Fulcio certificate tied
to this repository's release workflow, logged in Rekor. The identity to expect is the workflow
`release.yml` at a version tag, run by GitHub Actions:

```bash
cosign verify ghcr.io/arsslensoft/klavidor-server:1.4.2 \
  --certificate-identity-regexp '^https://github\.com/Arsslensoft/Klavidor-Server/\.github/workflows/release\.yml@refs/tags/v1\.4\.2$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Use the exact version in the identity as above, or `v[0-9].*` to accept any release. The
`edge` and `testing` tags are signed by the same workflow at `@refs/heads/main`. For the FIPS image use the
`-fips` tag with the same identity.

The identity carries the name the repository had when it signed. Releases up to 0.4.1 were signed
as `Arsslensoft/Kemlock-Server` and exist under the image's old name only, so for them use
`kemlock-server` in the image and `Kemlock-Server` in the identity, for the commands below too:

```bash
cosign verify ghcr.io/arsslensoft/kemlock-server:0.4.1 \
  --certificate-identity-regexp '^https://github\.com/Arsslensoft/Kemlock-Server/\.github/workflows/release\.yml@refs/tags/v0\.4\.1$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

From 0.5.0 they are signed as `Arsslensoft/Klavidor-Server`, under both image names. If an admission
policy or a script of yours checks the old identity, change it before you move to 0.5.0. The `edge`
and `testing` tags have carried the new identity since 24 December 2026.

A release is a version tag on a commit of the default branch (`main`). `release.yml` fails a tag on
any other commit before it builds anything, but that is only a guard against a slip: a tag on an old
commit runs that commit's own copy of the workflow. What stops a tag from a write token is the
repository ruleset that `tools/repo-settings.sh` creates, which lets only administrators create,
move or delete a version tag. That ruleset exists only once the repository owner has run the script
(`tools/repo-settings.sh --dry-run` shows what it sends); until then any write token can still push
a version tag. Do not tag a release from a branch.

Binaries, with the bundle that sits beside each file:

```bash
cosign verify-blob kemlock-1.4.2-x86_64-unknown-linux-musl.tar.gz \
  --bundle kemlock-1.4.2-x86_64-unknown-linux-musl.tar.gz.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/Arsslensoft/Klavidor-Server/\.github/workflows/release\.yml@refs/tags/v1\.4\.2$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum -c --ignore-missing SHA256SUMS
```

The SBOMs (CycloneDX, for the Rust tree and the web vault's npm tree) are attached to the release
and to the image as attestations:

```bash
cosign verify-attestation --type cyclonedx ghcr.io/arsslensoft/klavidor-server:1.4.2 \
  --certificate-identity-regexp '^https://github\.com/Arsslensoft/Klavidor-Server/\.github/workflows/release\.yml@refs/tags/v1\.4\.2$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

SLSA Build L3 provenance for the image and for the files in `SHA256SUMS`, with
[slsa-verifier](https://github.com/slsa-framework/slsa-verifier):

```bash
digest=$(docker buildx imagetools inspect ghcr.io/arsslensoft/klavidor-server:1.4.2 --format '{{json .Manifest}}' | jq -r .digest)
slsa-verifier verify-image "ghcr.io/arsslensoft/klavidor-server@$digest" \
  --source-uri github.com/arsslensoft/klavidor-server --source-tag v1.4.2
slsa-verifier verify-artifact kemlock-1.4.2-x86_64-unknown-linux-musl.tar.gz \
  --provenance-path multiple.intoto.jsonl \
  --source-uri github.com/arsslensoft/klavidor-server --source-tag v1.4.2
```

### Rebuild a release

`tools/verify.sh` rebuilds a tag with the release's own `docker/Dockerfile` (base images named by
digest, Zig and cargo-zigbuild pinned, `cargo build --locked`, `--remap-path-prefix`,
`SOURCE_DATE_EPOCH` set to the tag's commit time, no cache) and compares the binaries with the
published archive:

```bash
tools/verify.sh v1.4.2                 # prints: match
tools/verify.sh v1.4.2 --arch arm64
tools/verify.sh v1.4.2 --image         # compare with the binaries inside the published image
```

It prints `match`, or the files that differ and their hashes.
