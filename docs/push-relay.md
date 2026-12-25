# The push relay: HTTP contract

The relay is **optional**, and off unless the operator turns it on. `kemlock-server` sends pushes
itself: to iPhones through Apple with the operator's own key (`KEMLOCK_APNS_*`), and to Android
phones through UnifiedPush, with no relay (see `docs/self-hosting.md`). A relay is only a fallback
for iPhones on a server that has no Apple key, and a server that holds one never uses it.

There is no public relay, and no default address. Whoever wants one runs their own: a separate service
that holds an Apple key for the app its users run, and speaks the contract on this page to
`kemlock-server` (`crates/kemlock-notify/src/push`).

## What the relay learns

A push through the relay carries nothing but "sync now". The server has a second type of push,
`approval` (a new device asks to sign in), which Apple's push and UnifiedPush carry; the relay's
contract has only `sync`, so the server sends it `sync` for both. An iPhone reached through the
relay therefore shows no notification for a sign-in request: it syncs, and shows the request once
the app is open with the vault unlocked. The relay receives:

- an iPhone's push token and which service it is for (`apns`);
- the server's installation id, and the installation key as a credential;
- the request's own metadata: the server's IP address and the time.

It never receives an email, an account id, a device name, a space or an item. It can't tell which
tokens belong to one person, and the server can't read what the push services do with a token.
Whoever runs the relay is the operator's processor of the device tokens only, when it isn't the
operator. An operator who wants no relay sets none, and sets an Apple key instead for iPhones: the
apps otherwise sync when opened and over `/kem/v1/live`.

The relay keeps, per installation: its id, a hash of its key, the time it was made and the time of
its last send. It keeps no token after the send that carried it, and it logs no token.

## Opting in and out

The operator first sets the relay's address, in `KEMLOCK_PUSH_RELAY_URL` or the setting of the same
name in the admin console. Then, in the admin console, they turn the relay on, and the server calls
`POST /v1/installations`, stores the id, and stores the key sealed under `server.key`. Turning it off
calls `DELETE /v1/installations/{id}` and forgets both. The server forgets them even when the
relay can't be reached, so an operator is never stuck opted in. With no address set the server
contacts no relay, and turning one on is refused. The URL must be https (plain
http is accepted only for a loopback address), because the key travels with every send, and the
server never follows a redirect. The relay's name must resolve to public addresses only: the server
looks it up before each request, refuses a private or loopback answer, and connects to the addresses it
checked.

Earlier releases defaulted to `https://push.kemlock.app`, a name that was never registered. The
server treats it as no address: a registration made with it is forgotten at start, and nothing is sent
there.

Restoring a database without `server.key` loses the key: the server then logs that the installation
key can't be opened, sends no push, and the operator turns the relay off and on again.

## Authentication

Registration is unauthenticated and rate limited per address. Every other call carries HTTP Basic
authentication with the installation id as the user and the installation key as the password:

```
Authorization: Basic base64("<installationId>:<installationKey>")
```

A wrong id or key is `401`. The id is `inst-` plus a UUID; the key is 32 random bytes, base64url.

## Endpoints

### `POST /v1/installations`

Request body: `{}`.

`201 Created`:

```json
{ "installationId": "inst-0b7c...", "installationKey": "Zm9v..." }
```

The key is shown once. `429` with `Retry-After` when an address registers too often.

### `POST /v1/push`

Wakes devices. Basic authentication.

```json
{
  "type": "sync",
  "tokens": [
    { "kind": "apns", "token": "..." }
  ]
}
```

- `type` is `sync`, the only value. The server sends it for a sign-in request too, so the relay
  never learns that someone is signing in.
- `kind` is `apns`. (`fcm` is gone: Klavidor uses no Firebase, and the server sends no token of that
  kind.) A token is 1 to 512 characters with no whitespace.
- At most 500 tokens per call; the server sends larger sets in several calls.

`202 Accepted`:

```json
{ "accepted": 1, "rejected": ["<token the push service no longer knows>"] }
```

`accepted` counts the tokens handed to the push services. `rejected` lists tokens the services
report as unregistered or invalid; the server deletes them, so a reinstalled app isn't pushed
forever. An `accepted` token isn't a delivery guarantee: the push is best effort, and an app that
misses one syncs the next time it opens.

The relay sends each device a data-only push, `{"type":"sync"}`, with the lowest priority that still
wakes the app (APNs `content-available`), and the app then syncs through the
server's API as usual. The push has no alert and no content.

Errors: `400` for a malformed body, `401` for a bad credential, `413` for more than 500 tokens,
`429` with `Retry-After` (per installation: 600 sends a minute, which a burst of writes never nears
because the server gathers writes made within a second into one send), `5xx` for the relay's own
trouble. On any failure the server logs it and drops that push; nothing queues.

### `DELETE /v1/installations/{id}`

Erases the installation. Basic authentication, and the id in the path must match the credential.
`204 No Content`; `404` for an installation that is gone already, which the server treats as done.

## What the server does

- `POST /kem/v1/devices/push-token` (a signed-in device, DPoP-bound like every `/kem/v1` call)
  stores `{ "kind": "apns" | "unifiedpush", "token": "..." }` for that device (`fcm` is refused with
  a 400); `DELETE` on the same path forgets it. Signing a device out deletes its token with it. A
  `unifiedpush` token is the distributor's endpoint URL; the server sends to it directly, never
  through the relay. With it the app may give the endpoint's Web Push keys, `p256dh` (a 65-byte
  uncompressed P-256 point) and `auth` (16 bytes), both in base64url without padding, both or
  neither.
- When a write commits, the replica that took it gathers owners nudged within one second, finds the
  accounts whose devices should hear of it (a person for their own vault, a space's confirmed
  members for the space). Each iPhone is pushed to through Apple when the server has an Apple key;
  otherwise, only if the relay is on, the server sends one `POST /v1/push` with those iPhones'
  tokens. An account with a sign-in request among what was gathered gets one `approval` push and no
  `sync` beside it. UnifiedPush phones are always pushed to directly. Other replicas
  don't push: they learn of the write through the fan-out and nudge their own sockets only.
- Tokens the relay rejects are deleted.
- A server with no Apple key that hasn't registered with the relay sends nothing to iPhones.
