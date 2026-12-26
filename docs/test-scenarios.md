# Test scenarios

What has to work for real before a release, across the server, the web vault, the phone app, the
browser extension, mail apps and push. Each scenario has a fixed id, so a script, a CI job and a bug
report can name the same thing. The scripts live in `tools/full-test`.

**Runs in CI today** says which existing test covers a scenario. "No" is work to automate.
**Result** is the last run by hand: `-` not run yet, `pass`, or `fail` with what was found.

## The test network

| Part | What it is | Address |
|---|---|---|
| Server A, server B | the built `kemlock-server`, each with an empty data folder | `https://localhost:9443`, `https://localhost:9444` |
| https proxy | `net/proxy.js`, with a certificate made for the run | in front of each server and of push |
| Mail catcher | `net/smtp.js`, writes what the server mails to `mail.log` | port 2525 |
| Mail boxes | GreenMail in Docker, for the mail apps | IMAP 3143, SMTP 3025 |
| Push service | ntfy in Docker, with the ntfy app as UnifiedPush distributor | `https://<LAN address>:8443` |
| Sign-in provider | `net/idp.js`, OpenID Connect with PKCE and RS256 | `https://localhost:18443` |
| Web vault | Chromium driven by Playwright | server A or B |
| Extension | the built `dist/chrome`, loaded in Chromium | server A |
| Phone | Android emulator, API 36, the release APK for x86_64 | servers A and B through `adb reverse` |

Rules: only throwaway accounts on these servers. Never a real vault, never a public server. The app
refuses plain http, so the emulator has to trust the run's certificate. Chrome keeps an unpacked extension's old
background script in its profile: delete `Default/Service Worker` there before each start, or the
run tests the build before. The server refuses a push
endpoint on a loopback address, so ntfy listens on the LAN address and
`KEMLOCK_UNIFIEDPUSH_ALLOW_PRIVATE=true` is set. A signed-in browser may make 240
requests a minute: a script that lets three people act at once has to pause, or the server refuses
the next change.

### A whole round

`tools/full-test/drive/round.sh` runs every script of `drive/round.list` and ends with one table.
Its lanes run side by side, each with its own browser driver, people and extension:

    LANE=   PORT=7777 drive/webd.sh          # main: server A, and the phone signed in as Kai
    LANE=f  PORT=7778 SERVER_A=… SERVER_B=… drive/webd.sh   # fed: two paired servers
    drive/round.sh                            # all lanes, or: ONLY="x02 s11" drive/round.sh main

A script makes new names on each run, so that nothing left from the run before passes for a result.
The servers and the extension under test are copies (`EXT_DIST`, and the folder `net/server.sh`
serves), so that a build made meanwhile can't change what is being tested.

## X: one vault, three devices (cross-integration)

The same account is signed in on the web vault (W), the phone (P) and the extension (E), all open at
once. "Arrives" means it shows on the other two without a reload, a restart or a press on Sync,
within 10 seconds. Check the values, not only the title.

| Id | Steps | Expected | Runs in CI today | Result |
|---|---|---|---|---|
| X-01 | Make the account on W, sign in on P, then on E | All three are listed under Devices, and each opens the vault | Partly: extension `kemlock-server.spec.ts` | pass |
| X-02 | On each device in turn, add one item of every kind in the table below | It arrives on the other two with every field the same | No | pass: W to E 8 to 46 ms, W to P 0.3 to 1.3 s, E to W 1.3 s, E to P 0.6 to 1.5 s, P to W 2.3 s, P to E 2.4 s |
| X-02b | On W, save a contact with a key another contact has, and a code with the issuer and secret of another one | W names the one that is there and saves nothing: P and E keep one of the two, so the second would vanish at the next sync | web unit test | pass since 0.5.2 |
| X-03 | Edit one field of each of those items on another device than the one that made it | The new value arrives; fields that were not edited stay as they were | No (`x-core-client.spec.ts` covers W with kemlock-core) | pass |
| X-04 | Move an item to the trash on W, restore it on P, delete it forever on E | Each step arrives on the other two | No | pass after two fixes: W to E 21 ms, to P about 4 s; restore and delete forever arrive too. Emptying the Trash on one device stopped all syncing on the others; now a device that has seen the items in the Trash goes on by itself, and one that had not still asks, on purpose |
| X-05 | Edit the same item on two devices within one second | Both end on the same value, and the other one is in the item's history | No | pass |
| X-06 | Edit different fields of the same item on two devices within one second | All devices end on the same item; nothing is lost without a trace in the history | No | pass |
| X-07 | Put P in airplane mode, edit on P and on W, then reconnect P | P sends its change and gets the other one; no duplicate item | No | pass after a fix: P caught up 24 s after 95 s offline, and the newer edit won; E waited up to a minute after an outage, now it syncs as soon as the network is back. Again on 2026-12-25 with the merged builds: the phone's edit reached E 13.6 s after it was back, one item, and the phone keeps the other version and marks the conflict. W followed only at its 30 second read that one time |
| X-08 | Lock E and P, add an item on W, unlock them | The item is there right after unlocking | No | pass: E 0.8 s after the unlock. The phone went from 289 requests per unlock to 126, the extension to 125 |
| X-09 | Add 200 items at once by importing on W | P and E show all 200; none twice | No | pass: all 200 once on each; E about 1 s after an unlock, P about 10 s |
| X-10 | Mark a favourite, set a tag, add a custom field on W | Same on P and E | No | pass |
| X-11 | Attach a file on W, open it on P and E; attach one on P, open it on W | The bytes are the same (compare SHA-256) | Partly: extension only | pass: 3 MB from W and 2.2 MB from P, the same SHA-256 everywhere. W saves the item first and its file half a second later, so another device may show 0 B for a moment |
| X-12 | Change the master password on W | P and E ask for the new one; the old one is refused | No | pass after a fix: the old password is refused on W and P, and P and E are asked to sign in again. P went on asking for a while after the new sign-in; since app #101 it syncs again and stops asking, 14 s after it. E says that its session ended |
| X-13 | Rotate the account's keys on W | P and E still read and write every item | No | pass on W: every item opens after a new sign-in, and a new one goes both ways. Someone in a shared space is told to leave it first: no app can move the space's keys yet. P: the rotation signs it out, it says so, and after a new sign-in what was added meanwhile on either side arrives in 1 s. Its own password still opens the vault. E says at once that its session is over, keeps its items, and after a new sign-in changes go both ways in 0.1 to 1.1 s |
| X-14 | Sign P out from Devices on W; the same with E, and with "Sign out everyone else" | They get no more changes and say so, with a way to sign in again. What they hold stays behind their own lock, and W says that before it signs them out | No | pass after a fix: P is told in under 0.1 s and shows "Sync has stopped"; back in 5 s after a new sign-in. "Sign out everyone else" ended 12 devices in 0.3 s. W didn't say that apps keep their items: it does from 0.5.2 |
| X-15 | Two people share a space; one adds an item on W | It arrives on the other person's P and E, in that space | Partly: `x-core-client.spec.ts` | pass on all three after fixes: W 0.8 s, E 1.5 s, P 14 s on a busy machine. One saved login made every device read every space; with twelve spaces a few changes in a row were refused |
| X-16 | Remove that person from the space | The items leave their P and E | No | pass: gone from W and E in 1.5 to 2 s; E takes at most three items a day off on the server's word alone, then it asks. P says that the person is no longer in the space and removes the items when they agree: it does not take the server's word alone |
| X-17 | Save a login from a web page with E | It arrives on W and P with the page's address | No | pass: saved in 69 ms, then on W and P with the address |
| X-18 | Make a passkey on a site with E, sign in there again; look at it on W and P | The site accepts it, and W and P list it | Partly: extension only | pass: made with E on a test site, which checked the second sign-in; W counts it and P lists it |
| X-19 | Approve a new browser's sign-in from P, and one from W | The words match on both sides, and the new browser opens the vault | Partly: two web browsers | pass |
| X-20 | Behind a proxy that closes idle connections after 5 seconds, hold P back like a slow phone, invite the person to one more space while they are in a dozen, and open "Shared spaces" on P | The list shows every space, the invitation first. When a read does fail, the list has a "Try again" button | Partly: `pinned_http_test.dart` and `space_sheet_test.dart` in the app | pass after a fix: the list said that the spaces couldn't be read, because the proxy had closed the connection while P was busy with the signatures |
| X-21 | Decline an invitation to a space on P | It leaves the list on P at once, and W shows the person as gone from the space | No | pass on P: the row is gone at once |

Kinds for X-02 and X-03, each with all of its fields filled in:

| Kind | Also check |
|---|---|
| Login | user name, password, two websites, note; E fills it on its site |
| MFA code | all three devices show the same six digits in the same 30 seconds |
| Recovery codes | one code marked as used shows as used on the others |
| Note | line breaks, accents, an emoji |
| Card | number, expiry and code; the number stays hidden until asked |
| Identity, contact | every field, and a contact's public key |
| Certificate | the expiry date, and the download is the file that went in |
| SSH key | the public half and the fingerprint are the same |
| PGP key | the fingerprint is the same; a message encrypted on one device opens on another |
| Passkey | the site and the user name |
| File | SHA-256 of the download |

## M: PGP keys with mail apps on the phone

Klavidor is the OpenPGP provider of the mail app. Two mail boxes, `ada@example.co` and
`max@example.co`, each with a PGP key in Klavidor. Run with FairEmail, K-9 Mail and Thunderbird. A
second OpenPGP program (GnuPG) reads and writes the same messages, so two Klavidor bugs can't hide
each other.

| Id | Steps | Expected | Runs in CI today | Result |
|---|---|---|---|---|
| M-01 | Choose Klavidor as OpenPGP provider in the mail app | It is offered by name; Klavidor asks once whether to allow the app | No | pass (FairEmail, K-9, Thunderbird). Thunderbird 26.1 shows the switch as off until it is opened again: its own fault, the choice is kept |
| M-02 | Choose the key to sign with | Only keys with a private half are offered | No | pass (FairEmail, K-9, Thunderbird) after a fix: a note now says that GnuPG can't open mail signed with a post-quantum key |
| M-03 | Send a signed message | GnuPG says the signature is good | No | pass (FairEmail, K-9) |
| M-04 | Send an encrypted and signed message to Max | The server's copy holds no plain text; GnuPG opens it with Max's key | No | pass (FairEmail, K-9, Thunderbird) |
| M-05 | Open a message GnuPG encrypted to Ada and signed as Max | The text shows, with a good signature from Max | No | pass (FairEmail, K-9, Thunderbird) |
| M-06 | The same with an attachment | The file is the same (SHA-256) | No | pass (FairEmail, K-9, Thunderbird); SHA-256 compared for files that Thunderbird saved and FairEmail opened |
| M-07 | Open a message changed after it was signed | The app says the signature is bad | No | pass (FairEmail, K-9, Thunderbird). For a mail that is only signed, K-9 and Thunderbird show a grey question mark, which says "end-to-end signature contained an error" when tapped |
| M-08 | Open a message for a key the vault does not hold | A clear message, no crash | No | pass (FairEmail, K-9, Thunderbird) |
| M-09 | Encrypt to an address with no key | The app says which address has none | No | FairEmail: pass after a fix. It sent the mail encrypted to the sender alone, and nobody was told. K-9 refuses, in its own words |
| M-10 | Lock Klavidor, then open an encrypted message | Klavidor asks to unlock, then the message opens | No | pass (FairEmail, K-9, Thunderbird) |
| M-11 | Take the mail app's permission away in Klavidor | The next message asks again | No | pass (FairEmail, K-9) |
| M-12 | Make the key on W or E, then use it in the mail app | It works after the sync, with nothing to set up again | No | pass: a key made on E is offered on P, signs and decrypts in Thunderbird, with nothing to set up. Run with a post-quantum key, which GnuPG 2.4 can't check, and with an Ed25519 key, which it calls a good signature |

## P: push

| Id | Steps | Expected | Runs in CI today | Result |
|---|---|---|---|---|
| P-01 | Install ntfy on the phone, turn on push in Klavidor | The phone registers an endpoint, and the server lists push for that device | No | pass |
| P-02 | Close the app, add an item on W, unlock the app | ntfy gets one message. The app wakes with its vault locked, so it syncs as soon as it is unlocked, and the item is there | No | pass |
| P-03 | Close the app, start a sign-in that needs approval | A notification asks to approve, and approving works | No | pass |
| P-04 | Read the message at ntfy | It is encrypted, and a sync and a sign-in request have the same length | Partly: Rust tests | pass |
| P-05 | Turn push off in the app | The server forgets the endpoint and sends nothing more | No | pass: the server forgot the endpoint at once |
| P-06 | Stop ntfy, change an item, start it again | The change on W is not slowed down, and the next push arrives | No | pass |
| P-07 | Remove the ntfy app | Klavidor says push has no distributor, and still syncs when opened | No | pass: the app says what is missing and still syncs, and the server forgets the endpoint at the next unlock. Putting ntfy back and turning push on again works |
| P-08 | A server with no Apple key and no relay address | The Push card shows no relay, and nothing is sent to one | No | pass |
| P-09 | iPhone push through Apple | Needs a real device and an Apple key: by hand only | Can't | - |

## I: sign-in with a provider (SSO)

| Id | Steps | Expected | Runs in CI today | Result |
|---|---|---|---|---|
| I-01 | Set the provider up in the admin console; once with a provider whose certificate comes from a private authority (`SSL_CERT_FILE`) | Its button shows on the sign-in page, and a sign-in goes through | Fake answers only | pass after a fix: only public authorities were trusted |
| I-02 | Sign in on W as a new person | The account is made without a master password, the Recovery Kit is offered, and W says that there is only one way in until a kit or a passkey is there | No | pass after a fix: the warning was missing |
| I-03 | The same person on E (address of the provider filled in, and left blank) and on P | Both come back from the provider's page and open the vault | No | pass. E after two fixes: Firefox never opened the page, and a blank address was refused. P: the browser comes back to the app, the web page shows the same five words, and the vault opens once the groups of the fingerprint are typed. A wrong group ends the sign-in and keeps nothing |
| I-04 | Press Cancel at the provider | Klavidor says the sign-in was cancelled; trying again works | No | pass |
| I-05 | A provider account whose address is not verified | It is refused, with the reason | No | pass |
| I-06 | "Only SSO" is on | A password sign-in is refused; the admins' way in still works | No | pass after a fix: no app could turn the rule on for a space (S-20). The password of a member is refused on a new browser and on a locked page, each time with the reason and the other ways in; the owner's still works, and the member's does again once the rule is off |
| I-07 | The same person on a new browser, with nothing but the Recovery Kit | The kit opens the vault at once; no other device is needed | No | pass after a fix: only another device was offered |

## F: two servers

| Id | Steps | Expected | Runs in CI today | Result |
|---|---|---|---|---|
| F-01 | Pair A and B from the admin consoles, comparing the six words. Also: a wrong code, a used code, and an address on a private network | Both show the same six words and list each other as online. A code is good for one try, right or wrong, and the page says so. The server that showed the code asks its admin once whether it may connect to the other one's address | Fake answers only | pass after five fixes, and again with a second pair of servers |
| F-02 | Pair, and answer that the six words don't match | Pairing stops, and neither trusts the other: a server that is refused says so, and calls it neither offline nor unreachable | No | pass since 0.5.2: the other admin can still finish on their side, and their console then says that this server refuses theirs |
| F-03 | Copy a vault from A to B, while pairing and later on; stop copying it | B holds it only after its admin accepts, then follows within seconds. Stopping brings back what only B holds, then removes the copy from B | Rust tests | pass since 0.5.2: held at once after it is accepted, edits follow in 2 to 5 s, and the copy is gone within seconds of the stop |
| F-04 | Stop A behind its proxy, which then answers 502. P and E are open and idle. Add an item on each, start A | P and E move to B by themselves within seconds and keep getting each other's changes. A catches up when it is back. P and E return to A after it has been up for five minutes | Rust tests only | pass after three fixes: a 502 counted as an answer, and an idle device waited for its next five-minute sync. P moves after 7 s and E at once, E to P 2.0 s, P to E 2.4 s, A caught up in 2 s |
| F-05 | "Where your vault is stored" on both | The copies are listed with the right server, time and space names. A server that has not accepted yet says so | Fake answers only | pass since 0.5.2 |
| F-06 | End the pairing, with an edit that only B holds, and once with B stopped | What only B holds comes back first. Both stop sending, and both pages say who ended it. With B stopped, "Unpair anyway" names what may be left there | Rust tests | pass since 0.5.2 |
| F-07 | Members of a space whose accounts live on two servers: one edits an item on A, the other on B, both edit at the same moment, and a role is taken away and given back | Every change shows on the open page of the other server within seconds, and each keeps the role the space gives them. After a move, an owner confirms it once before rights can change | Rust tests | pass since 0.5.2. Until then a page of the other server read an edit up to 30 s later, a role up to 5 minutes later |
| F-08 | A is gone for good: promote B | B says that A is offline after about 3 minutes and becomes the home, P and E accept it from its signed record, and A steps back if it returns | Rust tests | pass: A steps back in under a second when it returns, and an owner of a moved space confirms the move, after which its members can change again |
| F-09 | E uses a vault of A that is copied to B. A goes down, E saves, is closed and opened again, B is made the home, A comes back and hands over | E stays signed in the whole time, and A, B and E hold the same items at the end. B has no password for the account: the person opens it from a device that is signed in, and sets one there | No | pass on two real servers: a save reached B 2.1 s after A was gone, and 1.1 s after B became the home. If A dies before B has the last change, a device that saw that change refuses B's older copy until the person accepts it: that is the protection against a server that goes back in time |
| F-10 | A is away while B goes on: open a Send of A at B, save a login and a file in a shared space at B, then start A | The Send opens at B. Once A is back it has the login and the file, byte for byte | Rust tests | pass since 0.5.2: both are on A within a second of its return |
| F-11 | A is lost for good and B's admin unpairs it. Someone was on B only as a member of a space of A | The account stays, says which server it was kept from, and gets no password or passkey until B's admin allows it, who is told what that removes | Rust tests | pass since 0.5.2 |
| F-12 | The same loss, but A comes back and is paired again before the account is allowed | With no device left that can sign in, B's admin can't allow the account and is told why. B's admin lets A look after it again, and B follows A for it | Rust tests | pass since 0.5.2 |

## S: the server's own features

| Id | Steps | Expected | Runs in CI today | Result |
|---|---|---|---|---|
| S-01 | First start: setup code, first admin, two-step login, server basics | The server is ready, and setup is closed for good | `1-setup.spec.ts` | pass |
| S-02 | Invite four people by mail, open the link, make the account | The mail arrives and the link works once; resend and revoke work | `9-join.spec.ts`, without mail | pass |
| S-03 | Change the account's address: the mail to the new address | The link confirms it, the old address no longer signs in, and codes mailed for two-step login follow the address | No | pass after a fix: the codes went to the old address |
| S-04 | A code by mail as second step, and proof by mail | The mailed code works once | No | pass |
| S-05 | Emergency access: ask, refuse, ask again, approve, open the vault | Each step mails the right person; the contact reads the vault only at the end. Confirming the contact's key asks for the last group of digits. Removing the contact takes it back | No | pass after four fixes |
| S-06 | Users: disable, enable, reset two-step, sign out everywhere, erase | Each takes effect at once on an open session | Fake answers only | pass |
| S-07 | Events: filter, and download as CSV | The file holds the same rows | Fake answers only | pass |
| S-08 | Each group of settings: change, save, reload | The value stays, and it has the effect it names | Partly | pass |
| S-09 | Custom fields: add, change, delete | The field is offered in W, P and E, then gone | Partly | pass |
| S-10 | Spaces: roles, collections, groups, revoke, restore, remove, leave | Each person sees what their role allows, and nothing else | `7-spaces.spec.ts`, one person | pass after fixes |
| S-11 | Take one of three people out of a space, replace its keys, and save an item again | Everyone left reads the new save within seconds. The removed person finds neither the item nor the space, also by their addresses | Rust tests only | pass (`s11-removed-member.js`) |
| S-12 | Two-step login: an authenticator app turned on, used and turned off, a recovery code, a security key, the Recovery Kit | Each signs in, and a used recovery code is refused | Partly | pass, with a passkey that opens the vault, a security key, a used recovery code and the Recovery Kit |
| S-13 | Item history, favourites, tags, trash, delete forever | Each survives a new sign-in | Partly | pass |
| S-14 | Import each supported format, export, import the export again | The same number of items, with the same values | Partly | pass |
| S-15 | Sends: a note, a file, a password, an expiry, a limit of views | It opens as often as allowed, then no longer | `6-send.spec.ts` | pass on W and P: a note, a file, a password (a wrong one costs no open), a limit of opens, switched off; the page that opens a link needs no account |
| S-16 | Back up, restore into an empty server, sign in | Every item and file is there | Rust tests only | pass: 59 items and their files |
| S-17 | Update from the last release with a full data folder | It starts, and every device keeps working without signing in again | No | pass: 0.5.0 to the new build, 94 tables with 243 rows the same, and every device went on without a new sign-in |
| S-18 | Delete the account | The sessions end, and the address can be used again | No | pass after a fix: it could take seconds; now 0.1 to 0.6 s |
| S-19 | On the phone: make an encrypted backup, check it with a wrong and then the right password, and import it again | The wrong password is refused. The right one names everything in the backup. The import finds every item already there and adds nothing | Partly: widget tests | pass after a fix: the check did not compare logins, cards and identities, nor name them |
| S-20 | Set the rules of a space: no Sends, no export, only single sign-on, a timeout, two-step login to join | Members see the rules that are on. A Send is refused with the reason, an open web vault locks after the time, someone without two-step login is told why they can't join, and requiring single sign-on asks first and names who it binds | No | pass on W and P after four fixes: no app could set a rule, an open page went on with the old timeout, and who was turned away read "Something went wrong" on W and "The change couldn't be made" on P. E lists spaces but joins none |
| S-21 | Update the server while a tab with a locked vault is open, then unlock in that tab | The tab says that Klavidor was updated and offers to reload; it does not say that something went wrong | web unit tests | pass |
| S-22 | Lock the vault, use up the browser's requests for the minute, and unlock with the right password; then try again a minute later | The page keeps the account's address, and the second try opens the vault | web unit test | pass since 0.5.2 |

## U: how it looks and answers

For every page of W, every screen of P and E: 1400, 900 and 390 pixels wide, light and dark, empty,
full, and with a failed request.

| Id | Check |
|---|---|
| U-01 | Nothing overlaps, sticks out or scrolls sideways |
| U-02 | No large empty area, and no card that says nothing |
| U-03 | Buttons of one row have one height and one baseline |
| U-04 | Every text field says what to type |
| U-05 | Every button answers within 100 ms, by a change or a busy state |
| U-06 | A failed request says what to do next, and trying again works |
| U-07 | No error in the console, and no request that answers 500 |
| U-08 | One login saved elsewhere costs each open device few requests, however many spaces the person is in. Measured on 2026-12-25 with 12 spaces: E 11 (it was 55 to 60), P 26 (61 to 64), W 9 to 12 |
| U-09 | On the phone's lock screen the name is not cut by the keyboard, and in Devices each "Sign out" stands in its device's row |

## How to put this in GitHub Actions

1. **Every pull request, about 10 minutes:** the test network without phone and mail boxes; S, I and F
   with Playwright, plus X with W and E only. These need no emulator.
2. **Every night, and before a tag, about 45 minutes:** X, M and P with the emulator. GitHub's Ubuntu
   runners have KVM, which the emulator needs. The APK comes from the app's own CI build, and the
   extension from its `dist` artifact, both at the commit named in the workflow's inputs.
3. **By hand:** P-09, and a look at the pictures U makes.

The three programs live in three repositories, so the nightly job belongs here, next to the server,
and the app and the extension start it with `workflow_dispatch` when their main branch changes.
