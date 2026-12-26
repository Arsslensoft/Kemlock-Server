# Changelog

All notable changes to Klavidor Server are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project will follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) from its first release.

Releases are generated from [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/#specification):
the notes on each [GitHub release](https://github.com/Arsslensoft/Klavidor-Server/releases) list the
merged changes by their commit titles. This file keeps the summary that people read first.

## [Unreleased]

## [0.5.2] - 2026-12-26

A fix release: update from 0.5.1 in place, after a backup, as before any update. When you run paired
servers, update them all: a server that is still on 0.5.1 doesn't know the messages that end a pairing
or delete a copy. The server updates its database by itself as it starts.

### Changed

- **Technical names are in one place.** The names of the algorithms are gone from the sign-in, lock and
  setup pages, the lists and the messages. They are listed under "Technical details", closed at first,
  on the Security and About pages.
- **A refusal says why.** Where the server knew the reason, pages said "Something went wrong". They now
  give the reason, and say a failure once, not twice.
- **Revoking a paired server's access names the vaults** it is about, not their ids.
- **Pairing says only what is known.** The dialog no longer guesses a country or an organization. Two
  servers whose admins gave no name are treated as two organizations, so both admins confirm what
  that means before they pair.
- The Security page's columns are balanced, Single sign-on and Server settings keep Save beside what it
  saves, and hints are whole sentences.
- "Item not found" says when a shared space that isn't checked yet may hold the item. An address under
  /vault that is no item opens the list.
- Trash, tooltips, select boxes and the Federation tables fit a phone and a 1280 pixel wide screen.
- "Where your vault is stored" asks the server each time it opens.
- The sidebar gives no counts while the vault opens. It said 0 of everything until then.
- "Allow the web vault" says that turning it off shuts admins out as well, and how to open it again.

### Fixed

- **A right password is no longer refused after a busy minute.** When the server answered "too many
  requests" just after the vault's password, the page lost the account's address and then called the
  right password wrong until it was reloaded.
- **The Devices page says what a signed-out app keeps.** A phone or a browser extension keeps the
  items it already has, behind its own lock, so a lost one means changing the important passwords
  too. An app connected from that page now shows up in it without a reload.
- **An open web vault reads the next change within 20 seconds**, even if an earlier read never ended.
- **Stopping to copy a vault no longer deletes what only the copy holds.** If people saved at the
  other server while the two could not reach each other, those changes and files come home first,
  and only then is the copy deleted. A copy with Sends that were made there is kept until they are
  deleted, and both consoles say so.
- **Stopping the copy of a vault deletes it on the other server.** That server is told, at once or
  when it is back, and deletes its copy; an offer not yet accepted can no longer be. If it had made
  itself the vault's home meanwhile, both consoles say that two servers call themselves the home.
- **Ending a pairing is told to the other side.** Unpair, which asks the other server to delete, is
  offered for every paired server, and the console says what it answered. The other console says who
  ended the pairing. One that could not be told shows that it is turned away, not "offline", and a
  server that is no longer paired is no longer shown as "Online" with changes waiting.
- **New devices, rights, members and sign-outs reach the other servers within seconds**, as items
  do. They waited for the next visit, up to 5 minutes: a device that had just signed in could not
  sign in at the other server if the first one went down.
- A vault just accepted on the other server gets its items at once, not up to a minute later.
- **What arrives from another server shows at once** in the web vaults, extensions and phones that are
  connected to this one, as what is saved here does. They saw it at their next look, up to 30
  seconds later.
- A server that stops is shown as offline after about 3 minutes, not up to 5.
- **The tables of the Federation page line up.** On a phone a row's name, its details and its
  buttons started at three different places, and on a wide screen addresses and e-mails broke in the
  middle of a word. An address or an owner is no longer written twice.
- A sign-in request names the other device's network as 203.0.113.x, not as 203.0.113.0/24.
- **The web vault no longer saves a second contact for a PGP key, or the same code twice.** The apps
  keep one of each, so the other one disappeared at the next sync. It now names the one you have.
- **`KEMLOCK_OPERATOR_NAME` names you to paired servers.** It was ignored there, so every server said
  "Run by you" and the warnings about another organization never appeared. A server with no name now
  shows as not named.
- **A server that has not accepted a vault is no longer shown as holding it.** It says "Not accepted
  there yet" or "Declined there" on the Federation page and on "Where your vault is stored", not
  "Replica" and "Online".
- **The Overview names what waits on the Federation page**: vaults to accept, requests to become a
  vault's home, and vaults with two homes. It said "Nothing needs a look".
- The Federation page no longer says Send links never leave this server: the Send links of a personal
  vault go where the vault is copied.
- **Spaces are shown by name, not by an id.** "Where your vault is stored" uses each space's own name.
  The console, which can't read it, says "Space of" and an owner's address, and no longer says a space
  it does not hold has 0 members.
- A server's name keeps its port: two servers on one host were both "localhost".
- On a replica, a change only the home can make (such as a grant) says so and names the home, not
  "Something went wrong".
- When servers are paired, the mail that invites someone to a space says which account signs in: the
  one on this server. To an account whose home is another server, with no password here, it says so.
- The console says what "Hand over home" does.
- The buttons of the console's tables stay on screen on a phone and on a laptop, and the storage
  page's states line up on the right.
- "Cipher suites" of a paired server lists cipher suites only, not `sig1`, `sig2` and `x-kemlock-...`.
- **Choosing fewer servers for a vault says which copy is deleted**, also when other servers keep
  one. Send links that were copied to a server stop opening there when it stops receiving the vault.
- After a restore from a backup, the server drops the requests to delete copies that the backup still
  had waiting. Stop copying a vault again if that is still wanted. Erasures of deleted accounts stay.
- **Unpair no longer deletes what only the other server holds.** It first brings back what people
  saved there. When something can't be brought back, or the other server can't be reached, it names
  the vaults and unpairs only if you choose "Unpair anyway".
- **Accounts with things of their own stay when a space's copy goes.** A member who had saved items
  or made Sends on the server that held the copy lost them, after unpairing or when the space stopped
  being copied.
- Removing large copies no longer holds up the sync of other vaults, and a large file goes on where
  it stopped. A server added again while its copy was being brought back keeps it.
- **An account kept after a copy is removed can be used here.** It stayed marked as a copy, so no
  first password could be set and the last lost device locked it for good. It now belongs to this
  server, shows as "Kept from" that server under Users, and gets a password or a passkey once an
  admin allows it. Allowing it removes the passkeys, single sign-on links, Recovery Kit and
  emergency contacts it had; the person adds them again. Until then, a device the other server signs
  out stops signing in here too, and an admin can let that server look after the account again once
  it is paired. An account that nobody could sign in to afterwards, with no device left that can
  still sign in, is not allowed, and the console says why. Signing such an account out, or disabling it,
  warns about that first.
- **A shared space can no longer take over a copied account.** When a copy was removed, the server
  of any space that listed the person could replace their keys and devices. Only the server of their
  own vault can. A kept account is not taken back by a server that shares a space again, and an
  offer of its vault made earlier can't be accepted.
- **A share that lands as a first password is set no longer removes the password.**
- **Unpairing from this server releases the accounts it had copied**, which stayed marked as copies
  of a server that was gone.
- **"Unpair anyway" says when the other server was asked and has not answered yet**, and it now works
  while a normal unpairing of that server is still running. The audit log records the request before
  anything is sent. A normal unpairing says the same when the connection drops or runs out of time
  after the other server was asked.
- The advice about files too large to take back says which ones a higher size limit helps with.
- A refused change to a space's rules is explained in a plain sentence.
- **A copy its home no longer shares is said so.** After a pairing was ended and made again, the
  other server showed changes waiting and a growing lag for ever. It now says the home no longer
  copies the vault there and keeps what it holds, and counts nothing as waiting.
- **A server that is paired again is reached at once.** After failed visits it waited up to ten minutes,
  and the Federation page showed it as offline meanwhile.
- **Unpair is no longer cut off after 30 seconds**, and "Unpair anyway" no longer waits for a slow
  server. The audit log says which one was used and whether it was done.
- **A file the other server only listed no longer blocks removing its copy.** Bringing files back
  also keeps to this server's file size limit and to 2 GiB an hour from one server, and the
  Federation page says why a copy still waits.
- **A space that moved to another server can be changed again.** After a promotion nothing about a
  space's members, rights or keys could change: every attempt said "Something went wrong". The web
  vault now shows an owner where the space moved, with one button that confirms it, and tells
  everyone else that an owner has to open it.
- **Two people editing one item on two paired servers no longer hides it.** When both saved at the
  same moment, clients said that what the server held did not match what the devices had signed, and
  showed neither version. Spaces now get both versions, as your own vault does, and the web vault
  shows the one the servers agreed on. The other stays on the server until an app merges the two.
  A sync carries only as many of these as the apps can read; the rest follow once they are merged.
- **No more tampering warning for spaces a browser hasn't checked yet.** In a new browser, the items
  of a space that was not checked there yet could show as changes with no signature, with a warning
  about someone tampering. They now stay closed with one plain line that says to check those spaces,
  and they open once that is done.

## [0.5.1] - 2026-12-25

A fix release: update from 0.5.0 in place. The server updates its database by itself as it starts, which
takes a moment; as before any update, make a backup first. It came out of testing every feature on the web,
the phone and the browser extension at the same time.

### Added

- **The web vault follows the other devices at once.** While it is open it holds a live connection,
  as the phone app and the browser extension do: a login added on the phone shows within a second or
  so, not at the next read half a minute later. Behind a proxy that lets no WebSocket through, the
  read every 30 seconds goes on as before. Changes close behind each other are read together.
- **A warning when your vault has only one way in.** An account made by single sign-on has no master
  password, so only its signed-in devices can open its vault. The web vault now says so until there
  is a Recovery Kit or a passkey that opens the vault.
- **An admin can copy a vault to another server at any time**, change which servers copy it, or stop
  copying it, on the Federation page. It could only be done while pairing.
- **Leave a space, or decline an invitation, in the web vault.** Only the phone app offered it, and it
  could not decline an invitation to a space whose changes are signed, which is every newer one. Who
  manages the space's people sees "Declined" and can invite them again.
- **Set a space's rules in the web vault.** Owners and admins turn on what members have to do or
  can't do (single sign-on only, two-step login to join, no Sends, no export and more) in a Rules
  section of the space; members see which are on. Nothing could set them on a space whose changes
  are signed.

### Changed

- **The web vault works on a phone.** The links sit behind a Menu button, the header takes two lines
  instead of four, and no page scrolls sideways.
- Every page of the web vault and the admin console was gone through, on wide and phone screens. Cards,
  buttons, switches and lists share one size and one spacing, and an empty section is no taller than its
  words. Text boxes show an example of what to type.
- "Not PQ" is now **"Not quantum-safe"**, with an explanation beside it. Event names, first-run setup,
  single sign-on and federation say what they mean in plain words.
- The page that opens for a passkey has the look of the sign-in page.
- **Single sign-on and passkeys work from the Klavidor browser extension with nothing to set.** The
  server knows the ids of the extension in the Chrome Web Store and on Firefox Add-ons.
  `KEMLOCK_BROWSER_EXTENSION_IDS` is only for an extension of another id: it replaces the list, and
  `none` empties it. Servers that set it keep what they set.
- The Klavidor logo on dark backgrounds has plain light letters: the metallic ones were hard to read when small.
- **There is no default push relay any more.** The old default, `push.kemlock.app`, was never
  registered. The Push card shows a relay only when you set `KEMLOCK_PUSH_RELAY_URL` to one of your
  own, and a server registered with the old default forgets that registration.

### Removed

- The switch "Let the server match new items" on the Duplicates page, which could not be turned on.

### Fixed

- **"Passwords hidden" hides them in the web vault too.** Someone given a collection of a space with that
  permission saw and copied its passwords there with one click; the extension and the phone app always
  hid them. The web vault now shows and copies neither the password nor a hidden custom field, keeps both
  as they are when the item is edited, and doesn't let the item be copied, sent, merged or moved out of
  the space. As the page that gives access says, this guards against a look over the shoulder and
  careless copying: the person's devices still hold the key.
- **A tab left open while the server was updated opens its pages.** It said "Unable to preload CSS", and
  "Try again" said it again. The page loads itself anew once, and stays signed in.
  Unlocking such a tab said "Something went wrong" however often you tried; it now says that Klavidor was
  updated and offers to reload.
- Someone in a shared space is no longer told to rotate their account keys in the phone app, which can't do
  it. The page now says to leave the space first.
- **A new space or a saved item no longer pulls you back.** If you opened another page while it was still
  being made or saved, the web vault moved you to it a moment later.
- **A space stays usable after a member deletes their account.** When they were the last to save its
  signed list of items, the list went with them, and the others could no longer replace the space's keys
  in the web vault. The others now also see at once that the account is gone.
- **The last person who can edit a collection keeps that until someone else can.** Taking it away, or
  leaving, left the collection's items stuck for good. It is refused with what to do first; an empty
  collection may still lose its last editor.
- **A space you take over opens in a new browser.** The last owner of a space that someone else made had
  nobody to compare numbers with, so another browser never opened it. A change you signed in the space
  yourself now vouches for it, as it already did in the phone app.
- **Items left out of one key replacement survive the next one.** They were named as lost, with an offer
  to give them up, though the browser could still open them.
- A page that reads several spaces asks the server far less often, and after "too many tries" it reads
  again by itself once the wait is over.
- The phone app and the browser extension read only the spaces a change touched. Someone in ten spaces used
  up the requests their device may make with the third change in a minute. The server's list of spaces
  now names the last record of each one's signed changes and the number of its signed list of items, from
  which the apps tell.
  The web vault tells from it too: with thirteen spaces one new login made it ask 40 times, now 11.
- An error at the top of a page stays in view while you scroll, and after you delete your account the
  sign-in page says so.
- A space that couldn't be read for a moment, or a server that asked for a pause, no longer takes the
  space out of "Save to" and turns off "Restore" until the page is opened anew.
- **A change to who may open what in a space shows at once**, and so do an accepted invitation and a
  removal. An open page went by the old permission for up to a minute, and the phone until its next
  sync.
- An admin of a space who hasn't been confirmed yet is no longer offered "Invite people", which the server
  refused.
- The web vault no longer lists the items of a space's collections that aren't shared with you, as locked
  rows without a name. Someone taken out of a space sees that at once on its open page.
- After you take someone out of a space, the web vault says how many items they could open. It said there
  were none in a space whose changes are signed. Once the keys are replaced it no longer
  says that the space waits for that. In such a space "Revoke" is gone: it did the same as
  "Remove".
- A member of a space whose custom role lets them manage its groups sees the groups they aren't in.
- While a space's keys wait to be replaced, a change it can't make yet is refused with that reason, not
  with "invalid", and giving someone access they already have is no longer offered.
- A new request to be someone's emergency contact shows on Account security as soon as the page
  opens, and its mail no longer says "1 days".
- After a change of address, codes mailed for two-step login go to the new address when they went to
  the account's old one. Someone who had lost the old mailbox could not sign in.
- Setting up an authenticator app shows the whole key to type (it was cut after four of its eight
  groups), and then reminds you to keep your recovery code. A pasted recovery code shows whole too.
- The mails about emergency access name the other person, and no longer say the waiting time is over
  when the owner approved before it was.
- Confirming a person's key now takes a real comparison: the page leaves out the last group of digits
  and asks for it, where it used to show the answer beside the question.
- After single sign-on on a new browser you can open your vault with your Recovery Kit at once. The
  page offered only another device.
- Single sign-on works with a provider whose certificate comes from a private authority that the
  server's machine trusts (`SSL_CERT_FILE` in a container). It accepted only public ones.
- **Two paired servers copy vaults when their certificates come from a private authority.** They paired
  and then never connected again: the lasting connection trusted only public authorities.
- The first changes after another server accepts a vault reach it within a minute; it took up to five.
- "Where your vault is stored" no longer warns of changes waiting for a server that is up: they are on
  their way.
- After pairing, the server that showed the code asks plainly whether it may connect to the other one
  when that is on a private network. It said "offline", and the approval was hidden under a sentence
  about a changed identity key.
- Pairing says when a code is wrong or used, or when the other server can't be reached. Several
  buttons of the Federation page no longer report an error after doing what was asked.
- Account security no longer says that an account without a master password signs in with one.
- The web vault no longer logs a blocked script in the browser's console at every load.
- **Single sign-on works from the Firefox extension.** Firefox never opened the provider's page, and the
  extension said the sign-in was cancelled. Nothing to set or update in the extension.
- **Signing someone out, disabling or erasing an account closes its open apps and pages at once.** They
  stayed open for up to half a minute, and so did a device you signed out yourself or by changing
  your password. The sign-in page then says that the session was ended, and a disabled account is
  told so when it signs in: it read "Something went wrong".
- **A backup key that backups can't be written to says what is wrong with it.** Since version 1.3
  `age-keygen` makes a post-quantum key (`age1pq1…`) unless told otherwise, as the guide had you run it.
  In `KEMLOCK_BACKUP_RECIPIENT` such a key made every backup fail with "incorrect HRP", and the setup
  page and the settings only said that it was no age recipient, or too long. All of them, and the
  guide, now say to make one with `age-keygen -pq=false`.
- **Too many wrong passwords are slowed down, as the setting says.** A client learns from the
  server's first answer that a password is wrong and sent nothing more, so "Wrong passwords in 15
  minutes, per account" never counted anything, and only the limit per address held back someone
  who guessed. Every sign-in that is started now counts, for that account and that address, until a
  right password follows. A stranger's guesses still never keep the owner out.
- **0 in a storage limit means no limit, as the page says.** Saving 0 in "Attachments per person",
  "Attachments per space" or "Send files per person", for instance after trying another number,
  switched files off for everyone. A 0 set by the environment still switches them off, and the page
  now says so. If you saved a 0 to switch files off, set it in the environment instead, as
  `KEMLOCK_USER_ATTACHMENT_LIMIT=0`.
- **Every page of the web vault prints.** After Account security had been opened, any other page
  printed blank. A page also looks the same whichever page came before it: the fingerprints on the
  pairing pages, and the headings of cards, changed with what had been opened earlier.
- **A space's report leads back to the space**, and a collection can be renamed with the Enter key.
- **Settings: a value that can't be used is marked where you type it**, with what to type instead, and
  a save that fails says so in the card you saved. It said "Something went wrong" at the top of the
  page. A backup folder outside the data folder, a push relay without `https://` and a contact that is
  no address are now caught before you save; the last was taken and then left out of `security.txt`.
- **"New item" in an empty list opens the form of that list**: from Files it opened a new login.
- **The export says that the contents of files are not in it**, before you make it. It said "Every kind of
  item", and only the import told you that the files were missing.
- **The Federation page names the vaults**: the last change and the consistency check say whose vault it is, not its internal id, and when some vaults differ only those are listed.
- **Pages with many spaces load with far fewer requests.** Each part of a page read a space's history on
  its own; now they share one read, until something changes.
- Inviting someone who is already in a space, or already invited, says so.
- A file that is too large is refused with the size the server takes, and the Users page shows people as
  they sign up.
- After you confirm a new email address, open pages are signed out at once, not some 17 seconds later.
- **Single sign-on in a new browser asks for your master password** when your account has one. It only
  offered an approval from another device, a dead end for anyone without one at hand.
- A sign-in refused because a shared space asks for single sign-on says so, not "Something went wrong".
- When an admin resets your two-step login, you are told by mail.
- **The Users page asks before it cuts someone off.** "Reset two-step", "Disable" and "Sign out
  everywhere" acted on one press. They now name the person, say what happens and ask. They are in one
  menu on each row, with "Erase", and your own row no longer offers what the server refused.
  On a phone each person is a card.
- A change the server refuses on the Users page says why, not "Something went wrong".
- A wrong or used code on the Account security page says so, and so does asking for a new one too
  soon, not "Something went wrong".
- The push relay switch can't be turned on without a relay address. It said "Saved." and did nothing.
- After you turn on your first second step with a security key or an emailed code, the page says to
  keep your recovery code, as it did after an authenticator app.
- A security key with no PIN or fingerprint can't prove it is you, and the page now says so instead of
  "The passkey was not made". A failed key at sign-in is no longer reported under the recovery code box.
- The mail about a new second step no longer says "turned on on" in its subject.
- The event log says in words what changed in a shared space or in the server settings.
- The admin Overview no longer shows a lone "Features" count.
- On a phone, the vault list shows one "Filters" button instead of four rows of filters, and long
  user names no longer break in the middle of a word.
- The password generator's slider is labelled "Length", not "Strength".
- The Trash and its menu entry say what really happens: the apps delete items after 30 days, the web
  vault only when you do.
- Single sign-on settings can be saved from the end of the page too, and an unknown address no longer shows
  "Possible man in the middle".
- A server with no other servers is no longer asked every few seconds where your vault is stored.
- Websites and match rules, the Duplicates page and the Merge page fit narrow and laptop screens: no
  field one letter wide, no column out of view and no sideways scrolling on a phone.
- **A page that can't load says why and lets you try again**, where it said "Loading" for ever, flickered
  or showed an empty form.
- A wrong master password on the lock screen, a wrong code or a wrong group of digits says so.
- A member of a space is told when an item or a collection isn't open to them, and whom to ask.
- The single sign-on form no longer refuses to save the scopes it showed.
- Nothing offers a mailed code on a server that can't send mail.
- An import skips the lines of separators a spreadsheet leaves at the end of a CSV file. Each became an
  empty item.

### Documentation

- **Before you move a server to another address**, turn on an authenticator app and save a recovery code
  in every account. Browsers tie passkeys and security keys to the address, so those made at the old one
  don't work at the new one.

### Known issues with paired servers

These concern only servers that copy vaults to each other. They are older than this release and are being
fixed.

- When two people change the same item of a space at the same moment on two servers, the apps can hide the
  item and say that it doesn't match what your devices signed. The item is still on the servers.
- After a vault's home moves to another server, the phone app and the extension can ask to sign in again.
  The master password works only at the server where the account was made.
- After a space's home moves, its members and their rights can't be changed.
- Stopping a copy, or ending a pairing, isn't told to the other server, which keeps what it has. Ask its admin
  to remove it.

## [0.5.0] - 2026-12-24

**Kemlock Server is now Klavidor Server.** This is the first release under the new name. Your
settings and data stay as they are.

The fixes of three audits (sign-in, federation and a review of the whole product before release),
shared spaces that work from the phone, and invitations that say who they are from. **Update the
phone app to 0.2.0 and the browser extension to 0.11.0 or later with this release; read "Upgrading"
first.**

### Added

- **An invitation to a space says who it is from.** The space list and the page before joining show
  the inviter's email address beside the fingerprint to compare, until the person is confirmed. It
  is shown only when the space's signed history names the same account. An invitation made by a
  single sign-on group rule has no inviter to show.
- Account security in the web vault shows the account's fingerprint, the same digits as the phone.
- Edits made in the web vault are kept in the item's history.
- A person whose account was taken over by another server can set a first master password there.
- A push says whether something changed or a device asks to sign in. On UnifiedPush it is encrypted
  for the phone; Apple can read that one word for iPhones; the optional relay is always told "sync".

### Changed

- **Emergency access opens only once a warning reached the owner** (a mail that went out, or one of
  their devices that showed the request) and a day has passed since. The contact's page says when it
  is still waiting for that.
- **Adding or removing a sign-in method needs a fresh proof** (passkeys, security keys, authenticator
  apps). A first passkey needs none within five minutes of signing in.
- **A mistyped value in the environment or `kemlock.toml` stops the start and names it.**
- `helm upgrade` refuses persistence off without a shared server key and S3.
- On PostgreSQL and MySQL the backup before a migration is also written when the backup recipient
  was set in the console. If it fails there, the server warns and migrates; with the recipient in the
  environment it stops the start, as before.
- With the SMTP password in the environment, the host can't be changed in the console.
- A sign-in domain whose DNS record is gone is warned about at the first run and lapses three days
  later. Keep the record.
- `KEMLOCK_APNS_TOPIC` defaults to `com.arsslensoft.kemlock`, the iOS app's id in the App Store.
- The icon is the white K on flat blue that the app and the extension use.

### Fixed

- Shared spaces: putting items in collections, inviting, confirming, changing rights, removing people
  and replacing keys. A new browser asks a member to compare a space's fingerprint once, and no
  longer calls the space tampered with.
- Changing the master password and signing out the other devices no longer signs out the device it is
  done on.
- Edits in the web vault no longer show up on the phone as conflicts.
- Re-keying the OPAQUE record needs proof of the current password, and account changes keep the
  versions of the credentials they replace.
- Limits on devices and live connections per account, on the mail that invitations can send, and on
  what a federated peer can make a server store or read.
- Federation: a rotated origin key applies only to the vaults it was learned for, records held for a
  signer apply once it is paired, and a replica refuses a Send it could not carry to its home.
- Push endpoints and tokens stay out of the logs, and the push relay's address is checked before the
  server connects to it.
- Dependency updates, among them ml-kem 0.3.8, Rust 1.100.1 and Node.js 26 for the builds.

### Upgrading

- **The new name: what stays.** The `KEMLOCK_*` settings, your data, data folders and volumes, the
  service, user and container names, the `kemlock-server` and `kemlock-cli` binaries, the names of
  the downloaded files, the Helm chart's name and path and the Home Assistant add-on stay as they
  are. The old image name, `ghcr.io/arsslensoft/kemlock-server`, is still published for now.
- **The new name: what changes.** Move your image to `ghcr.io/arsslensoft/klavidor-server` when you
  update. Releases from this one on are signed as the repository `Arsslensoft/Klavidor-Server`
  instead of `Arsslensoft/Kemlock-Server`: change any signature check or admission policy of yours.
- **Helm with a pinned `image.tag`:** the chart now takes the image from `klavidor-server`, which has
  no 0.4 version. Move the tag (and its digest) to 0.5.0 in the same `helm upgrade`, or keep the old
  name with `--set image.repository=ghcr.io/arsslensoft/kemlock-server`.
- **Proxmox:** a saved copy of `kemlock-lxc.sh` from an earlier release refuses this one, and leaves
  the running version alone. Download the script again. `update` inside a community-scripts
  container needs nothing.
- **Home Assistant:** keep the add-on repository you already added; don't remove it and add the new
  address, which would install a second add-on without your data.
- **Update the server, the app and the extension together.** Old and new versions read each other's
  vaults, but an older app or extension can't add or remove a sign-in method through this server.
- **Update every phone that is in a shared space.** An older app can sync such a space without end
  until the server refuses it, and keeps waking the others.
- **Servers that share a space across two installations are updated together.**
- The deploy files now use the `0.5` image tag. A server on the `0.4` tag stays on 0.4 until you
  change it.
- Database migrations run at start; on SQLite the server keeps a copy of the file first, as before.
  On PostgreSQL and MySQL set a backup recipient, or make a dump, before you update.
- Sign-ins, approvals and changes of address that are half done during the update have to be started
  again. `require_2skd` no longer does anything.
- If you set `KEMLOCK_APNS_TOPIC` to `com.kemlock.app`, change it to the new default or remove it.
- Without mail (SMTP), an owner who uses none of their devices is never warned, so their emergency
  contact gets no access by the timer. Set up mail if it has to work then.
- Behind a proxy, set `KEMLOCK_IP_HEADER`: the limits on sign-in requests count by address.

## [0.4.1] - 2026-12-19

A security and fix release: update from 0.4.0 in place, with no migration.

### Fixed

- The Proxmox container's `update` renames the settings of releases before 0.3.0 in
  `/opt/kemlock-server/.env` (`DOMAIN`, `ROCKET_ADDRESS`, `ROCKET_PORT`, `IP_HEADER`, `LOG_LEVEL`
  and `SSO_*` every time; the other names only when coming from before 0.3.0, and otherwise it
  warns). It also runs when the container is already on the latest release, and restarts the
  service if it changed the file. Until now a container updated from such a release ran on the
  defaults, and every password sign-in failed with "Something went wrong". It saves the old file as
  `.env.before-<version>`.
- Security updates: lettre 0.11.26 (five RustSec advisories, among them header and SMTP command
  injection through line breaks; the server sends its mail through lettre's SMTP transport),
  p521 0.14.1 (a possible private-key leak through its prehash signing) and ecdsa 0.17.1
  (RUSTSEC-2026-0675).
- pgp 0.22.1, which verifies Ed25519 signatures strictly, requires stronger DSA keys and bounds
  the parsing of armor headers.
- Dependency updates: rustls 0.23.48, hyper 1.13.1, keepass 0.18.7 and getrandom 0.4.4; in the web
  vault, Vite 8.4.1, TanStack Router 1.171.0, react-aria-components 1.23.0 and react-hook-form
  7.93.0, among others.

## [0.4.0] - 2026-12-09

Passkeys can go into shared spaces, the security reports arrive, and single sign-on from the
Kemlock app is sealed to the app. **Update the Kemlock app to 0.1.0 with this release; read
"Upgrading" first.**

### Added

- **Passkeys in shared spaces.** A passkey can be moved into a space, and a space has a policy,
  "Members can use shared passkeys", that its Owners can turn off (`noPasskeyUse`). The policy is
  carried in the space chain, served by the API and enforced in federation. The web vault moves a
  passkey into a space after a warning.
- **Security reports.** The web vault's Security hub (in place of Health) reports exposed, reused
  and weak passwords, unsecured websites, missing two-step login, breached sites, old passwords and
  expiring cards, identities and keys, with a port of zxcvbn for strength. The server fetches the breach, two-step login and passkey lists, checks an
  account's proven email against breaches, and records each lookup in the event log.
- **Space reports and change-password requests.** A space's managers see a report of its items,
  and can ask its editors to change a login's password (up to 1,000 open requests per space).
  Admins get an account report, as a page and as CSV, behind step-up.
- **Security keys and account passkeys from the app.** The webauthn connector page makes
  credentials as well as using them, answers the app's callback, and offers a link back to the app
  when the browser does not open it.
- The browser extension's Opera and Safari device types are accepted.

### Changed

- The single sign-on answer for the Kemlock app is sealed to the app's one-time key, so nothing
  else on the device can read it, and its `kemlock://sso` callback must match exactly.
- A refused single sign-on says why in the web vault (email not verified by the provider, domain
  not verified, linking off, no account, and the rest), instead of "Something went wrong", and the
  server logs the reason.

### Fixed

- Signing in with opaque2 no longer tells a taken address from a free one.
- Dependency updates, among them serde 1.0.230 (1.0.229 was yanked), serde_json 1.0.157
  (RUSTSEC-2026-0649, -0650 and -0659), keepass 0.18.5 and sha2 0.11.3.

### Upgrading

- **Update the Kemlock app to 0.1.0 together with the server.** An app from before 0.1.0 can no
  longer finish single sign-on or add a security key through this server: it neither sends the
  one-time key nor reads the sealed answer. The browser extension is not affected.
- **Federation: upgrade every replica before a space turns off "Members can use shared
  passkeys".** A server older than 0.4.0 refuses a space-policies record that carries the setting,
  as for the signed key boxes (`docs/federation.md`).
- With an identity provider that always sends `email_verified: false` (authentik's default email
  mapping does), single sign-on is refused while "Only accept emails the provider has verified" is
  on. Give the provider a mapping that says the address is verified, when the provider's admin sets
  the addresses.
- A database migration adds the space passkey policy; the server applies it at start and keeps a
  copy of the SQLite file first, as before.

## [0.3.0] - 2026-12-04

Kemlock Server now works only with Kemlock's own apps (the Kemlock app, the browser extension and
Amethystora Vault), through the Kemlock API (`/kem/v1`). Support for Bitwarden and Vaultwarden is
removed. **This release breaks things; read "Upgrading" before you update.**

### Removed

- **Bitwarden apps and the Bitwarden API are no longer supported.** The server no longer answers
  `/identity`, `/api` or `/notifications`, so Bitwarden apps, the Bitwarden CLI and any other client
  that spoke that API can't sign in or sync. Bitwarden organization invitations, Bitwarden
  emergency-access invitations, the personal API key and the Bitwarden invitation links go with it.
  The web vault no longer has pages that accept them.
- **The Vaultwarden server migration tool is removed.** The admin console's "Move from Vaultwarden"
  screen, the `kemlock-cli import-vaultwarden` command and the `kemlock-vaultwarden` crate are gone.
  To bring a Vaultwarden vault into Kemlock, use the Kemlock app's "Move from Vaultwarden" (or
  Amethystora Vault's); it reads the items from the old server and writes them to Kemlock as native
  items. A file export from Bitwarden can still be imported as one of the import formats.
- **Compatible accounts are removed.** The "Compatible" account mode, the
  `allow_compatible_signups` and `allow_bitwarden_password_grant` settings, the Bitwarden
  sign-in at `/kem/v1/auth/bitwarden/{start,finish}` and the Compatible-to-Kemlock-only upgrade
  route no longer exist. Every account is a Kemlock account.
- **The Bitwarden push relay is removed**, with the `PUSH_ENABLED`, `PUSH_INSTALLATION_ID`,
  `PUSH_INSTALLATION_KEY`, `PUSH_RELAY_URI` and `PUSH_IDENTITY_URI` settings. Kemlock's own push
  (Apple push, UnifiedPush and the optional Kemlock relay) is unchanged.
- The trash retention setting (`TRASH_AUTO_DELETE_DAYS`, it governed Bitwarden-API items only), the
  Bitwarden invitation auto-accept setting and the `unchained` choice of the outside-changes
  setting.
- The old token key file (`rsa_key.pem` and `rsa_key.pub.pem`) in the data folder is deleted when
  the server starts. Nothing uses it any more.

### Changed

- **Every environment variable the server reads now starts with `KEMLOCK_`.** That covers the
  admin console's settings, the basics (domain, database, data folder, address, port, log level, client
  address header) and the mail and sign-in variables. The `ROCKET_` names are gone (`KEMLOCK_ADDRESS`
  and `KEMLOCK_PORT` replace them). See "Upgrading" for the list, and `docs/self-hosting.md`. The
  server logs one line at start naming any old variable that is still set and the name to use.
- The web vault's devices list lets every device that is not trusted list Trust this device (shown
  off with the reason unless it is this browser).
- `docs/resilience-spec.md` loses its Compatible lockdown and one-way upgrade pillar, and the
  pillars after it are renumbered.

### Upgrading

- **Back up the data folder first. The first start on 0.3.0 deletes data and there is no way back.**
- **Accounts made through the Bitwarden API (Compatible accounts) and all their data are deleted
  when the server first starts on 0.3.0.** That is every vault item, file, Send, device and
  setting of those accounts, and their memberships. Kemlock-only accounts and their data are not
  touched. There is no export step in the server: if the owner of a Compatible account still needs
  its vault, export it from a Bitwarden app, or move it with "Move from Vaultwarden" in the Kemlock
  app, before you update.
- Also deleted, for everyone: items in the old (Bitwarden) item format and their versions, devices
  and refresh tokens of the Bitwarden apps and their pending device approvals, and file Sends in
  the old layout. Recovery codes that existed only from the old import path stop working.
- **Spaces keep going.** A space whose only owner was a deleted account gets the longest-standing
  confirmed admin as its owner (or else its longest-standing confirmed member). A space with no
  confirmed member left is deleted. Changes queued for an Admin's app to sign from the old routes
  stay in the queue, listed as changes of a server admin.
- Files in the attachment folder that deleted rows named stay where they are; a clean-up of the
  data folder can remove them.
- The migration also drops every table and column that held Bitwarden data. Older migrations stay
  as they were.
- Bitwarden apps and the Bitwarden CLI stop working at once. Point people at the Kemlock app.
- **Rename the environment variables you set.** The server no longer reads the old names:

  | Old | New |
  |---|---|
  | `DOMAIN` | `KEMLOCK_DOMAIN` |
  | `DATABASE_URL` | `KEMLOCK_DATABASE_URL` |
  | `DATA_FOLDER` | `KEMLOCK_DATA_FOLDER` |
  | `ROCKET_ADDRESS` | `KEMLOCK_ADDRESS` |
  | `ROCKET_PORT` | `KEMLOCK_PORT` |
  | `LOG_LEVEL` | `KEMLOCK_LOG_LEVEL` |
  | `IP_HEADER` | `KEMLOCK_IP_HEADER` |
  | `SIGNUPS_ALLOWED`, `SIGNUPS_VERIFY`, `SIGNUPS_DOMAINS_WHITELIST`, `INVITATIONS_ALLOWED` | the same with `KEMLOCK_` in front |
  | `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURITY`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_FROM`, `SMTP_FROM_NAME`, `SMTP_TIMEOUT`, `SMTP_ACCEPT_INVALID_CERTS`, `SMTP_ACCEPT_INVALID_HOSTNAMES` | the same with `KEMLOCK_` in front |
  | `SSO_ENABLED`, `SSO_AUTHORITY`, `SSO_CLIENT_ID`, `SSO_CLIENT_SECRET`, `SSO_SCOPES`, `SSO_ALLOW_UNKNOWN_EMAIL_VERIFICATION`, `SSO_SIGNUPS_MATCH_EMAIL` | the same with `KEMLOCK_` in front |
  | `_ENABLE_EMAIL_2FA` | `KEMLOCK_EMAIL_2FA` |
  | `EMAIL_TOKEN_SIZE`, `EMAIL_EXPIRATION_TIME`, `EMAIL_ATTEMPTS_LIMIT` | the same with `KEMLOCK_` in front |
  | `PUSH_ENABLED` | `KEMLOCK_PUSH_RELAY` (off unless you turn it on) |
  | `PUSH_RELAY_URI` | `KEMLOCK_PUSH_RELAY_URL` |
  | `PUSH_IDENTITY_URI`, `PUSH_INSTALLATION_ID`, `PUSH_INSTALLATION_KEY`, `TRASH_AUTO_DELETE_DAYS` | nothing replaces them; remove them |

  The `rocket_address` and `rocket_port` keys of `kemlock.toml` are now `address` and `port`.
  Compose files, systemd units, Helm values, the Unraid, TrueNAS, Proxmox and Home Assistant
  templates in `deploy/` and the Docker image use the new names already.

## [0.2.1] - 2026-12-03

Brings the web vault's key generation level with kemlock-core, the app and the browser extension.
Post-quantum types stay the defaults; classical types are for servers and tools without
post-quantum support, and the form warns about them before a key is made.

### Added

- SSH key generation in the web vault offers ECDSA P-256, RSA 3072 and RSA 4096, made with
  WebCrypto in the browser.
- OpenPGP key generation in the web vault offers Ed25519 + Curve25519, RSA 4096, and GnuPG 2.5's
  Ed25519 + Kyber-768/X25519 (LibrePGP), in the same v4/v5 wire format kemlock-core writes.
- The PGP key form shows each type's not-post-quantum or partly-post-quantum warning before
  generation, like the SSH key form, and names the type it generated.

### Fixed

- OpenPGP v6 key hints and comments cite RFC 9580 (they said RFC 9980).

## [0.2.0] - 2026-12-03

Implements the 5-pillar Post-Breach Cryptographic Resilience specification (`docs/resilience-spec.md`),
NIST Category 5 post-quantum signatures and authentication (`docs/sig2-pq-spec.md`,
`docs/opaque2-pq-spec.md`), and post-quantum vault key generation, hardening Kemlock Server and the
web vault against full server compromise, CI/CD supply-chain attacks, and quantum adversaries.

### Added

- **Category 5 Post-Quantum Signatures & Dual Bundles (`sig2`)**: Hybrid `ML-DSA-87 + Ed25519`
  (`sig2`, `2,624`-byte PK / `64`-byte SK / `4,691`-byte signature) routed via `aws-lc-rs` on
  native builds and `ml-dsa` on FIPS/WASM builds, dual-version `Bundle` (`v1` `3,621` B / `v2`
  `4,261` B) and sealed `private_keys` (`u8(1)` / `u8(2)`), `u8(2)` federation server identity
  store, suite-strict dual verification across manifests, space chains, key boxes, and item writes,
  and monotonic `v2` no-downgrade enforcement.
- **Category 5 Post-Quantum Mutual AKE & 256-bit Secret Key (`opaque2` + `sk2`)**: 256-bit Secret
  Key (`KL2-...`, `69` ASCII chars with 16-bit check tag), `v3` `2SKD` (`HKDF-SHA512`), `opaque2`
  3-KEM mutual AKE over `ML-KEM-1024 + X25519` with tunneled Ristretto255 OPRF and `sig2`-signed
  per-epoch server public keys, `/kem/v2/auth/{register,login}/{start,finish}`, `prelogin`
  negotiation, and `opaque1 -> opaque2` password-change upgrade with strict `2 -> 1` downgrade
  refusal.
- **Post-Quantum OpenPGP/SSH Vault Keys & Cryptographic Health Warnings**: Web vault generation,
  signing, encryption, and decryption for RFC 9580 v6 PQ OpenPGP (`ML-DSA-65+Ed25519` /
  `ML-KEM-768+X25519` and `ML-DSA-87+Ed448` / `ML-KEM-1024+X448`) and PQ OpenSSH
  (`ssh-mldsa65@kemlock.app`, `ssh-mldsa87@kemlock.app`), plus `KeyWarnings` cryptographic health
  advisories across vault items and key pickers.
- **Two-Secret Key Derivation (2SKD, `sk1` + `v2`)**: 128-bit client-side Secret Key
  (`KL1-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXX`, Crockford Base32 + 16-bit check tag) bound via
  HKDF-SHA256 into both OPAQUE (`authSecret`) and `v2` `wrappedRootKey`, persisted via
  `users.secret_key_version` with anti-enumeration `prelogin` defaults, `KEMLOCK_REQUIRE_2SKD`,
  and `1 -> 0` downgrade refusal.
- **Compatible Mode Lockdown & One-Way Upgrade**: `allow_compatible_signups`
  (`KEMLOCK_ALLOW_COMPATIBLE_SIGNUPS`) and `allow_bitwarden_password_grant`
  (`KEMLOCK_ALLOW_BW_PASSWORD_GRANT`) policy flags, plus `POST /kem/v1/account/upgrade-mode/start`
  and `POST /kem/v1/account/upgrade-mode` for atomic `Compatible -> KemlockOnly` upgrade with
  root-key rotation and legacy `bw_accounts` secret erasure.
- **OPRF Epoch Rotation & `OprfSigner` Boundary**: Versioned `opaque_epochs` SQL keyring,
  multi-epoch verification, `kemlock-cli opaque-epoch <list|rotate|purge>`, `rekeyOpaqueEpoch`
  sign-in hints, and online `/kem/v1/account/opaque-epoch/{start,finish}` migration.
- **Web Vault Asset Manifest & Policy**: `dist/web-manifest.json` SHA-256/SHA-384 asset integrity
  manifest emitted by `vite-integrity.ts`, plus global (`KEMLOCK_ALLOW_WEB_VAULT`) and per-account
  (`PATCH /kem/v1/account/profile` `allowWebVault`) toggles blocking `kemlock-web` sessions with
  `urn:kemlock:problem:web-vault-disabled`.
- **Passwordless Passkey PRF Safeguards**: `DELETE /kem/v1/account/password` gated on `KemlockOnly`,
  fresh OPAQUE re-authentication (+ 2FA proof), at least 2 PRF-wrapped passkeys at the current
  `keyVersion`, and a current 2-of-3 Recovery Kit.

## [0.1.8] - 2026-12-02

Fixes UI and UX gaps in the web vault and admin console found after 0.1.7.

### Fixed

- Admin fields put their hint under the input, so inputs side by side stay level (the SMTP password
  and the Bitwarden installation key no longer sit lower than their neighbours).
- Devices & apps badges each device with the APIs the server saw it use, both when it used both:
  Amethystora Vault, which signs in on the Kemlock API too, is no longer shown as "Bitwarden API".
  A trusted device of any kind, Amethystora Vault included, can be taken off trust.
- Server settings name their choices (STARTTLS, TLS, None; Nightly; ...) instead of showing raw
  values, label the chained-space setting, lock an environment-set choice, hold Save while saving,
  keep card buttons as wide as their words, and no longer describe themselves as Vaultwarden's.
- The web vault asks before removing an emergency contact or an SSO domain, signing out every
  other device, unpairing a server and taking another device off trust, and says what signing out
  costs a trusted device.
- Submit buttons that would do nothing (emergency invite, add collection or group, create space)
  are disabled until the form is filled in, and an item edit's Save waits for a change.
- Setup no longer shows a disabled "Send a test email" button.
- Switches and checkboxes are named by their label only, with the hint as their description, and
  admin tables scroll with the keyboard.

## [0.1.7] - 2026-11-30

Closes the 2026-11-29 full-stack security audit findings across the backend and web vault (#54),
fixes Alpine container updates (#53), and updates web and workflow dependencies (#59).

### Security

- **Backend (`KS-1`–`KS-13`):**
  - Stop treating user-mintable `orgInviteToken` as email-verification or closed-signup proof.
  - Filter Bitwarden `OrgMembership` by `spaces_binding_here` and reject foreign federated member records targeting local accounts.
  - Clear `opaque_record` and `wrapped_root_key` on Bitwarden recovery, emergency takeover, and KDF changes.
  - Verify ownership, existence, policy, and quota before streaming multipart uploads, and apply `UNAUTHENTICATED_BODY_LIMIT` on unauthenticated Send/accept routes.
  - Attach `Extension(federated.view)` to `sends_router` so replicas enforce `maxAccess` view limits.
  - Offload Bitwarden Send PBKDF2 to `app.hashing` and enforce per-`/56` rate limits on `send_access`.
  - Enforce disabled, pending-erasure, `RequireSso`, decoy-PBKDF2, and post-2FA `akey` checks in `BitwardenEnrol`.
  - Block `fd00:ec2::/32`, Teredo, and embedded-IPv4 SSRF addresses; bucket anonymous Bitwarden WebSocket limits by `/56` with global socket and token caps.
  - Count authenticated Bitwarden password failures in `BwTryRepo`, wire `Notices` into `ApproveDue`, tighten `SsoSettings::new` defaults and block admin email auto-linking, decompress web assets outside the mutex, and emit `Cache-Control: no-store` on `/kem/v1` and `/admin/v1`.
- **Web vault (`KW-1`–`KW-13`):**
  - Open signed space key boxes before unsigned ones, require explicit confirmation for unanchored unsigned keys, flag unsigned-key items, and reject unsigned items for any `signedOwners` entry.
  - Validate `https:` SSO redirects, release WASM secret handles on forget/error paths, hash clipboard clear values, clear Send link keys/payloads, seal `kemlock-manifests` with `sealLocal`, and guard `restoreSession` and `refresh` epochs.
  - Force `application/octet-stream` blobs, lock immediately on `signOut`, stop camera streams on unmount, warn on 409 conflicts in `NewItem`, defer `revokeObjectURL`, and serialize concurrent step-up prompts.

### Changed

- Updated `@tanstack/react-query` (`5.108.4`), `react-intl` (`12.2.1`), `intl-messageformat` (`12.2.1`), and `zizmorcore/zizmor-action` (`0.9.2`) (#59).

### Fixed

- Proxmox/Alpine container updates (`ct/kemlock-server.sh`) now verify the pinned `build.func` SHA-256 without GNU-only `sha256sum -c --status -`, report Sigstore `tuf-repo-cdn.sigstore.dev` reachability on cosign failure, and document required egress hosts in `deploy/proxmox/README.md` (#53).

## [0.1.6] - 2026-11-29

Account security works on every server, with or without mail (#50). The Kemlock app, the browser
extension and Amethystora Vault answer every second step this server offers from kemlock-core
`df4261e` on.

### Added

- The recovery code is made and shown from the web vault's account security page
  (`POST /kem/v1/account/two-factor/recovery-code`, with a fresh proof). It is made with the first second step, its
  reading is in the event log as `account.recovery_code_shown`, and the account is mailed when mail
  is set up.
- The authenticator app can be turned off from the web vault (`DELETE /kem/v1/account/two-factor/totp`).
- A fresh proof can be the master password (`{"password": {"loginState", "finalization"}}`, a fresh
  OPAQUE login) while no second step is on, so an account on a server without mail can set up its
  first step and its API key.
- `POST /api/accounts/password` changes a Compatible account's master password through the Bitwarden
  API. It ends every session and drops the account's OPAQUE record, so the Kemlock app enrols again.

### Changed

- Sign-in and the security page list only the second steps the server can answer: emailed codes
  follow the mailer as it is now, and YubiKey OTP and Duo rows are never listed. An account whose
  steps are all unlisted signs in with its recovery code.
- The Bitwarden API's two-step routes refuse with "Manage two-step login from the Kemlock web vault"
  for an account enrolled with the Kemlock API that has a second step on, so a master password hash
  alone can no longer read the recovery code or turn a step off.
- Enrolling a Compatible account with the Kemlock API offers the authenticator code and the recovery
  code, and checks the upload before the recovery code is spent.
- The account security page's reads use the `limits.proof` rate bucket.

### Fixed

- On a server without mail, the account security page could not make the recovery code, set up the
  authenticator app or an API key for the Bitwarden CLI: each asked for an emailed code. It now says
  why when the page fails to load, and the text under the recovery code is aligned.
- The SSO end-to-end environment set the sign-in limit above the server's cap of 100, so the limit
  silently stayed at 10.

### Removed

- YubiKey OTP (Yubico cloud) and Duo two-step methods, with `YUBICO_*`, `DUO_*`, `_ENABLE_YUBICO` and
  `_ENABLE_DUO`. Use a YubiKey as a security key (FIDO2). Stored YubiKey and Duo rows are kept but
  never listed or usable, on either API; an account whose only second step was one signs in with its
  recovery code (docs/self-hosting.md, "Moving from Vaultwarden").

## [0.1.5] - 2026-11-27

The fixes of two security audits of 2026-11-26 (#46). Apps must follow the client-visible changes
below; kemlock-core and kemlock-browser are being updated to match.

### Added

- Re-seal keys: an owner or admin of a space with no chain seals its current keys again, signed, so
  the space has no boxes from before keys were signed (`POST /kem/v1/spaces/{id}/reseal`).
- Root-key rotation for spaces, and device-signed item writes.

### Changed

- A member who seals a space key or collection key to someone now signs the box, for spaces with no
  chain, and the server refuses a key without the signature (docs/crypto.md, "Signed key boxes").
  Apps that seal keys must send it. Federated spaces carry the signature in new optional fields, so
  **upgrade every replica before its home**: an older replica refuses those records.
- Ed25519 signatures are verified strictly, and new `sig1` contexts come with new test vectors.
- A write with an old key version is refused with 409 `key-version-stale`.
- The chain POST answers 413, 429 and 408. The policies of a chained space are set through the
  chain; a PUT is 400.
- `/kem/v1/live` closes on any data frame from the client.
- Signing out other devices (`signOutOthers`) is on by default.
- New installs have SSO email linking off and require a verified domain.
- `rsa_key.pem` is no longer archived in backups. A restore rotates it, and it is rotated once after
  this upgrade, so Bitwarden clients sign in again.
- Presigned S3 uploads are off; `KEMLOCK_ATTACHMENT_PRESIGN` is ignored with a warning.
- `IP_HEADER` without trusted proxies is ignored with a warning.
- Federation key rotations are held for the admin by default.
- Every event in the admin event log is worded, instead of shown as its code (#44).

### Fixed

- A second replication run of the same peer could deadlock the federation runner.
- Bitwarden CLI 2026.10 signed itself out after it moved the account to 600,000 PBKDF2 rounds at
  sign-in. That migration now ends no session; any other KDF change ends the other devices'
  sessions at once.
- One account signing in repeatedly could hold the password-hash slots shared by its address, so
  other accounts there got 429.

### Security

- A space member can no longer move, delete or re-key another space's collections and groups by
  their ids, through the Kemlock API or federation.
- Nobody becomes a confirmed member of a space without accepting. A Bitwarden invitation is accepted
  only with the invitee's session or master-password proof, and a foreign space home's policies
  never bind local accounts, so Require SSO cannot lock someone out.
- The web vault verifies the space chain and member confirmations before it seals or opens keys,
  and a key received in an unsigned box is read-only.
- The Vaultwarden import checks that what it writes belongs to the accounts it imports.
- A federated peer can no longer take over account copies from other peers, or stop local writes
  with a clock (HLC) value at the limit.
- An owner or admin removed through the Kemlock API loses Bitwarden admin access too.
- One account can no longer fill the DPoP replay set for everyone, or a chain to its record cap.
- Bitwarden PBKDF2 runs off the async workers behind a gate.
- The Proxmox script pins `build.func` to a commit and its SHA-256, both Proxmox installers pin the
  cosign SHA-256s, and the Home Assistant add-on pins every base image by digest.

## [0.1.4] - 2026-11-26

### Added

- An avatar menu at the top right: Profile, Security, Devices & apps, Admin console for admins,
  About, Lock the vault and Sign out. The admin console has its own, with My Vault, About and
  Sign out.
- A New menu with every item type, each with its own form. Edit opens the same form, filled in.
- The sidebar lists All items and the 12 types with their counts. Each type has its own page.
- A Vault column and filter on All items, every type page, Trash (with "Deleted from") and
  Duplicates.
- Duplicates covers every type and gives a reason for each group. For an item in two places, you
  pick which vault keeps it.
- New item kinds: File (encrypted in the browser and counted against the quota) and Contact (a
  person, with an optional PGP public key).
- Linked items. A link shows on both items, and unlinking either side removes both ends.
- Card numbers are grouped by brand and checked with Luhn, and the brand is found from the number.
- Profile changes your name, your sign-in email and your master password. A new email applies once
  the link sent to it is opened. When two-step is on, the password and email changes ask for its
  code. Accounts that sign in with SSO can't edit their name or email.
- Devices & apps marks trusted Kemlock apps with a shield, and each device has a menu. Connect shows
  the server's public address, with Copy.
- An admin Custom fields page for fields every item can use, with up to 100 fields, and a setting
  for whether people may add their own. Every custom field is optional.

### Changed

- "Code" is now "MFA code" everywhere. The stored kind is still `otp`.
- An item page has one main button, Edit. The other actions are in a ⋯ menu.
- A round lock with a tooltip replaces the "End-to-end encrypted" card.
- Only secure notes take attachments.
- The admin Overview's stats are reworked, and each switch in Server settings has a hint under it.
- Items get new optional members: links, the `file` kind, a contact's person fields and references
  to admin fields. Existing items stay byte for byte. `docs/crypto.md` lists every addition.

### Fixed

- "Confirm it's you" asks only for the second steps the account has set up, and takes a security
  key. An admin whose only second step is a security key can confirm admin changes again.
- Setup makes the passkey that was ticked when the second step is a security key, and saves the key
  as "Security key".
- "Go to the admin console" after setup opens the console instead of the vault.
- When a password or email changes, refresh tokens and the security stamp are rotated, and tokens
  of removed devices are refused.
- A change of email can't show whether another account already has the address.
- Emergency access grants follow an email change.
- Concurrent requests can't undo a password change or a rename.

## [0.1.3] - 2026-11-25

### Added

- An API key for the Bitwarden CLI and scripts, shown and rotated in Account security behind a fresh
  check. Rotating it stops the old one at once.
- Delete account, from the web vault and on the Bitwarden routes as Vaultwarden has them. The last
  owner of an organisation is refused, and the account's copies on paired servers are deleted too.
- A security key or passkey answers the "Confirm it's you" check wherever one is asked.
- File Sends are copied to paired servers, encrypted. A Send with a view limit is opened only on its
  home server.
- Paired servers are checked every `KEMLOCK_FEDERATION_PROBE_SECONDS` (60 by default): online,
  slow, offline, or a key that does not match. "Where your vault is stored" shows what was found.
- Changes waiting for an offline server can be held back from it, per vault, and offered again.
- A detail page for each newer item kind, with secrets masked until shown.
- The Send list marks Sends made from a vault item.
- Scanning the Recovery Kit's QR code works in Firefox.
- The server sends mobile pushes itself. iPhones are pushed to through Apple with your own APNs key
  (`KEMLOCK_APNS_KEY_FILE`, `KEMLOCK_APNS_KEY_ID`, `KEMLOCK_APNS_TEAM_ID`, and optionally
  `KEMLOCK_APNS_TOPIC` and `KEMLOCK_APNS_SANDBOX`); Android phones through UnifiedPush, which needs
  no setting. A push says only "sync now".
- The admin console's Push card shows both, with the hosted relay under them.

### Changed

- Push relays and backups are settings in the admin console, applied without a restart. Their
  secrets are kept sealed and never shown again. `DOMAIN` and `DATA_FOLDER` stay configuration,
  and Server settings shows the address chosen at setup beside the one in use.
- The other ways to sign in are full-width buttons again, one under the other.
- Move from Vaultwarden, Users and peer security follow the settings form layout.
- Each settings group's Save button is named after its group for screen readers.
- Kemlock's hosted push relay is now an optional fallback for iPhones on a server with no Apple key.
  It stays off unless you turn it on.
- A device registers a push token of kind `apns` or `unifiedpush`. `fcm` is no longer accepted (a
  400), and nothing is sent to old `fcm` tokens: Kemlock uses no Firebase.
- `GET /admin/v1/push-relay` also answers `apnsConfigured`, `apnsSandbox` and `unifiedPush`.
- UnifiedPush endpoints must be `https` on port 443 or 8443, an account may register 20 of them, and
  `KEMLOCK_UNIFIEDPUSH_ALLOW_PRIVATE=true` lets the server push to endpoints on a private network
  (a ntfy on your LAN).
- Upgrade all replicas together. A replica still on the previous binary errors on the `unifiedpush`
  push-token rows the new one stores.

### Fixed

- A reload keeps you signed in, and the About dialog returns to the page you were on.
- Admin lists keep focus while you search, and an item's back button returns to the list.
- Locking or signing out also forgets the admin console's recent check.
- Saving one settings group keeps the unsaved edits in the others, and saving a new secret clears
  its field and shows "Saved.".
- Sends are not created twice, deleting one asks first, and forms clear only once saved.
- The Proxmox install no longer stops before the server has printed its setup code.

## [0.1.2] - 2026-11-25

### Added

- Send an item from the vault, of any kind, as a link. It travels as an encrypted text Send, so
  Bitwarden apps still open it as text.
- A "Where to find the setup code" panel on the first setup screen, for each way the server runs.

### Changed

- The Kemlock wordmark, not the app icon, in every header.
- Alerts and banners glow softly in their own colour, as in the mobile app; not with reduced
  motion.
- Settings forms in the admin console and setup: the label above each control, short fields two
  to a row, switches before their label, ranges as placeholders with validation that blocks Save,
  one "Save" per section with "Saved." under its title, and Discard only when something changed.
- Other ways to sign in show as compact tiles; username and password sit side by side.

### Fixed

- Pairing a server takes its full `https://` address, IPv6 included, and a code typed with spaces.

## [0.1.1] - 2026-11-24

### Added

- Web vault
  - Forms to add and edit every kind of item: one-time codes, backup codes, cards, identities,
    SSH keys (made in the browser or pasted), PGP keys, certificates and contacts.
  - Sign-in with SSO, a passkey or an approval from another device, and unlock with an approval.
  - Setup with a security key or a passkey as the admin's second step.
  - Account security sets up passkeys, security keys, YubiKey, Duo, an emailed code and the
    recovery code. A step can be added beside another one after a fresh proof.
  - The Recovery Kit: three printable pieces, any two of which unlock the vault, in the Kemlock
    app's format.
  - The about page names the author and links to the contributors.
- Server
  - Routes for email, YubiKey and Duo two-step setup, security keys, the Recovery Kit and vault
    placement (`GET /kem/v1/placement`).
  - First-run "Server basics" (who may join, the mail server) are saved when setup finishes.
  - `kemlock-cli reset-admin`, with `--promote <email>`.

### Changed

- Removing a second step, and showing the recovery code, need a fresh proof.
- The source code link is on the about page only.

### Fixed

- Items saved from the web vault carry the entry id and epoch-millisecond times the Kemlock app
  reads, so the app shows them and keeps web edits when it syncs.
- The setup screen's passkey and security key choices can be picked.
- A held federation promotion that would take a vault's home from this server.
- Proxmox setup: the setup code, a turned-off Caddy on update, and Alpine settings.

### Security

- An authenticator code works once as a proof, as it does at sign-in.
- The passkey page for the browser extension builds its redirect from the allowlist, never from
  the caller's address.
- The release build installs Zig from a hash-pinned requirements file.

## [0.1.0] - 2026-11-24

The first release.

### Added

- Server
  - One Rust binary (axum, SeaORM) built from clean-architecture crates: domain, application,
    crypto, storage, blob, identity, notifications and federation adapters, and the API crates.
  - SQLite by default, PostgreSQL or MySQL when wanted; migrations run forward at start-up.
  - A first-run setup page protected by a one-time setup code, instead of an admin token.
  - Health endpoints, a `/.well-known/security.txt`, and settings that use Vaultwarden's names.
- Kemlock API
  - Every Kemlock kind of item, with ML-KEM-1024 + X25519 key sharing and ML-DSA-65 + Ed25519
    signatures; the byte formats are in `docs/crypto.md`.
- Bitwarden API
  - Answers as Vaultwarden does, so Bitwarden apps and Amethystora Vault keep syncing; two-step
    login with authenticator apps, security keys, emailed codes, YubiKey and Duo.
  - Bitwarden clients up to 2026.10, including the user key id and minimum KDF steps they take
    at sign-in.
  - Contract tests that replay the traffic of the Kemlock app and Amethystora Vault.
- Migration
  - Import of a Vaultwarden data folder as stored, with nothing decrypted, and importers ported
    from Bitwarden's (see `crates/kemlock-import/NOTICE`).
- Federation
  - Servers copy chosen vaults to each other as ciphertext (`docs/federation.md`), and Kemlock apps
    fall back to a replica when a vault's home server is down.
- Sign-in
  - OpenID Connect SSO without key escrow: a trusted device, an approval from another device or
    the master password opens the vault.
- Web
  - A React and TypeScript web vault and admin console, built into the server binary, with its
    cryptography in WebAssembly in a Web Worker.
- Push
  - A contract with the hosted push relay for closed apps (`docs/push-relay.md`).
- Packaging
  - Multi-arch container images (`ghcr.io/arsslensoft/kemlock-server`) and static binaries for the
    architectures Vaultwarden supports, with a script to rebuild a release and compare it
    (`tools/verify.sh`).
- Quality and security
  - CI with fmt, clippy, tests, `cargo-deny`, `cargo-vet` and `cargo-audit`; fuzzing of the parsers
    of untrusted bytes; cross-implementation test vectors; load and performance tests.
  - A security policy that reports through GitHub security advisories (`SECURITY.md`).
- Project
  - Contributing guide, DCO, code of conduct, governance, maintainers, support page, issue forms,
    a pull request template and code owners.

[Unreleased]: https://github.com/Arsslensoft/Klavidor-Server/compare/v0.5.2...HEAD
[0.5.2]: https://github.com/Arsslensoft/Klavidor-Server/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/Arsslensoft/Klavidor-Server/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/Arsslensoft/Klavidor-Server/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/Arsslensoft/Klavidor-Server/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/Arsslensoft/Klavidor-Server/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/Arsslensoft/Klavidor-Server/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/Arsslensoft/Klavidor-Server/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/Arsslensoft/Klavidor-Server/compare/v0.1.8...v0.2.0
[0.1.8]: https://github.com/Arsslensoft/Klavidor-Server/compare/v0.1.7...v0.1.8
[0.1.7]: https://github.com/Arsslensoft/Klavidor-Server/compare/v0.1.6...v0.1.7
[0.1.6]: https://github.com/Arsslensoft/Klavidor-Server/compare/v0.1.5...v0.1.6
[0.1.5]: https://github.com/Arsslensoft/Klavidor-Server/compare/v0.1.4...v0.1.5
[0.1.4]: https://github.com/Arsslensoft/Klavidor-Server/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/Arsslensoft/Klavidor-Server/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/Arsslensoft/Klavidor-Server/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/Arsslensoft/Klavidor-Server/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/Arsslensoft/Klavidor-Server/releases/tag/v0.1.0
