//! The space chain in the unlocked session (`docs/crypto.md`, "Space chain").
//!
//! A space's keys, members, roles, grants and key versions come from its chain, which this module
//! verifies with the same verifier the server uses (`kemlock_crypto::space_chain`), and never from
//! the server's lists. What it keeps, per space, is the **verified state**: so what the page is
//! told about a space (and what the worker then does with keys) can't be anything but what the
//! chain gave.
//!
//! - `Session::verify_space_chain_known` verifies the records the server served against the anchor the
//!   page kept (and against the head this unlock already verified, so a server can't roll the
//!   chain back within a session), keeps the state, and returns a view of it for the page.
//! - First contact: a chain that verifies is only consistent. Until the person compared the
//!   fingerprint of the anchor person (or the chain is the account's own: it made it, or its key
//!   signed a `rekey`), the state is **not trusted**: no key of the space is opened or sealed.
//!   [`Session::accept_first_contact`] says the comparison matched.
//! - [`Session::open_chain_key`] opens a key at the chain's current version only, under
//!   `open_key`'s checks (the version, the commitment's digest, the box's `aad`, the key check).
//! - A space that has a chain, or whose served chain was refused, refuses the older, unchained
//!   operations (`open_space`, `seal_space_key_to` and the rest in `spaces.rs`): a page that
//!   skipped the chain can't open or seal a key the chain doesn't vouch for.

use std::collections::BTreeMap;

use kemlock_crypto::{
    bundle::{Bundle, fingerprint_groups},
    kem1,
    keys::SecretKey,
    owner::Owner,
    space_chain::{
        self as sc, Anchor, Body, Hash, Id, KeyRef, Record, SignedRecord, State, Status,
        client::{FirstContact, SealListEntry, anchor_person, open_key},
        verify_chain,
    },
};
use serde::{Deserialize, Serialize};

use crate::{b64, error::Error, ids, session::Session};

/// A record as the server serves it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WireIn {
    pub(crate) entry: String,
    pub(crate) signature: String,
    #[serde(default)]
    pub(crate) cosignature: Option<String>,
}

/// What a device keeps for a space: the `seq` and `epoch` of the last record it accepted and the
/// link of every record from `seq` 0 to it (base64url).
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AnchorIn {
    seq: u64,
    epoch: u32,
    links: Vec<String>,
    /// The confirmed Owners of the state the page accepted at `seq`, each with the hash of their
    /// bundle, when the page kept them: a `fence` that parts the chain from the anchor is taken only
    /// when an Owner of these signed it with that bundle's key, or the page holds the promotion it
    /// names. The view of a verified chain gives them (`anchorOwners`). An anchor kept before they
    /// were given has none, and then no fence is vouched for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    owners: Option<Vec<AnchorOwnerIn>>,
    /// Promotion records the page holds and verified: the new home's id and the hash of the record.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    promotions: Vec<PromotionIn>,
}

/// An Owner kept with an anchor: their id (uuid text) and `SHA-256` of their bundle (base64url).
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AnchorOwnerIn {
    id: String,
    bundle: String,
}

/// A promotion record the page holds and verified.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PromotionIn {
    /// The new home's server id (uuid text).
    home: String,
    /// `SHA-256` of the promotion record's envelope (base64url).
    promotion: String,
}

impl AnchorIn {
    fn to_anchor(&self) -> Result<Anchor, Error> {
        let links = self
            .links
            .iter()
            .map(|link| -> Result<Hash, Error> {
                b64::decode(link)?
                    .try_into()
                    .map_err(|_: Vec<u8>| Error::Invalid)
            })
            .collect::<Result<Vec<Hash>, Error>>()?;
        let owners = self
            .owners
            .as_ref()
            .map(|owners| {
                owners
                    .iter()
                    .map(|owner| -> Result<(Id, Hash), Error> {
                        Ok((
                            ids::parse_uuid(&owner.id)?,
                            b64::decode(&owner.bundle)?
                                .try_into()
                                .map_err(|_: Vec<u8>| Error::Invalid)?,
                        ))
                    })
                    .collect::<Result<BTreeMap<Id, Hash>, Error>>()
            })
            .transpose()?;
        let promotions = self
            .promotions
            .iter()
            .map(|p| -> Result<(Id, Hash), Error> {
                Ok((
                    ids::parse_uuid(&p.home)?,
                    b64::decode(&p.promotion)?
                        .try_into()
                        .map_err(|_: Vec<u8>| Error::Invalid)?,
                ))
            })
            .collect::<Result<Vec<(Id, Hash)>, Error>>()?;
        Ok(Anchor {
            seq: self.seq,
            epoch: self.epoch,
            links,
            owners,
            promotions,
        })
    }
}

/// An entry of the server's seal hash list for a record (`G5`).
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct SealListIn {
    bundle_version: u32,
    key: String,
    member: String,
    seal_hash: String,
    version: u32,
}

/// What a verified chain holds for one space in this unlock.
pub(crate) struct HeldChain {
    pub(crate) state: State,
    /// The link of every record, from `seq` 0: the anchor to store.
    links: Vec<Hash>,
    /// Whether first contact is done: the page's anchor was there, the chain is this account's own,
    /// or the person compared the fingerprint.
    pub(crate) trusted: bool,
    contact: ContactOut,
    divergence: Option<u64>,
    /// The view as JSON, made once when the state changes: the page asks for it on every read of
    /// the space, and the state doesn't change between them.
    json: String,
    /// What the chain says of the members it took out (`formers`).
    former: BTreeMap<Id, Former>,
}

impl HeldChain {
    /// Makes the JSON of the view again, for the account `me`.
    fn refresh(&mut self, me: &Id) -> Result<(), Error> {
        self.json = serde_json::to_string(&view_of(self, me)).map_err(|_| Error::Invalid)?;
        Ok(())
    }
}

/// What the chain says of a member who could write once and may not any more, taken out or left
/// without edit, for their signature on the space's manifest (kemlock-core's `space_state.dart`).
struct Former {
    /// The bundle they had while they could write: it only verifies what they signed then.
    bundle: Bundle,
    /// Whether they ever lost edit on their last collection, or were removed holding it.
    writer: bool,
    /// Set once the space key was replaced after that: for each collection then in the space, the
    /// first key version made by the replacement or after it. The server takes a manifest again
    /// from then on, and a later removal that marks the keys again changes nothing of it.
    replaced: Option<BTreeMap<Id, u32>>,
}

/// Whether `member` has edit on a collection.
fn writes(state: &State, member: &Id) -> bool {
    state
        .collections
        .keys()
        .any(|c| state.access(member, c).is_some_and(|rights| rights.edit))
}

/// The former writers and the members taken out, read off the records of a chain `verify_chain` has
/// just accepted.
fn formers(space: &Id, chain: &[SignedRecord]) -> BTreeMap<Id, Former> {
    let mut state = State::empty();
    let mut out: BTreeMap<Id, Former> = BTreeMap::new();
    for signed in chain {
        // Every record was checked a moment ago: replaying it costs no signature.
        let Ok(applied) = state.apply_stored(space, signed) else {
            break;
        };
        let next = applied.state;
        for (id, before) in &state.members {
            let Some(after) = next.members.get(id) else {
                continue;
            };
            if before.status != Status::Removed && after.status == Status::Removed {
                let wrote = before.bundle.is_some() && writes(&state, id);
                let existing = out.remove(id);
                let writer = existing.as_ref().is_some_and(|f| f.writer);
                // One who lost their last edit earlier stays the former writer they were then.
                let replaced = if wrote {
                    None
                } else {
                    existing.as_ref().and_then(|f| f.replaced.clone())
                };
                let bundle = if wrote || !writer {
                    before.bundle.clone().or(existing.map(|f| f.bundle))
                } else {
                    existing.map(|f| f.bundle)
                };
                if let Some(bundle) = bundle {
                    out.insert(
                        *id,
                        Former {
                            bundle,
                            writer: wrote || writer,
                            replaced,
                        },
                    );
                }
            } else if after.status == Status::Confirmed
                && writes(&state, id)
                && !writes(&next, id)
                && let Some(bundle) = &after.bundle
            {
                // The manifest they signed last may be the only one the space has.
                out.insert(
                    *id,
                    Former {
                        bundle: bundle.clone(),
                        writer: true,
                        replaced: None,
                    },
                );
            }
        }
        if state.head.is_some() && next.space.key_version > state.space.key_version {
            let since: BTreeMap<Id, u32> = next
                .collections
                .iter()
                .map(|(id, collection)| {
                    let rotated = state
                        .collections
                        .get(id)
                        .is_none_or(|before| collection.key_version > before.key_version);
                    let first = collection.key_version + u32::from(!rotated);
                    (*id, first)
                })
                .collect();
            for former in out.values_mut() {
                if former.writer && former.replaced.is_none() {
                    former.replaced = Some(since.clone());
                }
            }
        }
        state = next;
    }
    out
}

// ---- what the page is told ---------------------------------------------------------------------

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Refused {
    ok: bool,
    reason: &'static str,
    seq: Option<u64>,
}

impl Refused {
    fn new(reason: &'static str, seq: Option<u64>) -> Refused {
        Refused {
            ok: false,
            reason,
            seq,
        }
    }
}

#[derive(Serialize)]
#[serde(untagged)]
pub(crate) enum Verdict {
    View(Box<ChainView>),
    Refused(Refused),
}

#[derive(Serialize)]
struct HeadOut {
    seq: u64,
    /// The head's link, base64url.
    link: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MemberOut {
    id: String,
    role: &'static str,
    custom: Vec<&'static str>,
    status: &'static str,
    invited_by: String,
    /// The chain's bundle of the member, base64url; absent until they are confirmed.
    #[serde(skip_serializing_if = "Option::is_none")]
    bundle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bundle_version: Option<u32>,
    /// The fingerprint of that bundle, as 12 groups of 5 digits.
    #[serde(skip_serializing_if = "Option::is_none")]
    fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    confirmed_by: Option<String>,
    /// The `seq` of the record that confirmed them.
    #[serde(skip_serializing_if = "Option::is_none")]
    confirmed_seq: Option<u64>,
    /// The `seq` of their last `rekey`: nobody compared the new fingerprint.
    #[serde(skip_serializing_if = "Option::is_none")]
    rekey_seq: Option<u64>,
    /// The `seq` of a `confirm` of this member, already confirmed, under a newer bundle that the
    /// member did not sign for: the page asks for the new fingerprint to be compared.
    #[serde(skip_serializing_if = "Option::is_none")]
    reconfirmed_seq: Option<u64>,
    /// Of a member taken out or left without edit (kept if they join again): the bundle they had,
    /// whether they could edit a collection, and whether the space key was replaced since.
    #[serde(skip_serializing_if = "Option::is_none")]
    former_bundle: Option<String>,
    former_writer: bool,
    former_replaced: bool,
    /// With `formerReplaced`: per collection, the first key version made after they could write.
    #[serde(skip_serializing_if = "Option::is_none")]
    replaced_keys: Option<BTreeMap<String, u32>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SpaceOut {
    key_version: u32,
    marked: bool,
    name_hash: String,
    name_version: u32,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CollectionOut {
    id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    parent: Option<String>,
    key_version: u32,
    marked: bool,
    name_hash: String,
    name_version: u32,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GroupOut {
    id: String,
    members: Vec<String>,
    name_hash: String,
    name_version: u32,
}

#[derive(Serialize)]
struct GrantOut {
    collection: String,
    grantee: String,
    permission: &'static str,
}

/// The master password rules of a policy set, as the record spells them.
#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct MasterPasswordRules {
    pub(crate) enforce_on_login: bool,
    pub(crate) min_complexity: u8,
    pub(crate) min_length: u8,
    pub(crate) require_lower: bool,
    pub(crate) require_numbers: bool,
    pub(crate) require_special: bool,
    pub(crate) require_upper: bool,
}

/// The session timeout of a policy set: `action` is `none`, `lock` or `log-out`.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SessionTimeoutRule {
    pub(crate) action: String,
    pub(crate) minutes: u32,
}

/// The policy set of the space, as the chain's last `policies` record gave it.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PoliciesOut {
    account_recovery: bool,
    always_show_email: bool,
    central_ownership: bool,
    disable_export: bool,
    disable_send: bool,
    duplicate_matching: bool,
    master_password: MasterPasswordRules,
    no_card_items: bool,
    no_passkey_use: bool,
    no_pin_unlock: bool,
    require_sso: bool,
    session_timeout: SessionTimeoutRule,
    single_space: bool,
    two_step: bool,
}

impl From<&sc::Policies> for PoliciesOut {
    fn from(p: &sc::Policies) -> PoliciesOut {
        let mp = &p.master_password;
        PoliciesOut {
            account_recovery: p.account_recovery,
            always_show_email: p.always_show_email,
            central_ownership: p.central_ownership,
            disable_export: p.disable_export,
            disable_send: p.disable_send,
            duplicate_matching: p.duplicate_matching,
            master_password: MasterPasswordRules {
                enforce_on_login: mp.enforce_on_login,
                min_complexity: mp.min_complexity,
                min_length: mp.min_length,
                require_lower: mp.require_lower,
                require_numbers: mp.require_numbers,
                require_special: mp.require_special,
                require_upper: mp.require_upper,
            },
            no_card_items: p.no_card_items,
            no_passkey_use: p.no_passkey_use,
            no_pin_unlock: p.no_pin_unlock,
            require_sso: p.require_sso,
            session_timeout: SessionTimeoutRule {
                action: p.session_timeout.action.as_str().to_owned(),
                minutes: p.session_timeout.minutes,
            },
            single_space: p.single_space,
            two_step: p.two_step,
        }
    }
}

/// A key of the space, and what this account holds of it.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct KeyOut {
    /// `space` or `collection:<uuid>`.
    key: String,
    /// The key's current version in the chain.
    version: u32,
    marked: bool,
    /// The `seq` of the record that committed this account's seal of that version, when it did.
    #[serde(skip_serializing_if = "Option::is_none")]
    seal_seq: Option<u64>,
    /// Whether the commitment covers more than this account, so its seal hash list is needed.
    needs_list: bool,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct OwnerOut {
    id: String,
    fingerprint: String,
}

/// What the person does on first contact.
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ContactOut {
    /// `self` (nothing to compare), `compare` (compare `fingerprint` with `person`'s) or `pick`
    /// (pick one of `owners` and compare with them).
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    person: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fingerprint: Option<String>,
    owners: Vec<OwnerOut>,
}

/// An Owner as the page keeps them with an anchor.
#[derive(Serialize)]
struct AnchorOwnerOut {
    id: String,
    /// `SHA-256` of the Owner's bundle, base64url.
    bundle: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ChainView {
    ok: bool,
    /// Whether the space has a chain at all. A space with none is as it was before chains.
    chained: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    head: Option<HeadOut>,
    epoch: u32,
    /// The link of every record, base64url: what the page stores as its anchor.
    links: Vec<String>,
    /// The confirmed Owners of the state with the hash of their bundle: stored with the anchor, so
    /// a later unlock can tell a `fence` signed by an Owner it removed, or by an old key of one
    /// who has since rekeyed, from one signed by an Owner's current key.
    anchor_owners: Vec<AnchorOwnerOut>,
    /// Whether first contact is done, so keys may be opened.
    trusted: bool,
    /// What to compare, while `trusted` is false.
    #[serde(skip_serializing_if = "Option::is_none")]
    first_contact: Option<ContactOut>,
    /// The `seq` of the `fence` where the chain parted from the page's anchor, when it did.
    #[serde(skip_serializing_if = "Option::is_none")]
    divergence: Option<u64>,
    members: Vec<MemberOut>,
    space: SpaceOut,
    collections: Vec<CollectionOut>,
    groups: Vec<GroupOut>,
    grants: Vec<GrantOut>,
    keys: Vec<KeyOut>,
    policies: PoliciesOut,
}

fn uuid(id: &Id) -> String {
    sc::uuid_text(id)
}

fn text_of(hash: &Hash) -> String {
    b64::encode(hash)
}

/// The view of a verified state for the page, from the point of view of account `me`.
fn view_of(held: &HeldChain, me: &Id) -> ChainView {
    let state = &held.state;
    let members = state
        .members
        .iter()
        .map(|(id, m)| MemberOut {
            id: uuid(id),
            role: m.role.as_str(),
            custom: m.custom.iter().map(|p| p.as_str()).collect(),
            status: match m.status {
                Status::Invited => "invited",
                Status::Confirmed => "confirmed",
                Status::Removed => "removed",
            },
            invited_by: uuid(&m.invited_by),
            bundle: m.bundle.as_ref().map(|b| b64::encode(&b.to_bytes())),
            bundle_version: m.bundle.as_ref().map(|b| b.key_version),
            fingerprint: m.bundle.as_ref().map(Bundle::fingerprint_text),
            confirmed_by: m.confirmation.as_ref().map(|c| uuid(&c.by)),
            confirmed_seq: m.confirmation.as_ref().map(|c| c.seq),
            rekey_seq: m.rekey_seq,
            reconfirmed_seq: m.reconfirmed_seq,
            former_bundle: held
                .former
                .get(id)
                .map(|f| b64::encode(&f.bundle.to_bytes())),
            former_writer: held.former.get(id).is_some_and(|f| f.writer),
            former_replaced: held.former.get(id).is_some_and(|f| f.replaced.is_some()),
            replaced_keys: held
                .former
                .get(id)
                .and_then(|f| f.replaced.as_ref())
                .map(|since| since.iter().map(|(c, v)| (uuid(c), *v)).collect()),
        })
        .collect();
    let keys = state
        .keys()
        .into_iter()
        .map(|key| {
            let version = state.key_version(&key).unwrap_or(0);
            let seal = state.seals.get(&(key, version, *me));
            let alone = seal
                .and_then(|s| state.commitments.get(&(key, version, s.seq)))
                .is_some_and(|c| c.recipients.len() == 1);
            KeyOut {
                key: key.text(),
                version,
                marked: state.key_marked(&key),
                seal_seq: seal.map(|s| s.seq),
                needs_list: seal.is_some() && !alone,
            }
        })
        .collect();
    ChainView {
        ok: true,
        chained: true,
        head: state.head.map(|h| HeadOut {
            seq: h.seq,
            link: text_of(&h.link),
        }),
        epoch: state.epoch,
        links: held.links.iter().map(text_of).collect(),
        anchor_owners: state
            .owners()
            .iter()
            .map(|(id, bundle)| AnchorOwnerOut {
                id: uuid(id),
                bundle: text_of(bundle),
            })
            .collect(),
        trusted: held.trusted,
        first_contact: (!held.trusted).then(|| held.contact.clone()),
        divergence: held.divergence,
        members,
        space: SpaceOut {
            key_version: state.space.key_version,
            marked: state.space.marked,
            name_hash: text_of(&state.space.name_hash),
            name_version: state.space.name_version,
        },
        collections: state
            .collections
            .iter()
            .map(|(id, c)| CollectionOut {
                id: uuid(id),
                parent: c.parent.as_ref().map(uuid),
                key_version: c.key_version,
                marked: c.marked,
                name_hash: text_of(&c.name_hash),
                name_version: c.name_version,
            })
            .collect(),
        groups: state
            .groups
            .iter()
            .map(|(id, g)| GroupOut {
                id: uuid(id),
                members: g.members.iter().map(uuid).collect(),
                name_hash: text_of(&g.name_hash),
                name_version: g.name_version,
            })
            .collect(),
        grants: state
            .grants
            .iter()
            .map(|((collection, grantee), permission)| GrantOut {
                collection: uuid(collection),
                grantee: grantee.text(),
                permission: permission.as_str(),
            })
            .collect(),
        keys,
        policies: PoliciesOut::from(&state.policies),
    }
}

/// The view of a space with no chain.
fn unchained() -> ChainView {
    ChainView {
        ok: true,
        chained: false,
        head: None,
        epoch: 0,
        links: Vec::new(),
        anchor_owners: Vec::new(),
        trusted: true,
        first_contact: None,
        divergence: None,
        members: Vec::new(),
        space: SpaceOut {
            key_version: 0,
            marked: false,
            name_hash: String::new(),
            name_version: 0,
        },
        collections: Vec::new(),
        groups: Vec::new(),
        grants: Vec::new(),
        keys: Vec::new(),
        policies: PoliciesOut::from(&sc::Policies::default()),
    }
}

// ---- first contact -----------------------------------------------------------------------------

/// The `seq` of the last record each account signed, and of the last `invite` of `me`.
fn signers(chain: &[SignedRecord], me: &Id) -> (BTreeMap<Id, u64>, Option<u64>) {
    let mut last = BTreeMap::new();
    let mut invited = None;
    for signed in chain {
        let Ok(record) = Record::parse(&signed.entry) else {
            continue;
        };
        last.insert(record.by, record.seq);
        if let Body::Invite { member, .. } = &record.body
            && member == me
        {
            invited = Some(record.seq);
        }
    }
    (last, invited)
}

/// What the person does: compare with the inviter or confirmer, nothing when the chain is this
/// account's own or holds a record it signed since it was confirmed, or pick a confirmed Owner who signed a record since this account was admitted.
fn contact_of(
    state: &State,
    me: &Id,
    own_bundle: &[u8],
    last_signed: &BTreeMap<Id, u64>,
    invited_seq: Option<u64>,
) -> ContactOut {
    let own_listed = state
        .confirmed(me)
        .and_then(|m| m.bundle.as_ref())
        .is_some_and(|b| b.to_bytes() == own_bundle);
    // This account's own key signed a record after the one that confirmed it, on a chain it had
    // checked then: nobody else can make such a chain, whoever is still in the space.
    let own_signed = own_listed
        && state
            .confirmed(me)
            .and_then(|m| m.confirmation.as_ref())
            .zip(last_signed.get(me))
            .is_some_and(|(confirmed, signed)| *signed > confirmed.seq);
    let pick = || {
        let admitted = state.members.get(me).map_or(0, |m| match m.status {
            Status::Invited => invited_seq.unwrap_or(0),
            _ => m.confirmation.as_ref().map_or(0, |c| c.seq),
        });
        ContactOut {
            kind: "pick",
            person: None,
            fingerprint: None,
            owners: state
                .members
                .iter()
                .filter(|(id, m)| {
                    *id != me
                        && m.status == Status::Confirmed
                        && m.role == sc::Role::Owner
                        && last_signed.get(*id).is_some_and(|seq| *seq >= admitted)
                })
                .filter_map(|(id, m)| {
                    m.bundle.as_ref().map(|b| OwnerOut {
                        id: uuid(id),
                        fingerprint: b.fingerprint_text(),
                    })
                })
                .collect(),
        }
    };
    match anchor_person(state, me) {
        // The chain's own key for this account must be the one this browser holds, or the chain
        // vouches for nothing: a server can put its own bundle under any account id.
        contact if own_signed || (own_listed && contact == FirstContact::SelfVouched) => {
            ContactOut {
                kind: "self",
                person: None,
                fingerprint: None,
                owners: Vec::new(),
            }
        }
        FirstContact::SelfVouched | FirstContact::PickOwner => pick(),
        FirstContact::Compare(person) => ContactOut {
            kind: "compare",
            person: Some(uuid(&person.person)),
            fingerprint: Some(fingerprint_groups(&person.fingerprint).join(" ")),
            owners: Vec::new(),
        },
    }
}

/// Whether the chain's bundle for this account (`listed`) is someone else's key in its place: it
/// is at this account's key version or a newer one, and isn't the bundle this browser holds. One
/// at an older version is a bundle this account has since replaced, which a `rekey` moves on from.
fn takes_my_place(listed_version: u32, listed: &[u8], own_version: u32, own: &[u8]) -> bool {
    listed_version >= own_version && listed != own
}

fn own_bundle_bytes(session: &Session) -> Result<Vec<u8>, Error> {
    let unlocked = session.unlocked()?;
    let (kx_private, sig_private) = unlocked.private.as_ref().ok_or(Error::Locked)?;
    Ok(Bundle {
        account_id: unlocked.account_id,
        key_version: unlocked.key_version,
        kx1_public: kx_private.public_key()?,
        sig_public: sig_private.public_key()?,
    }
    .to_bytes())
}

// ---- what this browser keeps for itself --------------------------------------------------------

/// The child of the user key that seals what this browser keeps locally for the account (the
/// anchors of chains it verified, the members whose fingerprints a person compared).
pub(crate) const LOCAL_STORE_LABEL: &str = "kemlock/v1/local-store";
/// The `kem1` kind of a locally kept value.
pub(crate) const LOCAL_KIND: &str = "local-store";

/// The id a local value is bound to: the first 16 bytes of the SHA-256 of its label, so a value
/// sealed under one label doesn't open under another.
pub(crate) fn local_id(label: &str) -> [u8; 16] {
    let hash = kemlock_crypto::hash::sha256(label.as_bytes());
    let mut id = [0u8; 16];
    id.copy_from_slice(&hash[..16]);
    id
}

impl Session {
    /// Seals a value this browser keeps for the unlocked account (`kem1`, under a child of the
    /// account's user key, bound to the label and the account), so what sits in IndexedDB is not
    /// something a script or the server can write or read.
    pub(crate) fn seal_local(&self, label: &str, text: &[u8]) -> Result<Vec<u8>, Error> {
        let unlocked = self.unlocked()?;
        let key = unlocked.root.user_key()?.child(LOCAL_STORE_LABEL)?;
        Ok(kem1::seal_item(
            &key,
            &local_id(label),
            1,
            LOCAL_KIND,
            &Owner::user(unlocked.account_id),
            text,
        )?)
    }

    /// Opens a value `seal_local` sealed, for this account and this label only.
    pub(crate) fn open_local(&self, label: &str, sealed: &[u8]) -> Result<Vec<u8>, Error> {
        let unlocked = self.unlocked()?;
        let key = unlocked.root.user_key()?.child(LOCAL_STORE_LABEL)?;
        let plain = kem1::open_item(
            &key,
            &local_id(label),
            1,
            LOCAL_KIND,
            &Owner::user(unlocked.account_id),
            sealed,
        )?;
        Ok(plain.to_vec())
    }
}

// ---- the operations ----------------------------------------------------------------------------

impl Session {
    /// Verifies the chain the server served for `space` ("Verification"), against the page's
    /// `anchor` and the head this unlock already verified, and keeps the state when it verifies.
    ///
    /// A refusal is a [`Verdict::Refused`] with the spec's reason and the `seq`, not an error: the
    /// page shows the space as "can't be checked". Anything the page sent that isn't well formed
    /// is an error. An empty chain is a space with no chain, unless the anchor says there was one.
    ///
    /// `known_chained` states whether this account already knows `space` to have a chain (from local
    /// or synced vault state): serving an empty
    /// chain for such a space is refused as `"rolled back"` and closes the space to unchained key
    /// operations.
    pub(crate) fn verify_space_chain_known(
        &mut self,
        space: &Id,
        wire: &[WireIn],
        anchor: Option<&AnchorIn>,
        known_chained: bool,
    ) -> Result<Verdict, Error> {
        let had_chain = self.unlocked()?.spaces.chains.contains_key(space);
        let verdict = self.verify_inner(space, wire, anchor, known_chained)?;
        // A chain the server served and the verifier refused is still a chain: the space stays
        // closed to the unchained operations, so a page can't fall back on keys the server names.
        let unlocked = self.unlocked_mut()?;
        match &verdict {
            Verdict::Refused(_) => {
                unlocked.spaces.refused.insert(*space);
                // Whatever was opened for it is no longer vouched for.
                unlocked.spaces.drop_keys(space);
            }
            Verdict::View(_) => {
                unlocked.spaces.refused.remove(space);
                // Keys opened before the space had a chain were opened outside it: the chain's
                // own come back through `open_chain_key`.
                if !had_chain && unlocked.spaces.chains.contains_key(space) {
                    unlocked.spaces.drop_keys(space);
                }
            }
        }
        Ok(verdict)
    }

    fn verify_inner(
        &mut self,
        space: &Id,
        wire: &[WireIn],
        anchor: Option<&AnchorIn>,
        known_chained: bool,
    ) -> Result<Verdict, Error> {
        let own = own_bundle_bytes(self)?;
        let me = self.unlocked()?.account_id;
        let mut chain = Vec::with_capacity(wire.len());
        for (i, record) in wire.iter().enumerate() {
            match SignedRecord::from_wire(
                &record.entry,
                &record.signature,
                record.cosignature.as_deref(),
            ) {
                Ok(signed) => chain.push(signed),
                Err(reason) => {
                    return Ok(Verdict::Refused(Refused::new(
                        reason.as_str(),
                        u64::try_from(i).ok(),
                    )));
                }
            }
        }

        let given = anchor.map(AnchorIn::to_anchor).transpose()?;
        let unlocked = self.unlocked_mut()?;
        let before = unlocked.spaces.chains.get(space);
        // The head this unlock verified is an anchor too: a server can't roll a chain back or fork
        // it between two reads in one session.
        let held_anchor = before.and_then(|held| {
            held.state.head.map(|head| Anchor {
                seq: head.seq,
                epoch: held.state.epoch,
                links: held.links.clone(),
                owners: Some(held.state.owners()),
                promotions: Vec::new(),
            })
        });
        let mut effective = match (given.as_ref(), held_anchor) {
            // The held head is further along: it carries the promotions the page gave.
            (Some(a), Some(mut h)) if h.seq > a.seq => {
                h.promotions.clone_from(&a.promotions);
                Some(h)
            }
            (Some(a), _) => Some(a.clone()),
            (None, h) => h,
        };
        // An anchor the page kept without its Owners takes them from the state this unlock holds at
        // the same record, when it holds one.
        if let (Some(anchor), Some(held)) = (effective.as_mut(), before)
            && anchor.owners.is_none()
            && held.state.head.is_some_and(|head| head.seq == anchor.seq)
            && held.links == anchor.links
        {
            anchor.owners = Some(held.state.owners());
        }
        let previously_trusted = before.is_some_and(|held| held.trusted);

        let verified = match verify_chain(space, &chain, effective.as_ref()) {
            Ok(verified) => verified,
            Err(error) => {
                return Ok(Verdict::Refused(Refused::new(
                    error.reason.as_str(),
                    error.seq,
                )));
            }
        };
        if verified.state.head.is_none() {
            // A space whose served chain was refused, or that the account already knows to have a
            // chain (locally or from its synced personal-vault state), has a chain: serving it
            // nothing now is not "no chain", it is the chain taken back.
            if unlocked.spaces.refused.contains(space) || known_chained {
                return Ok(Verdict::Refused(Refused::new("rolled back", None)));
            }
            return Ok(Verdict::View(Box::new(unchained())));
        }

        // The chain's bundle for this account, at the key version this account is at, is this
        // account's own key: another one means someone else's key is in the account's place.
        if let Some(listed) = verified
            .state
            .confirmed(&me)
            .and_then(|m| m.bundle.as_ref())
            && takes_my_place(
                listed.key_version,
                &listed.to_bytes(),
                unlocked.key_version,
                &own,
            )
        {
            return Ok(Verdict::Refused(Refused::new("own keys", None)));
        }

        let (last_signed, invited_seq) = signers(&chain, &me);
        let contact = contact_of(&verified.state, &me, &own, &last_signed, invited_seq);
        let trusted = given.is_some() || previously_trusted || contact.kind == "self";
        let mut held = HeldChain {
            state: verified.state,
            links: verified.links,
            trusted,
            contact,
            divergence: verified.divergence,
            json: String::new(),
            former: formers(space, &chain),
        };
        held.refresh(&me)?;
        let view = view_of(&held, &me);
        unlocked.spaces.chains.insert(*space, held);
        Ok(Verdict::View(Box::new(view)))
    }

    /// The view of the chain this unlock holds for `space`, as JSON, when it does. It is kept
    /// from when the state last changed, not made again on every read.
    pub(crate) fn space_chain_view(&self, space: &Id) -> Result<Option<String>, Error> {
        let unlocked = self.unlocked()?;
        Ok(unlocked
            .spaces
            .chains
            .get(space)
            .map(|held| held.json.clone()))
    }

    /// The person compared the fingerprint of the anchor person and it matched: the chain is
    /// trusted from now on in this unlock, and keys of the space may be opened and sealed.
    pub(crate) fn accept_first_contact(&mut self, space: &Id) -> Result<(), Error> {
        let unlocked = self.unlocked_mut()?;
        let me = unlocked.account_id;
        let held = unlocked
            .spaces
            .chains
            .get_mut(space)
            .ok_or(Error::Invalid)?;
        held.trusted = true;
        held.refresh(&me)
    }

    /// Forgets the chain this unlock verified for `space`, with its keys: the person accepted the
    /// shorter chain of a server restored from a backup, so the next one read is verified on its
    /// own and waits for first contact again. The space stays closed until it verifies.
    pub(crate) fn forget_space_chain(&mut self, space: &Id) -> Result<(), Error> {
        let unlocked = self.unlocked_mut()?;
        unlocked.spaces.chains.remove(space);
        unlocked.spaces.drop_keys(space);
        unlocked.spaces.refused.insert(*space);
        Ok(())
    }

    /// Opens the space key or a collection key of a chained space at the chain's current version,
    /// and keeps it. `served_version` and `sealed` are what the server served for this account;
    /// `list` is the server's seal hash list for the record that committed the seal, when the
    /// commitment covers more than this account.
    pub(crate) fn open_chain_key(
        &mut self,
        space: &Id,
        key: &KeyRef,
        served_version: u32,
        sealed: &[u8],
        list: Option<&[SealListEntry]>,
    ) -> Result<(), Error> {
        let unlocked = self.unlocked_mut()?;
        if unlocked.spaces.refused.contains(space) {
            return Err(Error::Invalid);
        }
        let held = unlocked.spaces.chains.get(space).ok_or(Error::Invalid)?;
        if !held.trusted {
            return Err(Error::Invalid);
        }
        let (kx_private, _) = unlocked.private.as_ref().ok_or(Error::Locked)?;
        let version = held.state.key_version(key).ok_or(Error::Invalid)?;
        let secret = open_key(
            &held.state,
            space,
            &unlocked.account_id,
            kx_private,
            key,
            served_version,
            sealed,
            list,
        )
        .map_err(|_| Error::Invalid)?;
        let opened = SecretKey::from_bytes(&secret);
        match key {
            KeyRef::Space => {
                unlocked.spaces.spaces.insert((*space, version), opened);
            }
            KeyRef::Collection(collection) => {
                unlocked
                    .spaces
                    .collections
                    .insert((*space, *collection, version), opened);
            }
        }
        Ok(())
    }
}

/// The server's seal hash list entries of one key version, as `open_key` takes them, in ascending
/// order of member.
pub(crate) fn seal_list(
    entries: &[SealListIn],
    key: &KeyRef,
    version: u32,
) -> Result<Vec<SealListEntry>, Error> {
    let mut out = Vec::new();
    for entry in entries {
        if entry.version != version || KeyRef::parse(&entry.key) != Some(*key) {
            continue;
        }
        let member = ids::parse_uuid(&entry.member)?;
        let hash: Hash = b64::decode(&entry.seal_hash)?
            .try_into()
            .map_err(|_: Vec<u8>| Error::Invalid)?;
        out.push((member, entry.bundle_version, hash));
    }
    out.sort_by_key(|(member, _, _)| *member);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_anchor_reads_and_refuses_what_is_not_a_link() {
        let good = AnchorIn {
            seq: 1,
            epoch: 1,
            links: vec![b64::encode(&[7u8; 32]), b64::encode(&[8u8; 32])],
            owners: None,
            promotions: Vec::new(),
        };
        let anchor = good.to_anchor().expect("an anchor");
        assert_eq!(anchor.seq, 1);
        assert_eq!(anchor.links, vec![[7u8; 32], [8u8; 32]]);
        let short = AnchorIn {
            seq: 0,
            epoch: 1,
            links: vec![b64::encode(&[7u8; 31])],
            owners: None,
            promotions: Vec::new(),
        };
        assert_eq!(short.to_anchor().map(|_| ()), Err(Error::Invalid));
        let junk = AnchorIn {
            seq: 0,
            epoch: 1,
            links: vec!["not base64!".to_owned()],
            owners: None,
            promotions: Vec::new(),
        };
        assert_eq!(junk.to_anchor().map(|_| ()), Err(Error::Invalid));
    }

    #[test]
    fn a_seal_list_keeps_one_key_version_in_member_order() {
        let entry = |member: &str, key: &str, version: u32, byte: u8| SealListIn {
            bundle_version: 1,
            key: key.to_owned(),
            member: member.to_owned(),
            seal_hash: b64::encode(&[byte; 32]),
            version,
        };
        let b = "00000000-0000-4000-8000-00000000000b";
        let a = "00000000-0000-4000-8000-00000000000a";
        let entries = [
            entry(b, "space", 2, 2),
            entry(a, "space", 2, 1),
            entry(a, "space", 1, 9),
            entry(a, "collection:00000000-0000-4000-8000-0000000000c1", 2, 8),
        ];
        let list = seal_list(&entries, &KeyRef::Space, 2).expect("a list");
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].0[15], 0x0a);
        assert_eq!(list[1].0[15], 0x0b);
        assert_eq!(list[0].2, [1u8; 32]);
        let bad = [entry("not-a-uuid", "space", 2, 1)];
        assert_eq!(seal_list(&bad, &KeyRef::Space, 2), Err(Error::Invalid));
    }

    #[test]
    fn a_bundle_at_my_version_or_a_newer_one_that_isn_t_mine_takes_my_place() {
        let mine = [1u8, 2, 3];
        let other = [9u8, 9, 9];
        assert!(!takes_my_place(2, &mine, 2, &mine));
        assert!(takes_my_place(2, &other, 2, &mine));
        // A newer version can't be the bundle I hold, so it is refused whatever its bytes.
        assert!(takes_my_place(3, &other, 2, &mine));
        assert!(!takes_my_place(3, &mine, 2, &mine));
        // An older one is one I replaced since.
        assert!(!takes_my_place(1, &other, 2, &mine));
    }

    #[test]
    fn a_local_value_is_bound_to_its_label() {
        assert_ne!(local_id("anchor/a"), local_id("anchor/b"));
        assert_eq!(local_id("anchor/a"), local_id("anchor/a"));
        assert!(kem1::is_valid_kind(LOCAL_KIND));
    }

    #[test]
    fn a_refusal_names_its_reason_and_seq() {
        let json = serde_json::to_string(&Verdict::Refused(Refused::new("forked", Some(3))))
            .expect("json");
        assert_eq!(json, r#"{"ok":false,"reason":"forked","seq":3}"#);
    }

    #[test]
    fn a_space_with_no_chain_is_not_chained() {
        let json = serde_json::to_string(&Verdict::View(Box::new(unchained()))).expect("json");
        assert!(json.contains(r#""ok":true"#));
        assert!(json.contains(r#""chained":false"#));
        assert!(json.contains(r#""trusted":true"#));
    }
}
