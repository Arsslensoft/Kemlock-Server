//! The ports use cases call. Adapters implement them; tests use in-memory fakes.
//!
//! Async methods are written as `fn … -> impl Future<Output = …> + Send` so implementers can use
//! `async fn` and use cases stay `Send` for axum. Every method is cancel-safe: a dropped future
//! leaves the store as it was or as it would have been after the call.

use kemlock_domain::spaces::CollectionId;
use kemlock_domain::{
    ChangeId, Device, DeviceId, Email, Item, ItemDraft, ItemId, OpaqueEpoch, OpaqueEpochStatus,
    Owner, Revision, Role, ServerId, User, UserId, UserResilience, VersionVector,
};
use std::future::Future;
use time::OffsetDateTime;
use uuid::Uuid;

/// A buffer wiped when dropped; what `SecretSeal::open` returns.
pub use zeroize::Zeroizing;

/// Why a store call failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    /// An optimistic check failed: the item's stored revision isn't the one the write expected.
    #[error("item {item} changed: stored revision is {current:?}")]
    Conflict {
        item: ItemId,
        current: Option<Revision>,
    },
    /// A unique key is taken (an email, say).
    #[error("already exists")]
    Duplicate,
    /// A write of an item whose id another owner holds. `item` is the id the writer sent; nothing
    /// is said of the item that holds it.
    #[error("the id of item {item} is taken")]
    ItemTaken { item: ItemId },
    #[error("not found")]
    NotFound,
    /// A wrap of the root key was written for a key version that is no longer the account's: the
    /// account replaced its keys, and the writer, which read them earlier, must read them again.
    /// Said under the account's row lock, so a rotation's install is either before the check or
    /// after the write.
    #[error("the account's key version is {current}, not the one the wrap is for")]
    StaleKeyVersion { current: u32 },
    /// A pending change of address predates credential versioning (null epoch/protocol/secret-key
    /// version) or has older credential versions than the account now holds.
    #[error("the pending change of address is stale")]
    EmailChangeStale,
    /// Deleting the passkey would leave an account with no master password and no confirmed SSO
    /// identity with no way to sign in.
    #[error("cannot remove the account's last way to sign in")]
    LastWayIn,
    /// Removing the master password requires at least 2 current PRF passkeys and a current
    /// Recovery Kit; the prerequisite did not hold under the account lock.
    #[error(
        "removing the master password requires at least 2 PRF passkeys and a current Recovery Kit"
    )]
    PasswordlessNotReady,
    /// A space's rules refused a write, checked in the transaction that would have stored it.
    #[error(transparent)]
    Space(kemlock_domain::spaces::SpaceError),
    /// The database or file storage failed; the message is for logs, never for clients.
    #[error("store failure: {0}")]
    Backend(String),
}

/// The wall clock. Use cases never read the system time directly.
pub trait Clock: Send + Sync {
    fn now(&self) -> OffsetDateTime;
}

/// A cryptographically secure random source.
pub trait Random: Send + Sync {
    fn fill(&self, buf: &mut [u8]);

    fn bytes<const N: usize>(&self) -> [u8; N]
    where
        Self: Sized,
    {
        let mut out = [0u8; N];
        self.fill(&mut out);
        out
    }
}

/// This installation's identity and setup state.
pub trait ServerInfo: Send + Sync {
    /// This server's id, made at first start and never changed. Every change it accepts carries it.
    fn server_id(&self) -> ServerId;
}

/// A hold on an account until the link mailed to its address is opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EmailConfirmation {
    pub user: UserId,
    /// When the link was made.
    pub requested_at: OffsetDateTime,
    /// When it stops working.
    pub expires_at: OffsetDateTime,
}

/// A public-key bundle an account has had, with its self-signature, at one key version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredBundle {
    pub key_version: u32,
    pub public_bundle: Vec<u8>,
    pub bundle_signature: Vec<u8>,
}

pub trait UserRepo: Send + Sync {
    fn by_id(&self, id: UserId) -> impl Future<Output = Result<Option<User>, StoreError>> + Send;
    fn by_email(
        &self,
        email: &Email,
    ) -> impl Future<Output = Result<Option<User>, StoreError>> + Send;
    /// Inserts a new account; `Duplicate` when the email is taken.
    fn insert(&self, user: &User) -> impl Future<Output = Result<(), StoreError>> + Send;
    /// Inserts a new account together with its initial resilience settings in one transaction.
    fn insert_with_resilience(
        &self,
        user: &User,
        resilience: UserResilience,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        async move {
            self.insert(user).await?;
            self.set_resilience(user.id, resilience).await
        }
    }
    fn update(&self, user: &User) -> impl Future<Output = Result<(), StoreError>> + Send;
    /// Replaces the account's security stamp and `updated_at`, and nothing else of the row: what a
    /// rotation or a password change wrote a moment ago stays. `NotFound` for no such account. The
    /// default reads and writes in two steps; a store that serves requests concurrently overrides it
    /// with one update of those columns.
    fn set_security_stamp(
        &self,
        id: UserId,
        stamp: Uuid,
        at: OffsetDateTime,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        async move {
            let mut user = self.by_id(id).await?.ok_or(StoreError::NotFound)?;
            user.security_stamp = stamp;
            user.updated_at = at;
            self.update(&user).await
        }
    }
    /// Replaces the account's role and `updated_at`, and nothing else of the row, as
    /// [`UserRepo::set_security_stamp`] does.
    fn set_role(
        &self,
        id: UserId,
        role: Role,
        at: OffsetDateTime,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        async move {
            let mut user = self.by_id(id).await?.ok_or(StoreError::NotFound)?;
            user.role = role;
            user.updated_at = at;
            self.update(&user).await
        }
    }
    /// Stores the account's first keys (`public_bundle`, `bundle_signature`,
    /// `sealed_private_keys`, `key_version` and `updated_at` of `user`) only while the account
    /// still has none (`key_version` 0), in one step: of two callers at once, one gets `Ok` and the
    /// other `Duplicate`. `NotFound` for no such account. The default checks and then writes in
    /// two steps, which is only as good as the store is single-threaded; a store that serves
    /// requests concurrently overrides it with a conditional write.
    fn set_first_keys(&self, user: &User) -> impl Future<Output = Result<(), StoreError>> + Send {
        async move {
            match self.by_id(user.id).await? {
                None => Err(StoreError::NotFound),
                Some(old) if old.key_version != 0 => Err(StoreError::Duplicate),
                Some(mut old) => {
                    old.public_bundle = user.public_bundle.clone();
                    old.bundle_signature = user.bundle_signature.clone();
                    old.sealed_private_keys = user.sealed_private_keys.clone();
                    old.key_version = user.key_version;
                    old.updated_at = user.updated_at;
                    self.update(&old).await
                }
            }
        }
    }
    /// The account's bundle at `key_version`: the current one, or one it had before a key
    /// replacement (docs/crypto.md, "Signed item writes"), for as long as the store keeps them.
    /// `None` for a version the account never had, or one the store no longer holds.
    ///
    /// The default knows only the current bundle, for a store that keeps no history.
    fn bundle_at(
        &self,
        id: UserId,
        key_version: u32,
    ) -> impl Future<Output = Result<Option<StoredBundle>, StoreError>> + Send {
        async move {
            Ok(self
                .by_id(id)
                .await?
                .filter(|u| u.key_version == key_version && !u.public_bundle.is_empty())
                .map(|u| StoredBundle {
                    key_version: u.key_version,
                    public_bundle: u.public_bundle,
                    bundle_signature: u.bundle_signature,
                }))
        }
    }

    /// When the account replaced its bundle at `key_version` with the next version, Unix seconds:
    /// when the keys of that version stopped signing (docs/crypto.md, "Signed item writes"). `None`
    /// for the current version, and for one the store doesn't know the end of.
    ///
    /// The default knows none.
    fn bundle_retired_at(
        &self,
        _id: UserId,
        _key_version: u32,
    ) -> impl Future<Output = Result<Option<i64>, StoreError>> + Send {
        async { Ok(None) }
    }

    /// Every bundle the account has had that the store holds, oldest key version first, the
    /// current one last. The default has only the current one.
    fn bundles_of(
        &self,
        id: UserId,
    ) -> impl Future<Output = Result<Vec<StoredBundle>, StoreError>> + Send {
        async move {
            Ok(self
                .by_id(id)
                .await?
                .filter(|u| u.key_version > 0 && !u.public_bundle.is_empty())
                .map(|u| StoredBundle {
                    key_version: u.key_version,
                    public_bundle: u.public_bundle,
                    bundle_signature: u.bundle_signature,
                })
                .into_iter()
                .collect())
        }
    }

    fn count_admins(&self) -> impl Future<Output = Result<u64, StoreError>> + Send;

    /// Post-breach resilience settings for `id` (`secret_key_version`, `opaque_epoch`, `allow_web_vault`).
    fn resilience(
        &self,
        _id: UserId,
    ) -> impl Future<Output = Result<UserResilience, StoreError>> + Send {
        async { Ok(UserResilience::default()) }
    }

    /// Persists credential resilience settings (`secret_key_version`, `opaque_epoch`,
    /// `auth_protocol_version`) for `id`, without touching `allow_web_vault`.
    fn set_resilience(
        &self,
        _id: UserId,
        _resilience: UserResilience,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        async { Ok(()) }
    }

    /// Reads the stored `opaque2_record` (`users.opaque2_record`), if the account has one.
    fn opaque2_record(
        &self,
        _id: UserId,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, StoreError>> + Send {
        async { Ok(None) }
    }

    /// Sets `users.allow_web_vault` for `id`, returning `false` if the account does not exist.
    fn set_allow_web_vault(
        &self,
        id: UserId,
        allow: bool,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        async move {
            if self.by_id(id).await?.is_none() {
                return Ok(false);
            }
            let mut r = self.resilience(id).await?;
            r.allow_web_vault = allow;
            self.set_resilience(id, r).await?;
            Ok(true)
        }
    }

    /// Removes the master password (`opaque_record = None`, `wrapped_root_key = empty`, new
    /// `security_stamp`), conditional on `before.updated_at` and `before.security_stamp`.
    fn remove_password(
        &self,
        before: &User,
        after: &User,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        async move {
            match self.by_id(before.id).await? {
                Some(cur)
                    if cur.updated_at == before.updated_at
                        && cur.security_stamp == before.security_stamp =>
                {
                    self.update(after).await?;
                    Ok(true)
                }
                _ => Ok(false),
            }
        }
    }
    /// Whether the account may not sign in: an admin disabled it. Sign-in and refresh ask this and issue
    /// nothing to a disabled account.
    fn account_disabled(&self, id: UserId)
    -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Whether this server kept the account after another server stopped sharing it, and no admin
    /// has allowed it since: it gets no new way in (password, passkey, single sign-on).
    fn awaits_admin(&self, _id: UserId) -> impl Future<Output = Result<bool, StoreError>> + Send {
        async { Ok(false) }
    }

    /// Whether the account has at least one confirmed single sign-on identity.
    fn has_confirmed_sso(
        &self,
        _id: UserId,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        async { Ok(false) }
    }

    /// When the account's erasure is due, while one is pending (the deleted-account grace
    /// period). Sign-in and refresh ask this after the credentials check out and
    /// answer that the account is being deleted. A store with no erasure schedule keeps this
    /// default: nothing is pending.
    fn erasure_pending(
        &self,
        id: UserId,
    ) -> impl Future<Output = Result<Option<OffsetDateTime>, StoreError>> + Send {
        let _ = id;
        async { Ok(None) }
    }

    /// Whether the account is held back until the link mailed to its address is opened (the
    /// "verify the email of a new account" setting): it may not sign in or act until then. An
    /// account with no hold is confirmed, as every account is that existed before the setting.
    /// A store with no such holds keeps this default: nothing is held.
    fn email_unconfirmed(
        &self,
        id: UserId,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        let _ = id;
        async { Ok(false) }
    }

    /// Inserts a new account that is held until its link is opened, in one step: the account and
    /// its hold go in together or not at all, so the account is never there unheld. `Duplicate`
    /// when the email is taken. The default inserts and then holds in two steps, which leaves a
    /// moment between them; a store that serves requests concurrently overrides it with a
    /// transaction.
    fn insert_held(
        &self,
        user: &User,
        token_hash: [u8; 32],
        requested_at: OffsetDateTime,
        expires_at: OffsetDateTime,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        async move {
            self.insert(user).await?;
            self.hold_unconfirmed(user.id, token_hash, requested_at, expires_at)
                .await
        }
    }

    /// Like [`insert_held`](Self::insert_held), with initial resilience settings written in the
    /// same transaction.
    fn insert_held_with_resilience(
        &self,
        user: &User,
        resilience: UserResilience,
        token_hash: [u8; 32],
        requested_at: OffsetDateTime,
        expires_at: OffsetDateTime,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        async move {
            self.insert_held(user, token_hash, requested_at, expires_at)
                .await?;
            self.set_resilience(user.id, resilience).await
        }
    }

    /// Holds the account until its link is opened, in place of any hold it had: `token_hash` is
    /// the SHA-256 of the link's token, which stops working at `expires_at`.
    fn hold_unconfirmed(
        &self,
        id: UserId,
        token_hash: [u8; 32],
        requested_at: OffsetDateTime,
        expires_at: OffsetDateTime,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let _ = (id, token_hash, requested_at, expires_at);
        async {
            Err(StoreError::Backend(
                "this store can't hold an account until its email is confirmed".to_owned(),
            ))
        }
    }

    /// The account's hold, if it has one: when its link was made and when it runs out.
    fn confirmation_of(
        &self,
        id: UserId,
    ) -> impl Future<Output = Result<Option<EmailConfirmation>, StoreError>> + Send {
        let _ = id;
        async { Ok(None) }
    }

    /// Spends the link whose token has this SHA-256: the hold is removed and the account is
    /// said. `None` for a link that is unknown, spent or out of time at `now`.
    fn spend_confirmation(
        &self,
        token_hash: [u8; 32],
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<Option<UserId>, StoreError>> + Send {
        let _ = (token_hash, now);
        async { Ok(None) }
    }
}

pub trait DeviceRepo: Send + Sync {
    fn get(&self, id: DeviceId) -> impl Future<Output = Result<Option<Device>, StoreError>> + Send;
    /// Inserts or replaces the device with this id.
    fn upsert(&self, device: &Device) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// [`DeviceRepo::upsert`] for a device signing in at this server itself, with the key it
    /// signed with: a store that federates remembers that the device registered here, which a
    /// device another server listed never did.
    fn register(&self, device: &Device) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.upsert(device)
    }

    fn list(&self, user: UserId) -> impl Future<Output = Result<Vec<Device>, StoreError>> + Send;
    /// Deletes the device, its refresh tokens and any key copy it holds.
    fn remove(&self, id: DeviceId) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// [`remove`](DeviceRepo::remove) for a device someone signed out: a store that federates
    /// records it, so a server that takes a space over can say so to the space's replicas. A
    /// device that goes for another reason (a list another server sent, the device limit) is
    /// removed without a record.
    fn remove_signed_out(
        &self,
        id: DeviceId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.remove(id)
    }

    /// Remembers that an SSO sign-in started this device (what a back-channel logout ends). The
    /// default keeps nothing: a store with no SSO has no logout to serve.
    fn record_sso_session(
        &self,
        session: &crate::sso::SsoSession,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let _ = session;
        async { Ok(()) }
    }

    /// The single sign-on that started the device's session, if one did. The default knows none.
    fn sso_session_of(
        &self,
        id: DeviceId,
    ) -> impl Future<Output = Result<Option<crate::sso::SsoSession>, StoreError>> + Send {
        let _ = id;
        async { Ok(None) }
    }

    /// Forgets which identity signed the device in: a sign-in by another way makes it no longer an
    /// SSO session, and a removed device has none.
    fn forget_sso_session(
        &self,
        id: DeviceId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let _ = id;
        async { Ok(()) }
    }

    /// Clears the device's DPoP key, only while it is still `jkt`, and writes nothing else: a
    /// device removed meanwhile stays removed, and a key a new sign-in bound stays. Ends what the
    /// session had approved too. The default reads and writes in two steps; a store that serves
    /// requests concurrently overrides it with one conditional update.
    fn clear_key(
        &self,
        id: DeviceId,
        jkt: &str,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        async move {
            if let Some(mut device) = self.get(id).await?
                && device.dpop_jkt.as_deref() == Some(jkt)
            {
                device.dpop_jkt = None;
                self.upsert(&device).await?;
            }
            Ok(())
        }
    }

    /// Records that the device was seen at `at`, only while it is still registered with the DPoP
    /// key `jkt`, and says whether it was. A device whose key was cleared meanwhile (a refresh
    /// token used twice, sessions ended everywhere) stays as it is: writing back the whole row a
    /// caller read earlier would put the cleared key back. The default reads and writes in two
    /// steps; a store that serves requests concurrently overrides it with a conditional write.
    fn touch_seen(
        &self,
        id: DeviceId,
        jkt: &str,
        at: OffsetDateTime,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        async move {
            match self.get(id).await? {
                Some(mut device) if device.dpop_jkt.as_deref() == Some(jkt) => {
                    device.last_seen_at = at;
                    self.upsert(&device).await?;
                    Ok(true)
                }
                _ => Ok(false),
            }
        }
    }

    /// Inserts the device, or, when it is there, writes only its name, kind and last-seen time: not
    /// its owner, its DPoP key or when it was made. A sign-in that read the row a moment ago must
    /// not put back a key that a sign-out cleared since. The default reads and writes in two steps;
    /// a store that serves requests concurrently overrides it with one statement.
    fn upsert_description(
        &self,
        device: &Device,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        async move {
            match self.get(device.id).await? {
                Some(mut row) => {
                    row.name.clone_from(&device.name);
                    row.kind = device.kind;
                    row.last_seen_at = device.last_seen_at;
                    self.upsert(&row).await
                }
                None => self.upsert(device).await,
            }
        }
    }

    /// Records that the device was seen at `at`, whatever key it holds, and nothing else of the row:
    /// a caller that read the row earlier must not write back what a sign-out cleared since. A
    /// device that is gone stays gone. The default reads and writes in two steps; a store that
    /// serves requests concurrently overrides it with one conditional write.
    fn touch_last_seen(
        &self,
        id: DeviceId,
        at: OffsetDateTime,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        async move {
            if let Some(mut device) = self.get(id).await? {
                device.last_seen_at = at;
                self.upsert(&device).await?;
            }
            Ok(())
        }
    }
}

/// A refresh token as stored: only its SHA-256, so a database copy can't be replayed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefreshToken {
    pub hash: [u8; 32],
    /// Every rotation of one sign-in shares a family; reusing a used token revokes the family.
    pub family: Uuid,
    pub user: UserId,
    pub device: DeviceId,
    /// The account's security stamp when the token was issued. A refresh is refused once the
    /// account's stamp is another one (a password change ends every session).
    pub security_stamp: Uuid,
    /// When the sign-in this token descends from happened. A rotation carries it forward, so a
    /// refresh never makes a session look newly signed in.
    pub created_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
    pub used_at: Option<OffsetDateTime>,
    /// Stored as the token is used: with the token, it makes the successor (see `Refresh`).
    /// `None` while unused, and on a used token that has no successor to be answered with again.
    pub successor_salt: Option<[u8; 32]>,
}

pub trait TokenRepo: Send + Sync {
    /// Stores a token. `NotFound` when its family was revoked, so a rotation that was racing the
    /// revocation can't leave a live token behind (and when its device is gone). `Duplicate` when
    /// a token of this hash is stored, which is left as it is.
    fn insert(&self, token: &RefreshToken) -> impl Future<Output = Result<(), StoreError>> + Send;
    /// Marks the token used and returns it as it was before, so the caller sees whether it had
    /// been used already. `salt` is stored as its successor's in the same step, only on a first
    /// use. `None` for an unknown hash. A token of a revoked family is returned as used, with no
    /// salt.
    fn take(
        &self,
        hash: [u8; 32],
        now: OffsetDateTime,
        salt: [u8; 32],
    ) -> impl Future<Output = Result<Option<RefreshToken>, StoreError>> + Send;
    /// Reads the token without using it. `None` for an unknown hash.
    fn find(
        &self,
        hash: [u8; 32],
    ) -> impl Future<Output = Result<Option<RefreshToken>, StoreError>> + Send;
    /// Puts another successor in the place of the used token `hash`'s, all of it or nothing: the
    /// successor in place, `retired`, is marked used with no salt (and stored like that when it
    /// hasn't reached the store yet), and the token gets `salt`, with `now` as its time of use.
    /// `false`, and nothing written: the successor has been used, or the token's salt is no
    /// longer `was`.
    fn replace_successor(
        &self,
        hash: [u8; 32],
        was: [u8; 32],
        salt: [u8; 32],
        retired: &RefreshToken,
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;
    /// Ends a family for good: its tokens are deleted and the family is recorded as revoked, so
    /// tokens that reach the store later (`insert`) or that survive some other way (`take`) are
    /// dead too.
    fn revoke_family(&self, family: Uuid) -> impl Future<Output = Result<(), StoreError>> + Send;
    fn revoke_device(
        &self,
        device: DeviceId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
    /// The device's refresh tokens, used or not, so a caller can tell its families apart.
    fn device_tokens(
        &self,
        device: DeviceId,
    ) -> impl Future<Output = Result<Vec<RefreshToken>, StoreError>> + Send;
}

/// One page of a delta sync.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChangePage {
    /// Items (and tombstones) changed after the cursor, in (origin, seq) order, each once at its
    /// latest revision.
    pub items: Vec<Item>,
    /// The cursor after this page.
    pub next: VersionVector,
    /// Whether another page follows.
    pub more: bool,
}

/// One page of a delta sync in which every owner has its own cursor, see
/// [`ItemStore::changes_since_each`]. The next cursor is the caller's to build: each owner's
/// advances by the change ids of that owner's items in `items`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EachPage {
    /// Items (and tombstones) some owner's cursor doesn't cover, in (origin, seq) order across
    /// all owners, each once at its latest revision.
    pub items: Vec<Item>,
    /// Whether another page follows.
    pub more: bool,
}

/// The most ciphertext one page of items carries, so a page of large items neither fills the
/// server's memory nor passes what a client reads in one answer. A page always holds at least one
/// item.
pub const MAX_PAGE_BYTES: u64 = 4 * 1024 * 1024;

/// One page of held items, see [`ItemStore::held_since_each`]: each item comes with the collection it
/// is held in, whose vector its change id advances.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeldPage {
    /// Held items some collection's vector doesn't cover, in (origin, seq) order across all
    /// collections.
    pub items: Vec<(CollectionId, Item)>,
    /// Whether another page follows.
    pub more: bool,
}

impl EachPage {
    /// The first `limit` items of several partial answers, in (origin, seq) order. Each part is
    /// the first items (at most `limit`) of some owners' uncovered items in that order, and
    /// whether it left more out. The first `limit` of all of them is then the first `limit` of
    /// the whole, so the page is a prefix of what remains, which is what lets a cursor advance by
    /// the items of the page and skip nothing.
    pub fn merge(parts: impl IntoIterator<Item = (Vec<Item>, bool)>, limit: u32) -> EachPage {
        let limit = usize::try_from(limit.max(1)).unwrap_or(usize::MAX);
        let mut items = Vec::new();
        let mut more = false;
        for (part, part_more) in parts {
            more |= part_more;
            items.extend(part);
        }
        items.sort_by_key(|i| (i.change.origin, i.change.seq));
        if items.len() > limit {
            items.truncate(limit);
            more = true;
        }
        EachPage { items, more }
    }
}

pub trait ItemStore: Send + Sync {
    fn get(&self, id: ItemId) -> impl Future<Output = Result<Option<Item>, StoreError>> + Send;

    /// The items with these ids that exist, in any order; ids that name nothing are left out.
    ///
    /// The default asks one at a time; an adapter overrides it to ask once.
    fn get_many(
        &self,
        ids: &[ItemId],
    ) -> impl Future<Output = Result<Vec<Item>, StoreError>> + Send {
        async move {
            let mut found = Vec::with_capacity(ids.len());
            for id in ids {
                if let Some(item) = self.get(*id).await? {
                    found.push(item);
                }
            }
            Ok(found)
        }
    }

    /// In one transaction: checks the stored revision is `draft.expected` (else `Conflict`),
    /// takes this server's next sequence number and an HLC time not before the last one, writes
    /// the item and appends the change to the change log. Returns the stored item.
    fn put(&self, draft: ItemDraft) -> impl Future<Output = Result<Item, StoreError>> + Send;

    /// `put` for up to 500 drafts in one transaction: all are stored or none is. A conflict names
    /// the first item that failed.
    fn put_batch(
        &self,
        drafts: Vec<ItemDraft>,
    ) -> impl Future<Output = Result<Vec<Item>, StoreError>> + Send;

    /// Items of `owners` whose latest change `since` doesn't cover, oldest change first, at most
    /// `limit` of them.
    fn changes_since(
        &self,
        owners: &[Owner],
        since: &VersionVector,
        limit: u32,
    ) -> impl Future<Output = Result<ChangePage, StoreError>> + Send;

    /// The newest change of each origin among `owners`' items: what a device that is up to date
    /// holds. Cheap; backs the 304 shortcut.
    fn latest(
        &self,
        owners: &[Owner],
    ) -> impl Future<Output = Result<VersionVector, StoreError>> + Send;

    /// The tombstone horizon of `owners`: purged tombstones of items they own are among the
    /// changes this vector covers, so a cursor of theirs that doesn't dominate it must start a full
    /// sync. Per owner, so one account's purged deletions never force another account to resync.
    fn purged_through(
        &self,
        owners: &[Owner],
    ) -> impl Future<Output = Result<VersionVector, StoreError>> + Send;

    /// [`changes_since`](Self::changes_since) with a cursor of its own for each owner: the items
    /// of each owner that its own vector doesn't cover, oldest change first across all owners, at
    /// most `limit`. A device's cursor holds one vector per owner (`SyncCursor`), so an owner it
    /// has just joined asks from the empty vector and gets its whole history, whatever sequence
    /// numbers the device has seen of other owners.
    ///
    /// The default asks each owner in turn; an adapter overrides it to ask once.
    fn changes_since_each(
        &self,
        owners: &[(Owner, VersionVector)],
        limit: u32,
    ) -> impl Future<Output = Result<EachPage, StoreError>> + Send {
        async move {
            let mut parts = Vec::with_capacity(owners.len());
            for (owner, since) in owners {
                let page = self
                    .changes_since(std::slice::from_ref(owner), since, limit)
                    .await?;
                parts.push((page.items, page.more));
            }
            Ok(EachPage::merge(parts, limit))
        }
    }

    /// The mark the last restore from a backup left, or `None` when there was none. Sync cursors
    /// carry it, and one without it, made before the restore, is refused.
    fn restore_mark(&self) -> impl Future<Output = Result<Option<ServerId>, StoreError>> + Send {
        async { Ok(None) }
    }

    /// [`latest`](Self::latest) for each owner on its own, in the order given.
    fn latest_each(
        &self,
        owners: &[Owner],
    ) -> impl Future<Output = Result<Vec<(Owner, VersionVector)>, StoreError>> + Send {
        async move {
            let mut each = Vec::with_capacity(owners.len());
            for owner in owners {
                each.push((*owner, self.latest(std::slice::from_ref(owner)).await?));
            }
            Ok(each)
        }
    }

    /// [`purged_through`](Self::purged_through) for each owner on its own, in the order given.
    fn purged_each(
        &self,
        owners: &[Owner],
    ) -> impl Future<Output = Result<Vec<(Owner, VersionVector)>, StoreError>> + Send {
        async move {
            let mut each = Vec::with_capacity(owners.len());
            for owner in owners {
                each.push((
                    *owner,
                    self.purged_through(std::slice::from_ref(owner)).await?,
                ));
            }
            Ok(each)
        }
    }

    /// The **held** items (docs/crypto.md, I4) of these collections that the collection's own vector
    /// doesn't cover, oldest change first across all of them, at most `limit`. Every read above
    /// leaves held items out; every confirmed member of the space is sent them from here. The caller
    /// has checked the membership: the store only reads what it is asked.
    ///
    /// The default has none, for a store without held items.
    fn held_since_each(
        &self,
        _collections: &[(CollectionId, VersionVector)],
        _limit: u32,
    ) -> impl Future<Output = Result<HeldPage, StoreError>> + Send {
        async { Ok(HeldPage::default()) }
    }

    /// The newest change of each origin among the held items of each collection, in the order
    /// given: what a device that is up to date with them holds. Backs the 304 shortcut.
    fn held_latest_each(
        &self,
        _collections: &[CollectionId],
    ) -> impl Future<Output = Result<Vec<(CollectionId, VersionVector)>, StoreError>> + Send {
        async { Ok(Vec::new()) }
    }

    /// Whether `owner` accepts signed `kem1` writes only (docs/crypto.md, "The signed-only flag"):
    /// its owner (or a space's owner or admin) asked.
    ///
    /// The default is false, for a store that keeps no such flag.
    fn signed_writes_required(
        &self,
        _owner: Owner,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        async { Ok(false) }
    }

    /// Makes `owner` accept signed writes only, at `at`. Idempotent. Only a request of the owner's
    /// own authority sets it (docs/crypto.md, "The signed-only flag").
    fn require_signed_writes(
        &self,
        _owner: Owner,
        _at: OffsetDateTime,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        async { Ok(()) }
    }

    /// Makes `owner` accept unsigned writes again. Idempotent.
    fn clear_signed_writes(
        &self,
        _owner: Owner,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        async { Ok(()) }
    }

    /// Purges tombstones deleted before `before`, moving each owner's horizon. Returns how many
    /// went.
    fn purge_tombstones(
        &self,
        before: OffsetDateTime,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send;
}

/// A record in the event log (actor, action, target, device, time).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub actor: Option<UserId>,
    pub device: Option<DeviceId>,
    pub action: &'static str,
    pub target: Option<String>,
    pub at: OffsetDateTime,
}

pub trait EventLog: Send + Sync {
    fn record(&self, event: Event) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// Tells an owner's open devices to sync. Carries only "sync now", never what changed.
pub trait Notifier: Send + Sync {
    fn sync_now(&self, owner: Owner, change: ChangeId) -> impl Future<Output = ()> + Send;
}

/// Seals secrets the server itself must read under `server.key` (docs/crypto.md, "Server-side
/// secrets"). `purpose` is bound into the seal, so a value sealed for one purpose never opens
/// as another.
pub trait SecretSeal: Send + Sync {
    fn seal(&self, purpose: &str, value: &[u8]) -> Vec<u8>;
    /// The opened value, wiped when it is dropped: it can be a TOTP secret or a login state.
    fn open(&self, purpose: &str, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError>;
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    /// A message didn't parse, or a proof, tag or signature didn't verify. Deliberately vague.
    #[error("invalid")]
    Invalid,
}

/// The server side of OPAQUE (`opaque1` in docs/crypto.md). Messages are opaque-ke's serialised
/// bytes; the credential identifier is the lower-cased email.
pub trait PasswordAuth: Send + Sync {
    /// Registration, first message: the client's `RegistrationRequest` in, the server's
    /// `RegistrationResponse` out.
    fn registration_response(
        &self,
        credential_id: &[u8],
        request: &[u8],
    ) -> Result<Vec<u8>, CryptoError>;
    /// Registration, last message: the client's `RegistrationUpload` in, the record to store out.
    fn registration_record(&self, upload: &[u8]) -> Result<Vec<u8>, CryptoError>;
    /// Sign-in, first message. `record` is `None` for an unknown account, which still gets a
    /// response indistinguishable from a real one. Returns the server's login state (to keep until
    /// `login_finish`) and the `CredentialResponse` for the client.
    fn login_start(
        &self,
        credential_id: &[u8],
        record: Option<&[u8]>,
        request: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), CryptoError>;
    /// Sign-in, last message: the client's `CredentialFinalization` in; the 64-byte session key
    /// out when the password was right.
    fn login_finish(&self, state: &[u8], finalization: &[u8]) -> Result<Vec<u8>, CryptoError>;

    /// Currently active OPRF epoch for new OPAQUE registrations (`1` on single-epoch setups).
    fn active_epoch(&self) -> u32 {
        1
    }

    /// Evaluates an OPAQUE registration request under a specific server OPRF `epoch`.
    fn registration_response_at(
        &self,
        _epoch: u32,
        credential_id: &[u8],
        request: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.registration_response(credential_id, request)
    }

    /// Starts an OPAQUE login under the server OPRF `epoch` the account's record was created with.
    fn login_start_at(
        &self,
        _epoch: u32,
        credential_id: &[u8],
        record: Option<&[u8]>,
        request: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
        self.login_start(credential_id, record, request)
    }

    /// The server's long-term `sig2` identity public key (2,624 B) that signs `opaque2` epoch keys.
    fn server_sig2_public(&self) -> Option<Vec<u8>> {
        None
    }

    /// Returns `(server_kx1_public (1600 B), server_kx1_sig (4691 B), oprf_suite)` for `epoch`.
    fn opaque2_server_key(&self, _epoch: u32) -> Option<(Vec<u8>, Vec<u8>, u8)> {
        None
    }

    /// Whether `epoch` is loaded for `opaque2` handshakes.
    fn opaque2_has_epoch(&self, epoch: u32) -> bool {
        epoch == self.active_epoch()
    }

    /// Evaluates an `opaque2` registration request (1,664 B) under `epoch`, returning 60 B response.
    fn opaque2_registration_response_at(
        &self,
        _epoch: u32,
        _credential_id: &[u8],
        _request: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        Err(CryptoError::Invalid)
    }

    /// [`Self::opaque2_registration_response_at`] for an address another account has: the request
    /// is opened and the answer sealed for `credential_id` (the address the client asked for), so
    /// the client can't tell it from a free address by its own checks, but the OPRF is evaluated
    /// for `decoy_id`, random bytes, and never for the other account's identifier.
    fn opaque2_registration_response_decoy_at(
        &self,
        _epoch: u32,
        _credential_id: &[u8],
        _decoy_id: &[u8],
        _request: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        Err(CryptoError::Invalid)
    }

    /// Validates a 1,854-byte `opaque2_record` uploaded by a client.
    fn opaque2_registration_record(&self, _upload: &[u8]) -> Result<Vec<u8>, CryptoError> {
        Err(CryptoError::Invalid)
    }

    /// Starts a 3-KEM `opaque2` login under `epoch`, returning `(state (129 B), response (3608 B))`.
    fn opaque2_login_start_at(
        &self,
        _epoch: u32,
        _credential_id: &[u8],
        _record: Option<&[u8]>,
        _request: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
        Err(CryptoError::Invalid)
    }

    /// Verifies the client's 64-byte `client_mac` against `state`, returning the 64-byte `session_key`.
    fn opaque2_login_finish(
        &self,
        _state: &[u8],
        _client_mac: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        Err(CryptoError::Invalid)
    }
}

/// Async isolated OPRF signer boundary (`resilience-spec.md`, Pillar 3.2): allows OPRF evaluation
/// to run inside an isolated process, sidecar, or HSM without exposing the OPRF private seed to
/// the main API memory space.
pub trait OprfSigner: Send + Sync {
    fn oprf_active_epoch(&self) -> impl Future<Output = Result<u32, CryptoError>> + Send;
    fn oprf_registration_response(
        &self,
        epoch: u32,
        credential_id: &[u8],
        request: &[u8],
    ) -> impl Future<Output = Result<Vec<u8>, CryptoError>> + Send;
    fn oprf_login_start(
        &self,
        epoch: u32,
        credential_id: &[u8],
        record: Option<&[u8]>,
        request: &[u8],
    ) -> impl Future<Output = Result<(Vec<u8>, Vec<u8>), CryptoError>> + Send;
}

/// Persistence port for versioned OPRF `ServerSetup` records (`opaque_epochs`).
pub trait OpaqueEpochRepo: Send + Sync {
    fn list_opaque_epochs(
        &self,
    ) -> impl Future<Output = Result<Vec<(OpaqueEpoch, Vec<u8>)>, StoreError>> + Send;
    fn put_opaque_epoch(
        &self,
        epoch: &OpaqueEpoch,
        sealed_setup: &[u8],
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
    #[allow(clippy::type_complexity)]
    fn list_opaque2_epochs(
        &self,
    ) -> impl Future<Output = Result<Vec<(OpaqueEpoch, Option<Vec<u8>>)>, StoreError>> + Send {
        async { Ok(Vec::new()) }
    }
    fn put_opaque2_epoch(
        &self,
        _epoch: u32,
        _sealed_setup: &[u8],
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        async { Ok(()) }
    }
    fn set_opaque_epoch_status(
        &self,
        epoch: u32,
        status: OpaqueEpochStatus,
        retired_at: Option<OffsetDateTime>,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;
    fn delete_opaque_epoch(
        &self,
        epoch: u32,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;
    fn count_users_in_opaque_epoch(
        &self,
        epoch: u32,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send;
}

/// What a Klavidor API access token says. Lives 10 minutes and is bound to a DPoP key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessClaims {
    pub user: UserId,
    pub device: DeviceId,
    /// The device's DPoP key thumbprint (`cnf.jkt`).
    pub jkt: String,
    pub security_stamp: Uuid,
    pub admin: bool,
    /// When the sign-in this session began (the RFC 9068 `auth_time`): a refresh carries it
    /// forward, so it is the age of the last real sign-in, not of this token.
    pub auth_time: OffsetDateTime,
    /// The refresh-token family of the session (`fam`), which tells a device's sessions apart.
    /// `None` in a token issued before tokens carried it.
    pub family: Option<Uuid>,
    pub issued_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}

/// Signs and checks access tokens (Ed25519, compact JWS).
pub trait TokenSigner: Send + Sync {
    fn sign(&self, claims: &AccessClaims) -> String;
    /// Checks the signature and expiry against `now`.
    fn verify(&self, token: &str, now: OffsetDateTime) -> Result<AccessClaims, CryptoError>;
}

/// A two-step method an account has set up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TwoFactorMethod {
    /// An authenticator app (RFC 6238, SHA-1, 6 digits, 30 s).
    Totp,
    /// A WebAuthn security key.
    WebAuthn,
    /// A code sent to an email address.
    Email,
    /// Legacy: a YubiKey OTP checked with Yubico's API. No longer supported
    /// (a YubiKey works as a security key), but the value stays so stored rows still parse; it is
    /// never offered at sign-in.
    YubiKey,
    /// Legacy: Duo's Universal Prompt. No longer supported, but the value
    /// stays so stored rows still parse; it is never offered at sign-in.
    Duo,
}

impl TwoFactorMethod {
    /// The name the Klavidor API and the store use.
    pub fn as_str(self) -> &'static str {
        match self {
            TwoFactorMethod::Totp => "totp",
            TwoFactorMethod::WebAuthn => "webauthn",
            TwoFactorMethod::Email => "email",
            TwoFactorMethod::YubiKey => "yubikey",
            TwoFactorMethod::Duo => "duo",
        }
    }

    /// The method named `name`, as [`TwoFactorMethod::as_str`] spells it.
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "totp" => Some(TwoFactorMethod::Totp),
            "webauthn" => Some(TwoFactorMethod::WebAuthn),
            "email" => Some(TwoFactorMethod::Email),
            "yubikey" => Some(TwoFactorMethod::YubiKey),
            "duo" => Some(TwoFactorMethod::Duo),
            _ => None,
        }
    }
}

/// One enrolment. The secret is sealed under `server.key`, with the method's own purpose (`"totp"`, `"webauthn"`, or the `two_step` ones).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TwoFactor {
    pub user: UserId,
    pub method: TwoFactorMethod,
    pub sealed_secret: Vec<u8>,
    pub enabled: bool,
    pub created_at: OffsetDateTime,
}

/// What [`TwoFactorRepo::update_method`] writes back after reading an account's row for a method.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TwoFactorWrite {
    /// Leave the stored row as it is.
    Keep,
    /// Insert or replace the row with this value.
    Put(TwoFactor),
    /// Delete the row.
    Remove,
}

pub trait TwoFactorRepo: Send + Sync {
    fn list(&self, user: UserId)
    -> impl Future<Output = Result<Vec<TwoFactor>, StoreError>> + Send;
    /// Inserts or replaces the user's enrolment of that method.
    fn put(&self, two_factor: &TwoFactor) -> impl Future<Output = Result<(), StoreError>> + Send;
    /// Reads the account's enrolment of `method`, passes it to `edit`, and applies the returned
    /// [`TwoFactorWrite`] atomically. A store that serves requests concurrently overrides this
    /// under the account's row lock (`begin_locked`), so concurrent read-modify-write callers
    /// (such as security-key sign-ins, registrations and removals) serialize instead of
    /// overwriting each other's changes.
    ///
    /// The default runs `list` followed by `put` or `remove`, which is only as good as the store
    /// is single-threaded.
    fn update_method<R, E, F>(
        &self,
        user: UserId,
        method: TwoFactorMethod,
        edit: F,
    ) -> impl Future<Output = Result<R, E>> + Send
    where
        F: FnOnce(Option<TwoFactor>) -> Result<(TwoFactorWrite, R), E> + Send,
        R: Send,
        E: From<StoreError> + Send,
    {
        async move {
            let current = self
                .list(user)
                .await
                .map_err(E::from)?
                .into_iter()
                .find(|t| t.method == method);
            let (write, out) = edit(current)?;
            match write {
                TwoFactorWrite::Keep => {}
                TwoFactorWrite::Put(row) => self.put(&row).await.map_err(E::from)?,
                TwoFactorWrite::Remove => self.remove(user, method).await.map_err(E::from)?,
            }
            Ok(out)
        }
    }
    /// Replaces the account's enrolment of `to.method` with `to`, only while its sealed secret is
    /// still `from`, and says whether it did. A caller that read an enrolment, then writes a
    /// change of its own (sealing a seed to the account, turning the method on), must not undo
    /// what happened in between: a removal, or a new enrolment with another secret. The default
    /// reads and writes in two steps; a store that serves requests concurrently overrides it with
    /// a conditional write.
    fn replace_if_sealed(
        &self,
        from: &[u8],
        to: &TwoFactor,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        async move {
            let held = self
                .list(to.user)
                .await?
                .into_iter()
                .any(|t| t.method == to.method && t.sealed_secret == from);
            if held {
                self.put(to).await?;
            }
            Ok(held)
        }
    }
    /// Records `step` as the newest accepted step of the user's TOTP enrolment, atomically, only
    /// if it is newer than the one recorded. `false` means the step is at or before the last
    /// accepted one (or there is no TOTP enrolment): the code is a replay and must be refused.
    fn accept_totp_step(
        &self,
        user: UserId,
        step: u64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;
    fn remove(
        &self,
        user: UserId,
        method: TwoFactorMethod,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// Checks two-step codes.
pub trait Totp: Send + Sync {
    /// The time step (RFC 6238 counter) `code` is valid for with `secret` at `now`, allowing one
    /// 30-second step either side; `None` when it is valid for none. Callers refuse a step that
    /// was used already, so a code can't be replayed within its window.
    fn verify_step(&self, secret: &[u8], code: &str, now: OffsetDateTime) -> Option<u64>;

    /// Whether `code` is valid for `secret` at `now`, allowing one 30-second step either side.
    fn verify(&self, secret: &[u8], code: &str, now: OffsetDateTime) -> bool {
        self.verify_step(secret, code, now).is_some()
    }
}
