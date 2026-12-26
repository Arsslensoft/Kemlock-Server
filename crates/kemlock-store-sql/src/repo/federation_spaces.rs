//! `SpaceMirror` on `SqlStore`: a space's home-only state as home records carry it.
//!
//! At the home the snapshot reads the space the way `SpaceRepo::load` does, keeps only the
//! confirmed members (the ones whose accounts a replica holds), and adds the collection keys sealed
//! to each of them and the policies. At a replica each record becomes one `SpaceChanges`, applied
//! in one transaction: an upsert of its entity, with the grants of a collection and the key copies
//! of a member replaced as a set, or the removal of an entity that is gone.

use super::federation_wiring::unclaimed;
use crate::error::StoreResult;
use crate::store::SqlStore;
use crate::tables::space_tables::{collections, groups};
use kemlock_app::policies::PolicyRepo;
use kemlock_app::ports::{StoreError, UserRepo};
use kemlock_app::spaces::{SpaceChanges, SpaceRepo};
use kemlock_domain::spaces::{CollectionId, Grantee, GroupId, MemberState, SpaceState};
use kemlock_domain::{Owner, SpaceId, UserId};
use kemlock_federation::extra::MemberStore;
use kemlock_federation::home::Policy;
use kemlock_federation::ports::VaultRepo;
use kemlock_federation::spaces::{PolicyState, SpaceMirror, SpaceRecord, SpaceSnapshot};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use std::collections::BTreeSet;
use time::OffsetDateTime;
use uuid::Uuid;

impl SqlStore {
    /// Whether `user` is an un-federated local account that a foreign home of `space` has no
    /// authority to enroll or grant access to.
    ///
    /// A local account (exists in `users` and is not a copy another server speaks for) is allowed in
    /// a foreign space's replicated records only when:
    /// - it is already a member of `space` locally (e.g. after a failover where this server was
    ///   previously the home of `space`), or
    /// - its personal vault is federated to the space's home server (cross-server membership).
    async fn is_unauthorized_local_target(
        &self,
        space: SpaceId,
        state: &SpaceState,
        user: UserId,
    ) -> Result<bool, StoreError> {
        if UserRepo::by_id(self, user).await?.is_none() {
            return Ok(false);
        }
        if self.is_foreign_copy(user).await? {
            return Ok(false);
        }
        if state.members.iter().any(|m| m.user == user) {
            return Ok(false);
        }
        let Some(space_fed) = VaultRepo::get_vault(self, Owner::Space(space)).await? else {
            return Ok(false);
        };
        if space_fed.home == self.origin() {
            return Ok(false);
        }
        // An account kept here when that server stopped sharing it, and shared again.
        if MemberStore::kept_from(self, user).await? == Some(space_fed.home) {
            let claimed = !UserRepo::by_id(self, user)
                .await?
                .is_some_and(|account| unclaimed(&account));
            if claimed {
                tracing::warn!(%space, %user, "a space shared again leaves out a person whose account this server keeps as its own: they have a password here, or are an admin");
            }
            return Ok(claimed);
        }
        let personal = VaultRepo::get_vault(self, Owner::User(user)).await?;
        let federated_to_home = personal.is_some_and(|v| {
            v.policy == Policy::Federated
                && (v.home == space_fed.home || v.replicas.contains(&space_fed.home))
        });
        Ok(!federated_to_home)
    }
}

impl SpaceMirror for SqlStore {
    async fn space_snapshot(&self, space: SpaceId) -> Result<Option<SpaceSnapshot>, StoreError> {
        let Some(mut state) = SpaceRepo::load(self, space).await? else {
            return Ok(None);
        };
        state.members.retain(|m| m.state == MemberState::Confirmed);
        let confirmed: BTreeSet<UserId> = state.members.iter().map(|m| m.user).collect();
        for group in &mut state.groups {
            group.members.retain(|u| confirmed.contains(u));
        }
        state.grants.retain(|g| match g.grantee {
            Grantee::Member(user) => confirmed.contains(&user),
            Grantee::Group(_) => true,
        });
        let mut key_copies = Vec::new();
        for member in &state.members {
            let copies = SpaceRepo::key_copies(self, space, member.user).await?;
            if !copies.is_empty() {
                key_copies.push((member.user, copies));
            }
        }
        let stored = PolicyRepo::space_policies(self, space).await?;
        let policies = stored.updated_at.map(|at| PolicyState {
            policies: stored.policies.clone(),
            updated_by: stored.updated_by,
            updated_at: Some(at),
        });
        let held = self.read_held(space).await?;
        Ok(Some(SpaceSnapshot {
            state,
            key_copies,
            policies,
            held,
        }))
    }

    async fn chain_records_after(
        &self,
        space: SpaceId,
        after: Option<u64>,
    ) -> Result<Vec<kemlock_federation::chain::ChainWire>, StoreError> {
        self.chain_wire_after(space, after).await
    }

    async fn apply_chain_record(
        &self,
        space: SpaceId,
        record: &kemlock_federation::chain::ChainWire,
    ) -> Result<(), StoreError> {
        self.keep_chain_wire(space, record).await
    }

    async fn ids_held_elsewhere(
        &self,
        space: SpaceId,
        collections: &[CollectionId],
        groups: &[GroupId],
    ) -> Result<bool, StoreError> {
        if !collections.is_empty() {
            let ids: Vec<Uuid> = collections.iter().map(|c| c.0).collect();
            let taken = collections::Entity::find()
                .filter(collections::Column::Id.is_in(ids))
                .filter(collections::Column::SpaceId.ne(space.0))
                .one(self.writer())
                .await
                .store()?;
            if taken.is_some() {
                return Ok(true);
            }
        }
        if !groups.is_empty() {
            let ids: Vec<Uuid> = groups.iter().map(|g| g.0).collect();
            let taken = groups::Entity::find()
                .filter(groups::Column::Id.is_in(ids))
                .filter(groups::Column::SpaceId.ne(space.0))
                .one(self.writer())
                .await
                .store()?;
            if taken.is_some() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn apply_space_record(
        &self,
        space: SpaceId,
        record: &SpaceRecord,
    ) -> Result<(), StoreError> {
        let mut changes = SpaceChanges::new(space);
        match record {
            SpaceRecord::Space(row) => {
                changes.space = Some(row.clone());
                return if SpaceRepo::load(self, space).await?.is_some() {
                    self.write_changes(changes, false).await
                } else {
                    SpaceRepo::create(self, changes).await
                };
            }
            SpaceRecord::Held(items) => return self.replace_held(space, items).await,
            SpaceRecord::Policies(p) => {
                // A chained space's policies are the chain's: the home's own settings row, which no
                // chain record backs, is not what a replica enforces. They come from the chain.
                if self.space_has_chain(space).await? {
                    return self.project_policies_of(space).await.map(|_| ());
                }
                let by = p.updated_by.unwrap_or(UserId(Uuid::nil()));
                let at = p.updated_at.unwrap_or(OffsetDateTime::UNIX_EPOCH);
                return PolicyRepo::put_space_policies(self, space, &p.policies, by, at).await;
            }
            _ => {}
        }
        let Some(state) = SpaceRepo::load(self, space).await? else {
            tracing::warn!(%space, "a space record arrived before its space: ignored");
            return Ok(());
        };
        match record {
            SpaceRecord::Member(m) => {
                if self
                    .is_unauthorized_local_target(space, &state, m.user)
                    .await?
                {
                    tracing::warn!(%space, user = %m.user, "rejected federated space member targeting an un-federated local account");
                    return Ok(());
                }
                changes.members.push(m.clone());
            }
            SpaceRecord::MemberGone(user) => changes.members_removed.push(*user),
            SpaceRecord::Group(g) => {
                let mut group = g.clone();
                let mut kept = BTreeSet::new();
                for u in group.members {
                    if self.is_unauthorized_local_target(space, &state, u).await? {
                        tracing::warn!(%space, user = %u, "dropped un-federated local account from federated space group");
                    } else {
                        kept.insert(u);
                    }
                }
                group.members = kept;
                changes.groups.push(group);
            }
            SpaceRecord::GroupGone(g) => changes.groups_removed.push(*g),
            SpaceRecord::Collection { collection, grants } => {
                let mut filtered = Vec::with_capacity(grants.len());
                for grant in grants {
                    if let Grantee::Member(u) = grant.grantee
                        && self.is_unauthorized_local_target(space, &state, u).await?
                    {
                        tracing::warn!(%space, user = %u, "dropped federated collection grant targeting an un-federated local account");
                        continue;
                    }
                    filtered.push(*grant);
                }
                for old in state
                    .grants
                    .iter()
                    .filter(|g| g.collection == collection.id)
                {
                    if !filtered.iter().any(|g| g.grantee == old.grantee) {
                        changes.grants_removed.push((collection.id, old.grantee));
                    }
                }
                changes.collections.push(collection.clone());
                changes.grants.extend(filtered);
            }
            SpaceRecord::CollectionGone(c) => changes.collections_removed.push(*c),
            SpaceRecord::Keys { user, copies } => {
                if self
                    .is_unauthorized_local_target(space, &state, *user)
                    .await?
                {
                    tracing::warn!(%space, %user, "rejected federated space key copies targeting an un-federated local account");
                    return Ok(());
                }
                for old in SpaceRepo::key_copies(self, space, *user).await? {
                    if !copies.iter().any(|c| c.collection == old.collection) {
                        changes.key_copies_removed.push((old.collection, *user));
                    }
                }
                changes.key_copies.extend(copies.iter().cloned());
            }
            SpaceRecord::KeysGone(user) => {
                for old in SpaceRepo::key_copies(self, space, *user).await? {
                    changes.key_copies_removed.push((old.collection, *user));
                }
            }
            SpaceRecord::Space(_) | SpaceRecord::Policies(_) | SpaceRecord::Held(_) => {}
        }
        self.write_changes(changes, false).await
    }
}
