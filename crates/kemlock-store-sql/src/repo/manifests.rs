//! `ManifestRepo` on `signed_manifests`.

use crate::convert::{from_i64, to_i64, utc};
use crate::error::{StoreResult, is_unique_violation, map_db};
use crate::store::SqlStore;
use crate::tables::{signed_manifests, users};
use kemlock_app::manifests::ManifestRepo;
use kemlock_app::ports::StoreError;
use kemlock_domain::manifest::SignedManifest;
use kemlock_domain::{Owner, SpaceId};
use sea_orm::ActiveValue::{NotSet, Set};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseTransaction, EntityTrait, PaginatorTrait, QueryFilter,
    QuerySelect,
};

/// The counter of the manifest of each of `spaces` that has one, without the manifests themselves.
pub(super) async fn counters_in<C: ConnectionTrait>(
    db: &C,
    spaces: &[SpaceId],
) -> Result<Vec<(SpaceId, u64)>, StoreError> {
    if spaces.is_empty() {
        return Ok(Vec::new());
    }
    let owners = spaces.iter().map(|space| Owner::Space(*space).to_string());
    signed_manifests::Entity::find()
        .select_only()
        .column(signed_manifests::Column::Owner)
        .column(signed_manifests::Column::Counter)
        .filter(signed_manifests::Column::Owner.is_in(owners))
        .into_tuple::<(String, i64)>()
        .all(db)
        .await
        .store()?
        .into_iter()
        .filter_map(|(owner, counter)| {
            let space = spaces
                .iter()
                .find(|space| Owner::Space(**space).to_string() == owner)?;
            Some(from_i64(counter, "manifest counter").map(|counter| (*space, counter)))
        })
        .collect()
}

impl ManifestRepo for SqlStore {
    async fn manifest(&self, owner: Owner) -> Result<Option<SignedManifest>, StoreError> {
        signed_manifests::Entity::find_by_id(owner.to_string())
            .one(self.reader())
            .await
            .store()?
            .map(signed_manifests::Model::into_domain)
            .transpose()
    }

    /// `UPDATE … WHERE owner = ? AND counter < ?`, then an insert for an owner with no row: of two
    /// writers racing on one counter, the statement that finds the lower stored counter (or no
    /// row) wins and the other changes nothing.
    async fn put_manifest(&self, manifest: &SignedManifest) -> Result<bool, StoreError> {
        put_on(self.writer(), manifest).await
    }
}

/// [`ManifestRepo::put_manifest`] inside the transaction of a writer that moves the owner to new
/// keys. `false` when the counter doesn't follow the stored one: not above it, or more than
/// [`SignedManifest::MAX_STEP`] above it.
pub(super) async fn follow_in(
    txn: &DatabaseTransaction,
    manifest: &SignedManifest,
) -> Result<bool, StoreError> {
    let stored = signed_manifests::Entity::find_by_id(manifest.owner.to_string())
        .one(txn)
        .await
        .store()?
        .map(signed_manifests::Model::into_domain)
        .transpose()?
        .map_or(0, |stored| stored.counter);
    if manifest.counter > stored.saturating_add(SignedManifest::MAX_STEP) {
        return Ok(false);
    }
    put_on(txn, manifest).await
}

async fn put_on<C: ConnectionTrait>(
    conn: &C,
    manifest: &SignedManifest,
) -> Result<bool, StoreError> {
    // No foreign key says so: a space's list outlives the account that signed it last.
    let signer = users::Entity::find_by_id(manifest.signer.0).count(conn);
    if signer.await.store()? == 0 {
        return Err(StoreError::NotFound);
    }
    let counter = to_i64(manifest.counter, "manifest counter")?;
    let replacement = signed_manifests::ActiveModel {
        owner: NotSet,
        counter: Set(counter),
        manifest: Set(manifest.bytes.clone()),
        signature: Set(manifest.signature.clone()),
        signer_id: Set(manifest.signer.0),
        stored_at: Set(utc(manifest.stored_at)),
    };
    let updated = signed_manifests::Entity::update_many()
        .set(replacement)
        .filter(signed_manifests::Column::Owner.eq(manifest.owner.to_string()))
        .filter(signed_manifests::Column::Counter.lt(counter))
        .exec(conn)
        .await
        .store()?;
    if updated.rows_affected > 0 {
        return Ok(true);
    }
    match signed_manifests::Entity::insert(signed_manifests::active(manifest)?)
        .exec(conn)
        .await
    {
        Ok(_) => Ok(true),
        // A row is there already, and its counter is not below this one.
        Err(err) if is_unique_violation(&err) => Ok(false),
        Err(err) => Err(map_db(err)),
    }
}
