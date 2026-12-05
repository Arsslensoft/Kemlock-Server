//! Fakes for the signed-manifest and device-use ports, kept beside `FakeStore` so one store value
//! serves every repository port.
//!
//! The state lives in `ContractState`, a field of `FakeStore`; the repository impls are on
//! `FakeStore` itself.

use super::FakeStore;
use kemlock_app::devices::{DeviceUseRepo, USE_GRANULARITY};
use kemlock_app::manifests::ManifestRepo;
use kemlock_app::ports::StoreError;
use kemlock_domain::manifest::SignedManifest;
use kemlock_domain::{DeviceId, Owner};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use time::OffsetDateTime;

#[derive(Default)]
struct ContractInner {
    manifests: HashMap<Owner, SignedManifest>,
}

/// The map behind the manifest repository.
#[derive(Clone, Default)]
pub(crate) struct ContractState(Arc<Mutex<ContractInner>>);

impl ContractState {
    fn lock(&self) -> std::sync::MutexGuard<'_, ContractInner> {
        self.0.lock().expect("the contract lock isn't poisoned")
    }
}

impl FakeStore {
    pub(crate) fn manifest_of(&self, owner: Owner) -> Option<SignedManifest> {
        self.contract.lock().manifests.get(&owner).cloned()
    }
}

impl ManifestRepo for FakeStore {
    async fn manifest(&self, owner: Owner) -> Result<Option<SignedManifest>, StoreError> {
        Ok(self.contract.lock().manifests.get(&owner).cloned())
    }

    async fn put_manifest(&self, manifest: &SignedManifest) -> Result<bool, StoreError> {
        if !self.lock().users.contains_key(&manifest.signer) {
            return Err(StoreError::NotFound);
        }
        let mut g = self.contract.lock();
        if g.manifests
            .get(&manifest.owner)
            .is_some_and(|stored| stored.counter >= manifest.counter)
        {
            return Ok(false);
        }
        g.manifests.insert(manifest.owner, manifest.clone());
        Ok(true)
    }
}

impl DeviceUseRepo for FakeStore {
    async fn record_use(&self, device: DeviceId, at: OffsetDateTime) -> Result<(), StoreError> {
        let mut g = self.lock();
        let row = g.devices.get_mut(&device).ok_or(StoreError::NotFound)?;
        if row.last_seen_at < at - USE_GRANULARITY {
            row.last_seen_at = at;
        }
        Ok(())
    }
}
