//! The account's device list, and the throttled record of when a device was last used.

use crate::authenticate::Actor;
use crate::devices::KeyCopyRepo;
use crate::error::AppError;
use crate::ports::{Clock, DeviceRepo, StoreError};
use kemlock_domain::{Device, DeviceId, DeviceKind};
use std::future::Future;
use time::{Duration, OffsetDateTime};

/// A recorded use moves at most once in this long, so an authenticated request costs a cheap
/// conditional update, not a write.
pub const USE_GRANULARITY: Duration = Duration::seconds(60);

/// The last use of each device (`devices.last_seen_at`).
pub trait DeviceUseRepo: Send + Sync {
    /// Sets the device's last-seen time to `at`, unless it is already within [`USE_GRANULARITY`]
    /// of it or later. `NotFound` when the device does not exist (it was signed out).
    fn record_use(
        &self,
        device: DeviceId,
        at: OffsetDateTime,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// Records that a device was used now. It never fails: the request it rides on has succeeded
/// already, and a missed use only makes a device look idle a minute longer.
#[derive(Debug)]
pub struct RecordDeviceUse<R, C> {
    pub uses: R,
    pub clock: C,
}

impl<R: DeviceUseRepo, C: Clock> RecordDeviceUse<R, C> {
    pub async fn execute(&self, device: DeviceId) {
        match self.uses.record_use(device, self.clock.now()).await {
            Ok(()) => {}
            // Signed out between the token check and now.
            Err(StoreError::NotFound) => {}
            Err(e) => tracing::warn!(error = %e, "could not record a device's use"),
        }
    }
}

/// A device as the list shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceEntry {
    pub id: DeviceId,
    pub name: String,
    pub kind: DeviceKind,
    pub created_at: OffsetDateTime,
    /// The latest sign-in, refresh or authenticated request.
    pub last_seen_at: OffsetDateTime,
    /// Whether this is the device that asked.
    pub current: bool,
    /// Whether the device keeps a trusted-device copy of the root key on the server.
    pub trusted: bool,
    /// When the device made that copy, if it holds one.
    pub trusted_since: Option<OffsetDateTime>,
}

/// Lists the signed-in account's devices.
#[derive(Debug)]
pub struct ListDevices<D, K> {
    pub devices: D,
    pub copies: K,
}

impl<D: DeviceRepo, K: KeyCopyRepo> ListDevices<D, K> {
    /// The account's devices, most recently seen first.
    pub async fn execute(&self, actor: &Actor) -> Result<Vec<DeviceEntry>, AppError> {
        let devices = self.devices.list(actor.user).await?;
        let mut entries = Vec::with_capacity(devices.len());
        for device in devices {
            let trusted_since = self
                .copies
                .key_copy(device.id)
                .await?
                .map(|copy| copy.created_at);
            entries.push(entry(device, actor.device, trusted_since));
        }
        entries.sort_by(|a, b| {
            b.last_seen_at
                .cmp(&a.last_seen_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(entries)
    }
}

fn entry(
    device: Device,
    current: DeviceId,
    trusted_since: Option<OffsetDateTime>,
) -> DeviceEntry {
    DeviceEntry {
        id: device.id,
        last_seen_at: device.last_seen_at,
        current: device.id == current,
        trusted: trusted_since.is_some(),
        trusted_since,
        name: device.name,
        kind: device.kind,
        created_at: device.created_at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kemlock_domain::UserId;
    use time::macros::datetime;

    fn device(seen: OffsetDateTime) -> Device {
        Device {
            id: DeviceId::random(),
            user: UserId::random(),
            name: "Pixel".to_owned(),
            kind: DeviceKind::KemlockAndroid,
            dpop_jkt: None,
            created_at: datetime!(2026-01-01 00:00:00 UTC),
            last_seen_at: seen,
        }
    }

    #[test]
    fn an_entry_carries_the_devices_own_last_seen_and_trust() {
        let d = device(datetime!(2026-03-01 00:00:00 UTC));
        let since = datetime!(2026-02-01 00:00:00 UTC);
        let e = entry(d.clone(), d.id, Some(since));
        assert_eq!(e.last_seen_at, d.last_seen_at);
        assert!(e.current && e.trusted);
        assert_eq!(e.trusted_since, Some(since));
    }

    #[test]
    fn another_device_without_a_copy_is_neither_current_nor_trusted() {
        let d = device(datetime!(2026-03-01 00:00:00 UTC));
        let e = entry(d.clone(), DeviceId::random(), None);
        assert!(!e.current && !e.trusted);
        assert_eq!(e.trusted_since, None);
    }
}
