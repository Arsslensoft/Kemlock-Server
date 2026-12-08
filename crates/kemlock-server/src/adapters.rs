//! The ports `kemlock-app` leaves to the server, implemented over `kemlock-crypto` and the
//! system: the wall clock, randomness, SHA-256 and HMAC, sealing under `server.key`, TOTP and
//! OPAQUE. The access-token signer (`JwsTokenSigner`) and the live-sync notifier (`LiveHub`) live
//! in `kemlock-api-kem`, where the API's token format and WebSocket are.

use kemlock_app::Hasher;
use kemlock_app::ports::{
    Clock, CryptoError, OprfSigner, PasswordAuth, Random, SecretSeal, Totp, Zeroizing,
};
use kemlock_crypto::opaque::OpaqueServer;
use kemlock_crypto::opaque2::{
    OPRF_SUITE_RISTRETTO255_SHA512, Opaque2ServerSetup, sign_server_kx1_public,
};
use kemlock_crypto::seal::ServerSeal;
use kemlock_crypto::{hash, rand, sig2, totp};
use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};
use time::OffsetDateTime;

/// Purpose prefix for sealing versioned `opaque_epochs` records under `ServerSeal`.
pub const OPAQUE_EPOCH_PURPOSE_PREFIX: &str = "opaque-setup-v2:";
/// Purpose prefix for sealing versioned `Opaque2ServerSetup` records under `ServerSeal`.
pub const OPAQUE2_EPOCH_PURPOSE_PREFIX: &str = "opaque2-setup-v1:";

pub fn seal_opaque_epoch(seal: &ServerSeal, epoch: u32, opaque: &OpaqueServer) -> Vec<u8> {
    let bytes = Zeroizing::new(opaque.to_bytes());
    seal.seal(&format!("{OPAQUE_EPOCH_PURPOSE_PREFIX}{epoch}"), &bytes)
}

pub fn open_opaque_epoch(
    seal: &ServerSeal,
    epoch: u32,
    sealed: &[u8],
) -> Result<OpaqueServer, CryptoError> {
    let bytes = seal
        .open(&format!("{OPAQUE_EPOCH_PURPOSE_PREFIX}{epoch}"), sealed)
        .map_err(|_| CryptoError::Invalid)?;
    OpaqueServer::from_bytes(&bytes).map_err(|_| CryptoError::Invalid)
}

pub fn seal_opaque2_epoch(seal: &ServerSeal, epoch: u32, setup: &Opaque2ServerSetup) -> Vec<u8> {
    let bytes = setup.to_bytes();
    seal.seal(
        &format!("{OPAQUE2_EPOCH_PURPOSE_PREFIX}{epoch}"),
        bytes.as_slice(),
    )
}

pub fn open_opaque2_epoch(
    seal: &ServerSeal,
    epoch: u32,
    sealed: &[u8],
) -> Result<Opaque2ServerSetup, CryptoError> {
    let bytes = seal
        .open(&format!("{OPAQUE2_EPOCH_PURPOSE_PREFIX}{epoch}"), sealed)
        .map_err(|_| CryptoError::Invalid)?;
    let setup = Opaque2ServerSetup::from_bytes(&bytes).map_err(|_| CryptoError::Invalid)?;
    if setup.epoch() != epoch {
        return Err(CryptoError::Invalid);
    }
    Ok(setup)
}

struct Opaque2Entry {
    setup: Arc<Opaque2ServerSetup>,
    kx1_public: Vec<u8>,
    kx1_sig: Vec<u8>,
}

impl Opaque2Entry {
    fn build(setup: Opaque2ServerSetup, signing: &sig2::SigningKey) -> Self {
        let pk = setup.server_kx1_public();
        let sig = sign_server_kx1_public(setup.epoch(), pk, signing).expect("sig2 signs");
        let kx1_public = pk.as_bytes().to_vec();
        Opaque2Entry {
            setup: Arc::new(setup),
            kx1_public,
            kx1_sig: sig,
        }
    }
}

/// Multi-epoch in-memory OPRF keyring (`LocalOprfSigner`).
struct EpochKeyring {
    active: u32,
    epochs: BTreeMap<u32, Arc<OpaqueServer>>,
    opaque2_epochs: BTreeMap<u32, Opaque2Entry>,
    opaque2_signing: Arc<sig2::SigningKey>,
    opaque2_public: Vec<u8>,
}

/// Every non-store port in one cheap-to-clone value.
#[derive(Clone)]
pub struct ServerCrypto {
    seal: Arc<ServerSeal>,
    keyring: Arc<RwLock<EpochKeyring>>,
}

impl std::fmt::Debug for ServerCrypto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerCrypto").finish_non_exhaustive()
    }
}

impl ServerCrypto {
    pub fn new(seal: ServerSeal, opaque: OpaqueServer) -> Self {
        let signing = sig2::SigningKey::generate();
        let s2 = Opaque2ServerSetup::generate(1).expect("opaque2 setup");
        let mut epochs = BTreeMap::new();
        epochs.insert(
            1,
            OpaqueServer::from_bytes(&opaque.to_bytes()).unwrap_or(opaque),
        );
        let mut opaque2_epochs = BTreeMap::new();
        opaque2_epochs.insert(1, s2);
        Self::with_opaque2_epochs(seal, 1, epochs, opaque2_epochs, signing)
    }

    /// Builds `ServerCrypto` from a loaded multi-epoch OPRF keyring (`active_epoch` must exist in `epochs`).
    pub fn with_epochs(
        seal: ServerSeal,
        active_epoch: u32,
        epochs: BTreeMap<u32, OpaqueServer>,
    ) -> Self {
        let signing = sig2::SigningKey::generate();
        let opaque2_epochs = epochs
            .keys()
            .map(|&e| (e, Opaque2ServerSetup::generate(e).expect("opaque2 setup")))
            .collect();
        Self::with_opaque2_epochs(seal, active_epoch, epochs, opaque2_epochs, signing)
    }

    /// Builds `ServerCrypto` with explicit `opaque1` + `opaque2` epoch keyrings and `sig2` signing key.
    pub fn with_opaque2_epochs(
        seal: ServerSeal,
        active_epoch: u32,
        epochs: BTreeMap<u32, OpaqueServer>,
        opaque2_epochs: BTreeMap<u32, Opaque2ServerSetup>,
        opaque2_signing: sig2::SigningKey,
    ) -> Self {
        let map: BTreeMap<u32, Arc<OpaqueServer>> =
            epochs.into_iter().map(|(e, s)| (e, Arc::new(s))).collect();
        let active = if map.contains_key(&active_epoch) {
            active_epoch
        } else {
            map.keys().next_back().copied().unwrap_or(1)
        };
        let mut map2: BTreeMap<u32, Opaque2Entry> = opaque2_epochs
            .into_iter()
            .map(|(e, s)| (e, Opaque2Entry::build(s, &opaque2_signing)))
            .collect();
        for &e in map.keys() {
            map2.entry(e).or_insert_with(|| {
                Opaque2Entry::build(
                    Opaque2ServerSetup::generate(e).expect("opaque2 setup"),
                    &opaque2_signing,
                )
            });
        }
        let opaque2_public = opaque2_signing
            .public_key()
            .expect("sig2 public")
            .as_bytes()
            .to_vec();
        ServerCrypto {
            seal: Arc::new(seal),
            keyring: Arc::new(RwLock::new(EpochKeyring {
                active,
                epochs: map,
                opaque2_epochs: map2,
                opaque2_signing: Arc::new(opaque2_signing),
                opaque2_public,
            })),
        }
    }

    /// Installs a new active OPRF epoch in memory without dropping retiring epochs.
    pub fn install_epoch(&self, epoch: u32, opaque: OpaqueServer) {
        let s2 = Opaque2ServerSetup::generate(epoch).expect("opaque2 setup");
        self.install_both_epochs(epoch, opaque, s2);
    }

    /// Installs both `opaque1` and `opaque2` setups for `epoch` as the active epoch.
    pub fn install_both_epochs(
        &self,
        epoch: u32,
        opaque: OpaqueServer,
        opaque2: Opaque2ServerSetup,
    ) {
        let mut guard = self
            .keyring
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = Opaque2Entry::build(opaque2, &guard.opaque2_signing);
        guard.epochs.insert(epoch, Arc::new(opaque));
        guard.opaque2_epochs.insert(epoch, entry);
        guard.active = epoch;
    }

    /// Removes a retired OPRF epoch from memory.
    pub fn evict_epoch(&self, epoch: u32) -> bool {
        let mut guard = self
            .keyring
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.active == epoch {
            return false;
        }
        guard.opaque2_epochs.remove(&epoch);
        guard.epochs.remove(&epoch).is_some()
    }

    fn server_for(&self, epoch: u32) -> Result<Arc<OpaqueServer>, CryptoError> {
        let guard = self
            .keyring
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .epochs
            .get(&epoch)
            .cloned()
            .ok_or(CryptoError::Invalid)
    }

    fn opaque2_for(&self, epoch: u32) -> Result<Arc<Opaque2ServerSetup>, CryptoError> {
        let guard = self
            .keyring
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .opaque2_epochs
            .get(&epoch)
            .map(|e| Arc::clone(&e.setup))
            .ok_or(CryptoError::Invalid)
    }
}

impl Clock for ServerCrypto {
    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }
}

impl Random for ServerCrypto {
    fn fill(&self, buf: &mut [u8]) {
        rand::fill(buf);
    }
}

impl Hasher for ServerCrypto {
    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        hash::sha256(data)
    }

    fn hmac_sha256(&self, key: &[u8], data: &[u8]) -> [u8; 32] {
        hash::hmac_sha256(key, data)
    }
}

impl SecretSeal for ServerCrypto {
    fn seal(&self, purpose: &str, value: &[u8]) -> Vec<u8> {
        self.seal.seal(purpose, value)
    }

    fn open(&self, purpose: &str, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        self.seal
            .open(purpose, sealed)
            .map_err(|_| CryptoError::Invalid)
    }
}

impl Totp for ServerCrypto {
    fn verify_step(&self, secret: &[u8], code: &str, now: OffsetDateTime) -> Option<u64> {
        // A time before 1970 is a broken clock; no code is right then.
        let seconds = u64::try_from(now.unix_timestamp()).ok()?;
        totp::verify_step(secret, code, seconds)
    }
}

impl PasswordAuth for ServerCrypto {
    fn active_epoch(&self) -> u32 {
        self.keyring
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .active
    }

    fn registration_response(
        &self,
        credential_id: &[u8],
        request: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.registration_response_at(self.active_epoch(), credential_id, request)
    }

    fn registration_response_at(
        &self,
        epoch: u32,
        credential_id: &[u8],
        request: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.server_for(epoch)?
            .registration_response(credential_id, request)
            .map_err(|_| CryptoError::Invalid)
    }

    fn registration_record(&self, upload: &[u8]) -> Result<Vec<u8>, CryptoError> {
        OpaqueServer::registration_record(upload).map_err(|_| CryptoError::Invalid)
    }

    fn login_start(
        &self,
        credential_id: &[u8],
        record: Option<&[u8]>,
        request: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
        self.login_start_at(self.active_epoch(), credential_id, record, request)
    }

    fn login_start_at(
        &self,
        epoch: u32,
        credential_id: &[u8],
        record: Option<&[u8]>,
        request: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
        self.server_for(epoch)?
            .login_start(credential_id, record, request)
            .map_err(|_| CryptoError::Invalid)
    }

    fn login_finish(&self, state: &[u8], finalization: &[u8]) -> Result<Vec<u8>, CryptoError> {
        OpaqueServer::login_finish(state, finalization).map_err(|_| CryptoError::Invalid)
    }

    fn server_sig2_public(&self) -> Option<Vec<u8>> {
        let guard = self
            .keyring
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Some(guard.opaque2_public.clone())
    }

    fn opaque2_server_key(&self, epoch: u32) -> Option<(Vec<u8>, Vec<u8>, u8)> {
        let guard = self
            .keyring
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = guard
            .opaque2_epochs
            .get(&epoch)
            .or_else(|| guard.opaque2_epochs.get(&guard.active))?;
        Some((
            entry.kx1_public.clone(),
            entry.kx1_sig.clone(),
            OPRF_SUITE_RISTRETTO255_SHA512,
        ))
    }

    fn opaque2_has_epoch(&self, epoch: u32) -> bool {
        let guard = self
            .keyring
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.opaque2_epochs.contains_key(&epoch)
    }

    fn opaque2_registration_response_at(
        &self,
        epoch: u32,
        credential_id: &[u8],
        request: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.opaque2_for(epoch)?
            .registration_response(credential_id, request)
            .map_err(|_| CryptoError::Invalid)
    }

    fn opaque2_registration_response_decoy_at(
        &self,
        epoch: u32,
        credential_id: &[u8],
        decoy_id: &[u8],
        request: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.opaque2_for(epoch)?
            .registration_response_decoy(credential_id, decoy_id, request)
            .map_err(|_| CryptoError::Invalid)
    }

    fn opaque2_registration_record(&self, upload: &[u8]) -> Result<Vec<u8>, CryptoError> {
        Opaque2ServerSetup::registration_record(upload).map_err(|_| CryptoError::Invalid)
    }

    fn opaque2_login_start_at(
        &self,
        epoch: u32,
        credential_id: &[u8],
        record: Option<&[u8]>,
        request: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
        self.opaque2_for(epoch)?
            .login_start(credential_id, record, request)
            .map_err(|_| CryptoError::Invalid)
    }

    fn opaque2_login_finish(
        &self,
        state: &[u8],
        client_mac: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        Opaque2ServerSetup::login_finish(state, client_mac)
            .map(|k| k.to_vec())
            .map_err(|_| CryptoError::Invalid)
    }
}

impl OprfSigner for ServerCrypto {
    async fn oprf_active_epoch(&self) -> Result<u32, CryptoError> {
        Ok(PasswordAuth::active_epoch(self))
    }

    async fn oprf_registration_response(
        &self,
        epoch: u32,
        credential_id: &[u8],
        request: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        PasswordAuth::registration_response_at(self, epoch, credential_id, request)
    }

    async fn oprf_login_start(
        &self,
        epoch: u32,
        credential_id: &[u8],
        record: Option<&[u8]>,
        request: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
        PasswordAuth::login_start_at(self, epoch, credential_id, record, request)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kemlock_crypto::opaque::{
        client_login_finish, client_login_start, client_registration_finish,
        client_registration_start,
    };

    fn crypto() -> ServerCrypto {
        ServerCrypto::new(ServerSeal::new(&[5u8; 32]), OpaqueServer::generate())
    }

    #[test]
    fn the_clock_is_now_and_randomness_differs() {
        let c = crypto();
        assert!((OffsetDateTime::now_utc() - c.now()).whole_seconds().abs() < 5);
        assert_ne!(c.bytes::<16>(), c.bytes::<16>());
    }

    #[test]
    fn hashing_matches_known_values() {
        let c = crypto();
        // SHA-256("abc").
        assert_eq!(
            c.sha256(b"abc")[..4],
            [0xba, 0x78, 0x16, 0xbf],
            "the well-known prefix"
        );
        assert_ne!(c.hmac_sha256(b"k1", b"d"), c.hmac_sha256(b"k2", b"d"));
    }

    #[test]
    fn sealing_binds_the_purpose() {
        let c = crypto();
        let sealed = c.seal("totp", b"secret");
        assert_eq!(
            c.open("totp", &sealed).expect("opens").as_slice(),
            b"secret"
        );
        assert_eq!(c.open("opaque-login", &sealed), Err(CryptoError::Invalid));
    }

    #[test]
    fn totp_checks_the_code_at_the_given_time() {
        let c = crypto();
        let secret = [7u8; 20];
        let at = OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("a valid time");
        let code = totp::code_at(&secret, 1_800_000_000);
        assert!(c.verify(&secret, &code, at));
        assert!(!c.verify(&secret, &code, at + time::Duration::minutes(10)));
        assert!(!c.verify(
            &secret,
            &code,
            OffsetDateTime::UNIX_EPOCH - time::Duration::days(1)
        ));
    }

    #[test]
    fn opaque_registers_and_logs_in_with_the_clients_functions() {
        let c = crypto();
        let password = [4u8; 32];
        let (state, request) = client_registration_start(&password).expect("start");
        let response = c
            .registration_response(b"a@b.co", &request)
            .expect("response");
        let (upload, _export) =
            client_registration_finish(state, &password, &response).expect("finish");
        let record = c.registration_record(&upload).expect("record");

        let (state, request) = client_login_start(&password).expect("login start");
        let (server_state, response) = c
            .login_start(b"a@b.co", Some(&record), &request)
            .expect("login response");
        let (finalization, client_key, _export) =
            client_login_finish(state, &password, &response).expect("login finish");
        let server_key = c
            .login_finish(&server_state, &finalization)
            .expect("finished");
        assert_eq!(server_key, client_key);
    }
}
