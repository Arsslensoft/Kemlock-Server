//! `opaque2`: Post-Quantum Category 5 password authentication (`opaque2-pq-spec.md`).
//!
//! Combines a 3-KEM Mutual Authenticated Key Exchange over `kx1` (`ML-KEM-1024 + X25519`),
//! `sig2` (`ML-DSA-87 + Ed25519`) server static key pinning, and a tunneled OPRF (`oprf_suite =
//! 0x01`, `ristretto255-SHA512` in Stage 2A) so that:
//! - all wire messages (including the OPRF request/response and masked credential envelope) are
//!   protected against Harvest-Now-Decrypt-Later (HNDL) quantum adversaries;
//! - forward secrecy (`eph_c`) and mutual authentication (`server_kx1` + `client_kx1`) achieve
//!   NIST Category 5 post-quantum security; and
//! - pairing with `sk2` (`v3` 2SKD) preserves 128-bit Grover-resistant offline security even if a
//!   future quantum adversary recovers the OPRF key.

use core::fmt;

use subtle::ConstantTimeEq;
use voprf::{BlindedElement, EvaluationElement, OprfClient, OprfServer, Ristretto255};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    Error, aead,
    backend::{Active, Backend},
    kx1,
    opaque::SystemRng,
    rand, sig2,
    wire::{Reader, array_ref},
};

/// `opaque2` wire protocol version (`authProtocolVersion = 2`).
pub const PROTOCOL_VERSION: u8 = 2;

/// Stage 2A OPRF suite identifier: `ristretto255-SHA512` (RFC 9497).
pub const OPRF_SUITE_RISTRETTO255_SHA512: u8 = 0x01;

/// Length of a serialized `Opaque2ServerSetup` (`u8(1) ‖ u32be(epoch) ‖ oprf_seed(32) ‖ server_kx1_sk(96) ‖ fake_record_seed(32)`).
pub const SERVER_SETUP_LEN: usize = 1 + 4 + 32 + kx1::PRIVATE_KEY_LEN + 32;

/// Length of an OPRF element (`ristretto255` point) in bytes.
pub const OPRF_ELEM_LEN: usize = 32;

/// Length of an `AES-256-GCM`-sealed OPRF element (`12 + 32 + 16`).
pub const SEALED_OPRF_ELEM_LEN: usize = OPRF_ELEM_LEN + aead::OVERHEAD;

/// Length of `client_nonce` and `server_nonce` in bytes.
pub const NONCE_LEN: usize = 32;

/// Length of `server_mac` and `client_mac` (`HMAC-SHA512`) in bytes.
pub const MAC_LEN: usize = 64;

/// Length of `session_key` and `export_key` in bytes.
pub const SESSION_KEY_LEN: usize = 64;
pub const EXPORT_KEY_LEN: usize = 64;

/// Plaintext inside `envelope`: `client_kx1_sk(96) ‖ SHA3-256(server_kx1_pk)(32) ‖ export_key(64)`.
const ENVELOPE_PLAIN_LEN: usize = kx1::PRIVATE_KEY_LEN + 32 + EXPORT_KEY_LEN;
/// Encrypted `envelope` length: `12 + 192 + 16 = 220` bytes.
pub const ENVELOPE_LEN: usize = ENVELOPE_PLAIN_LEN + aead::OVERHEAD;
/// Masked envelope length on the wire: `masking_nonce(32) ‖ masked_envelope(220) = 252` bytes.
pub const MASKED_ENVELOPE_LEN: usize = 32 + ENVELOPE_LEN;
/// Sealed `evaluated_element(32) ‖ masked_envelope(252)` length: `12 + 284 + 16 = 312` bytes.
pub const SEALED_OPRF_AND_ENVELOPE_LEN: usize =
    OPRF_ELEM_LEN + MASKED_ENVELOPE_LEN + aead::OVERHEAD;

/// Stored `opaque2_record` length: `u8(2) ‖ u8(oprf_suite) ‖ client_kx1_pk(1600) ‖ masking_key(32) ‖ envelope(220) = 1,854` bytes.
pub const RECORD_LEN: usize = 1 + 1 + kx1::PUBLIC_KEY_LEN + 32 + ENVELOPE_LEN;

/// Wire length of a serialized `RegistrationStartMsg` (`u32be(epoch) ‖ ct_s(1600) ‖ sealed_oprf_req(60)`).
pub const REGISTRATION_REQUEST_LEN: usize = 4 + kx1::CIPHERTEXT_LEN + SEALED_OPRF_ELEM_LEN;
/// Wire length of a serialized registration response (`sealed_oprf_resp(60)`).
pub const REGISTRATION_RESPONSE_LEN: usize = SEALED_OPRF_ELEM_LEN;

/// Wire length of a serialized `LoginStartMsg` (`u32be(epoch) ‖ client_nonce(32) ‖ ct_s(1600) ‖ eph_c_pk(1600) ‖ sealed_oprf_req(60)`).
pub const LOGIN_REQUEST_LEN: usize =
    4 + NONCE_LEN + kx1::CIPHERTEXT_LEN + kx1::PUBLIC_KEY_LEN + SEALED_OPRF_ELEM_LEN;
/// Wire length of a serialized `LoginResponseMsg` (`server_nonce(32) ‖ ct_e(1600) ‖ ct_c(1600) ‖ sealed_oprf_and_envelope(312) ‖ server_mac(64)`).
pub const LOGIN_RESPONSE_LEN: usize =
    NONCE_LEN + kx1::CIPHERTEXT_LEN + kx1::CIPHERTEXT_LEN + SEALED_OPRF_AND_ENVELOPE_LEN + MAC_LEN;
/// Wire length of `ServerLoginState` (`u8(exists) ‖ expected_client_mac(64) ‖ session_key(64)`).
pub const SERVER_STATE_LEN: usize = 1 + MAC_LEN + SESSION_KEY_LEN;

/// Prefix of the message signed by the server's `sig2` identity key to pin `server_kx1_pk`.
pub const SERVER_KEY_SIG_LABEL: &[u8] = b"kemlock/v2/opaque2/server-key";
/// `sig2` context string for `serverKx1Sig`.
pub const SERVER_KEY_SIG_CONTEXT: &str = "opaque2-server-key";

const SETUP_FORMAT_VERSION: u8 = 1;
const OPRF_SEED_INFO: &[u8] = b"kemlock/v2/opaque2/oprf-seed";
const OPRF_KEY_DST: &[u8] = b"kemlock/v2/opaque2/oprf-key";
const ENVELOPE_KEY_INFO: &[u8] = b"kemlock/v2/opaque2/envelope-key";
const EXPORT_KEY_INFO: &[u8] = b"kemlock/v2/opaque2/export-key";
const MASKING_KEY_INFO: &[u8] = b"kemlock/v2/opaque2/masking-key";
const CREDENTIAL_PAD_INFO: &[u8] = b"kemlock/v2/opaque2/credential-pad";
const ENVELOPE_AAD_PREFIX: &[u8] = b"kemlock/v2/opaque2/envelope";
const REG_CH_INFO: &[u8] = b"kemlock/v2/opaque2/reg-ch";
const REG_REQ_AAD_PREFIX: &[u8] = b"kemlock/v2/opaque2/reg-req";
const REG_RESP_AAD_PREFIX: &[u8] = b"kemlock/v2/opaque2/reg-resp";
const CH1_INFO_PREFIX: &[u8] = b"kemlock/v2/opaque2/ch1";
const CH1_REQ_AAD_PREFIX: &[u8] = b"kemlock/v2/opaque2/ch1-req";
const CH2_INFO_PREFIX: &[u8] = b"kemlock/v2/opaque2/ch2";
const CH2_RESP_AAD_PREFIX: &[u8] = b"kemlock/v2/opaque2/ch2-resp";
const TR2_PREFIX: &[u8] = b"kemlock/v2/opaque2/tr2";
const S_MAC_INFO: &[u8] = b"kemlock/v2/opaque2/s-mac";
const C_MAC_INFO: &[u8] = b"kemlock/v2/opaque2/c-mac";
const SESSION_INFO: &[u8] = b"kemlock/v2/opaque2/session";
const FAKE_KX_INFO: &[u8] = b"kemlock/v2/opaque2/fake-kx1";
const FAKE_MASK_INFO: &[u8] = b"kemlock/v2/opaque2/fake-mask";
const FAKE_ENV_INFO: &[u8] = b"kemlock/v2/opaque2/fake-envelope";

fn invalid<E>(_: E) -> Error {
    Error::invalid()
}

fn push_lp(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), Error> {
    let len = u32::try_from(bytes.len()).map_err(|_| Error::invalid())?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// Canonical bytes signed under `sig2` (`SERVER_KEY_SIG_CONTEXT`) to authenticate `server_kx1_pk`.
pub fn server_key_signing_input(epoch: u32, server_kx1_pk: &kx1::PublicKey) -> Vec<u8> {
    let mut out = Vec::with_capacity(SERVER_KEY_SIG_LABEL.len() + 4 + kx1::PUBLIC_KEY_LEN);
    out.extend_from_slice(SERVER_KEY_SIG_LABEL);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(server_kx1_pk.as_bytes());
    out
}

/// Signs `(epoch, server_kx1_pk)` with the server's `sig2` identity key.
pub fn sign_server_kx1_public(
    epoch: u32,
    server_kx1_pk: &kx1::PublicKey,
    identity_sk: &sig2::SigningKey,
) -> Result<Vec<u8>, Error> {
    sign_server_kx1_public_in::<Active>(epoch, server_kx1_pk, identity_sk)
}

pub(crate) fn sign_server_kx1_public_in<B: Backend>(
    epoch: u32,
    server_kx1_pk: &kx1::PublicKey,
    identity_sk: &sig2::SigningKey,
) -> Result<Vec<u8>, Error> {
    let msg = server_key_signing_input(epoch, server_kx1_pk);
    sig2::sign_in::<B>(identity_sk, SERVER_KEY_SIG_CONTEXT, &msg)
}

/// Verifies `serverKx1Sig` against the server's pinned `sig2` identity public key.
pub fn verify_server_kx1_public(
    epoch: u32,
    server_kx1_pk: &kx1::PublicKey,
    signature: &[u8],
    identity_pk: &sig2::PublicKey,
) -> Result<(), Error> {
    verify_server_kx1_public_in::<Active>(epoch, server_kx1_pk, signature, identity_pk)
}

pub(crate) fn verify_server_kx1_public_in<B: Backend>(
    epoch: u32,
    server_kx1_pk: &kx1::PublicKey,
    signature: &[u8],
    identity_pk: &sig2::PublicKey,
) -> Result<(), Error> {
    let msg = server_key_signing_input(epoch, server_kx1_pk);
    sig2::verify_in::<B>(identity_pk, SERVER_KEY_SIG_CONTEXT, &msg, signature)
}

/// Client registration request message (`POST /kem/v2/auth/register/start`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistrationStartMsg {
    pub epoch: u32,
    pub ct_s: Vec<u8>,
    pub sealed_oprf_req: Vec<u8>,
}

impl RegistrationStartMsg {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(REGISTRATION_REQUEST_LEN);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.ct_s);
        out.extend_from_slice(&self.sealed_oprf_req);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<RegistrationStartMsg, Error> {
        if bytes.len() != REGISTRATION_REQUEST_LEN {
            return Err(Error::invalid());
        }
        let mut r = Reader::new(bytes);
        let epoch = r.u32()?;
        let ct_s = r.take(kx1::CIPHERTEXT_LEN)?.to_vec();
        let sealed_oprf_req = r.take(SEALED_OPRF_ELEM_LEN)?.to_vec();
        r.finish()?;
        Ok(RegistrationStartMsg {
            epoch,
            ct_s,
            sealed_oprf_req,
        })
    }
}

/// Client login start message (`POST /kem/v2/auth/login/start`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoginStartMsg {
    pub epoch: u32,
    pub client_nonce: [u8; NONCE_LEN],
    pub ct_s: Vec<u8>,
    pub eph_c_pk: kx1::PublicKey,
    pub sealed_oprf_req: Vec<u8>,
}

impl LoginStartMsg {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(LOGIN_REQUEST_LEN);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.client_nonce);
        out.extend_from_slice(&self.ct_s);
        out.extend_from_slice(self.eph_c_pk.as_bytes());
        out.extend_from_slice(&self.sealed_oprf_req);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<LoginStartMsg, Error> {
        if bytes.len() != LOGIN_REQUEST_LEN {
            return Err(Error::invalid());
        }
        let mut r = Reader::new(bytes);
        let epoch = r.u32()?;
        let client_nonce = r.array::<NONCE_LEN>()?;
        let ct_s = r.take(kx1::CIPHERTEXT_LEN)?.to_vec();
        let eph_c_pk = kx1::PublicKey::from_bytes(r.take(kx1::PUBLIC_KEY_LEN)?)?;
        let sealed_oprf_req = r.take(SEALED_OPRF_ELEM_LEN)?.to_vec();
        r.finish()?;
        Ok(LoginStartMsg {
            epoch,
            client_nonce,
            ct_s,
            eph_c_pk,
            sealed_oprf_req,
        })
    }
}

/// Server login response message (returned from `POST /kem/v2/auth/login/start`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoginResponseMsg {
    pub server_nonce: [u8; NONCE_LEN],
    pub ct_e: Vec<u8>,
    pub ct_c: Vec<u8>,
    pub sealed_oprf_and_envelope: Vec<u8>,
    pub server_mac: [u8; MAC_LEN],
}

impl LoginResponseMsg {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(LOGIN_RESPONSE_LEN);
        out.extend_from_slice(&self.server_nonce);
        out.extend_from_slice(&self.ct_e);
        out.extend_from_slice(&self.ct_c);
        out.extend_from_slice(&self.sealed_oprf_and_envelope);
        out.extend_from_slice(&self.server_mac);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<LoginResponseMsg, Error> {
        if bytes.len() != LOGIN_RESPONSE_LEN {
            return Err(Error::invalid());
        }
        let mut r = Reader::new(bytes);
        let server_nonce = r.array::<NONCE_LEN>()?;
        let ct_e = r.take(kx1::CIPHERTEXT_LEN)?.to_vec();
        let ct_c = r.take(kx1::CIPHERTEXT_LEN)?.to_vec();
        let sealed_oprf_and_envelope = r.take(SEALED_OPRF_AND_ENVELOPE_LEN)?.to_vec();
        let server_mac = r.array::<MAC_LEN>()?;
        r.finish()?;
        Ok(LoginResponseMsg {
            server_nonce,
            ct_e,
            ct_c,
            sealed_oprf_and_envelope,
            server_mac,
        })
    }
}

/// Per-epoch server setup for `opaque2` (`opaque2-pq-spec.md §2.1`).
///
/// Seal `to_bytes()` at rest under `ServerSeal` with purpose `"opaque2-setup-v1:<epoch>"`.
#[derive(Clone)]
pub struct Opaque2ServerSetup {
    epoch: u32,
    oprf_seed: Zeroizing<[u8; 32]>,
    server_kx1_sk: kx1::PrivateKey,
    server_kx1_pk: kx1::PublicKey,
    fake_record_seed: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for Opaque2ServerSetup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Opaque2ServerSetup")
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

impl Opaque2ServerSetup {
    /// Generates a fresh `Opaque2ServerSetup` for `epoch`.
    pub fn generate(epoch: u32) -> Result<Opaque2ServerSetup, Error> {
        Self::generate_in::<Active>(epoch)
    }

    pub(crate) fn generate_in<B: Backend>(epoch: u32) -> Result<Opaque2ServerSetup, Error> {
        let oprf_seed = Zeroizing::new(rand::try_bytes::<B, 32>()?);
        let (server_kx1_sk, server_kx1_pk) = kx1::generate_in::<B>()?;
        let fake_record_seed = Zeroizing::new(rand::try_bytes::<B, 32>()?);
        Ok(Opaque2ServerSetup {
            epoch,
            oprf_seed,
            server_kx1_sk,
            server_kx1_pk,
            fake_record_seed,
        })
    }

    pub const fn epoch(&self) -> u32 {
        self.epoch
    }

    pub const fn oprf_suite(&self) -> u8 {
        OPRF_SUITE_RISTRETTO255_SHA512
    }

    pub const fn server_kx1_public(&self) -> &kx1::PublicKey {
        &self.server_kx1_pk
    }

    /// Serializes the setup to `SERVER_SETUP_LEN` (165) secret bytes; seal with `ServerSeal` before storing.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(SERVER_SETUP_LEN));
        out.push(SETUP_FORMAT_VERSION);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&*self.oprf_seed);
        out.extend_from_slice(self.server_kx1_sk.as_bytes());
        out.extend_from_slice(&*self.fake_record_seed);
        out
    }

    /// Restores an `Opaque2ServerSetup` from `to_bytes()`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Opaque2ServerSetup, Error> {
        Self::from_bytes_in::<Active>(bytes)
    }

    pub(crate) fn from_bytes_in<B: Backend>(bytes: &[u8]) -> Result<Opaque2ServerSetup, Error> {
        if bytes.len() != SERVER_SETUP_LEN {
            return Err(Error::invalid());
        }
        let mut r = Reader::new(bytes);
        if r.u8()? != SETUP_FORMAT_VERSION {
            return Err(Error::invalid());
        }
        let epoch = r.u32()?;
        let oprf_seed = Zeroizing::new(r.array::<32>()?);
        let sk_bytes = Zeroizing::new(r.array::<{ kx1::PRIVATE_KEY_LEN }>()?);
        let fake_record_seed = Zeroizing::new(r.array::<32>()?);
        r.finish()?;
        let server_kx1_sk = kx1::PrivateKey::from_bytes(&sk_bytes);
        let server_kx1_pk = kx1::public_key_in::<B>(&server_kx1_sk)?;
        Ok(Opaque2ServerSetup {
            epoch,
            oprf_seed,
            server_kx1_sk,
            server_kx1_pk,
            fake_record_seed,
        })
    }

    /// Evaluates a registration request and returns the 60-byte `sealed_oprf_resp`.
    pub fn registration_response(
        &self,
        credential_id: &[u8],
        request: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.registration_response_in::<Active>(credential_id, request)
    }

    /// [`Self::registration_response`] for an address that is not free (a change of sign-in
    /// address to one another account has). The request is opened and the answer sealed under
    /// `credential_id`, the identifier the client made them for, so the client's own checks pass as
    /// they do for a free address; but the OPRF is evaluated for `decoy_id` (random bytes the
    /// caller makes), never for the other account's identifier.
    pub fn registration_response_decoy(
        &self,
        credential_id: &[u8],
        decoy_id: &[u8],
        request: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.registration_response_with::<Active>(credential_id, decoy_id, request)
    }

    pub(crate) fn registration_response_in<B: Backend>(
        &self,
        credential_id: &[u8],
        request: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.registration_response_with::<B>(credential_id, credential_id, request)
    }

    fn registration_response_with<B: Backend>(
        &self,
        credential_id: &[u8],
        oprf_id: &[u8],
        request: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let req = RegistrationStartMsg::from_bytes(request)?;
        if req.epoch != self.epoch {
            return Err(Error::invalid());
        }
        let ss_s = kx1::decapsulate_in::<B>(&self.server_kx1_sk, &req.ct_s)?;
        let k_reg = derive_reg_key::<B>(ss_s.as_bytes())?;
        let req_aad = reg_aad(REG_REQ_AAD_PREFIX, self.epoch, credential_id, &req.ct_s)?;
        let blinded_bytes = aead::open::<B>(&k_reg, &req_aad, &req.sealed_oprf_req)?;
        if blinded_bytes.len() != OPRF_ELEM_LEN {
            return Err(Error::invalid());
        }
        let evaluated = self.oprf_evaluate::<B>(oprf_id, &blinded_bytes)?;
        let resp_aad = reg_aad(REG_RESP_AAD_PREFIX, self.epoch, credential_id, &req.ct_s)?;
        aead::seal::<B>(&k_reg, &resp_aad, &evaluated)
    }

    /// Validates a client's `opaque2_record` upload (1,854 bytes) before storage.
    pub fn registration_record(upload: &[u8]) -> Result<Vec<u8>, Error> {
        let _ = parse_record(upload)?;
        Ok(upload.to_vec())
    }

    /// Evaluates Message 1 of an `opaque2` login and returns `(server_state_bytes, response_bytes)`.
    /// When `record` is `None` (unknown email), runs an indistinguishable deterministic dummy path.
    pub fn login_start(
        &self,
        credential_id: &[u8],
        record: Option<&[u8]>,
        request: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), Error> {
        self.login_start_in::<Active>(credential_id, record, request)
    }

    pub(crate) fn login_start_in<B: Backend>(
        &self,
        credential_id: &[u8],
        record: Option<&[u8]>,
        request: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), Error> {
        let msg1 = LoginStartMsg::from_bytes(request)?;
        if msg1.epoch != self.epoch {
            return Err(Error::invalid());
        }
        let ss_s = kx1::decapsulate_in::<B>(&self.server_kx1_sk, &msg1.ct_s)?;
        let k_ch1 = derive_ch1_key::<B>(ss_s.as_bytes(), &msg1.client_nonce)?;
        let req_aad = ch1_req_aad(self.epoch, credential_id, &msg1.ct_s, &msg1.eph_c_pk)?;
        let blinded_bytes = aead::open::<B>(&k_ch1, &req_aad, &msg1.sealed_oprf_req)?;
        if blinded_bytes.len() != OPRF_ELEM_LEN {
            return Err(Error::invalid());
        }
        let evaluated = self.oprf_evaluate::<B>(credential_id, &blinded_bytes)?;

        let (exists, client_kx1_pk, masking_key, envelope) = match record {
            Some(rec) => {
                let parsed = parse_record(rec)?;
                (1u8, parsed.0, parsed.1, parsed.2)
            }
            None => {
                let fake = self.fake_record::<B>(credential_id)?;
                (0u8, fake.0, fake.1, fake.2)
            }
        };

        let masking_nonce = rand::try_bytes::<B, 32>()?;
        let mut pad = Zeroizing::new([0u8; ENVELOPE_LEN]);
        B::hkdf_sha512(
            &*masking_key,
            Some(&masking_nonce),
            CREDENTIAL_PAD_INFO,
            &mut *pad,
        )?;
        let mut masked_envelope = Vec::with_capacity(MASKED_ENVELOPE_LEN);
        masked_envelope.extend_from_slice(&masking_nonce);
        for (e, p) in envelope.iter().zip(pad.iter()) {
            masked_envelope.push(e ^ p);
        }

        let server_nonce = rand::try_bytes::<B, NONCE_LEN>()?;
        let (ct_e, ss_e) = kx1::encapsulate_in::<B>(&msg1.eph_c_pk)?;
        let (ct_c, ss_c) = kx1::encapsulate_in::<B>(&client_kx1_pk)?;

        let tr2 = transcript_2::<B>(
            credential_id,
            self.epoch,
            &msg1.client_nonce,
            &server_nonce,
            &self.server_kx1_pk,
            &msg1.ct_s,
            &msg1.eph_c_pk,
            &ct_e,
            &ct_c,
            &masked_envelope,
        )?;

        let derived =
            derive_ake_keys::<B>(ss_s.as_bytes(), ss_e.as_bytes(), ss_c.as_bytes(), &tr2)?;

        let k_ch2 = derive_ch2_key::<B>(ss_s.as_bytes(), ss_e.as_bytes(), &server_nonce)?;
        let resp_aad = ch2_resp_aad(
            self.epoch,
            &msg1.client_nonce,
            &server_nonce,
            &msg1.ct_s,
            &ct_e,
            &ct_c,
        );
        let mut plain_ch2 = Zeroizing::new(Vec::with_capacity(OPRF_ELEM_LEN + MASKED_ENVELOPE_LEN));
        plain_ch2.extend_from_slice(&evaluated);
        plain_ch2.extend_from_slice(&masked_envelope);
        let sealed_oprf_and_envelope = aead::seal::<B>(&k_ch2, &resp_aad, &plain_ch2)?;

        let mut server_state = Vec::with_capacity(SERVER_STATE_LEN);
        server_state.push(exists);
        server_state.extend_from_slice(&*derived.expected_client_mac);
        server_state.extend_from_slice(&*derived.session_key);

        let response = LoginResponseMsg {
            server_nonce,
            ct_e: ct_e.to_vec(),
            ct_c: ct_c.to_vec(),
            sealed_oprf_and_envelope,
            server_mac: derived.server_mac,
        };
        Ok((server_state, response.to_bytes()))
    }

    /// Verifies `client_mac` in constant time and returns the 64-byte `session_key`.
    pub fn login_finish(state: &[u8], client_mac: &[u8]) -> Result<[u8; SESSION_KEY_LEN], Error> {
        if state.len() != SERVER_STATE_LEN || client_mac.len() != MAC_LEN {
            return Err(Error::invalid());
        }
        let exists = state[0];
        let expected_mac = &state[1..1 + MAC_LEN];
        let ok = exists.ct_eq(&1u8) & client_mac.ct_eq(expected_mac);
        if !bool::from(ok) {
            return Err(Error::invalid());
        }
        let mut session_key = [0u8; SESSION_KEY_LEN];
        session_key.copy_from_slice(&state[1 + MAC_LEN..]);
        Ok(session_key)
    }

    fn oprf_evaluate<B: Backend>(
        &self,
        credential_id: &[u8],
        blinded_bytes: &[u8],
    ) -> Result<[u8; OPRF_ELEM_LEN], Error> {
        let mut info = Vec::with_capacity(4 + credential_id.len() + OPRF_SEED_INFO.len());
        push_lp(&mut info, credential_id)?;
        info.extend_from_slice(OPRF_SEED_INFO);
        let mut user_seed = Zeroizing::new([0u8; 32]);
        B::hkdf_sha512(&*self.oprf_seed, None, &info, &mut *user_seed)?;

        let server = OprfServer::<Ristretto255>::new_from_seed(&*user_seed, OPRF_KEY_DST)
            .map_err(invalid)?;
        let blinded =
            BlindedElement::<Ristretto255>::deserialize(blinded_bytes).map_err(invalid)?;
        let evaluated = server.blind_evaluate(&blinded);
        let serialized = evaluated.serialize();
        let mut out = [0u8; OPRF_ELEM_LEN];
        out.copy_from_slice(serialized.as_slice());
        Ok(out)
    }

    #[allow(clippy::type_complexity)]
    fn fake_record<B: Backend>(
        &self,
        credential_id: &[u8],
    ) -> Result<(kx1::PublicKey, Zeroizing<[u8; 32]>, [u8; ENVELOPE_LEN]), Error> {
        let mut kx_seed = Zeroizing::new([0u8; kx1::PRIVATE_KEY_LEN]);
        B::hkdf_sha512(
            &*self.fake_record_seed,
            Some(credential_id),
            FAKE_KX_INFO,
            &mut *kx_seed,
        )?;
        let fake_sk = kx1::PrivateKey::from_bytes(&kx_seed);
        let fake_pk = kx1::public_key_in::<B>(&fake_sk)?;

        let mut masking_key = Zeroizing::new([0u8; 32]);
        B::hkdf_sha512(
            &*self.fake_record_seed,
            Some(credential_id),
            FAKE_MASK_INFO,
            &mut *masking_key,
        )?;

        let mut fake_env = [0u8; ENVELOPE_LEN];
        B::hkdf_sha512(
            &*self.fake_record_seed,
            Some(credential_id),
            FAKE_ENV_INFO,
            &mut fake_env,
        )?;
        Ok((fake_pk, masking_key, fake_env))
    }
}

/// Client state between `client_registration_start` and `client_registration_finish`. Wiped on drop.
pub struct ClientRegistration2 {
    oprf_client: OprfClient<Ristretto255>,
    blinded_bytes: [u8; OPRF_ELEM_LEN],
    credential_id: Vec<u8>,
    epoch: u32,
    server_kx1_pk: kx1::PublicKey,
    ct_s: Vec<u8>,
    k_reg: Zeroizing<[u8; 32]>,
}

impl Drop for ClientRegistration2 {
    fn drop(&mut self) {
        self.blinded_bytes.zeroize();
        self.credential_id.zeroize();
    }
}

impl fmt::Debug for ClientRegistration2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientRegistration2")
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

/// Client state between `client_login_start` and `client_login_finish`. Wiped on drop.
pub struct ClientLogin2 {
    oprf_client: OprfClient<Ristretto255>,
    blinded_bytes: [u8; OPRF_ELEM_LEN],
    credential_id: Vec<u8>,
    epoch: u32,
    server_kx1_pk: kx1::PublicKey,
    client_nonce: [u8; NONCE_LEN],
    ct_s: Vec<u8>,
    ss_s: Zeroizing<[u8; 32]>,
    eph_c_sk: kx1::PrivateKey,
    eph_c_pk: kx1::PublicKey,
}

impl Drop for ClientLogin2 {
    fn drop(&mut self) {
        self.blinded_bytes.zeroize();
        self.credential_id.zeroize();
        self.client_nonce.zeroize();
    }
}

impl fmt::Debug for ClientLogin2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientLogin2")
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

#[cfg(any(feature = "vectors", test))]
#[allow(clippy::type_complexity, dead_code)]
impl ClientRegistration2 {
    pub(crate) fn vector_parts(&self) -> ([u8; 32], [u8; OPRF_ELEM_LEN], [u8; 32]) {
        let mut client_bytes = [0u8; 32];
        client_bytes.copy_from_slice(self.oprf_client.serialize().as_slice());
        (client_bytes, self.blinded_bytes, *self.k_reg)
    }

    pub(crate) fn from_vector_parts(
        oprf_client_bytes: &[u8; 32],
        blinded_bytes: [u8; OPRF_ELEM_LEN],
        credential_id: Vec<u8>,
        epoch: u32,
        server_kx1_pk: kx1::PublicKey,
        ct_s: Vec<u8>,
        k_reg: [u8; 32],
    ) -> Result<Self, Error> {
        let oprf_client =
            OprfClient::<Ristretto255>::deserialize(oprf_client_bytes).map_err(invalid)?;
        Ok(Self {
            oprf_client,
            blinded_bytes,
            credential_id,
            epoch,
            server_kx1_pk,
            ct_s,
            k_reg: Zeroizing::new(k_reg),
        })
    }
}

#[cfg(any(feature = "vectors", test))]
#[allow(clippy::type_complexity, clippy::too_many_arguments, dead_code)]
impl ClientLogin2 {
    pub(crate) fn vector_parts(
        &self,
    ) -> (
        [u8; 32],
        [u8; OPRF_ELEM_LEN],
        [u8; NONCE_LEN],
        [u8; 32],
        [u8; kx1::PRIVATE_KEY_LEN],
        Vec<u8>,
    ) {
        let mut client_bytes = [0u8; 32];
        client_bytes.copy_from_slice(self.oprf_client.serialize().as_slice());
        (
            client_bytes,
            self.blinded_bytes,
            self.client_nonce,
            *self.ss_s,
            *self.eph_c_sk.as_bytes(),
            self.eph_c_pk.as_bytes().to_vec(),
        )
    }

    pub(crate) fn from_vector_parts(
        oprf_client_bytes: &[u8; 32],
        blinded_bytes: [u8; OPRF_ELEM_LEN],
        credential_id: Vec<u8>,
        epoch: u32,
        server_kx1_pk: kx1::PublicKey,
        client_nonce: [u8; NONCE_LEN],
        ct_s: Vec<u8>,
        ss_s: [u8; 32],
        eph_c_sk: kx1::PrivateKey,
        eph_c_pk: kx1::PublicKey,
    ) -> Result<Self, Error> {
        let oprf_client =
            OprfClient::<Ristretto255>::deserialize(oprf_client_bytes).map_err(invalid)?;
        Ok(Self {
            oprf_client,
            blinded_bytes,
            credential_id,
            epoch,
            server_kx1_pk,
            client_nonce,
            ct_s,
            ss_s: Zeroizing::new(ss_s),
            eph_c_sk,
            eph_c_pk,
        })
    }
}

/// Starts an `opaque2` registration (`POST /kem/v2/auth/register/start`).
/// Returns `(state, request_bytes)` (`1,664` bytes).
pub fn client_registration_start(
    auth_secret: &[u8],
    credential_id: &[u8],
    epoch: u32,
    server_kx1_pk: &kx1::PublicKey,
) -> Result<(ClientRegistration2, Vec<u8>), Error> {
    client_registration_start_in::<Active>(auth_secret, credential_id, epoch, server_kx1_pk)
}

pub(crate) fn client_registration_start_in<B: Backend>(
    auth_secret: &[u8],
    credential_id: &[u8],
    epoch: u32,
    server_kx1_pk: &kx1::PublicKey,
) -> Result<(ClientRegistration2, Vec<u8>), Error> {
    if auth_secret.is_empty() || auth_secret.len() > 1024 {
        return Err(Error::invalid());
    }
    let (ct_s, ss_s) = kx1::encapsulate_in::<B>(server_kx1_pk)?;
    let k_reg = derive_reg_key::<B>(ss_s.as_bytes())?;
    let (oprf_client, blinded_bytes) = oprf_blind(auth_secret)?;

    let ct_s_vec = ct_s.to_vec();
    let req_aad = reg_aad(REG_REQ_AAD_PREFIX, epoch, credential_id, &ct_s_vec)?;
    let sealed_oprf_req = aead::seal::<B>(&k_reg, &req_aad, &blinded_bytes)?;

    let msg = RegistrationStartMsg {
        epoch,
        ct_s: ct_s_vec.clone(),
        sealed_oprf_req,
    };
    let state = ClientRegistration2 {
        oprf_client,
        blinded_bytes,
        credential_id: credential_id.to_vec(),
        epoch,
        server_kx1_pk: server_kx1_pk.clone(),
        ct_s: ct_s_vec,
        k_reg,
    };
    Ok((state, msg.to_bytes()))
}

/// Finishes an `opaque2` registration (`POST /kem/v2/auth/register/finish`).
/// Returns `(opaque2_record (1,854 B), export_key (64 B))`.
pub fn client_registration_finish(
    state: ClientRegistration2,
    auth_secret: &[u8],
    response: &[u8],
) -> Result<(Vec<u8>, [u8; EXPORT_KEY_LEN]), Error> {
    client_registration_finish_in::<Active>(state, auth_secret, response)
}

pub(crate) fn client_registration_finish_in<B: Backend>(
    state: ClientRegistration2,
    auth_secret: &[u8],
    response: &[u8],
) -> Result<(Vec<u8>, [u8; EXPORT_KEY_LEN]), Error> {
    if response.len() != REGISTRATION_RESPONSE_LEN {
        return Err(Error::invalid());
    }
    let resp_aad = reg_aad(
        REG_RESP_AAD_PREFIX,
        state.epoch,
        &state.credential_id,
        &state.ct_s,
    )?;
    let evaluated_bytes = aead::open::<B>(&state.k_reg, &resp_aad, response)?;
    if evaluated_bytes.len() != OPRF_ELEM_LEN {
        return Err(Error::invalid());
    }
    let oprf_output = oprf_finalize(
        &state.oprf_client,
        &state.blinded_bytes,
        auth_secret,
        &evaluated_bytes,
    )?;

    let (randomized_pwd, export_key, masking_key) =
        derive_password_keys::<B>(&oprf_output, auth_secret)?;

    let (client_kx1_sk, client_kx1_pk) = kx1::generate_in::<B>()?;
    let server_pk_hash = B::sha3_256(state.server_kx1_pk.as_bytes());

    let mut plain = Zeroizing::new([0u8; ENVELOPE_PLAIN_LEN]);
    plain[..kx1::PRIVATE_KEY_LEN].copy_from_slice(client_kx1_sk.as_bytes());
    plain[kx1::PRIVATE_KEY_LEN..kx1::PRIVATE_KEY_LEN + 32].copy_from_slice(&server_pk_hash);
    plain[kx1::PRIVATE_KEY_LEN + 32..].copy_from_slice(&*export_key);

    let env_aad = envelope_aad(&state.credential_id)?;
    let envelope = aead::seal::<B>(&randomized_pwd, &env_aad, &*plain)?;

    let mut record = Vec::with_capacity(RECORD_LEN);
    record.push(PROTOCOL_VERSION);
    record.push(OPRF_SUITE_RISTRETTO255_SHA512);
    record.extend_from_slice(client_kx1_pk.as_bytes());
    record.extend_from_slice(&*masking_key);
    record.extend_from_slice(&envelope);

    Ok((record, *export_key))
}

/// Starts an `opaque2` login (`POST /kem/v2/auth/login/start`).
/// Returns `(state, request_bytes)` (`3,296` bytes).
pub fn client_login_start(
    auth_secret: &[u8],
    credential_id: &[u8],
    epoch: u32,
    server_kx1_pk: &kx1::PublicKey,
) -> Result<(ClientLogin2, Vec<u8>), Error> {
    client_login_start_in::<Active>(auth_secret, credential_id, epoch, server_kx1_pk)
}

pub(crate) fn client_login_start_in<B: Backend>(
    auth_secret: &[u8],
    credential_id: &[u8],
    epoch: u32,
    server_kx1_pk: &kx1::PublicKey,
) -> Result<(ClientLogin2, Vec<u8>), Error> {
    if auth_secret.is_empty() || auth_secret.len() > 1024 {
        return Err(Error::invalid());
    }
    let (eph_c_sk, eph_c_pk) = kx1::generate_in::<B>()?;
    let client_nonce = rand::try_bytes::<B, NONCE_LEN>()?;
    let (ct_s, ss_s) = kx1::encapsulate_in::<B>(server_kx1_pk)?;
    let ct_s_vec = ct_s.to_vec();

    let k_ch1 = derive_ch1_key::<B>(ss_s.as_bytes(), &client_nonce)?;
    let (oprf_client, blinded_bytes) = oprf_blind(auth_secret)?;
    let req_aad = ch1_req_aad(epoch, credential_id, &ct_s_vec, &eph_c_pk)?;
    let sealed_oprf_req = aead::seal::<B>(&k_ch1, &req_aad, &blinded_bytes)?;

    let msg = LoginStartMsg {
        epoch,
        client_nonce,
        ct_s: ct_s_vec.clone(),
        eph_c_pk: eph_c_pk.clone(),
        sealed_oprf_req,
    };
    let state = ClientLogin2 {
        oprf_client,
        blinded_bytes,
        credential_id: credential_id.to_vec(),
        epoch,
        server_kx1_pk: server_kx1_pk.clone(),
        client_nonce,
        ct_s: ct_s_vec,
        ss_s: Zeroizing::new(*ss_s.as_bytes()),
        eph_c_sk,
        eph_c_pk,
    };
    Ok((state, msg.to_bytes()))
}

/// Output of `client_login_finish`: `(client_mac(64), session_key(64), export_key(64))`.
pub type LoginFinished2 = ([u8; MAC_LEN], [u8; SESSION_KEY_LEN], [u8; EXPORT_KEY_LEN]);

/// Finishes an `opaque2` login (`POST /kem/v2/auth/login/finish`).
/// Fails if the password/`sk2` is wrong, the account was unknown, `server_kx1_pk` does not match
/// the envelope's pinned hash, or `server_mac` fails constant-time verification.
pub fn client_login_finish(
    state: ClientLogin2,
    auth_secret: &[u8],
    response: &[u8],
) -> Result<LoginFinished2, Error> {
    client_login_finish_in::<Active>(state, auth_secret, response)
}

pub(crate) fn client_login_finish_in<B: Backend>(
    state: ClientLogin2,
    auth_secret: &[u8],
    response: &[u8],
) -> Result<LoginFinished2, Error> {
    let resp = LoginResponseMsg::from_bytes(response)?;
    let ss_e = kx1::decapsulate_in::<B>(&state.eph_c_sk, &resp.ct_e)?;

    let k_ch2 = derive_ch2_key::<B>(&state.ss_s, ss_e.as_bytes(), &resp.server_nonce)?;
    let resp_aad = ch2_resp_aad(
        state.epoch,
        &state.client_nonce,
        &resp.server_nonce,
        &state.ct_s,
        &resp.ct_e,
        &resp.ct_c,
    );
    let opened_ch2 = aead::open::<B>(&k_ch2, &resp_aad, &resp.sealed_oprf_and_envelope)?;
    if opened_ch2.len() != OPRF_ELEM_LEN + MASKED_ENVELOPE_LEN {
        return Err(Error::invalid());
    }
    let evaluated_bytes = &opened_ch2[..OPRF_ELEM_LEN];
    let masked_envelope = &opened_ch2[OPRF_ELEM_LEN..];

    let oprf_output = oprf_finalize(
        &state.oprf_client,
        &state.blinded_bytes,
        auth_secret,
        evaluated_bytes,
    )?;
    let (randomized_pwd, export_key, masking_key) =
        derive_password_keys::<B>(&oprf_output, auth_secret)?;

    let masking_nonce = &masked_envelope[..32];
    let masked_body = &masked_envelope[32..];
    let mut pad = Zeroizing::new([0u8; ENVELOPE_LEN]);
    B::hkdf_sha512(
        &*masking_key,
        Some(masking_nonce),
        CREDENTIAL_PAD_INFO,
        &mut *pad,
    )?;
    let mut envelope = Zeroizing::new([0u8; ENVELOPE_LEN]);
    for (i, (&m, &p)) in masked_body.iter().zip(pad.iter()).enumerate() {
        envelope[i] = m ^ p;
    }

    let env_aad = envelope_aad(&state.credential_id)?;
    let plain = Zeroizing::new(aead::open::<B>(&randomized_pwd, &env_aad, &*envelope)?);
    if plain.len() != ENVELOPE_PLAIN_LEN {
        return Err(Error::invalid());
    }

    let mut sk_bytes = Zeroizing::new([0u8; kx1::PRIVATE_KEY_LEN]);
    sk_bytes.copy_from_slice(&plain[..kx1::PRIVATE_KEY_LEN]);
    let pinned_pk_hash = &plain[kx1::PRIVATE_KEY_LEN..kx1::PRIVATE_KEY_LEN + 32];
    let env_export = &plain[kx1::PRIVATE_KEY_LEN + 32..];

    let expected_pk_hash = B::sha3_256(state.server_kx1_pk.as_bytes());
    let hashes_ok =
        pinned_pk_hash.ct_eq(&expected_pk_hash) & env_export.ct_eq(export_key.as_slice());
    if !bool::from(hashes_ok) {
        return Err(Error::invalid());
    }

    let client_kx1_sk = kx1::PrivateKey::from_bytes(&sk_bytes);
    let ss_c = kx1::decapsulate_in::<B>(&client_kx1_sk, &resp.ct_c)?;

    let tr2 = transcript_2::<B>(
        &state.credential_id,
        state.epoch,
        &state.client_nonce,
        &resp.server_nonce,
        &state.server_kx1_pk,
        &state.ct_s,
        &state.eph_c_pk,
        &resp.ct_e,
        &resp.ct_c,
        masked_envelope,
    )?;

    let derived = derive_ake_keys::<B>(&state.ss_s, ss_e.as_bytes(), ss_c.as_bytes(), &tr2)?;
    if !bool::from(resp.server_mac.ct_eq(&derived.server_mac)) {
        return Err(Error::invalid());
    }

    Ok((
        *derived.expected_client_mac,
        *derived.session_key,
        *export_key,
    ))
}

// ---- Internal helpers -------------------------------------------------------------------------

#[allow(clippy::type_complexity)]
fn parse_record(
    bytes: &[u8],
) -> Result<(kx1::PublicKey, Zeroizing<[u8; 32]>, [u8; ENVELOPE_LEN]), Error> {
    if bytes.len() != RECORD_LEN {
        return Err(Error::invalid());
    }
    if bytes[0] != PROTOCOL_VERSION || bytes[1] != OPRF_SUITE_RISTRETTO255_SHA512 {
        return Err(Error::invalid());
    }
    let pk = kx1::PublicKey::from_bytes(&bytes[2..2 + kx1::PUBLIC_KEY_LEN])?;
    let mut masking_key = Zeroizing::new([0u8; 32]);
    masking_key.copy_from_slice(&bytes[2 + kx1::PUBLIC_KEY_LEN..2 + kx1::PUBLIC_KEY_LEN + 32]);
    let envelope: &[u8; ENVELOPE_LEN] = array_ref(&bytes[2 + kx1::PUBLIC_KEY_LEN + 32..])?;
    Ok((pk, masking_key, *envelope))
}

fn oprf_blind(input: &[u8]) -> Result<(OprfClient<Ristretto255>, [u8; OPRF_ELEM_LEN]), Error> {
    let blind_res = OprfClient::<Ristretto255>::blind(input, &mut SystemRng).map_err(invalid)?;
    let serialized = blind_res.message.serialize();
    let mut out = [0u8; OPRF_ELEM_LEN];
    out.copy_from_slice(serialized.as_slice());
    Ok((blind_res.state, out))
}

fn oprf_finalize(
    client: &OprfClient<Ristretto255>,
    blinded_bytes: &[u8; OPRF_ELEM_LEN],
    input: &[u8],
    evaluated_bytes: &[u8],
) -> Result<Zeroizing<[u8; 64]>, Error> {
    if evaluated_bytes.len() != OPRF_ELEM_LEN || bool::from(blinded_bytes.ct_eq(evaluated_bytes)) {
        return Err(Error::invalid());
    }
    let evaluated =
        EvaluationElement::<Ristretto255>::deserialize(evaluated_bytes).map_err(invalid)?;
    let output = client.finalize(input, &evaluated).map_err(invalid)?;
    let mut out = Zeroizing::new([0u8; 64]);
    out.copy_from_slice(output.as_slice());
    Ok(out)
}

#[allow(clippy::type_complexity)]
fn derive_password_keys<B: Backend>(
    oprf_output: &[u8; 64],
    auth_secret: &[u8],
) -> Result<
    (
        Zeroizing<[u8; 32]>,
        Zeroizing<[u8; EXPORT_KEY_LEN]>,
        Zeroizing<[u8; 32]>,
    ),
    Error,
> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(64 + auth_secret.len()));
    ikm.extend_from_slice(oprf_output);
    ikm.extend_from_slice(auth_secret);

    let mut randomized_pwd = Zeroizing::new([0u8; 32]);
    B::hkdf_sha512(&ikm, None, ENVELOPE_KEY_INFO, &mut *randomized_pwd)?;

    let mut export_key = Zeroizing::new([0u8; EXPORT_KEY_LEN]);
    B::hkdf_sha512(&*randomized_pwd, None, EXPORT_KEY_INFO, &mut *export_key)?;

    let mut masking_key = Zeroizing::new([0u8; 32]);
    B::hkdf_sha512(&*randomized_pwd, None, MASKING_KEY_INFO, &mut *masking_key)?;

    Ok((randomized_pwd, export_key, masking_key))
}

fn derive_reg_key<B: Backend>(ss_s: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, Error> {
    let mut k = Zeroizing::new([0u8; 32]);
    B::hkdf_sha512(ss_s, None, REG_CH_INFO, &mut *k)?;
    Ok(k)
}

fn reg_aad(prefix: &[u8], epoch: u32, credential_id: &[u8], ct_s: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(prefix.len() + 8 + credential_id.len() + ct_s.len());
    out.extend_from_slice(prefix);
    out.extend_from_slice(&epoch.to_be_bytes());
    push_lp(&mut out, credential_id)?;
    out.extend_from_slice(ct_s);
    Ok(out)
}

fn envelope_aad(credential_id: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(ENVELOPE_AAD_PREFIX.len() + 4 + credential_id.len());
    out.extend_from_slice(ENVELOPE_AAD_PREFIX);
    push_lp(&mut out, credential_id)?;
    Ok(out)
}

fn derive_ch1_key<B: Backend>(
    ss_s: &[u8; 32],
    client_nonce: &[u8; NONCE_LEN],
) -> Result<Zeroizing<[u8; 32]>, Error> {
    let mut info = Vec::with_capacity(CH1_INFO_PREFIX.len() + NONCE_LEN);
    info.extend_from_slice(CH1_INFO_PREFIX);
    info.extend_from_slice(client_nonce);
    let mut k = Zeroizing::new([0u8; 32]);
    B::hkdf_sha512(ss_s, None, &info, &mut *k)?;
    Ok(k)
}

fn ch1_req_aad(
    epoch: u32,
    credential_id: &[u8],
    ct_s: &[u8],
    eph_c_pk: &kx1::PublicKey,
) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(
        CH1_REQ_AAD_PREFIX.len() + 8 + credential_id.len() + ct_s.len() + kx1::PUBLIC_KEY_LEN,
    );
    out.extend_from_slice(CH1_REQ_AAD_PREFIX);
    out.extend_from_slice(&epoch.to_be_bytes());
    push_lp(&mut out, credential_id)?;
    out.extend_from_slice(ct_s);
    out.extend_from_slice(eph_c_pk.as_bytes());
    Ok(out)
}

fn derive_ch2_key<B: Backend>(
    ss_s: &[u8; 32],
    ss_e: &[u8; 32],
    server_nonce: &[u8; NONCE_LEN],
) -> Result<Zeroizing<[u8; 32]>, Error> {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(ss_s);
    ikm[32..].copy_from_slice(ss_e);
    let mut info = Vec::with_capacity(CH2_INFO_PREFIX.len() + NONCE_LEN);
    info.extend_from_slice(CH2_INFO_PREFIX);
    info.extend_from_slice(server_nonce);
    let mut k = Zeroizing::new([0u8; 32]);
    B::hkdf_sha512(&*ikm, None, &info, &mut *k)?;
    Ok(k)
}

fn ch2_resp_aad(
    epoch: u32,
    client_nonce: &[u8; NONCE_LEN],
    server_nonce: &[u8; NONCE_LEN],
    ct_s: &[u8],
    ct_e: &[u8],
    ct_c: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        CH2_RESP_AAD_PREFIX.len() + 4 + NONCE_LEN * 2 + ct_s.len() + ct_e.len() + ct_c.len(),
    );
    out.extend_from_slice(CH2_RESP_AAD_PREFIX);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(client_nonce);
    out.extend_from_slice(server_nonce);
    out.extend_from_slice(ct_s);
    out.extend_from_slice(ct_e);
    out.extend_from_slice(ct_c);
    out
}

#[allow(clippy::too_many_arguments)]
fn transcript_2<B: Backend>(
    credential_id: &[u8],
    epoch: u32,
    client_nonce: &[u8; NONCE_LEN],
    server_nonce: &[u8; NONCE_LEN],
    server_kx1_pk: &kx1::PublicKey,
    ct_s: &[u8],
    eph_c_pk: &kx1::PublicKey,
    ct_e: &[u8],
    ct_c: &[u8],
    masked_envelope: &[u8],
) -> Result<[u8; 32], Error> {
    let mut buf = Vec::with_capacity(
        TR2_PREFIX.len()
            + 4
            + credential_id.len()
            + 4
            + NONCE_LEN * 2
            + kx1::PUBLIC_KEY_LEN * 2
            + kx1::CIPHERTEXT_LEN * 3
            + masked_envelope.len(),
    );
    buf.extend_from_slice(TR2_PREFIX);
    push_lp(&mut buf, credential_id)?;
    buf.extend_from_slice(&epoch.to_be_bytes());
    buf.extend_from_slice(client_nonce);
    buf.extend_from_slice(server_nonce);
    buf.extend_from_slice(server_kx1_pk.as_bytes());
    buf.extend_from_slice(ct_s);
    buf.extend_from_slice(eph_c_pk.as_bytes());
    buf.extend_from_slice(ct_e);
    buf.extend_from_slice(ct_c);
    buf.extend_from_slice(masked_envelope);
    Ok(B::sha3_256(&buf))
}

struct AkeDerived {
    server_mac: [u8; MAC_LEN],
    expected_client_mac: Zeroizing<[u8; MAC_LEN]>,
    session_key: Zeroizing<[u8; SESSION_KEY_LEN]>,
}

fn derive_ake_keys<B: Backend>(
    ss_s: &[u8; 32],
    ss_e: &[u8; 32],
    ss_c: &[u8; 32],
    tr2: &[u8; 32],
) -> Result<AkeDerived, Error> {
    let mut ikm = Zeroizing::new([0u8; 96]);
    ikm[..32].copy_from_slice(ss_s);
    ikm[32..64].copy_from_slice(ss_e);
    ikm[64..].copy_from_slice(ss_c);

    let mut s_mac_k = Zeroizing::new([0u8; 64]);
    B::hkdf_sha512(&*ikm, Some(tr2), S_MAC_INFO, &mut *s_mac_k)?;
    let server_mac = B::hmac_sha512(&*s_mac_k, tr2);

    let mut c_mac_k = Zeroizing::new([0u8; 64]);
    B::hkdf_sha512(&*ikm, Some(tr2), C_MAC_INFO, &mut *c_mac_k)?;
    let mut c_mac_msg = [0u8; 32 + MAC_LEN];
    c_mac_msg[..32].copy_from_slice(tr2);
    c_mac_msg[32..].copy_from_slice(&server_mac);
    let expected_client_mac = Zeroizing::new(B::hmac_sha512(&*c_mac_k, &c_mac_msg));

    let mut session_key = Zeroizing::new([0u8; SESSION_KEY_LEN]);
    B::hkdf_sha512(&*ikm, Some(tr2), SESSION_INFO, &mut *session_key)?;

    Ok(AkeDerived {
        server_mac,
        expected_client_mac,
        session_key,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{opaque::credential_id, password_wrap, sk2::ClientSecretKeyV2};

    const AUTH_SECRET: [u8; 32] = [0x42; 32];
    const WRONG_SECRET: [u8; 32] = [0x43; 32];

    fn register_with<B: Backend>(
        server: &Opaque2ServerSetup,
        cred: &[u8],
        auth_secret: &[u8],
    ) -> (Vec<u8>, [u8; EXPORT_KEY_LEN]) {
        let (state, req) = client_registration_start_in::<B>(
            auth_secret,
            cred,
            server.epoch(),
            server.server_kx1_public(),
        )
        .expect("reg start");
        assert_eq!(req.len(), REGISTRATION_REQUEST_LEN);
        let resp = server
            .registration_response_in::<B>(cred, &req)
            .expect("reg resp");
        assert_eq!(resp.len(), REGISTRATION_RESPONSE_LEN);
        let (upload, export_key) =
            client_registration_finish_in::<B>(state, auth_secret, &resp).expect("reg finish");
        assert_eq!(upload.len(), RECORD_LEN);
        let record = Opaque2ServerSetup::registration_record(&upload).expect("record");
        (record, export_key)
    }

    #[test]
    fn a_decoy_registration_opens_for_the_client_but_is_not_the_real_evaluation() {
        for_backends!(B => {
            let server = Opaque2ServerSetup::generate_in::<B>(1).expect("server setup");
            let cred = credential_id("taken@example.org");
            let decoy = [0x99u8; 32];
            let start = || {
                client_registration_start_in::<B>(
                    &AUTH_SECRET,
                    &cred,
                    server.epoch(),
                    server.server_kx1_public(),
                )
                .expect("reg start")
            };

            let (real_state, real_req) = start();
            let real = server.registration_response_in::<B>(&cred, &real_req).expect("real");
            let (_, real_export) =
                client_registration_finish_in::<B>(real_state, &AUTH_SECRET, &real).expect("real finish");

            // The decoy request is opened and its answer sealed for the identifier the client used,
            // so the client's own checks pass as they do for a free address...
            let (state, req) = start();
            let fake = server
                .registration_response_with::<B>(&cred, &decoy, &req)
                .expect("decoy");
            assert_eq!(fake.len(), REGISTRATION_RESPONSE_LEN);
            let (_, fake_export) =
                client_registration_finish_in::<B>(state, &AUTH_SECRET, &fake).expect("decoy finish");
            // ...but the OPRF was evaluated for other bytes: the identifier's own is never used
            assert_ne!(real_export, fake_export, "{}", B::NAME);

            // An identifier the request was not made for is refused, as it always was
            assert!(server.registration_response_with::<B>(&credential_id("other@example.org"), &decoy, &req).is_err());
        });
    }

    #[test]
    fn registration_and_3kem_login_round_trip_across_backends() {
        for_backends!(B => {
            let server = Opaque2ServerSetup::generate_in::<B>(2).expect("server setup");
            let id_sk = sig2::SigningKey::from_bytes(&[0x77; 64]);
            let id_pk = sig2::public_key_in::<B>(&id_sk).expect("id pk");
            let sig = sign_server_kx1_public_in::<B>(server.epoch(), server.server_kx1_public(), &id_sk)
                .expect("sign server kx1");
            verify_server_kx1_public_in::<B>(server.epoch(), server.server_kx1_public(), &sig, &id_pk)
                .expect("verify server kx1");
            assert!(
                verify_server_kx1_public_in::<B>(server.epoch() + 1, server.server_kx1_public(), &sig, &id_pk)
                    .is_err()
            );

            let cred = credential_id("Ada@Example.org ");
            let sk2 = ClientSecretKeyV2::from_bytes(&[0x55; 32]);
            let salt = crate::rand::try_bytes::<B, 16>().expect("salt");
            let auth = password_wrap::auth_secret_v3_in::<B>(&AUTH_SECRET, sk2.as_bytes(), &salt)
                .expect("v3 auth");

            let (record, reg_export) = register_with::<B>(&server, &cred, &auth);

            // Round-trip server setup serialization
            let restored = Opaque2ServerSetup::from_bytes_in::<B>(&server.to_bytes()).expect("restore");

            let (c_state, login_req) =
                client_login_start_in::<B>(&auth, &cred, restored.epoch(), restored.server_kx1_public())
                    .expect("login start");
            assert_eq!(login_req.len(), LOGIN_REQUEST_LEN);
            let (s_state, login_resp) = restored
                .login_start_in::<B>(&cred, Some(&record), &login_req)
                .expect("server login start");
            assert_eq!(login_resp.len(), LOGIN_RESPONSE_LEN);
            assert_eq!(s_state.len(), SERVER_STATE_LEN);

            let (client_mac, client_session, login_export) =
                client_login_finish_in::<B>(c_state, &auth, &login_resp).expect("client finish");
            let server_session =
                Opaque2ServerSetup::login_finish(&s_state, &client_mac).expect("server finish");

            assert_eq!(client_session, server_session, "{}", B::NAME);
            assert_eq!(login_export, reg_export, "{}", B::NAME);
        });
    }

    #[cfg(feature = "aws-lc")]
    #[test]
    fn cross_backend_client_rustcrypto_server_awslc_and_vice_versa() {
        use crate::backend::{aws_lc::AwsLc, rustcrypto::RustCrypto};

        let server = Opaque2ServerSetup::generate_in::<AwsLc>(1).expect("setup");
        let cred = credential_id("cross@example.org");
        let (c_reg, req) = client_registration_start_in::<RustCrypto>(
            &AUTH_SECRET,
            &cred,
            1,
            server.server_kx1_public(),
        )
        .expect("reg start");
        let resp = server
            .registration_response_in::<AwsLc>(&cred, &req)
            .expect("reg resp");
        let (record, reg_export) =
            client_registration_finish_in::<RustCrypto>(c_reg, &AUTH_SECRET, &resp)
                .expect("reg finish");

        let (c_login, lreq) =
            client_login_start_in::<RustCrypto>(&AUTH_SECRET, &cred, 1, server.server_kx1_public())
                .expect("login start");
        let (s_state, lresp) = server
            .login_start_in::<AwsLc>(&cred, Some(&record), &lreq)
            .expect("server login");
        let (cmac, c_sess, l_export) =
            client_login_finish_in::<RustCrypto>(c_login, &AUTH_SECRET, &lresp)
                .expect("client finish");
        let s_sess = Opaque2ServerSetup::login_finish(&s_state, &cmac).expect("server finish");
        assert_eq!(c_sess, s_sess);
        assert_eq!(reg_export, l_export);
    }

    #[test]
    fn wrong_password_tampered_ciphertexts_macs_and_unknown_accounts_fail() {
        let server = Opaque2ServerSetup::generate(3).expect("setup");
        let cred = credential_id("alice@example.org");
        let (record, _) = register_with::<Active>(&server, &cred, &AUTH_SECRET);

        // 1. Wrong password / wrong sk2
        let (c_wrong, req_wrong) =
            client_login_start(&WRONG_SECRET, &cred, 3, server.server_kx1_public()).expect("start");
        let (_, resp_wrong) = server
            .login_start(&cred, Some(&record), &req_wrong)
            .expect("resp");
        assert!(client_login_finish(c_wrong, &WRONG_SECRET, &resp_wrong).is_err());

        // 2. Anti-enumeration: unknown account produces identical message & state lengths and fails
        let (_, req_real) =
            client_login_start(&AUTH_SECRET, &cred, 3, server.server_kx1_public()).expect("start");
        let (real_state, real_resp) = server
            .login_start(&cred, Some(&record), &req_real)
            .expect("real");
        let unknown_cred = credential_id("nobody@example.org");
        let (c_unknown, req_unknown) =
            client_login_start(&AUTH_SECRET, &unknown_cred, 3, server.server_kx1_public())
                .expect("unknown start");
        let (fake_state, fake_resp) = server
            .login_start(&unknown_cred, None, &req_unknown)
            .expect("fake");
        assert_eq!(fake_resp.len(), real_resp.len());
        assert_eq!(fake_state.len(), real_state.len());
        assert!(client_login_finish(c_unknown, &AUTH_SECRET, &fake_resp).is_err());
        // Even if the expected MAC bytes were somehow extracted from fake_state, exists == 0 blocks it!
        let fake_expected_mac = fake_state[1..1 + MAC_LEN].to_vec();
        assert!(Opaque2ServerSetup::login_finish(&fake_state, &fake_expected_mac).is_err());

        // 3. Tampered ct_e, ct_c, server_mac, or client_mac fails
        for flip_offset in [
            NONCE_LEN + 10,                       // ct_e
            NONCE_LEN + kx1::CIPHERTEXT_LEN + 10, // ct_c
            LOGIN_RESPONSE_LEN - 1,               // server_mac
        ] {
            let (c_st, lreq) =
                client_login_start(&AUTH_SECRET, &cred, 3, server.server_kx1_public())
                    .expect("start");
            let (_, mut lresp) = server
                .login_start(&cred, Some(&record), &lreq)
                .expect("server start");
            lresp[flip_offset] ^= 0x01;
            assert!(
                client_login_finish(c_st, &AUTH_SECRET, &lresp).is_err(),
                "flip at {flip_offset}"
            );
        }

        let (c_st, lreq) =
            client_login_start(&AUTH_SECRET, &cred, 3, server.server_kx1_public()).expect("start");
        let (s_st, lresp) = server
            .login_start(&cred, Some(&record), &lreq)
            .expect("server start");
        let (mut cmac, _, _) =
            client_login_finish(c_st, &AUTH_SECRET, &lresp).expect("client finish");
        cmac[0] ^= 0x01;
        assert!(Opaque2ServerSetup::login_finish(&s_st, &cmac).is_err());

        // 4. Another server setup (mismatched server_kx1_pk) cannot impersonate
        let imposter = Opaque2ServerSetup::generate(3).expect("imposter");
        let (c_imp, req_imp) =
            client_login_start(&AUTH_SECRET, &cred, 3, imposter.server_kx1_public())
                .expect("start");
        let (_, resp_imp) = imposter
            .login_start(&cred, Some(&record), &req_imp)
            .expect("imposter start");
        assert!(client_login_finish(c_imp, &AUTH_SECRET, &resp_imp).is_err());
    }

    #[test]
    fn seeded_random_is_deterministic_under_rustcrypto() {
        use crate::backend::rustcrypto::RustCrypto;
        let run = || {
            crate::with_seeded_random([0x31; 32], || {
                let server = Opaque2ServerSetup::generate_in::<RustCrypto>(1).expect("setup");
                let cred = credential_id("det@example.org");
                let (record, exp) = register_with::<RustCrypto>(&server, &cred, &AUTH_SECRET);
                (server.to_bytes().to_vec(), record, exp)
            })
        };
        assert_eq!(run(), run());
    }
}
