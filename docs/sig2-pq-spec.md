# Klavidor Post-Quantum Signature Upgrade (`sig2`) & Backend Hardening Specification

> **Status:** Proposed Design Specification  
> **Date:** 2026-12-03  
> **Builds on:** [crypto.md](./crypto.md), [resilience-spec.md](./resilience-spec.md)

---

## 1. Purpose & Motivation

Klavidor's asymmetric key-exchange layer (`kx1`) already operates at **NIST Category 5** (`ML-KEM-1024 + X25519`), and vault encryption (`kem1` / `aead1`) uses **256-bit symmetric keys** (`AES-256-GCM`), which retain ~128-bit security against Grover's algorithm.

However, the hybrid signature layer (`sig1`) currently pairs **ML-DSA-65** (NIST Category 3) with Ed25519. To achieve uniform **NIST Category 5** post-quantum strength across all asymmetric primitives (key exchange, identity bundles, manifests, member confirmations, key boxes, space chains, signed item writes, and federation descriptors), this specification defines:

1. **`sig2`**: A Category 5 hybrid signature scheme (**ML-DSA-87 + Ed25519**, both must verify).
2. **Dual-version wire formats & zero-downtime migration**: Self-describing `v1` (`sig1`) and `v2` (`sig2`) bundles, private-key blobs, and signature verification paths across `kemlock-crypto`, `kemlock-wasm`, `kemlock-server`, `kemlock-federation`, and clients.
3. **Backend consolidation policy (`aws-lc-rs` vs. RustCrypto)**: Concrete handling of `ML-DSA-87` and `ML-KEM-1024` seed expansion across native, `fips`, and WebAssembly builds.

---

## 2. `sig2` Primitive Specification

### 2.1 Algorithms & Parameters

`sig2` combines **ML-DSA-87** (FIPS 204, NIST Category 5) and **Ed25519** (RFC 8032, subject to Klavidor's canonical/non-small-order Ed25519 verification rule in `backend/ed25519_rule.rs`). Both signatures MUST verify for a `sig2` signature to be valid.

| Component | `sig1` (`ML-DSA-65 + Ed25519`) | `sig2` (`ML-DSA-87 + Ed25519`) | Delta |
| --- | ---: | ---: | ---: |
| ML-DSA seed $\xi$ | 32 bytes | 32 bytes | 0 |
| Ed25519 seed | 32 bytes | 32 bytes | 0 |
| **Private key (`SigningKey`)** | **64 bytes** | **64 bytes** | **0** |
| ML-DSA public key | 1,952 bytes | 2,592 bytes | +640 |
| Ed25519 public key | 32 bytes | 32 bytes | 0 |
| **Public key (`PublicKey`)** | **1,984 bytes** | **2,624 bytes** | **+640** |
| ML-DSA signature | 3,309 bytes | 4,627 bytes | +1,318 |
| Ed25519 signature | 64 bytes | 64 bytes | 0 |
| **Signature** | **3,373 bytes** | **4,691 bytes** | **+1,318** |

### 2.2 Byte Layout & Domain Separation

```text
Public key  = ML-DSA-87 public key (2592) ‖ Ed25519 public key (32)        (2,624 bytes)
Private key = ML-DSA-87 seed ξ (32)       ‖ Ed25519 seed (32)              (64 bytes)
m'          = "kemlock/v2/sig2" ‖ lp(context) ‖ lp(message)
Signature   = ML-DSA-87.Sign(sk_m, m', ctx = empty) (4627)
              ‖ Ed25519.Sign(sk_e, m') (64)                                (4,691 bytes)
```

* **Domain separation:** The label `"kemlock/v2/sig2"` is distinct from `sig1`'s `"kemlock/v1/sig1"`, preventing cross-suite signature replay even if the same 64-byte seed were ever reused.
* **Ed25519 validation:** `sig2::PublicKey::from_bytes` MUST reject non-canonical or small-order Ed25519 public keys, identical to `sig1::PublicKey::from_bytes`.
* **Contexts:** `sig2` reuses the exact six signature contexts defined in `sig1::context`:
  * `"bundle"`, `"manifest"`, `"confirm"`, `"key-box"`, `"space-chain"`, `"item-write"`.
* **Zeroization:** `sig2::SigningKey` MUST implement `ZeroizeOnDrop` and redact contents in `Debug`.

---

## 3. Unified Signing Key & Public Key Abstraction (`kemlock-crypto`)

To avoid duplicating every consumer (`bundle`, `manifest`, `confirm`, `key_box`, `item_write`, `space_chain`, `private_keys`), `kemlock-crypto` introduces an enum wrapper (e.g., `sig::SigSuite`, `sig::PublicKey`, `sig::SigningKey`) alongside the concrete `sig1` and `sig2` modules:

```rust
pub enum SigSuite {
    Sig1, // ML-DSA-65 + Ed25519
    Sig2, // ML-DSA-87 + Ed25519
}

pub enum SigPublicKey {
    Sig1(sig1::PublicKey),
    Sig2(sig2::PublicKey),
}

pub enum SigSigningKey {
    Sig1(sig1::SigningKey),
    Sig2(sig2::SigningKey),
}
```

* `SigSigningKey::sign(context, msg)` dispatches to `sig1` or `sig2`.
* `SigPublicKey::verify(context, msg, sig)` enforces exact length (`3,373` for `Sig1`, `4,691` for `Sig2`) and dispatches to the matching verifier. Cross-suite verification MUST fail immediately.

---

## 4. Wire Format Updates (Dual-Version)

### 4.1 Public-Key Bundle (`bundle.rs`)

Bundles are **self-describing** via their leading 17-byte ASCII label and exact byte length:

```text
bundle_v1 = "kemlock/v1/bundle" (17) ‖ account id (16) ‖ u32be(key version) (4)
            ‖ kx1 public key (1600) ‖ sig1 public key (1984)               (3,621 bytes)

bundle_v2 = "kemlock/v2/bundle" (17) ‖ account id (16) ‖ u32be(key version) (4)
            ‖ kx1 public key (1600) ‖ sig2 public key (2624)               (4,261 bytes)
```

* **Parsing (`Bundle::from_bytes`):**
  * If label == `"kemlock/v1/bundle"` and length == `3,621`: parse as `SigPublicKey::Sig1`.
  * If label == `"kemlock/v2/bundle"` and length == `4,261`: parse as `SigPublicKey::Sig2`.
  * Any other label, length, or trailing bytes MUST be rejected.
* **Fingerprint:**
  ```text
  fingerprint = SHA-512("kemlock/v1/fingerprint" ‖ bundle_bytes)           (64 bytes)
  ```
  The fingerprint format (64 bytes, displayed as 12 groups of 5 digits) does not change. Because `bundle_bytes` begins with `"kemlock/v2/bundle"` for `v2` bundles, `v1` and `v2` fingerprints are domain-separated and cannot collide.
* **Self-signature:** A `v1` bundle is self-signed with `sig1` under `"bundle"`; a `v2` bundle is self-signed with `sig2` under `"bundle"`.

### 4.2 Sealed Private Keys (`private_keys.rs`)

Because `sig2::PRIVATE_KEY_LEN` is still 64 bytes, the sealed blob size remains **189 bytes** (161-byte plaintext + 28-byte AEAD overhead):

```text
seal key     = user_key.child("kemlock/v1/private-keys")
plaintext_v1 = u8(1) ‖ kx1 private key (96) ‖ sig1 private key (64)        (161 bytes)
plaintext_v2 = u8(2) ‖ kx1 private key (96) ‖ sig2 private key (64)        (161 bytes)
aad          = "kemlock/v1/private-keys" ‖ account id (16) ‖ u32be(key version)
sealed       = AES-256-GCM(seal key, nonce, plaintext, aad)                (189 bytes)
```

* **Why keep `aad` unchanged and bump `plaintext[0]`?**
  * `plaintext[0]` is authenticated inside AES-256-GCM, so an attacker cannot flip `1 ↔ 2` without breaking the GCM tag.
  * `private_keys::open` decrypts once and returns `(kx1::PrivateKey, SigSigningKey)` cleanly without requiring out-of-band version hints before decryption.
  * On unlock, `session.rs` cross-checks that the derived public key (`Sig1` or `Sig2`) matches the account's published `Bundle` for that `key_version`, preventing any suite mismatch.

### 4.3 Signed Statements & Consumers

Every signed object in Klavidor is already verified against a specific signer's `Bundle` at `(account_id, key_version)`. Because the `Bundle` uniquely pins `Sig1` vs `Sig2`, **no inner statement byte layouts need to change**:

| Artifact | Module | Statement Format | Signature Size (`sig1` / `sig2`) |
| --- | --- | --- | --- |
| Public-key bundle | `bundle.rs` | `bundle_v1` / `bundle_v2` | 3,373 / 4,691 B |
| Vault manifest | `manifest.rs` | `"kemlock/v1/manifest" ‖ …` | 3,373 / 4,691 B |
| Member confirmation | `confirm.rs` | `"kemlock/v1/confirm" ‖ …` (134 B) | 3,373 / 4,691 B |
| Signed key box | `key_box.rs` | `"kemlock/v1/key-box" ‖ …` | 3,373 / 4,691 B |
| Signed item write | `item_write.rs` | `"kemlock/v1/item-write" ‖ …` | Stored: 3,393 / 4,711 B (`16 + 4 + sig_len`) |
| Space chain record | `space_chain/codec.rs` | Canonical JSON record | 3,373 / 4,691 B (per signer's bundle) |

* **`item_write.rs`:** Replace the single `STORED_LEN` constant with `STORED_LEN_SIG1 = 3393` and `STORED_LEN_SIG2 = 4711`; `parse_stored` accepts either length and `verify_stored` checks that the parsed signature length matches the writer bundle's `SigSuite`.
* **`space_chain/codec.rs`:** Update shape checks (`BUNDLE_LEN`, `SIGNATURE_LEN`) to accept `{3621, 4261}` for bundles and `{3373, 4691}` for signatures; chain verification enforces exact match between each record's signature length and the author's bundle suite at that sequence.
* **Server DTOs & HTTP limits (`kemlock-server`):**
  * Update signature length validators in `routes/contract.rs`, `routes/spaces.rs`, `routes/rotation.rs`, `routes/space_chain.rs`, and `routes/write_sig.rs` to validate against the referenced bundle's suite (`3,373` or `4,691`) instead of hardcoding `3,373`.
  * Verify request body size limits accommodate +1.3 KB per signature (especially bulk item-write batches and space-chain record uploads).

### 4.4 Federation Identity (`kemlock-federation`)

* **`identity.rs` local key store:** Bump identity record version from `u8(1)` to `u8(2)` for `sig2` server identities (`u8(2) ‖ sig2 private key (64) ‖ u8(n) ‖ …`), continuing to read `u8(1)` for existing servers.
* **Server descriptors (`descriptor.rs` / `suite.rs`):** Advertise suite `"sig2"` alongside `"sig1"`; peers pin the server's `sig1` or `sig2` public key hex according to the advertised suite.

---

## 5. Rollout & Migration Strategy (Zero-Downtime)

Because existing accounts, space chains, and signed item writes carry `sig1` signatures at earlier `key_version`s, migration MUST be phased and backward-compatible:

### Phase 1 — Dual-Verify Support (Server + All Clients)
1. Ship `kemlock-crypto`, `kemlock-server`, `kemlock-wasm`, and `kemlock-core` (Dart/Flutter/CLI/extension) with full read/verify support for both `sig1` (`v1` bundles) and `sig2` (`v2` bundles).
2. Keep generating `v1` (`sig1`) keys by default during Phase 1 so older clients that haven't upgraded yet can still verify bundles and shared space chains.
3. Add deterministic cross-backend test vectors (`test-vectors/`) for `sig2`, `bundle_v2`, `private_keys` v2, and mixed `sig1`/`sig2` space chains.

### Phase 2 — `sig2` Default for New Accounts & Key Rotations
1. Flip default key generation for **new accounts** to `v2` (`sig2` + `kx1`).
2. Existing accounts upgrade naturally to `sig2` on their next **key rotation** (`rotation.rs` increments `key_version`, generates a fresh `kx1` + `sig2` pair, publishes a `bundle_v2`, and seals `plaintext_v2`).
   * Historical `key_version` bundles remain `v1` (`sig1`) so old space-chain records and historical item signatures continue verifying forever.
   * **Anti-downgrade rule:** Once an account publishes a `v2` (`sig2`) bundle at `key_version = k`, the server and clients MUST reject any subsequent rotation (`key_version > k`) that attempts to downgrade back to a `v1` (`sig1`) bundle.

### Phase 3 — Optional Server Policy Enforcement
* Add a server/org policy flag (e.g., `require_sig2_for_new_keys = true`) that rejects new `v1` bundle registrations and prompts `sig1` accounts to rotate to `sig2`.

---

## 6. Backend Consolidation (`aws-lc-rs` vs. RustCrypto)

### 6.1 `ML-DSA-87` Backend Routing
Extend `Backend` in `crates/kemlock-crypto/src/backend/mod.rs` with:
* `mldsa87_public(seed: &[u8; 32]) -> Result<Vec<u8>, Error>`
* `mldsa87_sign(seed: &[u8; 32], msg: &[u8]) -> Result<Vec<u8>, Error>`
* `mldsa87_verify(public: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), Error>`

Routing by build target:
* **Native (`aws-lc`, non-FIPS):** Use `aws-lc-rs`'s `signature::PqdsaKeyPair::from_seed(&signature::ML_DSA_87_SIGNING, seed)` and `UnparsedPublicKey::new(&signature::ML_DSA_87, public)` (confirming availability in `aws-lc-rs 1.19.0`; same C/assembly constant-time path already used for `ML_DSA_65`).
* **FIPS (`fips` feature):** Route to `backend::mldsa_soft` (`ml_dsa::MlDsa87`) until `aws-lc-fips-sys` certifies and exposes ML-DSA.
* **WebAssembly / `rustcrypto` / `vectors`:** Route to `backend::mldsa_soft` (`ml_dsa::MlDsa87`).
* **Cross-backend tests:** `backend::tests` MUST verify `aws-lc` ↔ `RustCrypto` interoperability in both directions (public key derivation, sign on A / verify on B, sign on B / verify on A) for `ML-DSA-87`, just as it already does for `ML-DSA-65`.

### 6.2 `ML-KEM-1024` Seed Expansion & Decapsulation (`mlkem_seed.rs`)

Current state in `aws-lc-rs 1.19.0` (verified in `Cargo.lock` and `backend/mlkem_seed.rs`):
* `ML-KEM-1024` encapsulation already runs on `aws-lc-rs` (`kem::EncapsulationKey::new(&kem::ML_KEM_1024, public)`).
* `ML-KEM-1024` seed expansion (`KeyGen_internal(d, z)`) and decapsulation from the 64-byte `kx1` private key seed still run on RustCrypto's `ml-kem` crate because `aws-lc-rs 1.19.0`'s safe API only exposes `DecapsulationKey::new` over the 3,168-byte expanded key and `kemlock-crypto` sets `#![forbid(unsafe_code)]`.

**Options & Recommendation:**
1. **Option A (Recommended — Keep `#![forbid(unsafe_code)]`, track `aws-lc-rs`):** Keep `backend::mlkem_seed` isolated in its single module until `aws-lc-rs` exposes a safe `DecapsulationKey::from_seed` API, then swap `mlkem_seed.rs` to `aws-lc-rs` with zero wire-format changes.
2. **Option B (Isolated FFI crate):** Introduce a tiny, audited internal crate (e.g., `kemlock-aws-lc-mlkem-seed`) outside `#![forbid(unsafe_code)]` that wraps `aws_lc_sys::ml_kem_1024_keypair_deterministic` and feeds the resulting 3,168-byte expanded key into `aws_lc_rs::kem::DecapsulationKey::new`, immediately zeroizing the expanded buffer. Only pursue this if FIPS/C-assembly decapsulation is required before upstream `aws-lc-rs` ships a safe seed API.
3. **Option C (Not recommended — Expanded key in `kx1`):** Storing the 3,168-byte expanded key instead of the 64-byte seed breaks `kx1` and bloats `private_keys` from 189 bytes to ~3.2 KB with no cryptographic benefit.

---

## 7. Verification & Test Plan

Before implementation is considered complete:
1. **Unit & cross-backend tests (`kemlock-crypto`):**
   * `sig2` keygen, sign, verify, wrong-key/wrong-context/wrong-length rejection, Ed25519 small-order rejection, `aws-lc` ↔ `RustCrypto` cross-verification.
   * `Bundle` v1/v2 round-trip, fingerprint separation, cross-version rejection.
   * `private_keys` v1/v2 seal/open, wrong-version tampering rejection.
   * `item_write`, `manifest`, `confirm`, `key_box`, `space_chain` with `sig1`, `sig2`, and mixed `sig1`+`sig2` members.
2. **Deterministic test vectors:** Generate and commit `sig2` and `bundle_v2` vectors via `kemlock-vectors` so Rust (`kemlock-crypto`), WASM (`kemlock-wasm`), and Dart (`kemlock-core`) stay byte-for-byte compatible.
3. **Integration tests (`kemlock-server`):**
   * Account registration with `v2` bundle, rotation from `v1` (`sig1`) → `v2` (`sig2`), rejection of `v2` → `v1` downgrade.
   * Shared space with one `sig1` member and one `sig2` member exchanging key boxes, confirmations, space-chain records, and signed item writes.
   * `fips` feature build check ensuring `sig2` compiles cleanly without linking full `rustcrypto`.
