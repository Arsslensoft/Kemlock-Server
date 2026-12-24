# Klavidor Post-Quantum Authentication Specification (`opaque2`)

> **Status:** Proposed Design Specification  
> **Date:** 2026-12-03  
> **Builds on:** [crypto.md](./crypto.md), [resilience-spec.md](./resilience-spec.md), [sig2-pq-spec.md](./sig2-pq-spec.md)
>
> **Not in use by clients yet:** they register with `opaque1` (`authProtocolVersion: 1`) and no
> Secret Key. Secret Keys are not offered.

---

## 1. Purpose & Motivation

After upgrading key exchange (`kx1`: `ML-KEM-1024 + X25519`), vault encryption (`kem1`: `AES-256-GCM`), and signatures (`sig2`: `ML-DSA-87 + Ed25519`), the **only remaining classical-only asymmetric primitive** in Klavidor's core protocol is **`opaque1`** (`crates/kemlock-crypto/src/opaque.rs`), which uses **OPAQUE-3DH (RFC 9807) over Ristretto255**.

### 1.1 Concrete Quantum Threats Against `opaque1`

1. **Harvest Now, Decrypt Later (HNDL) on Login Traffic:**  
   If an adversary captures an `opaque1` login handshake (e.g., if TLS is classical or terminated at a compromised proxy), a future cryptanalytically relevant quantum computer (CRQC) running Shor's algorithm can break Ristretto255 in both:
   - the **TripleDH AKE** (recovering `session_key`), and
   - the **Ristretto255 OPRF** (recovering the server's OPRF key $k_s$ and the blinded input).
2. **Active Quantum Impersonation / MitM:**  
   A CRQC can forge Ristretto255 TripleDH authentication, allowing an active attacker to impersonate the server or hijack the session key.
3. **Grover's Algorithm on `sk1` (128-bit Secret Key):**  
   In [resilience-spec.md](./resilience-spec.md), `sk1` provides 128 bits of classical entropy. Against a quantum offline brute-force attack using Grover's algorithm (assuming a DB + OPRF key compromise), 128-bit keys drop to ~64-bit effective quantum security.

### 1.2 Design Philosophy (No Unstandardized Homegrown Lattice OPRFs)

While **ML-KEM-1024** (FIPS 203) and **ML-DSA-87** (FIPS 204) are standardized, **no IETF/CFRG or NIST post-quantum OPRF is standardized yet**. Rolling a custom lattice- or isogeny-based OPRF would introduce unacceptable cryptographic risk.

Instead, **`opaque2`** uses a **two-stage, crypto-agile design**:
* **Stage 2A (`opaque2`, implementable immediately using Klavidor's existing standardized primitives):**
  1. Replaces Ristretto255 TripleDH with a **Hybrid PQ-KEM Authenticated Key Exchange (`kx1` = ML-KEM-1024 + X25519)** plus **`sig2` server identity binding**.
  2. Runs the OPRF inside the **`kx1`-encrypted, transcript-bound channel**, completely eliminating HNDL exposure of the Ristretto255 OPRF transcript.
  3. Introduces **`sk2` (256-bit Secret Key)** so `authSecret` and `wrapKey` retain full **128-bit post-quantum (Grover-resistant)** offline security even if a CRQC completely breaks the OPRF key $k_s$.
* **Stage 2B (`oprf_suite = 0x02`, drop-in future upgrade):**
  * Reserves an explicit `oprf_suite` discriminator in the `opaque2` wire format and `opaque_epochs` metadata so a standardized CFRG PQ-OPRF can be swapped in later without changing the AKE, endpoints, or key-rotation architecture.

---

## 2. Cryptographic Primitives & Key Material

### 2.1 Server Epoch Keys (`Opaque2ServerSetup`)

Extending `opaque_epochs` ([resilience-spec.md §5](./resilience-spec.md)), each `opaque2` epoch holds:

| Field | Primitive / Size | Purpose |
| --- | --- | --- |
| `epoch` | `u32` | Monotonic epoch identifier (shared with `opaque_epochs`) |
| `oprf_seed` | 32 bytes | Per-epoch seed deriving per-user OPRF key $k_u = \text{HKDF}(\text{oprf\_seed}, \text{credential\_id})$ |
| `server_kx1_sk` | `kx1::PrivateKey` (96 B) | Long-term epoch hybrid KEM private key (`ML-KEM-1024 + X25519`) |
| `server_kx1_pk` | `kx1::PublicKey` (1,600 B) | Published in server descriptor & signed by server's `sig2` identity key |
| `fake_record_seed` | 32 bytes | Deterministic dummy envelope/salt generator for unknown accounts (anti-enumeration) |

* Sealed at rest under `ServerSeal` with purpose `"opaque2-setup-v1:<epoch>"` (same pattern as `OPAQUE_EPOCH_PURPOSE_PREFIX` in `adapters.rs`).
* Clients verify `server_kx1_pk` against the server's pinned **`sig2`** identity key (or TOFU-pinned `server_kx1_pk` fingerprint stored alongside `minAuthProtocolVersion`).

### 2.2 Per-User Record (`opaque2_record`, Stored in DB)

```text
opaque2_record =
    u8(2)                       // protocol version = opaque2
  ‖ u8(oprf_suite)              // 0x01 = ristretto255-sha512 (Stage 2A)
  ‖ client_kx1_pk (1,600 B)     // client's static auth kx1 public key
  ‖ masking_key (32 B)          // masks envelope against passive DB/wire leakage
  ‖ envelope (192 B)            // AES-256-GCM encrypted client_kx1_sk + server_kx1_pk_hash
```

* **Client static auth key (`client_kx1_sk`, `client_kx1_pk`):** Generated freshly at registration/password-change (distinct from the account's vault `kx1` key in `private_keys.rs`).
* **Envelope encryption:** Encrypted under `randomized_pwd = HKDF-SHA512(ikm = oprf_output ‖ authSecret, salt = absent, info = "kemlock/v2/opaque2/envelope-key", L = 32)` with `AES-256-GCM`:
  * Plaintext: `client_kx1_sk (96 B) ‖ SHA3-256(server_kx1_pk) (32 B) ‖ export_key (64 B)` (192 B plaintext + 28 B AEAD overhead = 220 B, or deterministic `export_key` derived from `randomized_pwd`).
  * Deriving `export_key` (64 B) via `HKDF-SHA512(randomized_pwd, "kemlock/v2/opaque2/export-key")` matches `opaque1`'s 64-byte `export_key` interface so `password_wrap.rs` needs **zero structural changes**.

### 2.3 Optional 256-Bit Secret Key (`sk2`) for Full Grover Resistance

To close the Grover margin on `sk1` (128-bit → 64-bit PQ), `opaque2` pairs cleanly with an optional **`sk2`** Secret Key (`secret_key_version = 2`):

* **Raw key material:** `secretKey` = **32 bytes (256 bits)** from CSPRNG.
* **Check tag:** 2 bytes = `SHA-256("kemlock/v3/sk-check" ‖ secretKey)[0..2]`.
* **Display format:** Prefix `KL2` + Crockford Base32 encoding of 34 bytes (272 bits → 55 chars, grouped in dashes), with QR code on the Emergency Sheet.
* **2SKD Derivation (`v3`):**
  ```text
  authSecret = HKDF-SHA512(
      ikm  = passwordKey (32) ‖ secretKey (32),
      salt = salt (16),
      info = "kemlock/v3/2skd-auth",
      L    = 32
  )
  wrapKey = HKDF-SHA512(
      ikm  = passwordKey (32) ‖ secretKey (32) ‖ exportKey (64),
      salt = absent,
      info = "kemlock/v3/password-wrap",
      L    = 32
  )
  ```
* `opaque2` works with `secret_key_version = 1` (`sk1`, 128-bit) **and** `secret_key_version = 2` (`sk2`, 256-bit), allowing independent rollout.

---

## 3. `opaque2` Protocol Flows

### 3.1 Registration (2 Messages, PQ-Protected)

1. **Client → Server (`POST /kem/v2/auth/register/start`):**
   - Client encapsulates to the server's pinned `server_kx1_pk`:
     `(ct_s, ss_s) = kx1.Encaps(server_kx1_pk)`
   - Client derives a registration transport key `k_reg = HKDF-SHA512(ss_s, info = "kemlock/v2/opaque2/reg-ch")` and encrypts `blinded_element` (OPRF request) under `AES-256-GCM(k_reg, aad = credential_id ‖ ct_s)`.
   - Sends `{ email, epoch, ct_s, sealed_oprf_req }`.
2. **Server → Client:**
   - Decapsulates `ss_s = kx1.Decaps(server_kx1_sk, ct_s)`, opens `blinded_element`, evaluates OPRF with $k_u$, and returns `sealed_oprf_resp` encrypted under `k_reg` (with distinct nonce/AAD).
3. **Client → Server (`POST /kem/v2/auth/register/finish`):**
   - Unblinds OPRF → `randomized_pwd` → generates `client_kx1` keypair, seals `envelope`, computes `export_key` → wraps `rootKey` (`password_wrap`).
   - Sends `{ opaque2_record, wrapped_root_key, ... }` (bound to `epoch`).

### 3.2 Login (3 Messages, Hybrid PQ-KEM AKE + Tunneled OPRF)

`opaque2` uses a **3-KEM Mutual AKE** over `kx1` (`ML-KEM-1024 + X25519`), inspired by KEM-based OPAQUE / Kyber-AKE:

1. **Message 1 — Client → Server (`POST /kem/v2/auth/login/start`):**
   - Client generates an ephemeral `kx1` keypair `(eph_c_sk, eph_c_pk)` and a 32-byte `client_nonce`.
   - Client encapsulates to the server's pinned static `server_kx1_pk`:
     `(ct_s, ss_s) = kx1.Encaps(server_kx1_pk)` (1,600 B ciphertext).
   - Derives `k_ch1 = HKDF-SHA512(ss_s, info = "kemlock/v2/opaque2/ch1" ‖ client_nonce)`.
   - Encrypts the OPRF `blinded_element` under `AES-256-GCM(k_ch1, aad = credential_id ‖ ct_s ‖ eph_c_pk)`.
   - Sends: `{ email, epoch, client_nonce, ct_s, eph_c_pk, sealed_oprf_req }`.

2. **Message 2 — Server → Client:**
   - Server decapsulates `ss_s = kx1.Decaps(server_kx1_sk, ct_s)`, opens `blinded_element`, and evaluates OPRF → `evaluated_element`.
   - Server generates 32-byte `server_nonce` and performs **two `kx1` encapsulations**:
     - `(ct_e, ss_e) = kx1.Encaps(eph_c_pk)` — **PQ forward secrecy** (ephemeral).
     - `(ct_c, ss_c) = kx1.Encaps(client_kx1_pk)` — **PQ client authentication** (only the client who can open `envelope` holds `client_kx1_sk`).
   - Server derives the master AKE secret:
     ```text
     transcript_2 = SHA3-256("kemlock/v2/opaque2/tr2" ‖ credential_id ‖ u32be(epoch)
                             ‖ client_nonce ‖ server_nonce ‖ server_kx1_pk
                             ‖ ct_s ‖ eph_c_pk ‖ ct_e ‖ ct_c ‖ masked_envelope)
     ikm          = ss_s (32) ‖ ss_e (32) ‖ ss_c (32)
     server_mac   = HMAC-SHA512(HKDF-SHA512(ikm, transcript_2, "kemlock/v2/opaque2/s-mac"), transcript_2)
     client_mac_k = HKDF-SHA512(ikm, transcript_2, "kemlock/v2/opaque2/c-mac")
     session_key  = HKDF-SHA512(ikm, transcript_2, "kemlock/v2/opaque2/session")
     ```
   - Encrypts `evaluated_element ‖ envelope` under `k_ch1` (or `HKDF(ss_s ‖ ss_e)`) and returns:
     `{ login_state_token, server_nonce, ct_e, ct_c, sealed_oprf_and_envelope, server_mac }`.
   - **Anti-enumeration:** For unknown accounts, the server deterministically derives a dummy `client_kx1_pk` and dummy `envelope` from `fake_record_seed` and completes identical `kx1` encapsulations so response size and timing match real accounts.

3. **Message 3 — Client → Server (`POST /kem/v2/auth/login/finish`):**
   - Client decapsulates `ss_e = kx1.Decaps(eph_c_sk, ct_e)`.
   - Opens `evaluated_element ‖ envelope`, unblinds OPRF → `randomized_pwd`, decrypts `envelope` → recovers `client_kx1_sk`, verifies `SHA3-256(server_kx1_pk)` matches the pinned value inside `envelope`, and derives `export_key`.
   - Decapsulates `ss_c = kx1.Decaps(client_kx1_sk, ct_c)`.
   - Recomputes `ikm = ss_s ‖ ss_e ‖ ss_c`, `transcript_2`, and **verifies `server_mac` in constant time** (proving server holds `server_kx1_sk` and saw the exact transcript).
   - Computes `client_mac = HMAC-SHA512(client_mac_k, transcript_2 ‖ server_mac)` and sends `{ login_state_token, client_mac }`.
   - Server verifies `client_mac` in constant time and issues the session / DPoP-bound access token.

### 3.3 Security Properties Achieved

| Property | `opaque1` (Ristretto255) | `opaque2` Stage 2A (`kx1` + Tunneled OPRF + `sk2`) |
| --- | --- | --- |
| **Password hidden from server** | Classical (Ristretto255 OPRF) | Classical (Ristretto255 OPRF) — upgraded to PQ in Stage 2B |
| **Wire confidentiality (HNDL)** | Vulnerable (Shor breaks Ristretto255) | **PQ Category 5 (`ML-KEM-1024 + X25519`)** |
| **Forward secrecy** | Classical (Ristretto255 ephemeral) | **PQ Category 5 (`eph_c` `kx1` encapsulation)** |
| **Mutual authentication (AKE)** | Classical (TripleDH) | **PQ Category 5 (`ss_s` + `ss_c` + `server_mac`/`client_mac`)** |
| **Offline DB + OPRF-key breach** | Vulnerable to Argon2id cracking (`v1`) / 64-bit PQ (`sk1`) | **128-bit PQ (Grover-safe) with `sk2` (256-bit Secret Key)** |
| **Wire overhead per login** | ~480 B | ~6.6 KB (4 × 1,600 B `kx1` keys/ciphertexts + MACs/envelope) |

---

## 4. Prelogin Negotiation, Downgrade Pinning & Migration

### 4.1 Extended Prelogin Response (`POST /kem/v1/auth/prelogin`)

```json
{
  "kdf": { "memoryKib": 65536, "iterations": 3, "parallelism": 4, "salt": "<16B>" },
  "secretKeyVersion": 2,
  "opaqueEpoch": 2,
  "authProtocolVersion": 2,
  "oprfSuite": 1,
  "serverKx1Public": "<1600B base64url>",
  "serverKx1Sig": "<4691B sig2 base64url>"
}
```

* `authProtocolVersion`: `1` = `opaque1` (RFC 9807 Ristretto255), `2` = `opaque2` (PQ-KEM AKE + tunneled OPRF).
* `serverKx1Sig`: Server's `sig2` signature over `"kemlock/v2/opaque2/server-key" ‖ u32be(epoch) ‖ server_kx1_pk`, verifiable against the server's pinned `sig2` identity key.
* **Client-side downgrade pinning:** Once a device completes an `opaque2` registration or login for `(server, email)`, it persists `minAuthProtocolVersion = 2`. Any future `prelogin` advertising `authProtocolVersion = 1` MUST be rejected with `KmSignInIssue.downgrade`.

### 4.2 Zero-Downtime Migration Path

1. **Phase 1 — Dual-Protocol Server + Client Support:**
   - Add `opaque2` module in `kemlock-crypto` + `kemlock-wasm` + `kemlock-core` and `/kem/v2/auth/*` endpoints in `kemlock-api-kem`.
   - Store `auth_protocol_version: u8` and `opaque2_record: Option<Vec<u8>>` on the user record.
   - Existing `opaque1` accounts continue logging in via `/kem/v1/auth/login/*` uninterrupted.
2. **Phase 2 — Silent Upgrade on Login / Password Change & Default for New Accounts:**
   - New accounts register with `authProtocolVersion = 2` (`opaque2`) and `secretKeyVersion = 2` (`sk2`) by default.
   - Existing `opaque1` accounts are upgraded to `opaque2` transparently on their next password change (`PUT /kem/v1/account/password`) or via a dedicated one-step migration flow right after a successful `opaque1` login (while the client still holds `authSecret` and `rootKey` in memory) — zero vault item re-encryption required.
   - **No-downgrade enforcement:** Server rejects `authProtocolVersion: 2 → 1` transitions with `400 invalid-request`.
3. **Phase 3 — Stage 2B (CFRG PQ-OPRF Swap-In):**
   - Once IETF/CFRG finalizes a post-quantum OPRF, allocate `oprf_suite = 0x02`, bump `opaque_epoch`, and roll accounts onto `oprf_suite = 0x02` using the exact same epoch/upgrade machinery.

---

## 5. Verification & Test Plan

1. **Unit & cross-backend tests (`kemlock-crypto`):**
   - `opaque2` full registration + login round-trip on both `aws-lc` and `rustcrypto` backends.
   - Wrong password, wrong `sk2`, tampered `ct_s` / `ct_e` / `ct_c`, tampered `server_mac` / `client_mac`, and mismatched `server_kx1_pk` pinning all fail cleanly.
   - Anti-enumeration test: unknown-email `login/start` returns identical byte lengths and valid `kx1` ciphertexts.
2. **Deterministic test vectors (`kemlock-vectors`):**
   - Pin `opaque2` transcript hashes, MACs, envelope layout, and `sk2` encoding across Rust, WASM, and Dart.
3. **Server integration tests (`kemlock-server`):**
   - `opaque1` → `opaque2` account upgrade without re-encrypting vault items.
   - Rejection of `opaque2` → `opaque1` downgrade at both server and client pinning layers.
   - Epoch rotation (`opaque_epoch` N → N+1) with `Opaque2ServerSetup`.
