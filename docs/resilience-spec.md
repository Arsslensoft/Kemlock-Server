# Kemlock Post-Breach Resilience Specification (v2)

> **Status:** Proposed Design Specification  
> **Date:** 2026-12-02  
> **Companion Plan:** [kemlock-resilience-plan-2026-12-02.md](../../kemlock-resilience-plan-2026-12-02.md)  
> **Builds on:** [crypto.md](./crypto.md)

---

## 1. Purpose & Motivation

The November 2026 1Password security incident demonstrated a realistic, high-impact adversary class for zero-knowledge password managers: **compromise of corporate source control / CI-CD leading to malicious code execution inside backend services**, exposing authentication metadata (SRP parameters) and account records.

Kemlock's existing `v1` architecture ([crypto.md](./crypto.md)) already outperforms classic SRP-only designs against a **database-only breach**:

- Native (`KemlockOnly`) accounts use **OPAQUE-3DH (RFC 9807)** (`kemlock-crypto/src/opaque.rs`, `kemlock-core/lib/crypto/opaque/`) with **Argon2id** (`m = 65536` KiB, `t = 3`, `p = 4`), so the master password never crosses the wire.
- `wrappedRootKey` is encrypted under `HKDF(masterKey || OPAQUE_export_key)` (`password_wrap.dart`), so a database dump without `OpaqueServer`'s OPRF secret cannot even test password guesses offline.
- Vault items (`kem1`), the 2-of-3 Shamir Recovery Kit, Passkey PRF wraps, and trusted-device copies are decrypted exclusively client-side from the 64-byte `rootKey`.

However, under a **1Password-style backend code-execution / memory+DB compromise — or worse** — four concrete weaknesses remain in `v1`:

1. **Master-password-only entropy (`v1`):** If an attacker steals *both* the database (`opaque_record`, `kdf_salt`, `wrapped_root_key`) *and* the live server's `OpaqueServer` (`ServerSetup` OPRF private seed in `kemlock-server/src/keys.rs`), OPAQUE's OPRF rate-limiting is bypassed. The attacker can run an offline dictionary/brute-force attack against `Argon2id(password, salt)`, recover `masterKey` and `exportKey`, and unwrap `rootKey`.
2. **`Compatible` mode (Bitwarden password grant):** Accounts in `AccountMode::Compatible` authenticate via `bwMasterPasswordHash` (`PBKDF2-SHA256(masterKey, password, 1)`) sent over TLS to `/identity/connect/token` or `/kem/v1/auth/bitwarden/start`. Malicious backend code can log these password-equivalent hashes in plaintext during sign-in.
3. **Single global `OpaqueServer` key:** `load_opaque_server` loads one static `ServerSetup` for the entire server. Compromising that key compromises the OPRF seed for every user on the instance, with no built-in epoch rotation or process/HSM isolation.
4. **Server-served Web Vault (`kemlock-server/web`):** If CI/CD or backend code is compromised, malicious JavaScript served to web-vault users can exfiltrate plaintext passwords or `rootKey` before OPAQUE runs.

This specification defines **Kemlock Resilience v2** to ensure user passwords and vaults remain mathematically immune even under full backend, database, key-store, and TLS compromise.

---

## 2. Threat Model & Security Goals

### 2.1 Adversary Classes

| ID | Adversary Capability | `v1` Exposure | `v2` Target Guarantee |
| --- | --- | --- | --- |
| **T1** | **Database-only dump** (`users`, `items`, `recovery_kits`, backups) | Safe (OPAQUE OPRF secret missing) | Safe (OPAQUE OPRF + 2SKD) |
| **T2** | **1Password-style full backend compromise** (malicious backend code, live memory dump, DB + `ServerSeal` + `OpaqueServer` OPRF key + TLS private key) | **Vulnerable:** offline Argon2id cracking of weak/medium master passwords; plaintext capture of `bwMasterPasswordHash` in `Compatible` mode | **Immune:** `2^128` offline work factor via 2SKD; Bitwarden password grant disabled/migrated; OPRF key isolated/rotatable |
| **T3** | **Malicious Web Vault JS delivery** via compromised backend/CI-CD | **Vulnerable** for browser web-vault users | **Mitigated:** signed/SRI-pinned static web origin, reproducible builds, optional "Native/Extension-only" account policy |
| **T4** | **Active MitM / Downgrade server** attempting to force `v1` password-only, `Compatible` mode, or weak KDF parameters | Partial (`opaqueSeen` pins OPAQUE; `checkArgon2Bounds` checks bounds) | **Immune:** client-side pinning of `secretKeyVersion` and `KemlockOnly` mode; strict KDF floors |
| **T5** | **Post-compromise recovery** after suspected server key exposure | No OPRF rotation mechanism | **Supported:** zero-downtime `opaque_epoch` rotation + optional Secret Key rotation without touching vault items |
| **T6** | **User device loss / password loss** | 2-of-3 Recovery Kit, Passkey PRF, device approval | Preserved: Secret Key is included in Emergency Sheet; Recovery Kit & Passkey PRF remain independent unlock paths |

### 2.2 Non-Goals

- Protecting a user whose **local device OS/runtime** is actively compromised with keyloggers or memory scrapers while the vault is unlocked.
- Protecting accounts that intentionally remain in `AccountMode::Compatible` using third-party Bitwarden clients that cannot support 2SKD or OPAQUE.

---

## 3. Pillar 1: 2SKD — Client-Side Secret Key (`sk1` & `password-wrap` v2)

### 3.1 Design Overview

Two-Secret Key Derivation (2SKD) combines a user-memorized **Master Password** with a high-entropy, client-generated **Secret Key** (`secretKey`, 128 bits) that **never leaves user devices** and is **never sent to or stored by `kemlock-server`**.

Both secrets are required to:
1. Complete the OPAQUE-3DH authentication handshake (`authSecret`), and
2. Unwrap `wrappedRootKey` (`wrapKey`).

### 3.2 Secret Key Generation & Human-Readable Format (`sk1`)

- **Raw key material:** `secretKey` = 16 bytes (128 bits) drawn from the platform CSPRNG (`OsRng` in Rust/WASM, `Random.secure()` in Dart).
- **Check tag:** 2 bytes = `SHA-256("kemlock/v2/sk-check" || secretKey)[0..2]` (16-bit integrity check to catch transcription typos locally before any network request).
- **Payload:** 18 bytes = `secretKey (16) || check (2)` = 144 bits.
- **Encoding:** Unpadded Crockford Base32 (alphabet `0123456789ABCDEFGHJKMNPQRSTVWXYZ`, 5 bits/char -> 29 chars; last char carries 1 zero padding bit, which MUST be 0 on decode).
- **Display format:** Version prefix `KL1` + 5 groups of 6/6/6/6/5 characters separated by `-`:
  ```text
  KL1-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXX
  ```
- **Canonicalization on input:**
  1. Strip ASCII whitespace and `-`.
  2. Upper-case ASCII letters.
  3. Require exact length 32 chars and prefix `KL1`.
  4. On the remaining 29-character payload, map visually ambiguous characters (`I`/`L` -> `1`, `O` -> `0`), decode unpadded Crockford Base32, require trailing padding bit == `0`, and verify the 16-bit `check` tag in constant time.
  5. Reject invalid keys locally with a deterministic `Sk1Problem` (`format` or `checksum`) before running Argon2id or contacting the server.

### 3.3 Key Derivation (`v2` 2SKD)

Given `password` (UTF-8 of Unicode NFC), `salt` (16-byte server salt), `settings` (`m = 65536` KiB, `t = 3`, `p = 4`), and `secretKey` (16 bytes):

```text
passwordKey = Argon2id(
    password = UTF8(NFC(password)),
    salt     = salt (16),
    m        = settings.memoryKiB,
    t        = settings.iterations,
    p        = settings.parallelism,
    L        = 32
)

authSecret = HKDF-SHA256(
    ikm  = passwordKey (32) || secretKey (16),
    salt = salt (16),
    info = "kemlock/v2/2skd-auth",
    L    = 32
)
```

- **OPAQUE input:** `authSecret` (32 bytes) is passed as the password input to OPAQUE-3DH (`opaque1`, RFC 9807, context `"kemlock/v1/opaque"`). Because `authSecret` is 32 bytes just like `v1`'s `masterKey`, the OPAQUE wire format (`RegistrationRequest` 32B, `RegistrationUpload` 192B, `CredentialRequest` 96B, `CredentialResponse` 320B, `CredentialFinalization` 64B) is **unchanged**.
- **Root key password wrap (`v2`):**
  ```text
  wrapKey = HKDF-SHA256(
      ikm  = passwordKey (32) || secretKey (16) || exportKey (64),
      salt = absent,
      info = "kemlock/v2/password-wrap",
      L    = 32
  )
  aad     = "kemlock/v2/root-wrap" || account_id (16) || u32be(key_version)
  wrapped = AES-256-GCM(wrapKey, nonce (12), rootKey (64), aad)
  ```
  `wrapped` remains 92 bytes (`nonce (12) || ciphertext (64) || tag (16)`).
- **Wiping:** `passwordKey`, `authSecret`, `wrapKey`, and intermediate HKDF buffers MUST be zeroed immediately after use (`Zeroizing` in Rust/WASM, `wipe()` in Dart). In `kemlock-wasm`, `secretKey` lives in a `Slot::SecretKey(Zeroizing<[u8; 16]>)` inside the key worker and is never exposed to main-thread JS once imported/generated.

### 3.4 Versioning, Prelogin & Anti-Enumeration

Each user record stores `secret_key_version: u8`:
- `0`: `v1` legacy password-only (`masterKey` directly into OPAQUE, `"kemlock/v1/password-wrap"`).
- `1`: `v2` 2SKD (`authSecret` into OPAQUE, `"kemlock/v2/password-wrap"`).

**Prelogin response (`POST /kem/v1/auth/prelogin`):**
```json
{
  "kdf": {
    "memoryKib": 65536,
    "iterations": 3,
    "parallelism": 4,
    "salt": "<16B base64url>"
  },
  "secretKeyVersion": 1,
  "opaqueEpoch": 1
}
```

**Anti-enumeration invariant:** For unknown emails, `handle_prelogin` MUST return the server's configured default `secretKeyVersion` (e.g., `1` when 2SKD is default) and `current_epoch`, alongside the existing deterministic HMAC-derived salt, so prelogin never leaks whether an account exists.

### 3.5 Client-Side Downgrade Pinning

Analogous to `opaqueSeen` in `km_signin.dart`:
- Once a device successfully completes a `v2` (2SKD) registration or login for `(server, email)`, it persists `minSecretKeyVersion = 1` in local device storage.
- If a compromised server later answers `prelogin` with `secretKeyVersion = 0`, the client MUST refuse to proceed with `KmSignInIssue.downgrade` before deriving `passwordKey` or contacting OPAQUE.

### 3.6 Secret Key Storage, Sync & Recovery

- **Trusted devices:** Once signed in, the device stores `secretKey` in OS secure storage (iOS Keychain / Android Keystore / OS keychain / encrypted browser extension storage) scoped to `(server, userId)`, so routine unlocks do not re-prompt for the Secret Key.
- **New device sign-in:**
  - *Option A (Manual / QR):* User enters or scans `KL1-...` from their Emergency Sheet or an existing signed-in device.
  - *Option B (Device Approval):* Existing `kx1` device-approval flow can optionally transfer `secretKey` alongside `rootKey` inside the authenticated sealed box (or continue transferring `rootKey` directly without needing `secretKey` for that session).
- **Emergency Sheet & Recovery Kit:**
  - On registration (or 2SKD enrolment), clients generate a printable/PDF **Emergency Sheet** containing the server URL, email, `KL1-...` Secret Key (text + QR), and space/guidance for the 2-of-3 Recovery Kit shares.
  - The 2-of-3 **Recovery Kit** ([recovery_kit.rs](file:///var/home/arsslen/src/Kemlock/kemlock-server/crates/kemlock-api-kem/src/routes/recovery_kit.rs)) wraps `rootKey` directly and remains an independent unlock path if a user loses *either* their Master Password or their Secret Key. After recovering `rootKey` via the Recovery Kit (or Passkey PRF), the user can enrol a fresh password + Secret Key via `PUT /kem/v1/account/password`.

### 3.7 Enrolling / Rotating the Secret Key (Existing `v1` Accounts & Post-Compromise)

`PUT /kem/v1/account/password` is extended to accept `secretKeyVersion: 1` (and refuses downgrading `1 -> 0` unless an explicit, audited admin/recovery flow is invoked; by default `1 -> 0` is **forbidden** with `400 invalid-request`):
- **Upgrade `v1 -> v2`:** Client verifies current `v1` password via OPAQUE, generates a new `secretKey`, computes `v2` `authSecret` + new `RegistrationUpload` + `v2` `wrappedRootKey` over the *same* `rootKey`, and commits atomically.
- **Rotate Secret Key (`v2 -> v2`):** Same endpoint with fresh `secretKey`, new salt, new OPAQUE upload, and new `v2` `wrappedRootKey`. `rootKey` and all vault items remain untouched.

---

## 4. Pillar 2: `Compatible` Mode Lockdown & One-Way Upgrade

### 4.1 The Risk

In `AccountMode::Compatible` (`kemlock-domain/src/user.rs`):
- Bitwarden clients authenticate to `/identity/connect/token` by sending `bwMasterPasswordHash` (`PBKDF2-SHA256(masterKey, password, 1)`).
- Kemlock clients authenticating a not-yet-OPAQUE-enrolled Compatible account send `bwMasterPasswordHash` once to `/kem/v1/auth/bitwarden/start`.

Under a **T2** (malicious backend code) attack, `bwMasterPasswordHash` is observed in plaintext on the server.

### 4.2 Server & Organization Policy Controls

Add server configuration and Space/Org policy flags (defaulting to strict for new deployments):

| Setting | Default (New) | Default (Upgraded) | Effect |
| --- | --- | --- | --- |
| `allow_compatible_signups` | `false` | `true` | Blocks new registrations on `/identity/accounts/register/finish` with `403` |
| `allow_bitwarden_password_grant` | `false` | `true` | Blocks `/identity/connect/token` (`grant_type=password`) globally or per-org |
| `require_2skd` | `true` | `false` | Requires `secretKeyVersion >= 1` on `/kem/v1/accounts/register/finish` |

### 4.3 One-Way Upgrade: `Compatible` -> `KemlockOnly`

Add `POST /kem/v1/account/upgrade-mode` (authenticated with DPoP + fresh OPAQUE login + 2FA proof if enabled):

1. Client executes a full **Root Key Rotation** (`key_version + 1`, per [crypto.md](./crypto.md#L396) "Rotating the root key") so the new `rootKey` is cryptographically independent of the old Bitwarden `userKey` (which may have been wrapped under a weaker PBKDF2 `masterKey`).
2. Client enrols a `v2` Secret Key (`secretKeyVersion = 1`), new Argon2id salt, new OPAQUE `RegistrationUpload`, and new `v2` `wrappedRootKey`.
3. Server atomically:
   - Updates `users.mode = 'kemlock-only'`, `secret_key_version = 1`, `key_version`, `opaque_record`, `wrapped_root_key`, `kdf_*`.
   - Wipes any legacy Bitwarden password hash / Bitwarden KDF columns in `bw_users` (or equivalent table).
   - Revokes all Bitwarden/Compatible sessions and increments `security_stamp`.
   - Writes audit event `account.mode_upgraded`.
4. **Irreversibility:** No endpoint may transition `KemlockOnly` -> `Compatible`. Clients pin `mode = KemlockOnly` locally and permanently close `_bitwardenEnrol()`.

---

## 5. Pillar 3: OPRF Key Isolation & Epoch Rotation

### 5.1 Versioned OPRF Epochs (`opaque_epochs`)

Replace the single static `OpaqueServer` file loaded by `load_opaque_server` (`kemlock-server/src/keys.rs`) with a versioned key ring:

- **`opaque_epochs` table (or sealed keyring):**
  - `epoch: u32` (monotonic, starting at `1`)
  - `status: 'active' | 'retiring' | 'retired'`
  - `sealed_setup: Vec<u8>` (128-byte `ServerSetup` sealed under `ServerSeal` with purpose `"opaque-setup-v2"` + `u32be(epoch)`)
  - `created_at`, `retired_at`
- **`users.opaque_epoch: u32`** (default `1` for existing accounts).
- **Registration:** Always uses the single `active` epoch.
- **Login:** Uses `users.opaque_epoch` (or `active` epoch for unknown accounts, preserving constant-shape fake responses).
- **Zero-downtime lazy migration:**
  - When a user completes OPAQUE login under a `retiring` epoch `E_old`, `opaqueFinish` returns `"rekeyOpaqueEpoch": E_new`.
  - The client (which still holds `authSecret` in memory/WASM during sign-in) immediately runs a background OPAQUE registration against `E_new` via `POST /kem/v1/account/opaque-epoch/start` & `PUT /kem/v1/account/opaque-epoch/finish` (also re-wrapping `wrappedRootKey` under the new `exportKey`), updating `users.opaque_epoch = E_new`.
  - Once no active accounts remain on `E_old` (or after an admin-configured expiry), `E_old`'s `sealed_setup` is cryptographically erased.

### 5.2 Isolated OPRF Signer Boundary (`OprfSigner` Trait)

Define an async `OprfSigner` port in `kemlock-app` / `kemlock-crypto`:

```rust
#[async_trait]
pub trait OprfSigner: Send + Sync {
    async fn active_epoch(&self) -> Result<u32, CryptoError>;
    async fn registration_response(
        &self,
        epoch: u32,
        credential_id: &[u8],
        request: &[u8],
    ) -> Result<Vec<u8>, CryptoError>;
    async fn login_start(
        &self,
        epoch: u32,
        credential_id: &[u8],
        record: Option<&[u8]>,
        request: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), CryptoError>;
}
```

- **Default implementation (`LocalOprfSigner`):** Holds the sealed keyring in-process (drop-in replacement for `ServerCrypto`).
- **Hardened deployment (`RemoteOprfSigner`):** Runs as a minimal, zero-DB, mTLS-authenticated sidecar or HSM/KMS enclave with strict per-identity rate limiting. Even if the main `kemlock-server` API process is compromised (RCE / memory dump), the attacker cannot extract the OPRF private seed.

---

## 6. Pillar 4: Web Vault Integrity & CI/CD Supply-Chain Hardening

Because the November 2026 1Password breach entered via a **compromised GitHub account + CI/CD pipeline**, cryptographic protocol upgrades must be paired with delivery integrity:

1. **Web Vault Origin & Deployment Isolation:**
   - Build `kemlock-server/web` as an immutable, versioned static bundle with a detached signature (`web-manifest.json` + Ed25519/cosign signature verified against pinned release public keys).
   - Serve static assets with **Subresource Integrity (`integrity="sha384-..."`)** on all `<script>` and WASM loaders and a strict CSP (`default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; frame-ancestors 'none'`).
   - Support hosting the Web Vault on a separate read-only CDN/origin from the API server so backend RCE cannot mutate served JS.
2. **High-Security Account / Org Policy (`disable_web_vault`):**
   - Allow users and Space/Org admins to set `allow_web_vault = false`, restricting vault decryption to signed native apps (`kemlock` mobile/desktop) and signed browser extensions (`kemlock-browser`).
3. **CI/CD & Release Provenance:**
   - Require hardware-backed SSH/GPG commit signing (FIDO2/YubiKey) and 2-person approval on release branches and workflow files (`.github/workflows/*`).
   - Publish SLSA Level 3 provenance attestations + reproducible build checksums for `kemlock-server`, `kemlock-wasm`, `kemlock-browser`, and mobile binaries.
   - Separate CI tokens for backend container builds vs. client/extension release signing.

---

## 7. Pillar 5: Passwordless / Passkey PRF Primary Unlock

Kemlock already implements Passkey PRF root-key wrapping (`openWithPrf` in `km_signin.dart`, `kemlock-wasm/src/prf.rs`) and passwordless accounts ([crypto.md](./crypto.md#L382) "Keys of an account that has no password").

To reduce password attack surface even further:
- Promote **Passkey + PRF** as the recommended primary sign-in & unlock method for `KemlockOnly` accounts (with 2-of-3 Recovery Kit as offline backup).
- Provide a guided flow to **remove the master password** (`DELETE /kem/v1/account/password`, requiring at least 2 registered PRF-capable passkeys + a verified Recovery Kit) so no password-derived wrap or OPAQUE record exists on the server at all.

---

## 8. Security Invariants & Test Vectors

All implementations (`kemlock-crypto`, `kemlock-wasm`, `kemlock-core`) MUST share deterministic test vectors in `vectors/`:

1. **`sk1.json`:** Raw 16-byte keys -> formatted `KL1-...` strings, canonicalization edge cases (lowercase, spaces, `I`/`L`/`O` substitution), invalid checksums, non-zero padding bit rejection.
2. **`2skd-wrap.json`:** Known `(password, salt, settings, secretKey, exportKey, accountId, keyVersion, rootKey, nonce)` -> exact `passwordKey`, `authSecret`, `wrapKey`, and 92-byte `v2` `wrappedRootKey`.
3. **`2skd-opaque.json`:** End-to-end OPAQUE-3DH registration & login using `authSecret`, verifying cross-implementation parity between Rust (`kemlock-crypto` / `kemlock-wasm`) and Dart (`kemlock-core`).
4. **Negative invariants:**
   - Wrong `secretKey` with right `password` MUST fail OPAQUE authentication and MUST fail `unwrapRootWithPasswordV2`.
   - Right `secretKey` with wrong `password` MUST fail both.
   - `v1` wrap key MUST NOT open a `v2` `wrappedRootKey` (distinct `info` and `aad`).
   - Prelogin for unknown emails MUST NOT reveal `secretKeyVersion` or `opaqueEpoch` differences from real accounts.
   - Downgrade from `secretKeyVersion = 1` to `0` or `KemlockOnly` to `Compatible` MUST be rejected by both server and pinned clients.
