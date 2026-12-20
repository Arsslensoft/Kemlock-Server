// The account's passkeys (crates/kemlock-api-kem/src/routes/passkeys.rs): list them, register one
// from a `navigator.credentials.create` answer, delete one. A passkey with PRF also keeps a wrap
// of the root key (`prf` at registration, or `PUT .../{id}/prf` later), which opens the vault at
// sign-in. Signing in with one is `createPasskeySignInApi`.
import type { Api } from './client';
import type { Proof } from './twoStep';
import type { DeviceDto, TokenResponse } from './types';

/** The root key wrapped under a passkey's PRF output, as the server stores it. */
export interface PrfWrapDto {
  /** base64url, 92 bytes. */
  wrappedKey: string;
  keyVersion: number;
}

export interface PasskeyDto {
  id: string;
  name: string;
  /** Whether the passkey holds a PRF copy of the root key. */
  prf: boolean;
  prfKeyVersion: number | null;
  createdAt: string;
  lastUsedAt: string | null;
}

type Http = Pick<Api, 'request' | 'send'>;

const base = '/kem/v1/account/passkeys';

export function createPasskeysApi(http: Http) {
  return {
    list: () => http.request<{ passkeys: PasskeyDto[] }>({ method: 'GET', path: base }).then((r) => r.passkeys),
    /** `PublicKeyCredentialCreationOptions` as JSON (maybe wrapped as `{ publicKey }`). */
    creationOptions: () =>
      http
        .request<{ options: Record<string, unknown> }>({ method: 'POST', path: `${base}/options` })
        .then((r) => r.options),
    /** `proof` is the fresh proof that adding a passkey takes: the server refuses it without one. */
    register: (name: string, credential: Record<string, unknown>, prf?: PrfWrapDto, proof?: Proof) =>
      http.request<PasskeyDto>({
        method: 'POST',
        path: base,
        body: { name, credential, ...(prf ? { prf } : {}), ...(proof === undefined ? {} : { proof }) },
      }),
    /**
     * Stores the PRF wrap of a passkey. It takes a fresh `proof` whenever the account has a master
     * password or a second step on (and always when replacing a wrap the passkey has, since the old
     * one would stop opening the vault); only an account with neither stores a first wrap without.
     */
    putPrf: (id: string, prf: PrfWrapDto, proof?: Proof) =>
      http.send({
        method: 'PUT',
        path: `${base}/${id}/prf`,
        body: proof === undefined ? prf : { ...prf, proof },
      }),
    /** Removing a passkey always takes a fresh proof: the server refuses a request without one. */
    remove: (id: string, proof: Proof) => http.send({ method: 'DELETE', path: `${base}/${id}`, body: { proof } }),
  };
}

export type PasskeysApi = ReturnType<typeof createPasskeysApi>;

/** `POST /kem/v1/auth/passkey/verify`: tokens, and the PRF wrap when the passkey has one. */
export interface PasskeySignInResponse {
  tokens: TokenResponse;
  passkeyId: string;
  prf: PrfWrapDto | null;
  keyVersion: number;
}

/** Sign-in with a passkey: both calls carry a DPoP proof and no token (the challenge is bound to the key). */
export function createPasskeySignInApi(http: Http) {
  return {
    options: () =>
      http.request<{ options: Record<string, unknown>; challenge: string }>({
        method: 'POST',
        path: '/kem/v1/auth/passkey/options',
        mode: 'proof',
      }),
    verify: (body: { challenge: string; credential: Record<string, unknown>; device: DeviceDto }) =>
      http.request<PasskeySignInResponse>({
        method: 'POST',
        path: '/kem/v1/auth/passkey/verify',
        mode: 'proof',
        body,
      }),
  };
}

export type PasskeySignInApi = ReturnType<typeof createPasskeySignInApi>;

/**
 * A security key as the second step of a sign-in that asked for one (`methods` has `webauthn`):
 * the sealed challenge from the first step goes in both calls, which carry a DPoP proof and no
 * token, like the other second step.
 */
export function createSecurityKeyStepApi(http: Http) {
  const path = '/kem/v1/auth/two-factor/webauthn';
  return {
    /** `PublicKeyCredentialRequestOptions` as JSON, listing the account's security keys. */
    options: (challenge: string) =>
      http
        .request<{ options: Record<string, unknown> }>({
          method: 'POST',
          path: `${path}/options`,
          mode: 'proof',
          body: { challenge },
        })
        .then((r) => r.options),
    /** The key's answer (an encoded `navigator.credentials.get` result) for tokens. */
    verify: (body: { challenge: string; credential: Record<string, unknown> }) =>
      http.request<TokenResponse>({ method: 'POST', path, mode: 'proof', body }),
  };
}

export type SecurityKeyStepApi = ReturnType<typeof createSecurityKeyStepApi>;

export interface SecurityKeysDto {
  enabled: boolean;
  keys: { id: number; name: string }[];
}

/**
 * A security key as a second step (`POST /kem/v1/account/two-factor/webauthn` and `.../confirm`):
 * unlike a passkey it makes a two-factor method, which first-run setup needs for the admin.
 */
export function createSecurityKeyApi(http: Pick<Api, 'request'>) {
  const path = '/kem/v1/account/two-factor/webauthn';
  return {
    creationOptions: () =>
      http.request<{ options: Record<string, unknown> }>({ method: 'POST', path }).then((r) => r.options),
    /** `proof` is the fresh proof adding a security key takes (the server refuses it without one). */
    confirm: (name: string, credential: Record<string, unknown>, proof?: Proof) =>
      http.request<SecurityKeysDto>({
        method: 'POST',
        path: `${path}/confirm`,
        body: proof === undefined ? { name, credential } : { name, credential, proof },
      }),
  };
}

export type SecurityKeyApi = ReturnType<typeof createSecurityKeyApi>;
