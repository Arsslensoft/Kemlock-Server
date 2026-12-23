// Emergency access (crates/kemlock-api-kem/src/routes/emergency.rs): a contact the account's owner
// names, the wait before they can ask, and the root key sealed to their kx1 key.
import type { Api } from './client';
import type { Proof } from './twoStep';

export type EmergencyKind = 'view' | 'takeover';
export type EmergencyState =
  | 'invited'
  | 'accepted'
  | 'confirmed'
  | 'recovery-initiated'
  | 'approved'
  | 'rejected';

export interface EmergencyGrantDto {
  id: string;
  grantorId: string;
  granteeEmail: string;
  granteeId: string | null;
  kind: EmergencyKind;
  waitDays: number;
  state: EmergencyState;
  recoveryInitiatedAt: string | null;
  /** While a request runs: when the timer can open access, at the wait's end or later. */
  dueAt: string | null;
  /** While a request runs: whether a warning reached the owner. Absent on a server that doesn't say. */
  ownerTold?: boolean | null;
  createdAt: string;
  updatedAt: string;
}

export interface ContactKeysDto {
  publicBundle: string;
  bundleSignature: string;
  keyVersion: number;
}

export interface GrantViewDto {
  grant: EmergencyGrantDto;
  /** On the contact's side: who named them. */
  grantorEmail: string | null;
  /** On the grantor's side, while the contact waits for confirmation. */
  contactKeys: ContactKeysDto | null;
}

export interface EmergencyOverviewDto {
  /** Grants where the signed-in account is the grantor. */
  trustedContacts: GrantViewDto[];
  /** Grants that name the signed-in account as the contact. */
  grantors: GrantViewDto[];
  /** `false`: this server can't send mail. Absent on a server that doesn't say. */
  mailConfigured?: boolean;
}

export interface KeyReleaseDto {
  grantId: string;
  grantorId: string;
  kind: EmergencyKind;
  sealedKey: string;
}

/** One of the grantor's items as the released contact reads it, still sealed. */
export interface EmergencyItemDto {
  id: string;
  kind: string;
  revision: number;
  keyVersion: number;
  ciphertext: string;
  itemKey: string;
  updatedAt: string;
}

export interface EmergencyItemsDto {
  items: EmergencyItemDto[];
  /** The cursor of the next page; null on the last. */
  next: string | null;
}

type Http = Pick<Api, 'request' | 'send' | 'raw'>;

const grants = '/kem/v1/emergency/grants';

export function createEmergencyApi(http: Http) {
  const post = (id: string, action: string) =>
    http.request<EmergencyGrantDto>({ method: 'POST', path: `${grants}/${id}/${action}` });
  return {
    overview: () => http.request<EmergencyOverviewDto>({ method: 'GET', path: '/kem/v1/emergency' }),
    invite: (body: { email: string; kind: EmergencyKind; waitDays: number }) =>
      http.request<EmergencyGrantDto>({ method: 'POST', path: grants, body }),
    revoke: (id: string) => http.send({ method: 'DELETE', path: `${grants}/${id}` }),
    accept: (id: string) => post(id, 'accept'),
    /** `keyVersion`: the key version of the root key in the box; a box for another is a `409 key-version-stale`. Absent is accepted. */
    confirm: (id: string, sealedKey: string, keyVersion?: number) =>
      http.request<EmergencyGrantDto>({
        method: 'POST',
        path: `${grants}/${id}/confirm`,
        body: keyVersion === undefined ? { sealedKey } : { sealedKey, keyVersion },
      }),
    initiate: (id: string) => post(id, 'initiate'),
    /** Skips the wait and releases the key at once, so it takes a fresh proof. */
    approve: (id: string, proof: Proof) =>
      http.request<EmergencyGrantDto>({ method: 'POST', path: `${grants}/${id}/approve`, body: { proof } }),
    reject: (id: string) => post(id, 'reject'),
    key: (id: string) => http.request<KeyReleaseDto>({ method: 'GET', path: `${grants}/${id}/key` }),
    /** The live items of the grantor's own vault; only while the key is released. */
    items: (id: string, cursor?: string) =>
      http.request<EmergencyItemsDto>({ method: 'GET', path: `${grants}/${id}/items`, query: { cursor, limit: 100 } }),
    /** The sealed bytes of a file of one of those items. */
    file: async (id: string, fileId: string) => {
      const response = await http.raw({ method: 'GET', path: `${grants}/${id}/files/${encodeURIComponent(fileId)}` });
      return new Uint8Array(await response.arrayBuffer());
    },
  };
}

export type EmergencyApi = ReturnType<typeof createEmergencyApi>;
