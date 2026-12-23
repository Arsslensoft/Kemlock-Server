// Items an earlier version of the web import wrote under names nothing reads: passkeys inside their
// login, a code whose secret is a whole link, an SSH key in `privateKey`, an identity's names in
// `firstName` and `lastName`, and old passwords in `passwordHistory`. They are written again, once,
// as every other client holds them. Only the account's own vault: an import goes nowhere else.
//
// The rewrite is dated 1 ms after the item as it stands, not now: an edit or a deletion made on
// another device, offline or not, is the later change and wins over it.
import { saveBatch } from '@/features/vault/batch';
import { readLinks, writeLinks } from '@/features/vault/links';
import {
  type ItemData,
  type SaveInput,
  type VaultDeps,
  type VaultItem,
  type VaultStore,
  isTrashed,
} from '@/features/vault/vault';
import { codeMembers, parseOtp } from './otpLink';
import { readImportedSshKey } from './sshKey';
import { documentType, passkeyData } from './toItems';

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function text(value: unknown): string {
  return typeof value === 'string' ? value : '';
}

/** A passkey the login's list holds that has all that signing in needs. */
function isPasskey(entry: unknown): entry is Record<string, unknown> {
  return isObject(entry) && ['credentialId', 'rpId', 'userHandle', 'privateKey'].every((key) => text(entry[key]) !== '');
}

/** The id of the item made from a login's passkey: the same from every browser, so it is made once. */
async function passkeyId(login: string, credential: string): Promise<string> {
  const seed = new TextEncoder().encode(`kemlock/v1/imported-passkey|${login}|${credential}`);
  const bytes = new Uint8Array(await crypto.subtle.digest('SHA-256', seed)).slice(0, 16);
  bytes[6] = ((bytes[6] ?? 0) & 0x0f) | 0x40;
  bytes[8] = ((bytes[8] ?? 0) & 0x3f) | 0x80;
  const hex = [...bytes].map((byte) => byte.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

/** When the item last changed, as kemlock-core's merge reads it: `updatedAt`, else `addedAt`. */
function changedAt(data: ItemData): number {
  if (typeof data['updatedAt'] === 'number') return data['updatedAt'];
  return typeof data['addedAt'] === 'number' ? data['addedAt'] : 0;
}

function addedAt(data: ItemData): number {
  if (typeof data['addedAt'] === 'number') return data['addedAt'];
  return Date.parse(text(data['createdAt'])) || Date.now();
}

/** `previousPasswords`, with those `passwordHistory` held: newest first, at most five. */
function previousPasswords(data: ItemData): Array<Record<string, unknown>> {
  const held = Array.isArray(data['previousPasswords']) ? data['previousPasswords'].filter(isObject) : [];
  const history = (data['passwordHistory'] as unknown[]).filter(isObject).map((entry) => ({
    password: text(entry['password']),
    until: Date.parse(text(entry['replacedAt'])) || 0,
  }));
  const seen = new Set<string>();
  return [...held, ...history]
    .sort((a, b) => Number(b['until'] ?? 0) - Number(a['until'] ?? 0))
    .filter((entry) => {
      const password = text(entry['password']);
      if (password === '' || seen.has(password)) return false;
      seen.add(password);
      return true;
    })
    .slice(0, 5);
}

async function loginRepair(item: VaultItem, data: ItemData, store: VaultStore): Promise<SaveInput[]> {
  const fields: ItemData = {};
  const made: SaveInput[] = [];
  if (Array.isArray(data['passwordHistory'])) {
    fields['previousPasswords'] = previousPasswords(data);
    fields['passwordHistory'] = undefined;
  }
  const passkeys = data['passkeys'];
  // A passkey of a login in the Trash waits until the login is restored.
  if (Array.isArray(passkeys) && passkeys.some(isPasskey) && !isTrashed(item)) {
    const links = new Set(readLinks(data));
    for (const entry of passkeys.filter(isPasskey)) {
      const id = await passkeyId(item.id, text(entry['credentialId']));
      links.add(id);
      if (store.items.has(id)) continue;
      made.push({
        id,
        kind: 'passkey',
        owner: item.owner,
        fields: {
          ...passkeyData(
            {
              credentialId: text(entry['credentialId']),
              rpId: text(entry['rpId']),
              rpName: text(entry['rpName']),
              userHandle: text(entry['userHandle']),
              userName: text(entry['userName']),
              userDisplayName: text(entry['userDisplayName']),
              privateKey: text(entry['privateKey']),
              algorithm: typeof entry['algorithm'] === 'number' ? entry['algorithm'] : -7,
            },
            text(data['name']),
            addedAt(data),
          ),
          links: writeLinks(null, [item.id]),
        },
      });
    }
    // What can't be made into a passkey stays where it is.
    const rest = passkeys.filter((entry) => !isPasskey(entry));
    fields['passkeys'] = rest.length > 0 ? rest : undefined;
    fields['links'] = writeLinks(data, links);
  }
  if (Object.keys(fields).length === 0) return [];
  return [{ existing: item, kind: item.kind, owner: item.owner, fields }, ...made];
}

async function renamedMembers(kind: string, data: ItemData): Promise<ItemData | undefined> {
  if (kind === 'otp' && /^\s*(otpauth|steam):\/\//i.test(text(data['secret']))) {
    const parsed = parseOtp(text(data['secret']));
    if (!parsed) return undefined;
    const label = text(data['label']);
    const issuer = text(data['issuer']);
    return {
      ...codeMembers(parsed, issuer || text(data['name']), label),
      ...(issuer ? { issuer } : {}),
      ...(label ? { label } : {}),
    };
  }
  if (kind === 'ssh-key' && text(data['private']) === '' && text(data['privateKey']) !== '') {
    const material = await readImportedSshKey(text(data['privateKey']));
    const old = { privateKey: undefined, publicKey: undefined };
    if (material) return { ...old, kind: 'ssh', ...material, origin: 'imported', fingerprint: undefined };
    // Locked with a passphrase, or a kind the vault doesn't hold: shown as a hidden field.
    const fields = Array.isArray(data['fields']) ? data['fields'] : [];
    return { ...old, fields: [...fields, { name: 'Private key', value: data['privateKey'], kind: 'hidden' }] };
  }
  if (kind === 'identity') {
    const fields: ItemData = {};
    for (const [from, to] of [
      ['firstName', 'givenName'],
      ['lastName', 'familyName'],
    ] as const) {
      if (text(data[from]) !== '' && text(data[to]) === '') {
        fields[to] = data[from];
        fields[from] = undefined;
      }
    }
    const documents = data['documents'];
    const old = (entry: unknown): entry is Record<string, unknown> =>
      isObject(entry) && typeof entry['kind'] === 'string' && entry['type'] === undefined;
    if (Array.isArray(documents) && documents.some(old)) {
      fields['documents'] = documents.map((entry) => {
        if (!old(entry)) return entry;
        const { kind: was, ...rest } = entry;
        return { id: crypto.randomUUID(), number: '', ...rest, type: documentType(text(was)) };
      });
    }
    return Object.keys(fields).length > 0 ? fields : undefined;
  }
  return undefined;
}

/** The writes that bring one item up to date; none when it is. */
export async function repairOf(item: VaultItem, store: VaultStore): Promise<SaveInput[]> {
  const data = item.data;
  if (!data) return [];
  let inputs: SaveInput[];
  if (item.kind === 'login') inputs = await loginRepair(item, data, store);
  else {
    const fields = await renamedMembers(item.kind, data);
    inputs = fields ? [{ existing: item, kind: item.kind, owner: item.owner, fields }] : [];
  }
  const at = changedAt(data) + 1;
  return inputs.map((input) => ({ ...input, at }));
}

/** Writes a repair couldn't make, at the revision it failed: not tried again until that changes. */
const failed = new Set<string>();
let running = false;

/**
 * Writes `owner`'s items that hold an import's old member names again. Run after a sync; answers
 * whether anything changed. A write another device beat is tried again after the next sync.
 *
 * Only once the account's writes are signed: from its first signed write on, its unsigned items are
 * refused, so this must never be that write. Nor does it sign an item that was taken in unsigned.
 */
export async function repairImportedItems(deps: VaultDeps, store: VaultStore, owner: string): Promise<boolean> {
  if (running || !store.signedOwners.has(owner)) return false;
  running = true;
  const epoch = store.epoch;
  let changed = false;
  try {
    for (const item of [...store.items.values()]) {
      if (item.owner !== owner || failed.has(`${item.id}:${item.revision}`)) continue;
      if (store.unsignedItems.get(owner)?.has(item.id)) continue;
      const inputs = await repairOf(item, store);
      // A lock or a sign-out ends it.
      if (store.epoch !== epoch) return false;
      if (inputs.length === 0) continue;
      try {
        await saveBatch(deps, store, inputs);
        changed = true;
      } catch {
        failed.add(`${item.id}:${item.revision}`);
      }
    }
  } finally {
    running = false;
  }
  return changed && store.epoch === epoch;
}
