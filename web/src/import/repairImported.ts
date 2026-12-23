// Items an earlier version of the web import wrote under names nothing reads: passkeys inside their
// login, a code whose secret is a whole link, an SSH key in `privateKey`, an identity's names in
// `firstName` and `lastName`, and old passwords in `passwordHistory`. They are written again, once,
// as every other client holds them. Only the account's own vault: an import goes nowhere else.
//
// It runs unasked, so it only moves and adds. A member the item holds keeps its value, so what was
// changed since the import stays as it is, and what can't be moved without losing any of it stays
// where it is.
//
// The rewrite is dated 1 ms after the item as it stands, not now: an edit or a deletion made on
// another device, offline or not, is the later change and wins over it. And it waits while the
// server's copy is not the one this account signed (a restored server's question), and runs in one
// tab at a time.
import { ApiError } from '@/api/errors';
import { saveBatch } from '@/features/vault/batch';
import { readLinks, writeLinks } from '@/features/vault/links';
import { PREVIOUS_PASSWORDS_KEPT } from '@/features/vault/members';
import {
  type ItemData,
  type SaveInput,
  type VaultDeps,
  type VaultItem,
  type VaultStore,
  isTrashed,
} from '@/features/vault/vault';
import type { ManifestKeeper } from '@/manifest/keeper';
import { TooMuchAtOnceError } from '@/lib/errors';
import { inBatches, writeBytes } from './batches';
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

/** A `passwordHistory` entry that says nothing `previousPasswords` can't. */
function isHistoryEntry(entry: unknown): entry is Record<string, unknown> {
  if (!isObject(entry) || typeof entry['password'] !== 'string') return false;
  if (Object.keys(entry).some((key) => key !== 'password' && key !== 'replacedAt')) return false;
  return entry['replacedAt'] === undefined || !Number.isNaN(Date.parse(text(entry['replacedAt'])));
}

/**
 * `passwordHistory` moved into `previousPasswords`, newest first. Nothing when the two together are
 * more than a login keeps: that would drop one, and every reader reads both as they are.
 */
function historyMembers(data: ItemData): ItemData {
  const history = data['passwordHistory'];
  const held = data['previousPasswords'];
  if (!Array.isArray(history) || !history.every(isHistoryEntry)) return {};
  if (held !== undefined && !Array.isArray(held)) return {};
  const list: unknown[] = [...((held as unknown[] | undefined) ?? [])];
  const seen = new Set(list.map((entry) => (isObject(entry) ? text(entry['password']) : '')));
  for (const entry of history) {
    const password = text(entry['password']);
    if (password === '' || seen.has(password)) continue;
    seen.add(password);
    list.push({ password, until: Date.parse(text(entry['replacedAt'])) || 0 });
  }
  if (list.length > PREVIOUS_PASSWORDS_KEPT) return {};
  const until = (entry: unknown) => (isObject(entry) ? Number(entry['until'] ?? 0) : 0);
  list.sort((a, b) => until(b) - until(a));
  return { previousPasswords: list.length > 0 ? list : undefined, passwordHistory: undefined };
}

async function loginRepair(item: VaultItem, data: ItemData, store: VaultStore): Promise<SaveInput[]> {
  const fields: ItemData = historyMembers(data);
  const made: SaveInput[] = [];
  const passkeys = data['passkeys'];
  // A passkey of a login in the Trash waits until the login is restored.
  if (Array.isArray(passkeys) && passkeys.some(isPasskey) && !isTrashed(item)) {
    const links = new Set(readLinks(data));
    const moved = new Set<unknown>();
    for (const entry of passkeys.filter(isPasskey)) {
      const id = await passkeyId(item.id, text(entry['credentialId']));
      // One deleted for good is not made again, and one that holds another key is not this one:
      // either way the entry stays in the login.
      if (store.floors.get(item.owner)?.get(id)?.deleted) continue;
      const there = store.items.get(id);
      if (there && there.data?.['privateKey'] !== entry['privateKey']) continue;
      links.add(id);
      moved.add(entry);
      if (there) continue;
      // Whatever else the entry held goes with it.
      const { id: _id, ...held } = entry;
      made.push({
        id,
        kind: 'passkey',
        owner: item.owner,
        fields: {
          ...held,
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
    if (moved.size > 0) {
      const rest = passkeys.filter((entry) => !moved.has(entry));
      fields['passkeys'] = rest.length > 0 ? rest : undefined;
      fields['links'] = writeLinks(data, links);
    }
  }
  if (Object.keys(fields).length === 0) return [];
  return [{ existing: item, kind: item.kind, owner: item.owner, fields }, ...made];
}

/** `data`'s custom fields with `more` after them; undefined when what it holds is no list of them. */
function withFields(data: ItemData, more: Array<Record<string, string>>): unknown[] | undefined {
  const held = data['fields'];
  if (held === undefined) return more;
  return Array.isArray(held) ? [...held, ...more] : undefined;
}

/** What a code link carries that a code item holds in members of its own. */
const LINK_PARAMETERS = new Set(['secret', 'issuer', 'algorithm', 'digits', 'period', 'counter', 'encoder']);

/** A code whose `secret` is a whole link, as the members a code item holds. */
function codeRepair(data: ItemData): ItemData | undefined {
  const link = text(data['secret']).trim();
  if (!/^(otpauth|steam):\/\//i.test(link)) return undefined;
  const parsed = parseOtp(link);
  if (!parsed) return undefined;
  const read = codeMembers(parsed, '', '');
  const fields: ItemData = { secret: parsed.secret };
  for (const key of ['type', 'algorithm', 'digits', 'period', 'counter']) {
    if (read[key] === undefined) continue;
    if (data[key] === undefined) fields[key] = read[key];
    // Set to something else since: which of the two makes the codes is not for this to say.
    else if (data[key] !== read[key]) return undefined;
  }
  const issuer = text(data['issuer']) || parsed.issuer || text(data['name']);
  const label = text(data['label']) || parsed.label;
  if (issuer !== text(data['issuer'])) fields['issuer'] = issuer;
  if (label !== text(data['label'])) fields['label'] = label;
  // A link that says more than the members now do is kept as it was written.
  const query = /\?([^#]*)/.exec(link)?.[1] ?? '';
  const more =
    link.includes('#') || [...new URLSearchParams(query).keys()].some((key) => !LINK_PARAMETERS.has(key.toLowerCase()));
  if (more || (parsed.issuer !== '' && parsed.issuer !== issuer) || (parsed.label !== '' && parsed.label !== label)) {
    const custom = withFields(data, [{ name: 'Original link', value: link, kind: 'hidden' }]);
    if (!custom) return undefined;
    fields['fields'] = custom;
  }
  return fields;
}

/** An SSH key kept as text in `privateKey`, as the halves every client holds. */
async function sshKeyRepair(data: ItemData): Promise<ItemData | undefined> {
  const key = text(data['privateKey']);
  if (key === '' || text(data['private']) !== '') return undefined;
  if (data['kind'] !== undefined && data['kind'] !== 'ssh') return undefined;
  const material = await readImportedSshKey(key);
  if (material) {
    // A public half or an algorithm of another key: the item is not what the import left.
    for (const member of ['public', 'algorithm'] as const) {
      if (data[member] !== undefined && data[member] !== material[member]) return undefined;
    }
    const fields: ItemData = { privateKey: undefined };
    for (const [member, value] of Object.entries({ kind: 'ssh', ...material, origin: 'imported' })) {
      if (data[member] === undefined || data[member] === '') fields[member] = value;
    }
    return fields;
  }
  // Locked with a passphrase, or a kind the vault doesn't hold: shown as custom fields. `publicKey`
  // stays where it is, too.
  const shown = [{ name: 'Private key', value: key, kind: 'hidden' }];
  if (text(data['publicKey']) !== '') shown.push({ name: 'Public key', value: text(data['publicKey']), kind: 'text' });
  const custom = withFields(data, shown);
  return custom ? { privateKey: undefined, fields: custom } : undefined;
}

/** An identity's names and documents under the members every client reads. */
function identityRepair(data: ItemData): ItemData | undefined {
  const fields: ItemData = {};
  for (const [from, to] of [
    ['firstName', 'givenName'],
    ['lastName', 'familyName'],
  ] as const) {
    if (text(data[from]) !== '' && (data[to] === undefined || data[to] === '')) {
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
      const type = documentType(text(was));
      // A kind that has no type of its own keeps its name.
      const named = type === 'other' && was !== 'other' ? { kind: was } : {};
      return { id: crypto.randomUUID(), number: '', ...rest, ...named, type };
    });
  }
  return Object.keys(fields).length > 0 ? fields : undefined;
}

async function renamedMembers(kind: string, data: ItemData): Promise<ItemData | undefined> {
  if (kind === 'otp') return codeRepair(data);
  if (kind === 'ssh-key') return sshKeyRepair(data);
  if (kind === 'identity') return identityRepair(data);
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

export type RepairKeeper = Pick<ManifestKeeper, 'acceptedManifest' | 'verify' | 'getWarning'>;

/** What an item is, against the signed list, when the server serves an older vault than was signed. */
const WENT_BACK = new Set(['rolled-back', 'missing', 'resurrected', 'conflict', 'implausible']);

/**
 * Whether the server's copy of `owner`'s vault is the one this account signed, asked now. False
 * while its list is refused, missing or can't be read, and while an item is older than, gone from
 * or apart from that list: a server restored from a backup reads like that until the person has
 * answered (`acceptRestored`), and nothing is written over it unasked.
 */
export async function vaultAsSigned(keeper: RepairKeeper, owner: string): Promise<boolean> {
  try {
    if (!(await keeper.acceptedManifest(owner))) return false;
    await keeper.verify(true);
  } catch {
    return false;
  }
  const warning = keeper.getWarning();
  return (
    !warning.manifests.some((entry) => entry.owner === owner) &&
    !warning.items.some((entry) => entry.owner === owner && WENT_BACK.has(entry.verdict))
  );
}

/** Writes the server refused, by item and revision: not tried again until that changes. */
const refused = new Set<string>();
/** The answers that say this write will not be taken; anything else is tried again. */
const REFUSALS = new Set([400, 403, 404, 409, 412, 413, 422]);
/** The run under way, and how many callers asked for none (`withoutRepairs`). */
let running: Promise<boolean> | undefined;
let stopped = 0;

/** Runs `work` with no repair beside it: one under way ends first, and none starts until `work` has. */
export async function withoutRepairs<T>(work: () => Promise<T>): Promise<T> {
  stopped += 1;
  try {
    await running?.catch(() => undefined);
    return await work();
  } finally {
    stopped -= 1;
  }
}

/** Run by one tab of this browser at a time; another finds it done at its next sync. */
function inOneTab(task: () => Promise<boolean>): Promise<boolean> {
  const locks = typeof navigator === 'undefined' ? undefined : (navigator.locks as LockManager | undefined);
  if (!locks) return task();
  return locks.request('kemlock-import-repair', { ifAvailable: true }, (lock) =>
    lock ? task() : Promise.resolve(false),
  );
}

/**
 * Writes `owner`'s items that hold an import's old member names again. Run after a sync; answers
 * whether anything changed. A write another device beat is tried again after the next sync.
 * `asSigned` is asked before each write (`vaultAsSigned`).
 *
 * Only once the account's writes are signed: from its first signed write on, its unsigned items are
 * refused, so this must never be that write. Nor does it sign an item that was taken in unsigned.
 */
export function repairImportedItems(
  deps: VaultDeps,
  store: VaultStore,
  owner: string,
  asSigned: () => Promise<boolean>,
): Promise<boolean> {
  if (running || stopped > 0 || !store.signedOwners.has(owner)) return Promise.resolve(false);
  running = inOneTab(() => repair(deps, store, owner, asSigned)).finally(() => {
    running = undefined;
  });
  return running;
}

async function repair(
  deps: VaultDeps,
  store: VaultStore,
  owner: string,
  asSigned: () => Promise<boolean>,
): Promise<boolean> {
  const epoch = store.epoch;
  // A lock, a sign-out or a restore ends it.
  const over = () => store.epoch !== epoch || stopped > 0;
  // One group for each item: what it gives is written together or not at all.
  const due: SaveInput[][] = [];
  for (const item of [...store.items.values()]) {
    if (item.owner !== owner || refused.has(revisionOf(item))) continue;
    // Not one with a later revision held aside: the server has moved on from this one.
    if (store.unsignedItems.get(owner)?.has(item.id) || store.held.has(item.id)) continue;
    const inputs = await repairOf(item, store);
    if (over()) return false;
    if (inputs.length > 0) due.push(inputs);
  }
  let changed = false;
  for (const batch of inBatches(due, (input) => writeBytes({ ...input.existing?.data, ...input.fields }))) {
    if (!(await asSigned()) || over()) break;
    const inBatch = new Set(batch);
    // A sync or an edit got to some first: what was made of the older copy is dropped.
    const groups = due.filter(
      ([first]) => first?.existing && inBatch.has(first) && store.items.get(first.existing.id) === first.existing,
    );
    if (groups.length > 0 && (await write(deps, store, groups))) changed = true;
  }
  return changed && store.epoch === epoch;
}

function revisionOf(item: VaultItem): string {
  return `${item.id}:${item.revision}`;
}

/** Writes the repairs of several items at once, or one item at a time when the server refuses them. */
async function write(deps: VaultDeps, store: VaultStore, groups: SaveInput[][]): Promise<boolean> {
  try {
    await saveBatch(deps, store, groups.flat());
    return true;
  } catch (error) {
    // No answer, a lock or a server error: tried again after the next sync.
    const tooMuch = error instanceof TooMuchAtOnceError && groups.length > 1;
    if (!tooMuch && (!(error instanceof ApiError) || !REFUSALS.has(error.status))) return false;
    if (groups.length > 1) {
      let any = false;
      for (const group of groups) any = (await write(deps, store, [group])) || any;
      return any;
    }
    const item = groups[0]?.[0]?.existing;
    if (item) refused.add(revisionOf(item));
    return false;
  }
}
