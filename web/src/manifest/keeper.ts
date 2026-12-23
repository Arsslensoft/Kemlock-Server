// The web vault's use of the signed manifest (docs/crypto.md, "Signed manifest"). No React in here,
// so it is tested with fakes.
//
// What it does, for the account's own vault and for each space the account's items come from:
//
//   - keeps a ledger of what the server served of each item: its revision and the hash of its
//     ciphertext, tombstones included (`served`, from the vault as it takes in each sync page,
//     with whether the envelope opened; `wrote`, from this browser's own writes);
//   - after a sync (`verify`), fetches the owner's manifest, checks its signature (the account's
//     own sig1 key for its own vault; the signer's bundle for a space, through `spaceSigner`) and
//     its counter against the highest this browser has seen (`records`), and sorts the ledger
//     against it (compare.ts). A lower counter, a manifest that doesn't verify or one that has
//     gone missing, items older than their entry, missing items and deleted items that came back
//     are reported in `getWarning()`;
//   - after this browser's own writes (`wrote`), and only then, signs and `PUT`s the next manifest:
//     the last one accepted, with each opened item served at a higher revision taken in, at a
//     counter one above the highest known (compare.ts, `mergeEntries`, says what is never taken
//     in: a rollback, a hidden item, a tombstone the server made, a resurrection, anything flagged).
//
// The manifest is a floor, not a list the server must match exactly: other apps write items too,
// and what they write is newer than, or absent from, the last manifest, which is accepted.
import { isApiError } from '@/api/errors';
import { type ManifestDto, type ManifestsApi, currentCounter } from '@/api/manifests';
import type { ItemDto } from '@/api/types';
import type { CryptoPort } from '@/crypto-port';
import { decodeB64, encodeB64 } from '@/lib/b64url';
import {
  MAX_JUMP,
  type DeletedRecord,
  type Finding,
  type Ledger,
  type Served,
  compareLedger,
  mergeEntries,
  recordDeleted,
  sameEntries,
} from './compare';
import { type Manifest, TOMBSTONE_HASH, ciphertextHash, decodeManifest, encodeManifest } from './format';
import type { WriteVerdict } from './writes';
import type { ManifestRecord, RecordStore } from './records';

/** What is wrong with a whole manifest. */
export type ManifestProblem =
  /** The server served a lower counter than this browser has seen, or another manifest at the same one. */
  | 'rolled-back'
  /** The one it served is not a manifest of this owner, or its signature does not verify. */
  | 'invalid'
  /** The server has none, though this browser has seen one. */
  | 'dropped';

/** What the page shows: nothing at all when everything matches. */
export interface ManifestWarning {
  manifests: Array<{ owner: string; problem: ManifestProblem }>;
  items: Array<Finding & { owner: string }>;
  /**
   * This browser could not store the signed list it made after a write (too big for the server,
   * a counter it would not go above, no network): until one is stored, a rollback or a hidden
   * item may go unseen.
   */
  publishFailed: boolean;
}

export const NO_WARNING: ManifestWarning = { manifests: [], items: [], publishFailed: false };

/** The most bytes a manifest may hold: the server refuses more (docs/crypto.md, "What the server checks"). */
export const MAX_MANIFEST_BYTES = 2 * 1024 * 1024;

/**
 * The bundle of the member who signed a space's manifest, or null when the space does not vouch
 * for that member. This is where the space chain's verified state plugs in: for a chained space
 * the answer must be the bundle the chain records for the signer, who must be `confirmed` with
 * `edit` on at least one collection (docs/crypto.md, "Using the state", Manifest). Until the
 * chain is verified in the web vault, `spaceSigner.ts` answers from the member list the server
 * serves, which is the server's word.
 */
export interface SpaceSigner {
  (
    space: string,
    signer: string,
    /**
     * For a write signature: a member taken out since, or one who has since lost the right to edit
     * `collection`, signed what they signed before.
     */
    options?: { former?: boolean; collection?: string | undefined; manifest?: { holdsOne: boolean } | undefined },
  ): Promise<Uint8Array | null>;
  /**
   * Whether the bundle it answers for a member other than this account is vouched: by the verified
   * space chain, or by keys this browser can trace to a confirmation. A signer that is only the
   * server's member list is not, and nothing is pinned from it (`writes.ts`): a pin would hold the
   * server to a bundle it made up.
   */
  vouched?: boolean;
  /**
   * Whether the signer it last answered for in `space` (and `collection`) may still write there
   * (`member`) or not any more (`removed`: taken out, or their edit gone). A write signed by the
   * latter counts only up to what this browser accepted before (`writes.ts`, `vault.ts`). Left out,
   * every signer is a member.
   */
  standing?: (space: string, signer: string, collection?: string) => 'member' | 'removed' | undefined;
}

export interface KeeperDeps {
  api: Pick<ManifestsApi, 'get' | 'put'>;
  crypto: Pick<CryptoPort, 'manifestSign' | 'manifestVerifyOwn' | 'manifestVerify'>;
  records: RecordStore;
  /** The signed-in account's id, or null. */
  accountId: () => string | null;
  spaceSigner: SpaceSigner;
  /**
   * The ids of the spaces the account is a confirmed member of now. Their manifests are checked
   * whether or not the sync served any item of them (a server that withholds all of a space's
   * items would otherwise go unseen), and a space not on the list is one the account has left: a
   * 404 for it is no manifest dropped. Without it, only spaces that served items are checked.
   */
  spaces?: () => Promise<string[]>;
  now?: () => number;
  /** The most bytes a manifest may hold; the server's limit when left out. */
  maxBytes?: number;
  /** Runs `run` after `ms` and returns what cancels it. */
  schedule?: (run: () => void, ms: number) => () => void;
}

/** How long without a change in the ledger before a sync is checked again anyway. */
export const VERIFY_EVERY_MS = 5 * 60_000;
/** How long after a write the next manifest is signed, so a burst of writes is one manifest. */
export const PUBLISH_AFTER_MS = 2_000;
/** The longest wait before another try at storing a manifest. */
const RETRY_MAX_MS = 60_000;

function defaultSchedule(run: () => void, ms: number): () => void {
  const timer = setTimeout(run, ms);
  return () => clearTimeout(timer);
}

const isOwnVault = (owner: string): boolean => owner.startsWith('user:');

/** What the server served of an item, or null for one this can not vouch for. */
async function servedOf(
  dto: ItemDto,
  opened: boolean,
  own: boolean,
  verdict?: WriteVerdict,
): Promise<Served | null> {
  // This browser's own writes are signed by it; what the server served is signed when its write
  // signature verified (writes.ts).
  const signed = own || verdict === 'signed';
  if (dto.deleted) {
    return { revision: dto.revision, hash: TOMBSTONE_HASH, deleted: true, opened: false, own, signed };
  }
  if (!dto.ciphertext) return null;
  try {
    const hash = await ciphertextHash(decodeB64(dto.ciphertext));
    return { revision: dto.revision, hash, deleted: false, opened: opened || own, own, signed };
  } catch {
    return null;
  }
}

/** The manifest this browser accepted last, from its record; null when it has none or can't read it. */
function recordedManifest(record: ManifestRecord | undefined): Manifest | null {
  if (!record) return null;
  try {
    return decodeManifest(decodeB64(record.manifest));
  } catch {
    return null;
  }
}

/** The served manifest is refused: nothing is signed over it until the person says why. */
class ManifestHeld extends Error {
  constructor() {
    super('the served manifest is refused');
    this.name = 'ManifestHeld';
  }
}

interface Checked {
  /** What to compare against and to build on: the newest manifest known to be good. */
  accepted: Manifest | undefined;
  /** The bytes of `accepted`, base64url. */
  acceptedBytes: string | undefined;
  /** Whether `accepted` is newer than the record: it must be stored. */
  fresh: boolean;
  /** The highest counter known, which the next manifest goes above. */
  floor: number;
  problem: ManifestProblem | undefined;
  record: ManifestRecord | undefined;
  key: string;
}

export function createManifestKeeper(deps: KeeperDeps) {
  const now = deps.now ?? (() => Date.now());
  const schedule = deps.schedule ?? defaultSchedule;
  let ledgers = new Map<string, Ledger>();
  /** Items the server served lower than it already had, this session: `owner|id`. */
  const anomalies = new Map<string, Finding & { owner: string }>();
  const results = new Map<string, { problem?: ManifestProblem; findings: Finding[] }>();
  const pending = new Set<string>();
  /** Owners the server refused our manifest for (not allowed to write); not asked again. */
  const refused = new Set<string>();
  /** Owners whose last manifest could not be stored. */
  const failed = new Set<string>();
  /**
   * `account|owner` the person said were restored from a backup, until a manifest is stored again:
   * what is served is taken as the base. Kept across `reset`: the full sync that follows resets.
   */
  const restored = new Set<string>();
  let complete = false;
  let dirty = false;
  let lastVerify = 0;
  /** Bumped by `reset`: work that began before it drops what it found. */
  let epoch = 0;
  let warning: ManifestWarning = NO_WARNING;
  let cancelTimer: (() => void) | undefined;
  /** Flushes in a row that left something unstored: the wait before the next try grows with it. */
  let misses = 0;
  /** Writes told and not yet in the ledger, and flushes not yet done: what a lock waits for. */
  let writing = 0;
  let flushing = 0;
  let queue: Promise<void> = Promise.resolve();
  /** Ledger updates, in the order the server served them; hashing runs ahead of it, in parallel. */
  let ledgerTail: Promise<void> = Promise.resolve();
  const listeners = new Set<() => void>();

  function setWarning(next: ManifestWarning): void {
    warning = next;
    for (const listener of listeners) listener();
  }

  function publishWarning(): void {
    const manifests: ManifestWarning['manifests'] = [];
    const items: ManifestWarning['items'] = [];
    for (const [owner, result] of results) {
      if (result.problem) manifests.push({ owner, problem: result.problem });
      for (const finding of result.findings) items.push({ ...finding, owner });
    }
    const seen = new Set(items.map((item) => `${item.owner}|${item.id}`));
    for (const [key, finding] of anomalies) if (!seen.has(key)) items.push(finding);
    const publishFailed = failed.size > 0;
    setWarning(
      manifests.length === 0 && items.length === 0 && !publishFailed
        ? NO_WARNING
        : { manifests, items, publishFailed },
    );
  }

  /** Runs `task` after everything queued before it, whatever became of that. */
  function serially(task: () => Promise<void>): Promise<void> {
    const next = queue.then(task, task);
    queue = next.catch(() => undefined);
    return next;
  }

  function ledgerOf(owner: string): Ledger {
    let ledger = ledgers.get(owner);
    if (!ledger) {
      ledger = new Map();
      ledgers.set(owner, ledger);
    }
    return ledger;
  }

  /**
   * A manifest the server served, if it is one of `owner`'s with a good signature, or the very bytes
   * this browser accepted before (`record`); else null.
   */
  async function read(
    owner: string,
    dto: ManifestDto,
    record: ManifestRecord | undefined,
  ): Promise<{ manifest: Manifest; bytes: Uint8Array } | null> {
    let bytes: Uint8Array;
    let signature: Uint8Array;
    let manifest: Manifest | null;
    try {
      bytes = decodeB64(dto.manifest);
      signature = decodeB64(dto.signature);
      manifest = decodeManifest(bytes);
    } catch {
      return null;
    }
    if (!manifest || manifest.owner !== owner || manifest.counter !== dto.counter) return null;
    // Verified when it was recorded; its signer may have lost the right to sign since.
    if (record && encodeB64(bytes) === record.manifest) return { manifest, bytes };
    if (isOwnVault(owner)) {
      // The account's own key, never a bundle the server served.
      if (!(await deps.crypto.manifestVerifyOwn(bytes, signature))) return null;
    } else {
      // A failure to reach the member list is not a verdict: it propagates.
      // The last list may be signed by someone since taken out: the server takes none from them
      // any more, and until a key replacement there is nothing else to replace a marked key from
      // (spaceSigner.ts says when theirs still counts).
      const space = owner.slice('space:'.length);
      const signed = async (bundle: Uint8Array | null): Promise<boolean> =>
        bundle !== null && (await deps.crypto.manifestVerify(bundle, bytes, signature));
      const holdsOne = record !== undefined;
      if (
        !(await signed(await deps.spaceSigner(space, dto.signer))) &&
        !(await signed(await deps.spaceSigner(space, dto.signer, { former: true, manifest: { holdsOne } })))
      ) {
        return null;
      }
    }
    return { manifest, bytes };
  }

  async function check(owner: string, account: string): Promise<Checked> {
    const key = `${account}|${owner}`;
    const record = await deps.records.get(key);
    const local = recordedManifest(record);
    const served = await deps.api.get(owner);
    const checked: Checked = {
      accepted: local ?? undefined,
      acceptedBytes: local ? record?.manifest : undefined,
      fresh: false,
      floor: Math.max(local?.counter ?? 0, record?.counter ?? 0),
      problem: undefined,
      record,
      key,
    };
    if (!served) {
      if (record) checked.problem = 'dropped';
      return checked;
    }
    const verified = await read(owner, served, record);
    if (!verified) {
      // Restored, on the person's word: a list that can't be read is signed over, above its counter.
      if (restored.has(key) && served.counter <= checked.floor + MAX_JUMP) {
        checked.floor = Math.max(checked.floor, served.counter);
        return checked;
      }
      checked.problem = 'invalid';
      return checked;
    }
    // Counters go up by one a write: one far above any this browser has seen is a server trying to
    // use up the counter so that nothing can be signed above it.
    if (verified.manifest.counter > (record?.counter ?? 0) + MAX_JUMP) {
      checked.problem = 'invalid';
      return checked;
    }
    const encoded = encodeB64(verified.bytes);
    if (
      record &&
      (verified.manifest.counter < record.counter ||
        (verified.manifest.counter === record.counter && encoded !== record.manifest))
    ) {
      checked.problem = 'rolled-back';
      return checked;
    }
    checked.accepted = verified.manifest;
    checked.acceptedBytes = encoded;
    checked.fresh = !record || verified.manifest.counter > record.counter;
    checked.floor = Math.max(checked.floor, verified.manifest.counter);
    return checked;
  }

  async function verifyOwner(
    owner: string,
    account: string,
    mine: number,
    knownMember: boolean,
  ): Promise<void> {
    const checked = await check(owner, account);
    if (mine !== epoch) return;
    // Without the list of spaces, a space with no manifest may be one the account has just left.
    if (!knownMember && checked.problem === 'dropped') checked.problem = undefined;
    const ledger = ledgers.get(owner) ?? new Map<string, Served>();
    const deletedBefore: DeletedRecord = checked.record?.deleted ?? {};
    const findings = checked.accepted ? compareLedger(checked.accepted, deletedBefore, ledger) : [];
    if (checked.accepted && checked.acceptedBytes) {
      const deleted = recordDeleted(deletedBefore, checked.accepted, ledger, now());
      if (checked.fresh || JSON.stringify(deleted) !== JSON.stringify(deletedBefore)) {
        await deps.records.put(checked.key, {
          manifest: checked.acceptedBytes,
          counter: checked.accepted.counter,
          deleted,
        });
      }
    }
    if (mine !== epoch) return;
    results.set(owner, { ...(checked.problem ? { problem: checked.problem } : {}), findings });
    // What the account itself signed and no manifest lists (a tab closed before it could, a phone
    // that stopped after its write) is listed now: the apps hold an unlisted item back.
    if (checked.problem || refused.has(owner)) return;
    const listed = new Map((checked.accepted?.entries ?? []).map((entry) => [entry.id, entry.revision]));
    const flagged = new Set(findings.map((finding) => finding.id));
    const behind = [...ledger].some(
      ([id, item]) =>
        item.mine === true && (item.opened || item.deleted) && !flagged.has(id) && (listed.get(id) ?? 0) < item.revision,
    );
    if (behind) {
      pending.add(owner);
      planPublish();
    }
  }

  async function runVerify(): Promise<void> {
    const account = deps.accountId();
    if (!account || !complete) return;
    const mine = epoch;
    // A change that lands while this runs makes the next sync check again.
    dirty = false;
    let member: Set<string> | null = null;
    try {
      const listed = await deps.spaces?.();
      if (listed) member = new Set(listed.map((id) => `space:${id}`));
    } catch {
      // No list: spaces that served items are checked, and a missing manifest says nothing.
    }
    const own = `user:${account}`;
    const owners = new Set([own, ...(member ?? [...ledgers.keys()])]);
    if (member) for (const owner of results.keys()) if (!owners.has(owner)) results.delete(owner);
    for (const owner of owners) {
      try {
        await verifyOwner(owner, account, mine, member !== null || owner === own);
      } catch {
        // The server or the member list could not be reached: what was found before stands.
      }
      if (mine !== epoch) return;
    }
    lastVerify = now();
    publishWarning();
  }

  async function publish(owner: string, account: string, mine: number): Promise<void> {
    let above = 0;
    for (let attempt = 0; attempt < 3; attempt += 1) {
      const checked = await check(owner, account);
      if (mine !== epoch) return;
      // Signing over a rolled-back, missing or unreadable list would make the loss permanent, and
      // leave out what this browser can't open: the warning asks first.
      if (checked.problem) {
        results.set(owner, { problem: checked.problem, findings: results.get(owner)?.findings ?? [] });
        pending.add(owner);
        throw new ManifestHeld();
      }
      const ledger = ledgers.get(owner);
      if (!ledger) return;
      const base = checked.accepted;
      // What the check flags, and what this device saw deleted, is not signed in: a write of the
      // person's own must not make a rollback, a hidden item or a resurrection permanent.
      const deleted = recordDeleted(checked.record?.deleted ?? {}, base, ledger, now());
      const skip = new Set<string>(
        (base ? compareLedger(base, deleted, ledger) : []).map((finding) => finding.id),
      );
      for (const anomaly of anomalies.values()) if (anomaly.owner === owner) skip.add(anomaly.id);
      const entries = mergeEntries(base?.entries ?? [], ledger, deleted, skip, now());
      if (base ? sameEntries(entries, base.entries) : entries.length === 0) return;
      const counter = Math.max(checked.floor, above) + 1;
      const next: Manifest = { owner, counter, entries };
      const bytes = encodeManifest(next);
      if (bytes.length > (deps.maxBytes ?? MAX_MANIFEST_BYTES)) throw new Error('size');
      const signature = await deps.crypto.manifestSign(bytes);
      try {
        await deps.api.put(owner, { manifest: encodeB64(bytes), signature: encodeB64(signature) });
      } catch (error) {
        if (isApiError(error) && error.status === 409) {
          // Another device wrote first, or the server holds a counter this browser never saw:
          // go above whatever it says.
          const held = currentCounter(error) ?? counter;
          // A counter far above any known is not adopted: nothing could be signed above it.
          if (held > Math.max(checked.floor, above) + MAX_JUMP) throw new Error('counter');
          above = Math.max(above, held);
          continue;
        }
        if (isApiError(error) && (error.status === 403 || error.status === 404)) refused.add(owner);
        throw error;
      }
      await deps.records.put(checked.key, {
        manifest: encodeB64(bytes),
        counter,
        deleted: recordDeleted(deleted, next, ledger, now()),
      });
      restored.delete(checked.key);
      return;
    }
    // Other devices wrote first every time.
    throw new Error('contended');
  }

  function planPublish(delay = PUBLISH_AFTER_MS): void {
    cancelTimer?.();
    cancelTimer = schedule(() => void flush(), delay);
  }

  /** A random wait that grows with each miss, so that devices that collided don't again. */
  function retryDelay(): number {
    misses += 1;
    const ceiling = Math.min(RETRY_MAX_MS, PUBLISH_AFTER_MS * 2 ** Math.min(misses, 6));
    return Math.round(ceiling * (0.5 + Math.random() / 2));
  }

  /**
   * Signs and stores the next manifest of every owner written to, now. False when one of them
   * couldn't be stored.
   */
  function flush(): Promise<boolean> {
    cancelTimer?.();
    cancelTimer = undefined;
    const owners = [...pending].filter((owner) => !refused.has(owner));
    pending.clear();
    const account = deps.accountId();
    // Nothing new: whatever is being stored now is still waited for.
    if (!account || owners.length === 0) return queue.then(() => failed.size === 0);
    const mine = epoch;
    let stored = true;
    let again = false;
    flushing += 1;
    return serially(async () => {
      for (const owner of owners) {
        try {
          await publish(owner, account, mine);
          failed.delete(owner);
        } catch (error) {
          // Not allowed to write a space's manifest is no failure. Anything else (too big, a
          // counter it would not go above, no network) is shown, and the next write tries again.
          stored = false;
          if (!(isApiError(error) && (error.status === 403 || error.status === 404))) {
            failed.add(owner);
            // Still to be listed. A refused list waits for the person, not for a timer.
            if (mine === epoch) {
              pending.add(owner);
              if (!(error instanceof ManifestHeld)) again = true;
            }
          }
        }
        if (mine !== epoch) {
          stored = false;
          return;
        }
      }
      if (again) planPublish(retryDelay());
      else if (stored) misses = 0;
      publishWarning();
    })
      .finally(() => {
        flushing -= 1;
      })
      .then(() => stored);
  }

  return {
    /** Forgets everything but what is stored: a sync starts from scratch, or the vault locks. */
    reset(): void {
      epoch += 1;
      ledgers = new Map();
      ledgerTail = Promise.resolve();
      anomalies.clear();
      results.clear();
      pending.clear();
      refused.clear();
      failed.clear();
      misses = 0;
      cancelTimer?.();
      cancelTimer = undefined;
      complete = false;
      dirty = false;
      lastVerify = 0;
      setWarning(NO_WARNING);
    },

    /**
     * Takes in an item the server served in a sync, as the vault takes it in (`opened`: its
     * envelope opened). Hashing starts at once and runs in parallel; the ledger is updated in the
     * order the items were served. Anything served lower than before is flagged. A tombstone is
     * recorded as served, but never signed in for an item this browser did not delete.
     */
    served(dto: ItemDto, opened: boolean, verdict?: WriteVerdict): void {
      const mine = epoch;
      const hashing = servedOf(dto, opened, false, verdict);
      const bySelf = verdict === 'signed' && dto.writer === deps.accountId();
      ledgerTail = ledgerTail.then(async () => {
        const hashed = await hashing;
        if (!hashed || mine !== epoch) return;
        const served: Served = bySelf ? { ...hashed, mine: true } : hashed;
        const ledger = ledgerOf(dto.owner);
        const have = ledger.get(dto.id);
        if (have) {
          const lower = served.revision < have.revision;
          const back = served.revision <= have.revision && have.deleted && !served.deleted;
          const differs =
            served.revision === have.revision &&
            (served.deleted !== have.deleted || served.hash !== have.hash);
          // A signed copy that says something else at the same revision is a sibling: it takes
          // the ledger's place (compare.ts). One that isn't signed is a conflict.
          const sibling = differs && served.signed === true && !back;
          const conflict = differs && !sibling;
          if (lower || back || conflict) {
            anomalies.set(`${dto.owner}|${dto.id}`, {
              owner: dto.owner,
              id: dto.id,
              verdict: have.deleted && !served.deleted ? 'resurrected' : conflict ? 'conflict' : 'rolled-back',
              revision: served.revision,
              manifestRevision: have.revision,
            });
            publishWarning();
          }
          if (served.revision <= have.revision && !sibling) {
            // The same revision again, saying more: opened now where it was held or unopened, or
            // its signature verified now that the writer's keys are known (a deletion opens
            // nothing, so that is all that tells). It may be listed from here on.
            const more = (served.opened && !have.opened) || (served.signed === true && have.signed !== true);
            if (served.revision === have.revision && !differs && more) {
              ledger.set(dto.id, {
                ...have,
                opened: have.opened || served.opened,
                signed: have.signed === true || served.signed === true,
                ...(served.mine ? { mine: true } : {}),
              });
              dirty = true;
            }
            return;
          }
        }
        ledger.set(dto.id, served);
        dirty = true;
      });
    },

    /**
     * Takes note of a revision the vault served and did not take in because of its write signature
     * (`invalid`: one came and fails; `unsigned` or `unknown`: the owner's writes are signed and this
     * one isn't or can't be checked), and shows it.
     */
    rejected(dto: ItemDto, verdict: Exclude<WriteVerdict, 'signed'>): void {
      anomalies.set(`${dto.owner}|${dto.id}`, {
        owner: dto.owner,
        id: dto.id,
        verdict: verdict === 'invalid' ? 'forged' : verdict === 'former' ? 'after-removal' : 'unsigned',
        revision: dto.revision,
      });
      publishWarning();
    },

    /**
     * The vault took a revision in: a warning that one of this item's was not taken in, at this
     * revision or an earlier one, is over.
     */
    taken(dto: ItemDto): void {
      const key = `${dto.owner}|${dto.id}`;
      const finding = anomalies.get(key);
      if (
        finding &&
        (finding.verdict === 'unsigned' || finding.verdict === 'after-removal' || finding.verdict === 'forged') &&
        dto.revision >= (finding.revision ?? 0)
      ) {
        anomalies.delete(key);
        publishWarning();
      }
    },

    /** Takes in what this browser just wrote, and plans the manifest that lists it. */
    wrote(items: ItemDto[]): Promise<void> {
      const mine = epoch;
      const hashing = items.map((dto) => servedOf(dto, true, true));
      writing += 1;
      ledgerTail = ledgerTail.then(async () => {
        const all = await Promise.all(hashing).finally(() => {
          writing -= 1;
        });
        items.forEach((dto, index) => {
          const served = all[index];
          if (!served || mine !== epoch) return;
          const ledger = ledgerOf(dto.owner);
          const have = ledger.get(dto.id);
          if (have && have.revision > served.revision) return;
          ledger.set(dto.id, served);
          pending.add(dto.owner);
          dirty = true;
        });
        if (pending.size > 0 && mine === epoch) planPublish();
      });
      return ledgerTail;
    },

    /**
     * The last manifest of `owner` that is good: the server's, fetched and checked as a sync's is
     * (its signature, its signer, its counter against the highest seen), or null when there is
     * none or something is wrong with it. What an item has to match to be taken as accepted.
     * Throws when the server or the member list can't be reached.
     */
    async acceptedManifest(owner: string): Promise<Manifest | null> {
      const account = deps.accountId();
      if (!account) return null;
      const checked = await check(owner, account);
      if (checked.problem || !checked.accepted) return null;
      // Items are about to be taken in on its word: its counter is one a server is held to from
      // now on.
      if (checked.fresh && checked.acceptedBytes) {
        await deps.records.put(checked.key, {
          manifest: checked.acceptedBytes,
          counter: checked.accepted.counter,
          deleted: checked.record?.deleted ?? {},
        });
      }
      return checked.accepted;
    },

    /**
     * Which of `items`, unsigned revisions this browser opened, no signed list names and none says
     * are older or gone: what the person may be asked to keep (features/vault/repair.ts). Null while
     * the owner's signed list is refused, which is settled first.
     */
    async repairable(
      owner: string,
      items: Array<{ id: string; revision: number }>,
    ): Promise<ReadonlySet<string> | null> {
      const account = deps.accountId();
      if (!account) return null;
      const checked = await check(owner, account);
      if (checked.problem) return null;
      const listed = new Map((checked.accepted?.entries ?? []).map((entry) => [entry.id, entry]));
      const deleted = checked.record?.deleted ?? {};
      return new Set(
        items
          .filter(({ id, revision }) => {
            const flagged = anomalies.get(`${owner}|${id}`)?.verdict;
            if (flagged === 'rolled-back' || flagged === 'resurrected' || flagged === 'conflict') return false;
            const entry = listed.get(id);
            if (entry?.deleted || deleted[id] !== undefined) return false;
            return !entry || entry.revision < revision;
          })
          .map((item) => item.id),
      );
    },

    /**
     * The list of the account's own vault as it will be once a root-key rotation installs
     * `rewritten`, for the install to store with them. Null when nothing should be signed: the
     * served list is refused, or the next would be too big.
     */
    async rotationManifest(rewritten: ItemDto[]): Promise<Uint8Array | null> {
      const account = deps.accountId();
      if (!account) return null;
      const owner = `user:${account}`;
      await ledgerTail;
      const checked = await check(owner, account);
      if (checked.problem) return null;
      const base = checked.accepted;
      // Recorded, so that it is still read here if the server keeps it past the change of keys.
      if (checked.fresh && checked.acceptedBytes && base) {
        await deps.records.put(checked.key, {
          manifest: checked.acceptedBytes,
          counter: base.counter,
          deleted: checked.record?.deleted ?? {},
        });
      }
      const ledger: Ledger = new Map(ledgers.get(owner) ?? []);
      const deleted = recordDeleted(checked.record?.deleted ?? {}, base, ledger, now());
      const skip = new Set<string>();
      for (const anomaly of anomalies.values()) if (anomaly.owner === owner) skip.add(anomaly.id);
      const listed = new Map((base?.entries ?? []).map((entry) => [entry.id, entry]));
      for (const dto of rewritten) {
        const entry = listed.get(dto.id);
        const next = await servedOf(dto, true, true);
        // A rewrite of a copy older than the list, or of an item said to be gone, is not signed in.
        if (!next || entry?.deleted || deleted[dto.id] || (entry && entry.revision >= dto.revision)) {
          skip.add(dto.id);
        } else {
          ledger.set(dto.id, next);
        }
      }
      if (base) {
        for (const finding of compareLedger(base, deleted, ledger)) {
          if (finding.verdict !== 'missing') skip.add(finding.id);
        }
      }
      const bytes = encodeManifest({
        owner,
        counter: checked.floor + 1,
        entries: mergeEntries(base?.entries ?? [], ledger, deleted, skip, now()),
      });
      return bytes.length > (deps.maxBytes ?? MAX_MANIFEST_BYTES) ? null : bytes;
    },

    /** Resolves once every item told to `served` and `wrote` so far is in the ledger. */
    settled: (): Promise<void> => ledgerTail,

    /** The ledger now holds everything the server serves: a check can say what is missing. */
    markComplete(): void {
      complete = true;
    },

    /**
     * Checks the ledger against the manifests, when something changed or it has been a while (or
     * `force`). Never throws: a server that can't be reached leaves the last answer standing.
     */
    verify(force = false): Promise<void> {
      if (!complete) return Promise.resolve();
      if (!force && !dirty && now() - lastVerify < VERIFY_EVERY_MS) return Promise.resolve();
      return serially(async () => {
        await ledgerTail;
        await runVerify();
      }).catch(() => undefined);
    },

    flush,

    /**
     * Stores what is still to be listed, before the keys or the page go; undefined when there is
     * nothing, so that a lock with nothing to do doesn't wait.
     */
    publishPending(): Promise<boolean> | undefined {
      const waiting = [...pending].some((owner) => !refused.has(owner));
      if (writing === 0 && flushing === 0 && !waiting) return undefined;
      return ledgerTail.then(() => flush());
    },

    /**
     * The person said the server was restored from a backup: what it serves for `owner` is the new
     * base, whatever this browser saw before (docs/crypto.md, "Sync cursor").
     */
    acceptServed(owner: string): Promise<void> {
      const account = deps.accountId();
      if (!account) return Promise.resolve();
      return serially(async () => {
        const key = `${account}|${owner}`;
        await deps.records.remove(key);
        restored.add(key);
        results.delete(owner);
        failed.delete(owner);
        pending.delete(owner);
        for (const [id, anomaly] of anomalies) if (anomaly.owner === owner) anomalies.delete(id);
        publishWarning();
      });
    },

    /** Signs the list of `owner` as this browser now has it, after a restore. */
    republish(owner: string): Promise<boolean> {
      pending.add(owner);
      return flush();
    },

    getWarning: (): ManifestWarning => warning,
    subscribe(listener: () => void): () => void {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
  };
}

export type ManifestKeeper = ReturnType<typeof createManifestKeeper>;
