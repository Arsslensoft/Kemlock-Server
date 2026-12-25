// Rotating the account's root key, from the browser's side (docs/crypto.md, "Rotating the root key").
// No React in here, so it is tested with fakes.
//
// The key worker makes the new root key and key pair, moves every item and Send to them, and wraps
// the new root key for every way in the person keeps; this only carries what the server stores.
// The order matters:
//
//   1. read the plan, and refuse an account the web vault can't rotate safely;
//   2. start the rotation in the worker;
//   3. move every live item and stage it in batches, with progress; nothing a device can see changes;
//   4. move the Sends, make the new kit and this browser's copy;
//   5. prove the password again and wrap the new root key under it, then install, all at once
//      (the server checks everything in one transaction and writes it, or nothing);
//   6. on `rotation-incomplete` (another device wrote meanwhile) stage what changed and try again;
//   7. make the new keys the account's in the worker.
//
// What the web vault re-wraps: an emergency contact's box, to the bundle the person compared with the
// contact's own screen (a contact not compared is removed and confirmed again later), and a space
// recovery enrolment, to the recovery key a verified chain gives (`recoveryKeys`). A passkey's PRF
// wrap needs the authenticator, so it is removed and the page offers to add it back after the install
// (`removed.passkeys` says which). An account that is in a space is refused, because the space keys
// must move to the new keys too.
import { ApiError, mayHaveLanded, SessionRenewedError } from '@/api/errors';
import { type Api, tokensFromResponse } from '@/api/client';
import type { Session } from '@/app/session';
import type { Proof } from '@/api/twoStep';
import type { InstallRequest, RotationApi, RotationPlanDto, Rotated, StagedItemDto } from '@/api/rotation';
import type { PasskeysApi } from '@/api/passkeys';
import type { SendsApi } from '@/api/sends';
import type { ItemDto, TokenResponse } from '@/api/types';
import type { CryptoPort } from '@/crypto-port';
import {
  type PasswordKeyCrypto,
  type PreloginApi,
  preloginPasswordAuthKeys,
} from '@/features/auth/signIn';
import { decodeB64, encodeB64 } from '@/lib/b64url';
import { CredentialsError } from '@/lib/errors';
import { PasskeyError } from '@/lib/passkey';
import { localReady, replacingKeys } from '@/local/gate';
import { resealLocalStores } from '@/local/registry';
import { resealJournal } from '@/local/resealJournal';
import { parseBundle, uuidBytes } from '@/sharing/bundle';

/** The page can't rotate this account. */
export class RotationBlockedError extends Error {
  readonly reason: 'spaces' | 'federated' | 'unsupported-items';
  constructor(reason: 'spaces' | 'federated' | 'unsupported-items') {
    super(`Keys can't be rotated here: ${reason}`);
    this.name = 'RotationBlockedError';
    this.reason = reason;
  }
}

/**
 * The account changed while the keys were being rotated, after a one-time second-step proof had
 * been given, which the server may have spent. Nothing was changed; the person starts again with a
 * new proof.
 */
export class RotationProofSpentError extends Error {
  constructor() {
    super('The account changed meanwhile; a new proof is needed');
    this.name = 'RotationProofSpentError';
  }
}

/**
 * The install was sent and its answer never came: the server may or may not have the new keys, so a
 * new Recovery Kit that was saved may or may not be the one that works.
 */
export class RotationUnknownError extends Error {
  constructor(cause: unknown) {
    super('It is not known whether the keys were rotated');
    this.name = 'RotationUnknownError';
    this.cause = cause;
  }
}

/** The password was not it. */
export class RotationPasswordError extends Error {
  constructor() {
    super('The master password is wrong');
    this.name = 'RotationPasswordError';
  }
}

export type RotationPhase = 'plan' | 'items' | 'sends' | 'install' | 'done';

export interface RotationProgress {
  phase: RotationPhase;
  done: number;
  total: number;
}

/** How a rotation treats the page's session (`RotationDeps.session`). */
export function rotationSession(
  api: Pick<Api, 'holdSession'>,
  session: Pick<Session, 'sealedRoot' | 'keepForReload' | 'tokenStore'>,
  now: () => number = () => Date.now(),
) {
  return {
    hold: () => api.holdSession(),
    keep: (tokens: TokenResponse) => {
      // Sealed for the old key version: a reload asks for the master password.
      session.sealedRoot.clear();
      session.keepForReload(tokensFromResponse(tokens, now()));
    },
    use: (tokens: TokenResponse) => session.tokenStore.set(tokensFromResponse(tokens, now())),
  };
}

export interface RotationDeps {
  api: RotationApi & PreloginApi & Pick<Api, 'opaqueStart' | 'sync'>;
  sends: Pick<SendsApi, 'list'>;
  crypto: PasswordKeyCrypto &
    Pick<
      CryptoPort,
      | 'masterKey'
      | 'opaqueLoginStart'
      | 'opaqueLoginFinish'
      | 'release'
      | 'rotationStart'
      | 'rotationResealItem'
      | 'rotationResealSend'
      | 'rotationSignManifest'
      | 'rotationWrapPassword'
      | 'rotationKitMake'
      | 'rotationDeviceCopySeal'
      | 'rotationSealRootKey'
      | 'rotationSealEmergencyKey'
      | 'rotationResealLocal'
      | 'rotationCommit'
      | 'rotationAbort'
    > &
    Partial<Pick<CryptoPort, 'rotationWrapPasswordV2'>>;
  /** The signed-in account and device. */
  userId: string;
  deviceId: string;
  /**
   * The recovery key (kx1 public key) a verified chain gives for a space, for the `seq` of the record
   * that set it; undefined when it can't be said. The enrolment is then removed, not re-sealed.
   */
  recoveryKeys?: (space: string, keySeq: number) => Promise<Uint8Array | undefined>;
  randomBytes?: (length: number) => Uint8Array;
  /**
   * Called as soon as the server has the new keys, before they are made the account's here: the
   * page shows the new Recovery Kit from this, so that a failure after it does not lose the pieces.
   */
  onInstalled?: (installed: { kit: { kitId: string; pieces: string[] } | null }) => void;
  /**
   * The page's session, whose tokens the install ends: until the function `hold` returns is called,
   * a refused renewal does not end it; `keep` stores the new tokens for a reload of the tab
   * without using them, and `use` uses them from then on.
   */
  session?: ReturnType<typeof rotationSession>;
  /** Keeps each local value's copy under the new keys until the normal resealing is done. */
  journal?: Pick<typeof resealJournal, 'prepare' | 'forget'>;
  /**
   * The vault's signed list as the install of `rewritten` leaves it (manifest/keeper.ts); null or
   * left out, the install carries none.
   */
  manifest?: (rewritten: ItemDto[]) => Promise<Uint8Array | null>;
  /**
   * Shows the new Recovery Kit and resolves once the person has typed a piece back; false stops the
   * rotation before anything is installed. The fresh proof the install needs is given with the
   * answer, so that the time spent saving the pieces is not taken from its short life. `refused` is
   * what refused the last proof: the same kit is shown again for another one.
   */
  confirmKit?: (kit: { kitId: string; pieces: string[]; refused?: unknown }) => Promise<false | { proof?: Proof }>;
}

export interface RotationInput {
  email: string;
  password: string;
  /** The 2SKD Secret Key (`KL1-...`), when the account uses one. */
  secretKey?: string;
  /** The second step's fresh proof, when one is on. */
  proof?: Proof;
  /** Makes a new Recovery Kit; one the account has is replaced either way, or dropped without it. */
  makeKit: boolean;
  /**
   * The emergency contacts the person compared: grant id to the bundle (base64url) whose fingerprint
   * they compared. A box is sealed only to exactly that bundle, and only if the server still names it.
   */
  emergencyKeep?: Record<string, string>;
}

/** What a rotation leaves for the person: the new kit to save, and what it removed. */
export interface RotationResult {
  keyVersion: number;
  fingerprint: string;
  kit: { kitId: string; pieces: string[] } | null;
  /** The live items as they are now, re-encrypted: what the next signed manifest lists. */
  rewritten: ItemDto[];
  tokens: Rotated['tokens'];
  /** What was removed and is to be set up again; the passkeys can be added back from here. */
  removed: {
    passkeys: Array<{ id: string; credentialId: string }>;
    emergency: number;
    recovery: number;
  };
}

/** Items per staging request, and the most encoded bytes one request carries (the body limit is 2 MiB). */
const BATCH_ITEMS = 200;
const BATCH_BYTES = 1_200_000;
/** Rounds of "stage what changed, install again" before giving up. */
const MAX_ROUNDS = 5;

type Resealed = Awaited<ReturnType<RotationDeps['crypto']['rotationResealItem']>>;

/** Every live item of the account's own vault, as the server serves it now. */
export async function liveItems(deps: Pick<RotationDeps, 'api' | 'userId'>): Promise<ItemDto[]> {
  const owner = `user:${deps.userId}`;
  const items = new Map<string, ItemDto>();
  let since: string | undefined;
  for (;;) {
    const result = await deps.api.sync(since, 500);
    if (result.notModified) break;
    for (const item of result.page.items) {
      if (item.owner !== owner) continue;
      if (item.deleted) items.delete(item.id);
      else items.set(item.id, item);
    }
    since = result.page.cursor;
    if (!result.page.more) break;
  }
  return [...items.values()];
}

/** The proof of the password and the new root key's wrap under it, from one fresh login. */
async function proveAndWrap(
  deps: RotationDeps,
  email: string,
  password: string,
  secretKey?: string,
) {
  const keys = await preloginPasswordAuthKeys(deps, email, password, secretKey);
  let exportKey: Uint8Array | undefined;
  let wrapped = false;
  try {
    const first = await deps.crypto.opaqueLoginStart(keys.opaqueKey);
    const started = await deps.api.opaqueStart({ email, request: encodeB64(first.request) });
    const last = await deps.crypto
      .opaqueLoginFinish(first.state, keys.opaqueKey, decodeB64(started.response))
      .catch(() => {
        throw new RotationPasswordError();
      });
    exportKey = last.exportKey;
    let wrap: Uint8Array;
    if (keys.secretKey) {
      if (!deps.crypto.rotationWrapPasswordV2) {
        throw new Error('2SKD key rotation is unavailable');
      }
      wrap = await deps.crypto.rotationWrapPasswordV2(keys.passwordKey, keys.secretKey, exportKey);
    } else {
      wrap = await deps.crypto.rotationWrapPassword(keys.passwordKey, exportKey);
    }
    wrapped = true;
    return {
      loginState: started.loginState,
      finalization: encodeB64(last.finalization),
      wrappedRootKey: encodeB64(wrap),
    };
  } catch (error) {
    if (error instanceof CredentialsError) throw new RotationPasswordError();
    throw error;
  } finally {
    if (keys.opaqueKey !== keys.passwordKey) {
      await deps.crypto.release(keys.opaqueKey).catch(() => undefined);
    }
    if (keys.secretKey) await deps.crypto.release(keys.secretKey).catch(() => undefined);
    if (!wrapped) {
      await deps.crypto.release(keys.passwordKey).catch(() => undefined);
      if (exportKey) await deps.crypto.release(exportKey).catch(() => undefined);
    }
  }
}

/** Moves `items` to the new keys and stages them in batches. Returns the revision of each staged. */
async function stageItems(
  deps: RotationDeps,
  rotationId: string,
  toVersion: number,
  items: ItemDto[],
  staged: Map<string, number>,
  rewritten: Map<string, ItemDto>,
  report: (done: number, total: number) => void,
): Promise<void> {
  let batch: StagedItemDto[] = [];
  let bytes = 0;
  let done = 0;
  const flush = async () => {
    if (batch.length === 0) return;
    await deps.api.stage({ rotationId, toVersion, items: batch });
    for (const item of batch) staged.set(item.id, item.baseRevision);
    batch = [];
    bytes = 0;
  };
  for (const item of items) {
    if (!item.ciphertext || !item.itemKey) continue;
    const moved: Resealed = await deps.crypto.rotationResealItem({
      id: item.id,
      owner: item.owner,
      kind: item.kind,
      revision: item.revision,
      keyVersion: item.keyVersion,
      ciphertext: decodeB64(item.ciphertext),
      itemKey: decodeB64(item.itemKey),
    });
    // The re-encrypted item is a write of the account, signed by the new keys: a vault that takes
    // signed writes only is installed with every item signed, and the signature is kept with it.
    const entry: StagedItemDto = {
      id: item.id,
      baseRevision: item.revision,
      ciphertext: encodeB64(moved.ciphertext),
      itemKey: encodeB64(moved.itemKey),
      writer: moved.writer,
      writerKeyVersion: moved.writerKeyVersion,
      writeSignature: moved.writeSignature,
    };
    rewritten.set(item.id, {
      id: item.id,
      owner: item.owner,
      kind: item.kind,
      format: 'kem1',
      revision: moved.revision,
      keyVersion: moved.keyVersion,
      ciphertext: entry.ciphertext,
      itemKey: entry.itemKey,
      writer: moved.writer,
      writerKeyVersion: moved.writerKeyVersion,
      writeSignature: moved.writeSignature,
    });
    // Keep the request under the body limit: send what is held before this item would pass it.
    const size = entry.ciphertext.length + entry.itemKey.length + 120;
    if (batch.length > 0 && bytes + size > BATCH_BYTES) await flush();
    batch.push(entry);
    bytes += size;
    done += 1;
    if (batch.length >= BATCH_ITEMS) await flush();
    report(done, items.length);
  }
  await flush();
}

/** The 8 bytes of a number, big endian: a `keySeq` in the recovery box's aad. */
function u64be(value: number): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(value));
  return out;
}

/**
 * The new root key sealed to what the person verified: each emergency contact whose bundle they
 * compared (and the server still serves unchanged), each recovery enrolment whose key a verified
 * chain gives. What can't be sealed is named as dropped, for the server to remove.
 */
async function sealBoxes(deps: RotationDeps, input: RotationInput, plan: RotationPlanDto) {
  const emergency: NonNullable<InstallRequest['emergency']> = [];
  const dropEmergency: string[] = [];
  for (const grant of plan.emergency) {
    const verified = input.emergencyKeep?.[grant.id];
    const parsed =
      verified !== undefined &&
      verified === grant.granteeBundle &&
      grant.granteeId &&
      grant.granteeBundleSignature
        ? parseBundle(decodeB64(verified))
        : null;
    const grantee = grant.granteeId ? uuidBytes(grant.granteeId) : null;
    const same =
      parsed &&
      grantee &&
      grant.granteeId !== deps.userId &&
      parsed.accountId.every((byte, i) => byte === grantee[i]);
    if (!parsed || !grantee || !same || !grant.granteeId || !grant.granteeBundleSignature) {
      dropEmergency.push(grant.id);
      continue;
    }
    const box = await deps.crypto.rotationSealEmergencyKey(
      decodeB64(verified as string),
      decodeB64(grant.granteeBundleSignature),
      grant.granteeId,
    );
    emergency.push({ id: grant.id, sealedKey: encodeB64(box) });
  }
  const recovery: NonNullable<InstallRequest['recovery']> = [];
  const dropRecovery: string[] = [];
  for (const enrolment of plan.recovery) {
    const key = await deps.recoveryKeys?.(enrolment.space, enrolment.keySeq);
    if (!key) {
      dropRecovery.push(enrolment.space);
      continue;
    }
    const aad = new Uint8Array(40);
    aad.set(uuidBytes(enrolment.space), 0);
    aad.set(uuidBytes(deps.userId), 16);
    aad.set(u64be(enrolment.keySeq), 32);
    const box = await deps.crypto.rotationSealRootKey(key, 'account-recovery', aad);
    recovery.push({ space: enrolment.space, keySeq: enrolment.keySeq, box: encodeB64(box) });
  }
  return { emergency, dropEmergency, recovery, dropRecovery };
}

/** Whether the server refused the request as it stood, which is how it refuses a proof. */
function isRefused(error: unknown): boolean {
  return error instanceof ApiError && error.status === 400;
}

/** Whether the server said what changed since the plan was read. */
function isIncomplete(error: unknown): boolean {
  return error instanceof ApiError && error.status === 409 && error.slug === 'rotation-incomplete';
}

/** Another device stored a list while the items moved: build the next one above it. */
function isStaleManifest(error: unknown): boolean {
  return error instanceof ApiError && error.status === 409 && error.slug === 'stale-manifest';
}

/** The person did not save the new Recovery Kit: nothing was installed. */
export class RotationCancelled extends Error {
  constructor() {
    super('the rotation was cancelled');
    this.name = 'RotationCancelled';
  }
}

/**
 * Rotates the account's root key. Throws {@link RotationBlockedError} for an account that is in a
 * space or whose items can't be moved, {@link RotationPasswordError} for a wrong password, and the
 * server's error otherwise; on any failure before the install the worker forgets the new keys and
 * the staged items are dropped, so the account is as it was.
 */
export async function rotateKeys(
  deps: RotationDeps,
  input: RotationInput,
  onProgress: (progress: RotationProgress) => void = () => undefined,
): Promise<RotationResult> {
  const random = deps.randomBytes ?? ((n: number) => globalThis.crypto.getRandomValues(new Uint8Array(n)));
  onProgress({ phase: 'plan', done: 0, total: 1 });
  let plan: RotationPlanDto = await deps.api.plan().catch((error: unknown) => {
    if (error instanceof ApiError && error.slug === 'rotation-federated') {
      throw new RotationBlockedError('federated');
    }
    throw error;
  });
  if (plan.spaces > 0) throw new RotationBlockedError('spaces');

  const rotationId = encodeB64(random(16));
  const started = await deps.crypto.rotationStart();
  const toVersion = started.keyVersion;
  const staged = new Map<string, number>();
  const rewritten = new Map<string, ItemDto>();
  let installed = false;
  const reseal = (label: string, sealed: string) => deps.crypto.rotationResealLocal(label, sealed);
  const journal = deps.journal ?? resealJournal;
  // From the install on, this session's tokens are dead and the new ones not yet in use.
  let release: (() => void) | undefined;
  try {
    // The items.
    let items = await liveItems(deps);
    onProgress({ phase: 'items', done: 0, total: items.length });
    await stageItems(deps, rotationId, toVersion, items, staged, rewritten, (done, total) =>
      onProgress({ phase: 'items', done, total }),
    );

    // The Sends are read and moved each round: one made or edited while the items were moved is
    // one the server holds now, and the install must name every one it holds.
    const moveSends = async (report: (done: number, total: number) => void) => {
      const sends = await deps.sends.list();
      if (sends.length > 0) report(0, sends.length);
      const moved: NonNullable<InstallRequest['sends']> = [];
      for (const send of sends) {
        const again = await deps.crypto.rotationResealSend({
          id: send.id,
          kind: send.kind === 'file' ? 'file' : 'text',
          sealedKey: decodeB64(send.sealedKey),
          meta: decodeB64(send.meta),
        });
        moved.push({ id: send.id, sealedKey: encodeB64(again.sealedKey), meta: encodeB64(again.meta) });
        report(moved.length, sends.length);
      }
      return moved;
    };
    let sendsNow = await moveSends((done, total) => onProgress({ phase: 'sends', done, total }));
    // The kit and this browser's copy do not change between rounds.
    // An account with no password has the kit and its devices as its ways back in: it always gets
    // a new kit, since the old one's pieces open nothing after the rotation.
    const kit = input.makeKit || !plan.hasPassword ? await deps.crypto.rotationKitMake() : null;
    let stepProof = input.proof;
    // Before the server has it: after the install an answer that is lost, a lock or a reload would
    // take the only copy of the pieces, and for an account with no password the vault with them.
    const confirm = async (refused?: unknown) => {
      if (!kit || !deps.confirmKit) return;
      const answer = await deps.confirmKit({
        kitId: kit.kitId,
        pieces: kit.pieces,
        ...(refused !== undefined ? { refused } : {}),
      });
      if (!answer) throw new RotationCancelled();
      if (answer.proof !== undefined) stepProof = answer.proof;
    };
    await confirm();
    let deviceCopy: InstallRequest['deviceCopy'];
    if (plan.deviceCopies.some((copy) => copy.deviceId === deps.deviceId)) {
      const copy = await deps.crypto.rotationDeviceCopySeal(deps.userId, deps.deviceId, toVersion);
      deviceCopy = { wrappedKey: encodeB64(copy), protection: 'web-crypto' };
    }

    // The install, again as often as another device's write makes it incomplete.
    onProgress({ phase: 'install', done: 0, total: 1 });
    let rotated: Rotated | undefined;
    let dropped = { emergency: 0, recovery: 0 };
    let round = 0;
    for (let attempt = 0; round < MAX_ROUNDS && !rotated; attempt++) {
      if (attempt > 0) {
        plan = await deps.api.plan();
        if (plan.spaces > 0) throw new RotationBlockedError('spaces');
        items = await liveItems(deps);
        const changed = items.filter((item) => staged.get(item.id) !== item.revision);
        await stageItems(deps, rotationId, toVersion, changed, staged, rewritten, () => undefined);
        sendsNow = await moveSends(() => undefined);
      }
      const proof = plan.hasPassword
        ? await proveAndWrap(deps, input.email, input.password, input.secretKey)
        : undefined;
      const boxes = await sealBoxes(deps, input, plan);
      // Signed now and stored with the items: a list the old key signed would stop every app.
      const list = await deps.manifest?.(items.flatMap((item) => rewritten.get(item.id) ?? []));
      const manifest = list
        ? {
            manifest: encodeB64(list),
            signature: encodeB64(await deps.crypto.rotationSignManifest(list)),
          }
        : undefined;
      const request: InstallRequest = {
        rotationId,
        fromVersion: plan.keyVersion,
        toVersion,
        publicBundle: encodeB64(started.publicBundle),
        bundleSignature: encodeB64(started.bundleSignature),
        sealedPrivateKeys: encodeB64(started.sealedPrivateKeys),
        sealedPreviousPrivateKeys: encodeB64(started.sealedPreviousPrivateKeys),
        ...(proof ? proof : {}),
        ...(stepProof !== undefined ? { proof: stepProof } : {}),
        ...(kit ? { kit: { kitId: kit.kitId, wrappedKey: encodeB64(kit.wrappedKey) } } : {}),
        dropKit: !kit && plan.kit !== null,
        ...(deviceCopy ? { deviceCopy } : {}),
        // A passkey's wrap needs the authenticator: removed now, added back after the install.
        dropPasskeys: plan.passkeys.map((passkey) => passkey.id),
        emergency: boxes.emergency,
        dropEmergency: boxes.dropEmergency,
        recovery: boxes.recovery,
        dropRecovery: boxes.dropRecovery,
        sends: sendsNow,
        spacesHandled: false,
        ...(manifest ? { manifest } : {}),
      };
      dropped = { emergency: boxes.dropEmergency.length, recovery: boxes.dropRecovery.length };
      // Once the server has the keys, a reload, a lock or a crash takes the old ones with it.
      // One cut short before is finished first: this journal takes its place.
      await localReady(deps.userId);
      await journal.prepare(deps.userId, reseal).catch(() => undefined);
      release = deps.session?.hold();
      try {
        rotated = await deps.api.install(request);
      } catch (error) {
        release?.();
        if (error instanceof ApiError && error.status === 401) throw new RotationPasswordError();
        // Anything but a refusal of the request leaves it open whether the server did it, and so
        // whether the new kit is the one that works. (A renewed session: the request was not made.)
        const unmade = error instanceof SessionRenewedError;
        if (kit && !unmade && mayHaveLanded(error)) throw new RotationUnknownError(error);
        // Refused, so the old keys stand and there is nothing to carry over.
        if (!mayHaveLanded(error)) await journal.forget(deps.userId).catch(() => undefined);
        // A one-time proof may be spent: ask for a new one, don't retry with it. With a kit on
        // hand it is asked beside the same pieces, which the person has saved by now.
        const spent = isIncomplete(error) && stepProof !== undefined;
        if (kit && deps.confirmKit && stepProof !== undefined && (spent || unmade || isRefused(error))) {
          await confirm(error);
          continue;
        }
        if (spent) throw new RotationProofSpentError();
        if (!(isIncomplete(error) || isStaleManifest(error)) || round === MAX_ROUNDS - 1) throw error;
        round += 1;
      }
    }
    if (!rotated) throw new Error('the rotation was not installed');
    installed = true;
    // The server has the new keys. The kit's pieces exist only here: hand them over before anything
    // that could fail.
    deps.onInstalled?.({ kit: kit ? { kitId: kit.kitId, pieces: kit.pieces } : null });
    // A reload from here on signs in with these.
    if (rotated.tokens) deps.session?.keep(rotated.tokens);

    // What this browser keeps sealed under the old keys (space anchors and pins, and whatever else
    // registers in `local/`) moves to the new ones now, while the worker holds both. A store that
    // fails keeps values the old keys sealed, which it reads as "ask again".
    // No other tab is at the stores meanwhile, and one with the old keys locks at its next look.
    const committed = await replacingKeys(deps.userId, toVersion, async () => {
      await resealLocalStores(deps.userId, reseal);
      // The server has the new keys: make them the account's here.
      return deps.crypto.rotationCommit();
    });
    await journal.forget(deps.userId).catch(() => undefined);
    // Only now: a sync with the new tokens before this would read items the old keys can't open.
    if (rotated.tokens) deps.session?.use(rotated.tokens);
    onProgress({ phase: 'done', done: 1, total: 1 });
    return {
      keyVersion: committed.keyVersion,
      fingerprint: committed.fingerprint,
      kit: kit ? { kitId: kit.kitId, pieces: kit.pieces } : null,
      rewritten: items.flatMap((item) => rewritten.get(item.id) ?? []),
      tokens: rotated.tokens,
      removed: {
        passkeys: plan.passkeys.map((passkey) => ({ id: passkey.id, credentialId: passkey.credentialId })),
        emergency: dropped.emergency,
        recovery: dropped.recovery,
      },
    };
  } finally {
    release?.();
    if (!installed) {
      await deps.crypto.rotationAbort().catch(() => undefined);
      await deps.api.abandon().catch(() => undefined);
    }
  }
}

export interface PasskeyUnlockDeps {
  api: Pick<PasskeysApi, 'putPrf'>;
  crypto: Pick<CryptoPort, 'prfWrapRoot'>;
  /** Asks the authenticator for its PRF output (`assertWithPasskeyAndPrf`). */
  assert: (options: Record<string, unknown>) => Promise<{ credentialId: Uint8Array; prfOutput?: Uint8Array }>;
  randomBytes?: (length: number) => Uint8Array;
}

/**
 * Adds a passkey's unlock back after a rotation removed it: the person touches that passkey, it
 * answers with its PRF output, the worker wraps the new root key under it and the server keeps the
 * wrap. Throws a `PasskeyError` when the authenticator gives no PRF output or is another passkey.
 */
export async function readdPasskeyUnlock(
  deps: PasskeyUnlockDeps,
  passkey: { id: string; credentialId: string },
  proof?: Proof | (() => Promise<Proof | undefined>),
): Promise<void> {
  const random = deps.randomBytes ?? ((n: number) => globalThis.crypto.getRandomValues(new Uint8Array(n)));
  const answer = await deps.assert({
    challenge: encodeB64(random(32)),
    allowCredentials: [{ type: 'public-key', id: passkey.credentialId }],
    userVerification: 'preferred',
    timeout: 60_000,
  });
  const asked = decodeB64(passkey.credentialId);
  const same = answer.credentialId.length === asked.length && answer.credentialId.every((byte, i) => byte === asked[i]);
  if (!answer.prfOutput || !same) throw new PasskeyError('unavailable');
  let wrap: Awaited<ReturnType<PasskeyUnlockDeps['crypto']['prfWrapRoot']>>;
  try {
    wrap = await deps.crypto.prfWrapRoot(answer.prfOutput, answer.credentialId);
  } finally {
    answer.prfOutput.fill(0);
  }
  const resolvedProof = typeof proof === 'function' ? await proof() : proof;
  await deps.api.putPrf(passkey.id, { wrappedKey: encodeB64(wrap.wrappedKey), keyVersion: wrap.keyVersion }, resolvedProof);
}
