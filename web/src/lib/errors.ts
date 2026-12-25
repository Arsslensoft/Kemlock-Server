// Turns what went wrong into a message id, so every screen words its failures the same way.
import { ApiError, NetworkError, SessionRenewedError } from '@/api/errors';
import { CryptoError } from '@/crypto/types';
import type { MessageId, Values } from '@/i18n';

/** The OPAQUE exchange failed on this side: the password is wrong (or the account is not there). */
export class CredentialsError extends Error {
  constructor() {
    super('The email or password is wrong');
    this.name = 'CredentialsError';
  }
}

/** A mailed, recovery or set-up code the server did not take. */
export class WrongCodeError extends Error {
  constructor() {
    super('the code is wrong or has expired');
    this.name = 'WrongCodeError';
  }
}

/** Prelogin reported `secretKeyVersion >= 1` (2SKD), and no `KL1-...` Secret Key was given yet. */
export class SecretKeyRequiredError extends Error {
  constructor() {
    super('This account requires its Secret Key');
    this.name = 'SecretKeyRequiredError';
  }
}

/** A typed `KL1-...` Secret Key failed local format or checksum verification. */
export class SecretKeyInvalidError extends Error {
  readonly reason: 'format' | 'checksum';
  constructor(reason: 'format' | 'checksum') {
    super(`Invalid Secret Key (${reason})`);
    this.name = 'SecretKeyInvalidError';
    this.reason = reason;
  }
}

/** More items than one all-or-none write can carry. */
export class TooMuchAtOnceError extends Error {
  constructor() {
    super('Too much to write in one step');
    this.name = 'TooMuchAtOnceError';
  }
}

/** A write into a space a restored server brought a removed member back to. */
export class SpaceWritesHeldError extends Error {
  constructor() {
    super('Nothing is written to this space for now');
    this.name = 'SpaceWritesHeldError';
  }
}

/** An edit of an item whose newest revision is held: the person settles the held one first. */
export class ItemHeldError extends Error {
  constructor() {
    super('This item is held');
    this.name = 'ItemHeldError';
  }
}

/** The browser's storage didn't take what a restore must put by: only this page holds it. */
export class NotStored extends Error {
  constructor() {
    super('this browser could not store what it holds');
    this.name = 'NotStored';
  }
}

export interface Described {
  id: MessageId;
  values?: Values;
}

/** Refusals whose problem code says enough for a sentence (crates/kemlock-api-kem). */
const REFUSED: Readonly<Record<string, MessageId>> = {
  'account-being-deleted': 'error.accountBeingDeleted',
  'account-changed': 'error.accountChanged',
  'already-uploaded': 'error.alreadyUploaded',
  'collection-needs-editor': 'error.collectionNeedsEditor',
  'held-not-rotated': 'error.spaceChainRefused',
  'invalid-item': 'error.itemRefused',
  'invalid-revision': 'error.revisionRefused',
  'item-too-large': 'error.itemTooLarge',
  'length-mismatch': 'error.uploadBroke',
  'mail-failed': 'error.mailFailed',
  'mail-off': 'error.mailOff',
  'no-mail': 'error.mailOff',
  'not-found': 'error.notFound',
  overloaded: 'error.overloaded',
  'passwordless-not-ready': 'error.passwordlessNotReady',
  'payload-too-large': 'error.tooLarge',
  'pending-change-mismatch': 'error.changedMeanwhile',
  'recovery-not-enabled': 'error.recoveryOff',
  'request-timeout': 'error.uploadSlow',
  'rotation-spaces-pending': 'error.spacesPending',
  'rotation-stale-version': 'error.changedMeanwhile',
  'rotation-unsupported-items': 'security.rotate.error.items',
  'server-answering': 'error.serverAnswering',
  'server-matching-off': 'error.matchingOff',
  'siblings-already-sent': 'error.mergedSent',
  'space-chain-conflict': 'space.error.chainConflict',
  'space-chain-quota': 'error.spaceChainQuota',
  'space-chain-refused': 'error.spaceChainRefused',
  'sso-not-configured': 'sso.notConfigured',
  'sso-not-set-up': 'error.ssoNotSetUp',
  'sso-provider-failed': 'sso.providerFailed',
  'stale-dedup-version': 'error.changedMeanwhile',
  'stale-key-version': 'space.error.staleKey',
  'stale-manifest': 'error.changedMeanwhile',
  'stale-recovery-key': 'error.changedMeanwhile',
  'too-many-change-password-requests': 'error.tooManyRequests',
  'upload-interrupted': 'error.uploadBroke',
};

/** A malformed or refused request says why in words only: the words a person can meet. */
const DETAILS: ReadonlyArray<readonly [string, MessageId]> = [
  ['at most five security keys', 'error.securityKeyLimit'],
  ['already the address of the account', 'error.sameAddress'],
  ['nested collections', 'error.nestedCollections'],
  ['registration is in progress', 'error.keyRegistrationExpired'],
  ["the authenticator's answer", 'error.keyAnswer'],
  ['the grant changed', 'error.grantChanged'],
  ["the grant can't take that step", 'error.grantChanged'],
  ["the link isn't valid", 'error.linkInvalid'],
];

export function describeError(error: unknown): Described {
  if (error instanceof NetworkError) return { id: 'error.network' };
  if (error instanceof SessionRenewedError) return { id: 'error.sessionRenewed' };
  if (error instanceof TooMuchAtOnceError) return { id: 'error.tooMuchAtOnce' };
  if (error instanceof SpaceWritesHeldError) return { id: 'error.spaceWritesHeld' };
  if (error instanceof ItemHeldError) return { id: 'error.itemHeld' };
  if (error instanceof NotStored) return { id: 'manifest.restore.notStored' };
  if (error instanceof CredentialsError) return { id: 'error.credentials' };
  if (error instanceof WrongCodeError) return { id: 'error.codeWrong' };
  if (error instanceof SecretKeyRequiredError) return { id: 'password.secretKeyRequired' };
  if (error instanceof SecretKeyInvalidError) {
    return { id: error.reason === 'checksum' ? 'password.secretKeyChecksum' : 'password.secretKeyFormat' };
  }
  // The worker holds no signing keys: this browser opened the vault without them (a device copy,
  // say), and a write is signed (docs/crypto.md, "Signed item writes").
  if (error instanceof CryptoError && error.code === 'locked') return { id: 'error.needsFullUnlock' };
  if (error instanceof ApiError) {
    switch (error.slug) {
      // A wrong code: typed while setting up a second step, or as the second step of a sign-in
      // (401 there, from a server that says so; crates/kemlock-api-kem/src/problem.rs).
      case 'code-wrong':
        return { id: 'error.codeWrong' };
      case 'setup-code-wrong':
        return { id: 'error.setupCodeWrong' };
      case 'setup-complete':
        return { id: 'error.setupComplete' };
      case 'insecure-context':
        return { id: 'error.insecureContext' };
      // The sign-in took longer than its challenge lives, or the account ended its sessions since.
      case 'challenge-expired':
        return { id: 'password.stepExpired' };
      case 'two-step-required':
        return { id: 'error.twoStepRequired' };
      case 'rate-limited':
        return { id: 'error.rateLimited', values: { seconds: error.retryAfter ?? 1 } };
      case 'unauthorized':
      case 'session-ended':
        return { id: error.status === 401 ? 'error.credentials' : 'error.generic' };
      case 'step-up-failed':
        return { id: 'admin.reauth.wrong' };
      case 'already-exists':
        return { id: 'error.exists' };
      // A space file or item while its collection's key waits to be replaced.
      case 'space-keys-pending':
        return { id: 'space.error.keysPending' };
      case 'stale-revision':
        return { id: 'error.stale' };
      case 'forbidden':
        return { id: 'error.forbidden' };
      // A replica of the vault: members, rights and keys are changed at its home server.
      case 'home-only': {
        const home = error.problem?.['home'] as { address?: unknown } | undefined;
        return typeof home?.address === 'string'
          ? { id: 'error.homeOnlyAt', values: { address: home.address } }
          : { id: 'error.homeOnly' };
      }
      // "Require single sign-on" of a space: the password or passkey was not what was wrong.
      case 'sso-required':
        return { id: 'error.ssoRequired' };
      case 'account-disabled':
        return { id: 'error.accountDisabled' };
      case 'web-vault-disabled':
        return { id: 'error.webVaultDisabled' };
      // Signed item writes: the account's keys changed since this browser unlocked, or the vault
      // takes signed writes only.
      // A session that has nothing to prove it with yet (single sign-on, no passkey) may add a first
      // passkey, on a fresh sign-in, and nothing else.
      case 'add-passkey-first':
        return { id: 'error.addPasskeyFirst' };
      case 'sign-in-again':
        return { id: 'error.signInAgain' };
      case 'key-version-stale':
        return { id: 'error.keyVersionStale' };
      case 'signature-required':
      case 'invalid-signature':
        return { id: 'error.signatureRefused' };
      // "Verify the email of a new account" is on and the link in the mail hasn't been opened.
      case 'email-not-confirmed':
        return { id: 'error.emailNotConfirmed' };
      // Deleting a collection (crates/kemlock-api-kem/src/routes/spaces.rs, space_chain.rs).
      case 'collection-not-empty':
        return { id: 'space.collections.notEmpty' };
      // The attachment quota (crates/kemlock-api-kem/src/routes/files.rs).
      case 'storage-disabled':
        return { id: 'error.storageDisabled' };
      case 'storage-limit-reached':
        return { id: 'error.storageFull' };
      case 'storage-limit-exceeded':
        return { id: 'error.storageTooBig' };
      case 'file-too-large':
        // In MB, rounded down: a file of the size it names must be one the server takes.
        return {
          id: 'itemForm.error.fileTooLarge',
          values: { mb: Math.floor(Number(error.problem?.['maxSize'] ?? 0) / 104_857.6) / 10 },
        };
      // The proof a request carries is made with this device's clock.
      case 'invalid-dpop-proof':
        return { id: error.detail?.includes("server's clock") ? 'error.clock' : 'error.generic' };
      case 'send-home-unavailable': {
        const home = error.problem?.['home'];
        return typeof home === 'string' ? { id: 'error.sendHomeAt', values: { home } } : { id: 'error.sendHome' };
      }
      case 'invalid-request': {
        const known = DETAILS.find(([words]) => error.detail?.includes(words));
        return { id: known?.[1] ?? 'error.generic' };
      }
      default: {
        const known = REFUSED[error.slug];
        return { id: known ?? (error.status >= 500 ? 'error.server' : 'error.generic') };
      }
    }
  }
  // Not one the app knows: say so in the console, which is the only place its cause shows.
  console.error('unexpected error', error);
  return { id: 'error.generic' };
}
