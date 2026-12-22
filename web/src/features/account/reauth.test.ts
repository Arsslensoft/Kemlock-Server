import { beforeEach, describe, expect, it, vi } from 'vitest';
import { encodeB64, utf8 } from '@/lib/b64url';
import { SecretKeyInvalidError, SecretKeyRequiredError } from '@/lib/errors';
import { crypto as fakeCrypto, fakeCalls, resetFakeCrypto } from '@/test/fake-crypto';
import { type ReauthDeps, reauthenticate } from './reauth';

const EMAIL = 'ada@example.org';
const VALID_SK = 'KL1-000000-000000-000000-000000-00000';
const KDF = {
  memoryKib: 65536,
  iterations: 3,
  parallelism: 4,
  salt: encodeB64(new Uint8Array(16).fill(3)),
};

function setup(secretKeyVersion = 1) {
  const api = {
    prelogin: vi.fn(async () => KDF),
    preloginInfo: vi.fn(async () => ({ kdf: KDF, secretKeyVersion, opaqueEpoch: 1 })),
    opaqueStart: vi.fn(async () => ({
      response: encodeB64(utf8('server-response')),
      loginState: 'state-2skd',
    })),
  };
  const deps: ReauthDeps = { api, crypto: fakeCrypto };
  return { api, deps };
}

describe('reauthenticate with 2SKD', () => {
  beforeEach(() => {
    resetFakeCrypto();
  });

  it('requires a Secret Key before Argon2id when secretKeyVersion >= 1', async () => {
    const { api, deps } = setup(1);
    await expect(reauthenticate(deps, EMAIL, 'correct horse battery')).rejects.toBeInstanceOf(
      SecretKeyRequiredError,
    );
    expect(api.opaqueStart).not.toHaveBeenCalled();
    expect(fakeCalls).not.toContain('masterKey');
  });

  it('rejects a Secret Key with a bad checksum locally', async () => {
    const { api, deps } = setup(1);
    await expect(
      reauthenticate(deps, EMAIL, 'correct horse battery', 'KL1-000000-000000-000000-000000-BAD00'),
    ).rejects.toBeInstanceOf(SecretKeyInvalidError);
    expect(api.opaqueStart).not.toHaveBeenCalled();
    expect(fakeCalls).not.toContain('masterKey');
  });

  it('derives the 2SKD auth secret and releases every handle on success', async () => {
    const { api, deps } = setup(1);
    const proof = await reauthenticate(deps, EMAIL, 'correct horse battery', VALID_SK);
    expect(proof.loginState).toBe('state-2skd');
    expect(proof.finalization).toBeTruthy();
    expect(api.preloginInfo).toHaveBeenCalledWith(EMAIL);
    expect(api.opaqueStart).toHaveBeenCalledOnce();
    expect(fakeCalls).toEqual([
      'secretKeyCheck',
      'secretKeyImport',
      'masterKey',
      'derive2skdAuthSecret',
      'opaqueLoginStart',
      'opaqueLoginFinish',
      'release',
      'release',
      'release',
      'release',
    ]);
  });

  it('proves a v1 account without asking for a Secret Key', async () => {
    const { deps } = setup(0);
    const proof = await reauthenticate(deps, EMAIL, 'correct horse battery');
    expect(proof.loginState).toBe('state-2skd');
    expect(fakeCalls).not.toContain('derive2skdAuthSecret');
  });
});
