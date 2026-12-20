import { describe, expect, it, vi } from 'vitest';
import { preparePasskey, proveWithKey, registerPasskey, registerSecurityKey } from './webauthn';

function deps(prfOutput?: Uint8Array) {
  const passkeys = {
    creationOptions: vi.fn(async () => ({ challenge: 'AAAA' })),
    register: vi.fn(async (name: string) => ({
      id: 'p1',
      name,
      prf: false,
      prfKeyVersion: null,
      createdAt: '',
      lastUsedAt: null,
    })),
  };
  const crypto = {
    prfWrapRoot: vi.fn(async () => ({ wrappedKey: new Uint8Array([1, 2, 3]), keyVersion: 4 })),
  };
  const create = vi.fn(async () => ({
    credential: { id: 'c' },
    credentialId: new Uint8Array([9]),
    ...(prfOutput ? { prfOutput } : {}),
  }));
  return { passkeys, crypto, create };
}

describe('registerPasskey', () => {
  it('stores a wrap of the root key when the authenticator gave a PRF output', async () => {
    const prf = new Uint8Array([5, 5, 5]);
    const d = deps(prf);
    await registerPasskey(d, 'Key');
    expect(d.crypto.prfWrapRoot).toHaveBeenCalledOnce();
    expect(d.passkeys.register).toHaveBeenCalledWith('Key', { id: 'c' }, { wrappedKey: 'AQID', keyVersion: 4 });
    // The PRF output is wiped once used.
    expect([...prf]).toEqual([0, 0, 0]);
  });

  it('stores a passkey with no wrap when there is no PRF output', async () => {
    const d = deps();
    await registerPasskey(d, 'Key');
    expect(d.crypto.prfWrapRoot).not.toHaveBeenCalled();
    expect(d.passkeys.register).toHaveBeenCalledWith('Key', { id: 'c' }, undefined);
  });

  it('sends the fresh proof an account with a second step on has to give', async () => {
    const d = deps();
    await registerPasskey(d, 'Key', '123456');
    expect(d.passkeys.register).toHaveBeenCalledWith('Key', { id: 'c' }, undefined, '123456');
    await registerPasskey(d, 'Key', { webauthn: { id: 'k' } });
    expect(d.passkeys.register).toHaveBeenLastCalledWith('Key', { id: 'c' }, undefined, { webauthn: { id: 'k' } });
  });

  it('makes the credential once and stores it again with a new proof when the first is refused', async () => {
    const prf = new Uint8Array([5, 5, 5]);
    const d = deps(prf);
    d.passkeys.register.mockRejectedValueOnce(new Error('wrong code'));
    const made = await preparePasskey(d);
    await expect(made.register('Key', '111111')).rejects.toThrow('wrong code');
    await made.register('Key', '222222');
    expect(d.create).toHaveBeenCalledOnce();
    expect(d.passkeys.creationOptions).toHaveBeenCalledOnce();
    expect(d.passkeys.register).toHaveBeenCalledTimes(2);
    expect(d.passkeys.register).toHaveBeenLastCalledWith('Key', { id: 'c' }, { wrappedKey: 'AQID', keyVersion: 4 }, '222222');
    // Nothing secret is held for the retry.
    expect([...prf]).toEqual([0, 0, 0]);
  });

  it('wipes the PRF output when the server refuses the passkey', async () => {
    const prf = new Uint8Array([5, 5, 5]);
    const d = deps(prf);
    d.passkeys.register.mockRejectedValueOnce(new Error('refused'));
    await expect(registerPasskey(d, 'Key')).rejects.toThrow('refused');
    expect([...prf]).toEqual([0, 0, 0]);
  });

  it('wipes the PRF output when wrapping the root key fails', async () => {
    const prf = new Uint8Array([5, 5, 5]);
    const d = deps(prf);
    d.crypto.prfWrapRoot.mockRejectedValueOnce(new Error('locked'));
    await expect(registerPasskey(d, 'Key')).rejects.toThrow('locked');
    expect([...prf]).toEqual([0, 0, 0]);
    expect(d.passkeys.register).not.toHaveBeenCalled();
  });
});

describe('registerSecurityKey', () => {
  it('turns the key on as a second step through the two-factor routes', async () => {
    const keys = {
      creationOptions: vi.fn(async () => ({ challenge: 'AAAA' })),
      confirm: vi.fn(async () => ({ enabled: true, keys: [] })),
    };
    const create = vi.fn(async () => ({ id: 'k' }));
    await registerSecurityKey({ keys, create }, 'Key');
    expect(create).toHaveBeenCalledWith({ challenge: 'AAAA' });
    expect(keys.confirm).toHaveBeenCalledWith('Key', { id: 'k' });
  });

  it('sends the fresh proof, made after the key was touched when it is given as a maker', async () => {
    const order: string[] = [];
    const keys = {
      creationOptions: vi.fn(async () => ({ challenge: 'AAAA' })),
      confirm: vi.fn(async () => ({ enabled: true, keys: [] })),
    };
    const create = vi.fn(async () => {
      order.push('touch');
      return { id: 'k' };
    });
    const proof = vi.fn(async () => {
      order.push('proof');
      return { password: { loginState: 'ls', finalization: 'fin' } };
    });
    await registerSecurityKey({ keys, create }, 'Key', proof);
    expect(order).toEqual(['touch', 'proof']);
    expect(keys.confirm).toHaveBeenCalledWith('Key', { id: 'k' }, { password: { loginState: 'ls', finalization: 'fin' } });
    await registerSecurityKey({ keys, create }, 'Key', '731904');
    expect(keys.confirm).toHaveBeenLastCalledWith('Key', { id: 'k' }, '731904');
  });
});

describe('a passkey stored on a proof made when it is stored', () => {
  it('makes the proof after the authenticator was touched', async () => {
    const order: string[] = [];
    const d = deps();
    d.create.mockImplementationOnce(async () => {
      order.push('touch');
      return { credential: { id: 'c' }, credentialId: new Uint8Array([9]) };
    });
    const proof = vi.fn(async () => {
      order.push('proof');
      return { password: { loginState: 'ls', finalization: 'fin' } };
    });
    await registerPasskey(d, 'Key', proof);
    expect(order).toEqual(['touch', 'proof']);
    expect(d.passkeys.register).toHaveBeenCalledWith(
      'Key',
      { id: 'c' },
      undefined,
      { password: { loginState: 'ls', finalization: 'fin' } },
    );
  });
});

describe('proveWithKey', () => {
  it('asks for options, has the key answer them, and returns the { webauthn } proof', async () => {
    const options = vi.fn(async () => ({ challenge: 'AAAA', allowCredentials: [] }));
    const assert = vi.fn(async () => ({ id: 'c', response: { signature: 's' } }));
    // jsdom has no WebAuthn: say this browser has it.
    vi.stubGlobal('PublicKeyCredential', function PublicKeyCredential() {});
    vi.stubGlobal('navigator', { credentials: { get: () => undefined } });
    try {
      const proof = await proveWithKey({ options, assert });
      expect(options).toHaveBeenCalledOnce();
      expect(assert).toHaveBeenCalledWith({ challenge: 'AAAA', allowCredentials: [] });
      expect(proof).toEqual({ webauthn: { id: 'c', response: { signature: 's' } } });
    } finally {
      vi.unstubAllGlobals();
    }
  });
});
