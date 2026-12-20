import { describe, expect, it, vi } from 'vitest';
import { createPasskeysApi, createSecurityKeyApi } from './passkeys';

type Call = { method: string; path: string; body?: unknown };

function http() {
  const request = vi.fn(async (_call: Call) => ({ keys: [], enabled: true }));
  const send = vi.fn(async (_call: Call) => undefined);
  return { request, send };
}

const proof = { password: { loginState: 'ls', finalization: 'fin' } };

describe('the passkeys API', () => {
  it('sends the fresh proof as the body of a removal', async () => {
    const h = http();
    await createPasskeysApi(h as never).remove('pk1', proof);
    expect(h.send).toHaveBeenCalledWith({
      method: 'DELETE',
      path: '/kem/v1/account/passkeys/pk1',
      body: { proof },
    });
  });

  it('sends the proof of a new passkey beside its credential', async () => {
    const h = http();
    await createPasskeysApi(h as never).register('Key', { id: 'c' }, undefined, '731904');
    expect(h.request.mock.calls[0]?.[0]).toMatchObject({
      method: 'POST',
      path: '/kem/v1/account/passkeys',
      body: { name: 'Key', credential: { id: 'c' }, proof: '731904' },
    });
  });

  it('puts a first PRF copy without a proof and a replacement with one', async () => {
    const h = http();
    const api = createPasskeysApi(h as never);
    await api.putPrf('pk1', { wrappedKey: 'AQID', keyVersion: 2 });
    await api.putPrf('pk1', { wrappedKey: 'AQID', keyVersion: 3 }, { webauthn: { id: 'k' } });
    expect(h.send.mock.calls.map(([c]) => c)).toEqual([
      { method: 'PUT', path: '/kem/v1/account/passkeys/pk1/prf', body: { wrappedKey: 'AQID', keyVersion: 2 } },
      {
        method: 'PUT',
        path: '/kem/v1/account/passkeys/pk1/prf',
        body: { wrappedKey: 'AQID', keyVersion: 3, proof: { webauthn: { id: 'k' } } },
      },
    ]);
  });
});

describe('the security key API', () => {
  it('sends the proof when a key is confirmed', async () => {
    const h = http();
    const api = createSecurityKeyApi(h as never);
    await api.confirm('Key', { id: 'k' }, proof);
    expect(h.request).toHaveBeenCalledWith({
      method: 'POST',
      path: '/kem/v1/account/two-factor/webauthn/confirm',
      body: { name: 'Key', credential: { id: 'k' }, proof },
    });
  });
});
