import { describe, expect, it } from 'vitest';
import { fromB64, toB64 } from '@/features/vault/forms/keyMaterial';
import { readImportedSshKey } from './sshKey';

function word(n: number): number[] {
  return [(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff];
}

function str(value: string | Uint8Array): number[] {
  const bytes = typeof value === 'string' ? new TextEncoder().encode(value) : value;
  return [...word(bytes.length), ...bytes];
}

/** An Ed25519 key pair as OpenSSH writes it without a passphrase, and as WebCrypto holds it. */
async function ed25519(cipher = 'none') {
  const pair = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair;
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey));
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey));
  const seed = pkcs8.slice(-32);
  const pub = spki.slice(-32);
  const blob = Uint8Array.from([...str('ssh-ed25519'), ...str(pub)]);
  const inner = Uint8Array.from([
    ...word(9),
    ...word(9),
    ...str('ssh-ed25519'),
    ...str(pub),
    ...str(Uint8Array.from([...seed, ...pub])),
    ...str('me@host'),
  ]);
  const body = Uint8Array.from([
    ...new TextEncoder().encode('openssh-key-v1\0'),
    ...str(cipher),
    ...str('none'),
    ...str(''),
    ...word(1),
    ...str(blob),
    ...str(inner),
  ]);
  const pem = `-----BEGIN OPENSSH PRIVATE KEY-----\n${toB64(body)}\n-----END OPENSSH PRIVATE KEY-----\n`;
  return { pem, seed, spki };
}

describe('readImportedSshKey', () => {
  it('reads an OpenSSH key into the PKCS#8 and SPKI the vault holds', async () => {
    const { pem, seed, spki } = await ed25519();
    const read = await readImportedSshKey(pem);
    expect(read?.algorithm).toBe('ed25519');
    expect(fromB64(read?.private ?? '').slice(-32)).toEqual(seed);
    expect(read?.public).toBe(toB64(spki));
  });

  it('gives nothing for a locked key or for other text', async () => {
    const { pem } = await ed25519('aes256-ctr');
    expect(await readImportedSshKey(pem)).toBeUndefined();
    expect(await readImportedSshKey('PEM')).toBeUndefined();
    expect(await readImportedSshKey('-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----')).toBeUndefined();
  });
});
