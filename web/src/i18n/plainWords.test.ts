// Ordinary pages say what a protection means for the person; the names of algorithms and protocols
// stay in the Technical details sections, the admin's peer security page and, for a key someone
// makes, the captions of the key forms.
import { describe, expect, it } from 'vitest';
import adminWords from './en.admin.json';
import rules from './en.rules.json';
import { messages } from './index';

const NAMES =
  /ML-KEM|ML-DSA|X25519|AES|Argon2|scrypt|PBKDF2|HKDF|\bOPAQUE\b|DPoP|\bPRF\b|WebAuthn|FIDO2|SHA-1|\bRFC\b|\bNIST\b|\bFIPS\b|ciphertext|key encapsulation|wrapped|sealed to|keypair|ephemeral|[KMG]iB|post-quantum/i;

const DETAILS = /^(tech\.|admin\.peer\.|detail\.server\.tech$|keys\.(ssh|pgp)\.alg\.|keys\.ssh\.pasteHint$)/;

describe('plain words', () => {
  const all: Record<string, string> = { ...messages, ...rules, ...adminWords };

  it('name no algorithm or protocol outside the technical details', () => {
    const named = Object.entries(all)
      .filter(([id, text]) => !DETAILS.test(id) && NAMES.test(text))
      .map(([id]) => id);
    expect(named).toEqual([]);
  });

  it('call a space whose name is closed the same everywhere', () => {
    expect([all['space.list.locked'], all['space.detail.locked'], all['lists.vault.space']]).toEqual(
      Array(3).fill('Name not readable yet'),
    );
  });
});
