import { afterEach, describe, expect, it, vi } from 'vitest';
import { webAddress } from './web-address';

describe('webAddress', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('passes https alone when asked to, but for this computer to itself', () => {
    const httpsOnly = { httpsOnly: true };
    const here = 'http://localhost:8180/realms/kemlock/auth?x=1';
    vi.stubGlobal('location', { hostname: 'localhost' });
    expect(webAddress('https://idp.example.org/auth', httpsOnly)).toBe('https://idp.example.org/auth');
    expect(webAddress(here, httpsOnly)).toBe(here);
    for (const raw of ['http://idp.example.org/auth', 'http://localhost.example.org/', 'javascript:alert(1)']) {
      expect(webAddress(raw, httpsOnly), raw).toBeUndefined();
    }
    // A server elsewhere can't send a person's browser to a program on their own computer
    vi.stubGlobal('location', { hostname: 'vault.example.org' });
    expect(webAddress(here, httpsOnly)).toBeUndefined();
  });

  it('passes an http or https address', () => {
    expect(webAddress('https://github.com/Arsslensoft/Klavidor-Server/tree/abc1234')).toBe(
      'https://github.com/Arsslensoft/Klavidor-Server/tree/abc1234',
    );
    expect(webAddress('http://git.lan/kemlock')).toBe('http://git.lan/kemlock');
  });

  it('refuses anything a link could run or that is not an address', () => {
    for (const raw of ['javascript:alert(1)', 'data:text/html,hi', 'ftp://git.example.org/x', '/relative', 'nope']) {
      expect(webAddress(raw), raw).toBeUndefined();
    }
  });

  it('has nothing for a missing address', () => {
    expect(webAddress(undefined)).toBeUndefined();
    expect(webAddress(null)).toBeUndefined();
    expect(webAddress('')).toBeUndefined();
  });
});
