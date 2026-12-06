import { describe, expect, it } from 'vitest';
import { normaliseWebsite, punycodeEncode, registrable } from './sites';

describe('normaliseWebsite', () => {
  it('gives the host of a website as core keeps it', () => {
    expect(normaliseWebsite('https://user:pw@WWW.Example.com:8443/a/b?c#d')).toBe('example.com');
    expect(normaliseWebsite('  mail.example.com  ')).toBe('mail.example.com');
    expect(normaliseWebsite('//cdn.example.org/x')).toBe('cdn.example.org');
    expect(normaliseWebsite('example.com.')).toBe('example.com');
    expect(normaliseWebsite('https://a.example.com\\x')).toBe('a.example.com');
  });

  it('writes an international name in its ASCII form', () => {
    expect(normaliseWebsite('bücher.example')).toBe('xn--bcher-kva.example');
  });

  it('keeps an IPv4 address and refuses what is no host', () => {
    expect(normaliseWebsite('http://192.168.1.5:80/')).toBe('192.168.1.5');
    expect(normaliseWebsite('localhost')).toBeNull();
    expect(normaliseWebsite('')).toBeNull();
    expect(normaliseWebsite('has space.example')).toBeNull();
    expect(normaliseWebsite('http://[::1]/')).toBeNull();
    expect(normaliseWebsite('example.com:port')).toBeNull();
    expect(normaliseWebsite('999.1.1.1')).toBeNull();
    expect(normaliseWebsite('example.123')).toBeNull();
    expect(normaliseWebsite('-bad.example')).toBeNull();
  });
});

describe('punycodeEncode', () => {
  it('encodes the labels of RFC 3492 and of common names', () => {
    expect(punycodeEncode('bücher')).toBe('bcher-kva');
    expect(punycodeEncode('münchen')).toBe('mnchen-3ya');
    expect(punycodeEncode('日本語')).toBe('wgv71a119e');
  });
});

describe('registrable', () => {
  it('reads a host by the list, with an IP its own and a government host whole', () => {
    expect(registrable('Mail.Example.CO.UK')).toBe('example.co.uk');
    expect(registrable('example.com')).toBe('example.com');
    expect(registrable('10.1.2.3')).toBe('10.1.2.3');
    expect(registrable('a.b.state.example.org')).toBe('a.b.state.example.org');
    expect(registrable('intranet')).toBe('intranet');
  });
});
