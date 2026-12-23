import { describe, expect, it } from 'vitest';
import { parseOtp } from './otpLink';

describe('parseOtp', () => {
  it('reads a bare seed as a six-digit, thirty-second SHA-1 code', () => {
    expect(parseOtp(' jbsw y3dp= ')).toMatchObject({ secret: 'JBSWY3DP', type: 'totp', algorithm: 'SHA1', digits: 6, period: 30 });
  });

  it('reads Steam in each way it is written', () => {
    for (const value of [
      'steam://JBSWY3DP',
      'otpauth://steam/Steam:me?secret=JBSWY3DP',
      'otpauth://totp/me?secret=JBSWY3DP&encoder=steam',
      'otpauth://totp/Steam:me?secret=JBSWY3DP&digits=5',
    ]) {
      expect(parseOtp(value), value).toMatchObject({ secret: 'JBSWY3DP', type: 'steam', digits: 5 });
    }
  });

  it('reads a counter code with its counter', () => {
    expect(parseOtp('otpauth://hotp/a?secret=JBSWY3DP&counter=7')).toMatchObject({ type: 'hotp', counter: 7, label: 'a' });
  });

  it('gives nothing for what it could only make wrong codes from', () => {
    expect(parseOtp('otpauth://totp/a?secret=JBSWY3DP&algorithm=MD5')).toBeUndefined();
    expect(parseOtp('otpauth://totp/a?issuer=x')).toBeUndefined();
    expect(parseOtp('https://example.org')).toBeUndefined();
    expect(parseOtp('not base32!')).toBeUndefined();
  });
});
