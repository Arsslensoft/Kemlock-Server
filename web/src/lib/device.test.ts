import { beforeEach, describe, expect, it } from 'vitest';
import { browserName, getDeviceId, hasDeviceId, rememberAddress, rememberDeviceId, thisDevice } from './device';

const CHROME = 'AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

describe('browserName', () => {
  it.each([
    ['Chrome on Windows', `Mozilla/5.0 (Windows NT 10.0; Win64; x64) ${CHROME}`],
    ['Edge on Windows', `Mozilla/5.0 (Windows NT 10.0; Win64; x64) ${CHROME} Edg/131.0.0.0`],
    ['Opera on Linux', `Mozilla/5.0 (X11; Linux x86_64) ${CHROME} OPR/116.0.0.0`],
    ['Firefox on Linux', 'Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0'],
    [
      'Safari on macOS',
      'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15',
    ],
    ['a browser', 'curl/8.0'],
  ])('names %s', (expected, userAgent) => {
    expect(browserName(userAgent)).toBe(expected);
  });
});

describe('the device id', () => {
  const sam = { userId: 'user-sam', email: 'sam@example.co' };
  const kim = { userId: 'user-kim', email: 'kim@example.co' };

  beforeEach(() => localStorage.clear());

  it('is each account\'s own, found by its address or its id', () => {
    rememberDeviceId('device-sam', sam);
    rememberDeviceId('device-kim', kim);
    expect(getDeviceId({ email: ' Sam@Example.co ' })).toBe('device-sam');
    expect(getDeviceId({ userId: sam.userId })).toBe('device-sam');
    expect(thisDevice({ email: kim.email }).id).toBe('device-kim');
  });

  it('is nobody\'s for an account that has not signed in here', () => {
    rememberDeviceId('device-sam', sam);
    expect(getDeviceId({ email: kim.email })).toBeNull();
    expect(getDeviceId()).toBeNull();
  });

  it('hands the one shared id of before to the account the server accepts it for', () => {
    localStorage.setItem('kemlock.deviceId', 'device-sam');
    expect(getDeviceId({ email: kim.email })).toBe('device-sam');
    // The server gave Kim another: the shared one stays for its owner.
    rememberDeviceId('device-kim', kim);
    expect(getDeviceId({ email: sam.email })).toBe('device-sam');

    rememberDeviceId('device-sam', sam);
    expect(localStorage.getItem('kemlock.deviceId')).toBeNull();
    expect(getDeviceId({ email: sam.email })).toBe('device-sam');
    expect(getDeviceId({ email: 'new@example.co' })).toBeNull();
  });

  it('keeps no address in the clear', () => {
    rememberDeviceId('device-sam', sam);
    const kept = Array.from({ length: localStorage.length }, (_, i) => {
      const key = localStorage.key(i) ?? '';
      return `${key}=${localStorage.getItem(key)}`;
    });
    expect(kept.join()).not.toContain('example');
  });

  it('follows an account to a new address without taking one already known', () => {
    rememberDeviceId('device-sam', sam);
    rememberDeviceId('device-kim', kim);
    rememberAddress('sam@new.co', sam.userId);
    rememberAddress(kim.email, sam.userId);
    expect(getDeviceId({ email: 'sam@new.co' })).toBe('device-sam');
    expect(getDeviceId({ email: kim.email })).toBe('device-kim');
  });

  it('says whether anyone has signed in from this browser', () => {
    expect(hasDeviceId()).toBe(false);
    rememberDeviceId('device-sam', sam);
    expect(hasDeviceId()).toBe(true);
    localStorage.clear();
    localStorage.setItem('kemlock.deviceId', 'device-sam');
    expect(hasDeviceId()).toBe(true);
  });
});
