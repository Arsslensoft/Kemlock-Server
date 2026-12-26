import { expect, it } from 'vitest';
import { plainNetwork } from './network';

it.each([
  ['203.0.113.0/24', '203.0.113.x'],
  ['2001:db8:1::/48', '2001:db8:1:x'],
  ['::/48', '::/48'],
  ['203.0.113.7', '203.0.113.7'],
  ['2001:db8::1', '2001:db8::1'],
  ['unknown', 'unknown'],
  ['', ''],
])('writes %s as %s', (ip, plain) => {
  expect(plainNetwork(ip)).toBe(plain);
});
