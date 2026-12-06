// A minimal DER X.509 certificate whose notAfter is chosen, for the tests of the certificate's end date.
import { toB64 } from './keyMaterial';

const tlv = (tag: number, value: number[]): number[] => [tag, value.length, ...value];
const text = (tag: number, value: string): number[] => tlv(tag, Array.from(value, (c) => c.charCodeAt(0)));

/**
 * A PEM certificate that ends at `notAfter`: a UTCTime when it is 13 characters (`YYMMDDHHMMSSZ`), else a
 * GeneralizedTime (`YYYYMMDDHHMMSSZ`). Its key is an Ed25519 one and its signature is not valid.
 */
export function certificateEndingAt(notAfter: string): string {
  const alg = tlv(0x30, [0x06, 0x03, 0x2b, 0x65, 0x70]);
  const spki = tlv(0x30, [...alg, 0x03, 0x21, 0x00, ...new Array(32).fill(1)]);
  const empty = tlv(0x30, []);
  const validity = tlv(0x30, [...text(0x17, '200101000000Z'), ...text(notAfter.length === 13 ? 0x17 : 0x18, notAfter)]);
  const tbs = tlv(0x30, [...tlv(0xa0, [0x02, 0x01, 0x02]), 0x02, 0x01, 0x01, ...alg, ...empty, ...validity, ...empty, ...spki]);
  const der = Uint8Array.from(tlv(0x30, [...tbs, ...alg, 0x03, 0x01, 0x00]));
  return `-----BEGIN CERTIFICATE-----\n${toB64(der)}\n-----END CERTIFICATE-----\n`;
}
