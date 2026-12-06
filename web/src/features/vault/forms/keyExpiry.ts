// The optional "Expires on" date of a key that has an expiry its key material doesn't carry, such as
// an SSH certificate's (docs/security-reports.md of kemlock-core, section 11). It is the body's
// `expiresOn`, `yyyy-mm-dd` and the last UTC day the key is valid; the security reports flag the key
// when it nears or passes that day. A PGP key doesn't have it: its expiry is in the key.
import { z } from 'zod';
import { expiresAtOfDate } from '@/features/reports/expiry';
import type { ItemData, VaultItem } from '../vault';

export const EXPIRES_ON_KEY = 'expiresOn';

/** A real `yyyy-mm-dd` date, or empty for none. */
export const expiresOnShape = {
  expiresOn: z
    .string()
    .trim()
    .refine((value) => value === '' || expiresAtOfDate(value) !== null, 'error.date'),
};

/** The date the form starts with: the item's, when it holds a valid one; a value of another shape is not shown. */
export function expiresOnDefault(item?: VaultItem): string {
  const stored = item?.data?.[EXPIRES_ON_KEY];
  return typeof stored === 'string' && expiresAtOfDate(stored) !== null ? stored : '';
}

/**
 * The field to merge for the date typed. A date is written as typed; an empty box removes a date the
 * item had, and leaves anything else (a value of another shape, one a later version wrote) as it was.
 */
export function expiresOnFields(value: string, existing?: VaultItem): ItemData {
  const date = value.trim();
  if (date !== '') return { [EXPIRES_ON_KEY]: date };
  return expiresOnDefault(existing) === '' ? {} : { [EXPIRES_ON_KEY]: undefined };
}
