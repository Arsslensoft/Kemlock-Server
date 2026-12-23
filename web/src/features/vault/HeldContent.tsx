// What is in an item held aside, or in no signed list, for the person to read before it is written
// again as theirs. Every member is listed, so nothing is signed for unseen.
import { useState } from 'react';
import { useT } from '@/i18n';
import { Button } from '@/ui/Button';
import type { ItemData } from './vault';

/** The members shown as they are; any other may hold a secret and waits to be shown. */
const PLAIN = new Set(
  'name title username email url urls uri uris websites note notes brand issuer account holder'.split(' '),
);
/** Bookkeeping, not content. */
const SKIPPED = new Set(['id', 'updatedAt', 'addedAt']);

const text = (value: unknown): string => (typeof value === 'string' ? value : JSON.stringify(value));

const contentOf = (data: ItemData) =>
  Object.entries(data).filter(([key, value]) => !SKIPPED.has(key) && value !== undefined && value !== null && value !== '');

/** Whether some of it is hidden until asked for: that is to be shown before anything is signed. */
export const hasHidden = (data: ItemData): boolean => contentOf(data).some(([key]) => !PLAIN.has(key));

export function HeldContent({ data, onShown }: { data: ItemData; onShown?: (() => void) | undefined }) {
  const t = useT();
  const [shown, setShown] = useState(false);
  const entries = contentOf(data);
  return (
    <>
      <dl>
        {entries.map(([key, value]) => (
          <div key={key}>
            <dt className="lbl">{key}</dt>
            <dd className="mono pre-wrap">{shown || PLAIN.has(key) ? text(value) : '••••••••'}</dd>
          </div>
        ))}
      </dl>
      {entries.some(([key]) => !PLAIN.has(key)) ? (
        <Button
          size="small"
          onPress={() => {
            setShown(!shown);
            if (!shown) onShown?.();
          }}
        >
          {t(shown ? 'repair.content.hide' : 'repair.content.show')}
        </Button>
      ) : null}
    </>
  );
}
