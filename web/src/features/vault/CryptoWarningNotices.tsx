import { type MessageId, useT } from '@/i18n';
import { Notice } from '@/ui/Notice';
import type { CryptoWarning, CryptoWarningKind } from './keyWarnings';

const WARNING_IDS: Record<CryptoWarningKind, MessageId> = {
  weakRsa: 'keys.warning.weakRsa',
  legacyAlgorithm: 'keys.warning.legacyAlgorithm',
  notPostQuantum: 'keys.warning.notPostQuantum',
  pgpPartialPostQuantum: 'keys.warning.pgpPartialPostQuantum',
  weakCipher: 'keys.warning.weakCipher',
  weakKdf: 'keys.warning.weakKdf',
  weakHash: 'keys.warning.weakHash',
};

export function CryptoWarningNotices({ warnings }: { warnings: readonly CryptoWarning[] }) {
  const t = useT();
  if (warnings.length === 0) return null;
  return (
    <>
      {warnings.map((w, i) => (
        <Notice key={`${w.kind}-${w.detail}-${i}`} tone={w.severity === 'weak' ? 'error' : 'warn'}>
          <p>{t(WARNING_IDS[w.kind], { detail: w.detail })}</p>
        </Notice>
      ))}
    </>
  );
}
