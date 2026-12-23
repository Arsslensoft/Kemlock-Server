// The lines of a merge preview that say what is not put into the space's item (leftOut.ts).
import { type MessageId, useT } from '@/i18n';
import type { LeftOut, LeftOutKind } from './leftOut';

const LINES: Record<LeftOutKind, MessageId> = {
  details: 'merge.leftOut.details',
  tags: 'merge.leftOut.tags',
  websites: 'merge.leftOut.websites',
  attachments: 'merge.leftOut.attachments',
  documents: 'merge.leftOut.documents',
  passwords: 'merge.leftOut.passwords',
  backupCodes: 'merge.leftOut.backupCodes',
  passkeys: 'merge.leftOut.passkeys',
  customFields: 'merge.leftOut.customFields',
};

export function LeftOutList({ leftOut }: { leftOut: LeftOut }) {
  const t = useT();
  const kinds = Object.entries(leftOut) as Array<[LeftOutKind, number]>;
  if (kinds.length === 0) return null;
  return (
    <div>
      <div className="lbl">{t('merge.leftOut')}</div>
      {kinds.map(([kind, count]) => (
        <div className="hint" key={kind}>
          {t(LINES[kind], { count })}
        </div>
      ))}
    </div>
  );
}
