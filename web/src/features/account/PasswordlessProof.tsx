// What an account with no master password is asked in place of one (passwordless.ts).
import { useT } from '@/i18n';
import { Notice } from '@/ui/Notice';
import type { Passwordless } from './passwordless';
import { type KeyProof, ProofInput, type StepProof } from './ProofInput';

export function PasswordlessProof({
  kind,
  value,
  onChange,
  keyProof,
  busy,
}: {
  kind: Passwordless;
  value: StepProof;
  onChange: (next: StepProof) => void;
  keyProof: KeyProof | undefined;
  busy: boolean;
}) {
  const t = useT();
  if (kind === 'sso') return <Notice>{t('security.noPassword.sso')}</Notice>;
  if (!keyProof) return <Notice tone="warn">{t('security.noPassword.keyUnavailable')}</Notice>;
  return (
    <>
      <p className="hint">{t('security.noPassword.key')}</p>
      <ProofInput value={value} onChange={onChange} keyProof={keyProof} busy={busy} keyOnly />
    </>
  );
}
