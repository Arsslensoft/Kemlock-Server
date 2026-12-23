// The first master password of an account that has none: one this server took over from another
// server, whose password didn't come with it. The server says which accounts may.
import { type FormEvent, useId, useState } from 'react';
import type { WebauthnProof } from '@/api/twoStep';
import { useT } from '@/i18n';
import { MASTER_PASSWORD_MIN } from '@/lib/schemas';
import { Button } from '@/ui/Button';
import { Notice } from '@/ui/Notice';
import { PasswordInput } from '@/ui/PasswordInput';
import { type KeyProof, ProofInput, type StepProof } from './ProofInput';

export interface FirstPasswordCardProps {
  /** The password was set here: the card says so instead of asking. */
  done: boolean;
  /** The account has a passkey or security key to prove itself with. */
  hasKey: boolean;
  usesSecretKey: boolean;
  /** Undefined where this browser can't use a key. */
  keyProof: KeyProof | undefined;
  busy: boolean;
  set: (password: string, proof: WebauthnProof, secretKey?: string) => Promise<boolean>;
}

export function FirstPasswordCard({ done, hasKey, usesSecretKey, keyProof, busy, set }: FirstPasswordCardProps) {
  const t = useT();
  const ids = { next: useId(), again: useId(), secretKey: useId() };
  const [open, setOpen] = useState(false);
  const [next, setNext] = useState('');
  const [again, setAgain] = useState('');
  const [secretKey, setSecretKey] = useState('');
  const [proof, setProof] = useState<StepProof>('');
  const [attempted, setAttempted] = useState(false);
  const problem =
    next.length < MASTER_PASSWORD_MIN ? 'error.passwordShort' : next !== again ? 'error.passwordMismatch' : undefined;
  const ready = next !== '' && again !== '' && typeof proof === 'object' && (!usesSecretKey || secretKey.trim() !== '');

  function close() {
    setOpen(false);
    setNext('');
    setAgain('');
    setSecretKey('');
    setProof('');
    setAttempted(false);
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (busy || !ready || typeof proof !== 'object') return;
    setAttempted(true);
    if (problem) return;
    const ok = await set(next, proof, usesSecretKey ? secretKey : undefined);
    // A key's answer works once, whether the call went through or not.
    setProof('');
    if (ok) close();
  }

  return (
    <section className="card pad" aria-labelledby="h-first-pw">
      <h2 id="h-first-pw">{t('security.firstPassword.title')}</h2>
      {done ? (
        <Notice live>
          <p>{t('security.firstPassword.done')}</p>
        </Notice>
      ) : (
        <>
          <p className="hint">{t('security.firstPassword.hint')}</p>
          {!hasKey ? (
            <Notice>{t('security.firstPassword.needKey')}</Notice>
          ) : !keyProof ? (
            <Notice tone="warn">{t('security.noPassword.keyUnavailable')}</Notice>
          ) : !open ? (
            <div className="actions">
              <Button isDisabled={busy} onPress={() => setOpen(true)}>
                {t('security.firstPassword.open')}
              </Button>
            </div>
          ) : (
            <form className="stack" onSubmit={(event) => void submit(event)} noValidate>
              <div className="field">
                <label htmlFor={ids.next}>{t('profile.pw.new')}</label>
                <PasswordInput
                  id={ids.next}
                  autoComplete="new-password"
                  value={next}
                  onChange={(event) => setNext(event.target.value)}
                />
                <span className="hint">{t('profile.pw.new.hint')}</span>
              </div>
              <div className="field">
                <label htmlFor={ids.again}>{t('profile.pw.again')}</label>
                <PasswordInput
                  id={ids.again}
                  autoComplete="new-password"
                  value={again}
                  onChange={(event) => setAgain(event.target.value)}
                />
              </div>
              {usesSecretKey ? (
                <div className="field">
                  <label htmlFor={ids.secretKey}>{t('password.secretKeyLabel')}</label>
                  <input
                    id={ids.secretKey}
                    type="text"
                    className="mono"
                    autoComplete="off"
                    spellCheck={false}
                    value={secretKey}
                    onChange={(event) => setSecretKey(event.target.value)}
                  />
                  <span className="hint">{t('password.secretKeyHint')}</span>
                </div>
              ) : null}
              {attempted && problem ? (
                <Notice tone="error" live>
                  <p>{t(problem)}</p>
                </Notice>
              ) : null}
              <p className="hint">{t('security.noPassword.key')}</p>
              <ProofInput value={proof} onChange={setProof} keyProof={keyProof} busy={busy} keyOnly />
              <div className="actions">
                <Button type="submit" variant="primary" isDisabled={busy || !ready}>
                  {t('security.firstPassword.confirm')}
                </Button>
                <Button isDisabled={busy} onPress={close}>
                  {t('action.cancel')}
                </Button>
              </div>
            </form>
          )}
        </>
      )}
    </section>
  );
}
