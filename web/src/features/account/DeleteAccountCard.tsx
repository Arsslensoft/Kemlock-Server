import { useState } from 'react';
import { useT } from '@/i18n';
import { Button } from '@/ui/Button';
import { Notice } from '@/ui/Notice';
import { TextInput } from './controls';
import { type KeyProof, ProofInput, type StepProof, keepAfterFailure, proofBlank, proofValue } from './ProofInput';
import { ProofAgain, ProofHint } from './proofMail';
import { confirmsEmail } from './deleteAccountModel';

export interface DeleteAccountProps {
  email: string;
  /** A second step is on, so a fresh proof is asked beside the password. */
  secondStep: boolean;
  /** Answers the second step's proof with a security key or passkey; undefined when the account has none. */
  keyProof?: KeyProof | undefined;
  busy: boolean;
  actions: {
    /** Mails the one-time code that proves the owner. */
    askProof: () => Promise<boolean>;
    /** Erases the account and signs out; true when it is done. `proof` only with a second step. */
    erase: (typed: string, password: string, proof?: StepProof) => Promise<boolean>;
  };
}

/** The danger zone: type your address, prove it is you, and the account and its data are erased. */
export function DeleteAccountCard({ email, secondStep, busy, keyProof, actions }: DeleteAccountProps) {
  const t = useT();
  const [open, setOpen] = useState(false);
  const [typed, setTyped] = useState('');
  const [password, setPassword] = useState('');
  const [proof, setProof] = useState<StepProof>('');
  const ready = confirmsEmail(typed, email) && password !== '' && (!secondStep || !proofBlank(proof));

  return (
    <section className="card" aria-labelledby="h-delete">
      <div className="card-head">
        <div className="grow">
          <h2 id="h-delete">{t('security.delete.title')}</h2>
          <p className="hint">{t('security.delete.hint')}</p>
        </div>
        {!open ? (
          <Button
            size="small"
            variant="danger"
            isDisabled={busy}
            onPress={() => {
              setTyped('');
              setPassword('');
              setProof('');
              setOpen(true);
              if (secondStep) void actions.askProof();
            }}
          >
            {t('security.delete.start')}
          </Button>
        ) : null}
      </div>
      {open ? (
        <form
          className="panel-body"
          onSubmit={(event) => {
            event.preventDefault();
            if (!ready) return;
            void actions.erase(typed, password, secondStep ? proofValue(proof) : undefined).then((done) => {
              if (done) {
                setPassword('');
                setProof('');
              } else {
                // A security key's answer works once, so it is not kept for another try.
                setProof(keepAfterFailure);
              }
            });
          }}
        >
          <Notice tone="warn">{t('security.delete.warn')}</Notice>
          <p className="hint">{t('security.delete.spaces')}</p>
          <TextInput label={t('security.delete.type', { email })} value={typed} onChange={setTyped} required />
          <TextInput label={t('security.delete.password')} type="password" value={password} onChange={setPassword} required />
          {secondStep ? (
            <>
              <ProofHint sent="security.kit.proofSent" />
              <ProofInput value={proof} onChange={setProof} keyProof={keyProof} busy={busy} />
            </>
          ) : null}
          <div className="actions">
            <Button type="submit" variant="danger" isDisabled={busy || !ready}>
              {t('security.delete.confirm')}
            </Button>
            {secondStep ? (
              <ProofAgain busy={busy} onPress={() => void actions.askProof()} />
            ) : null}
            <Button
              isDisabled={busy}
              onPress={() => {
                setOpen(false);
                setPassword('');
                setProof('');
              }}
            >
              {t('action.cancel')}
            </Button>
          </div>
        </form>
      ) : null}
    </section>
  );
}
