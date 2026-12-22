import { useState } from 'react';
import { useT } from '@/i18n';
import { Button } from '@/ui/Button';
import { Notice } from '@/ui/Notice';
import { TextInput } from './controls';
import { type KeyProof, ProofInput, type StepProof, keepAfterFailure, proofBlank, proofValue } from './ProofInput';
import { ProofAgain, ProofHint } from './proofMail';

export interface SignedWritesProps {
  /** Whether the vault takes signed writes only; undefined while it is read. */
  required: boolean | undefined;
  /** A second step is on, so a fresh proof is asked beside the password to turn it off. */
  secondStep: boolean;
  /** Whether the account uses a 2SKD Secret Key beside its master password. */
  usesSecretKey?: boolean;
  /** Answers the second step's proof with a security key or passkey; undefined when the account has none. */
  keyProof?: KeyProof | undefined;
  busy: boolean;
  actions: {
    /** Turns it on; true when it is done. */
    turnOn: () => Promise<boolean>;
    /** Mails the one-time code that proves the owner. */
    askProof: () => Promise<boolean>;
    /** Turns it off with the password; true when it is done. `proof` only with a second step. */
    turnOff: (password: string, proof?: StepProof, secretKey?: string) => Promise<boolean>;
  };
}

/**
 * Signed writes only: once it is on, the server and every server that holds the vault refuse an
 * item that is not signed by this account (docs/crypto.md, "The signed-only flag"). Turning it on
 * is one press; turning it off asks the password again, since it lets unsigned writes back in.
 */
export function SignedWritesCard({
  required,
  secondStep,
  usesSecretKey = false,
  busy,
  keyProof,
  actions,
}: SignedWritesProps) {
  const t = useT();
  const [open, setOpen] = useState(false);
  const [password, setPassword] = useState('');
  const [secretKey, setSecretKey] = useState('');
  const [proof, setProof] = useState<StepProof>('');
  const ready =
    password !== '' &&
    (!usesSecretKey || secretKey.trim() !== '') &&
    (!secondStep || !proofBlank(proof));

  return (
    <section className="card" aria-labelledby="h-signed">
      <div className="card-head">
        <div className="grow">
          <h2 id="h-signed">{t('security.signed.title')}</h2>
          <p className="hint">{t('security.signed.hint')}</p>
        </div>
        {required === undefined ? null : (
          <span className={required ? 'tag ok' : 'tag off'}>{required ? t('security.on') : t('security.off')}</span>
        )}
        {required === false ? (
          <Button size="small" isDisabled={busy} onPress={() => void actions.turnOn()}>
            {t('security.signed.turnOn')}
          </Button>
        ) : null}
        {required === true && !open ? (
          <Button
            size="small"
            isDisabled={busy}
            onPress={() => {
              setPassword('');
              setSecretKey('');
              setProof('');
              setOpen(true);
              if (secondStep) void actions.askProof();
            }}
          >
            {t('security.signed.turnOff')}
          </Button>
        ) : null}
      </div>
      {required === false ? <p className="hint">{t('security.signed.warnOn')}</p> : null}
      {required === true && open ? (
        <form
          className="panel-body"
          onSubmit={(event) => {
            event.preventDefault();
            if (!ready) return;
            const submitted = usesSecretKey
              ? actions.turnOff(password, secondStep ? proofValue(proof) : undefined, secretKey)
              : actions.turnOff(password, secondStep ? proofValue(proof) : undefined);
            void submitted.then((done) => {
              if (done) {
                setOpen(false);
                setPassword('');
                setSecretKey('');
                setProof('');
              } else {
                // A security key's answer works once, so it is not kept for another try.
                setProof(keepAfterFailure);
              }
            });
          }}
        >
          <Notice tone="warn">{t('security.signed.warnOff')}</Notice>
          <TextInput label={t('security.delete.password')} type="password" value={password} onChange={setPassword} required />
          {usesSecretKey ? (
            <TextInput
              label={t('password.secretKeyLabel')}
              hint={t('password.secretKeyHint')}
              value={secretKey}
              onChange={setSecretKey}
              mono
              required
            />
          ) : null}
          {secondStep ? (
            <>
              <ProofHint sent="security.kit.proofSent" />
              <ProofInput value={proof} onChange={setProof} keyProof={keyProof} busy={busy} />
            </>
          ) : null}
          <div className="actions">
            <Button type="submit" isDisabled={busy || !ready}>
              {t('security.signed.confirmOff')}
            </Button>
            {secondStep ? (
              <ProofAgain busy={busy} onPress={() => void actions.askProof()} />
            ) : null}
            <Button
              isDisabled={busy}
              onPress={() => {
                setOpen(false);
                setPassword('');
                setSecretKey('');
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
