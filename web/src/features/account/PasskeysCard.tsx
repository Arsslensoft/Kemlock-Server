import { useState } from 'react';
import type { PasskeyDto } from '@/api/passkeys';
import { useT } from '@/i18n';
import { Button } from '@/ui/Button';
import { reveal } from '@/ui/reveal';
import { type KeyProof, ProofInput, type UiProof, keepAfterFailure, proofBlank, proofValue } from './ProofInput';

export interface PasskeysCardProps {
  /** undefined while loading */
  passkeys: PasskeyDto[] | undefined;
  busy: boolean;
  /**
   * Whether adding a passkey takes a fresh proof: a passkey signs in without the password or the
   * second step, so the server always asks one (an account with nothing to prove with is let
   * through). Removing a passkey always asks one.
   */
  proofNeeded?: boolean;
  /** No second step is on, so the master password is the proof, typed here and never mailed. */
  passwordProof?: boolean;
  /**
   * The account has no password and no second step, only keys: the proof is a key's answer, and
   * nothing about a code is said.
   */
  keyOnly?: boolean;
  /** Answers the proof with a security key or passkey; undefined when the account has none. */
  keyProof?: KeyProof | undefined;
  /**
   * Whether a mailed code can be the proof, because a second step other than the authenticator app is
   * on. With the app alone the proof is a current code of it, or the recovery code, and nothing is mailed.
   */
  mailsCode?: boolean;
  /** Mails the one-time code the proof can be. */
  onAskProof?: () => void;
  /** The proof panel was closed without adding the passkey. */
  onCancel?: () => void;
  /** Answers true when the passkey was added, so the proof panel can close. */
  onAdd: (proof?: UiProof) => Promise<boolean> | void;
  /** Answers true when the passkey was removed, so the proof panel can close. */
  onRemove: (id: string, proof: UiProof) => Promise<boolean> | void;
}

/** The passkeys of the account, as rows of the two-step card: what is there, add one, remove one. */
export function PasskeysCard({
  passkeys,
  busy,
  proofNeeded = false,
  passwordProof = false,
  keyOnly = false,
  keyProof,
  mailsCode = true,
  onAskProof,
  onCancel,
  onAdd,
  onRemove,
}: PasskeysCardProps) {
  const t = useT();
  const [asking, setAsking] = useState(false);
  const [proof, setProof] = useState<UiProof>('');
  // The passkey being removed, until its proof comes.
  const [removing, setRemoving] = useState<PasskeyDto | null>(null);
  const [removeProof, setRemoveProof] = useState<UiProof>('');
  const start = (): UiProof => (passwordProof ? { masterPassword: '' } : '');
  // Where no code is mailed for this account, its code field says which codes work.
  const codeLabel = mailsCode ? {} : { label: t('security.proof.appCode') };
  function askToRemove(passkey: PasskeyDto) {
    setRemoving(passkey);
    setRemoveProof(start());
    setAsking(false);
    if (mailsCode && !passwordProof) onAskProof?.();
  }
  return (
    <>
      <div className="row">
        <div className="grow">
          <div>{t('security.passkeys.title')}</div>
          <div className="hint">{t('security.passkeys.hint')}</div>
        </div>
        {passkeys === undefined ? null : (
          <span className={passkeys.length > 0 ? 'tag ok' : 'tag off'}>
            {passkeys.length > 0 ? t('security.on') : t('security.off')}
          </span>
        )}
        {asking ? null : (
          <Button
            size="small"
            isDisabled={busy || passkeys === undefined}
            onPress={() => {
              if (!proofNeeded) {
                void onAdd();
                return;
              }
              setProof(start());
              setAsking(true);
              setRemoving(null);
              if (mailsCode && !passwordProof) onAskProof?.();
            }}
          >
            {t('security.passkeys.add')}
          </Button>
        )}
      </div>
      {asking ? (
        <form
          ref={reveal}
          className="panel-body"
          onSubmit={(event) => {
            event.preventDefault();
            const given = proofValue(proof);
            void Promise.resolve(onAdd(proofBlank(given) ? undefined : given)).then((done) => {
              if (done) {
                setAsking(false);
                setProof('');
              } else {
                // A security key's answer works once, so it is not kept for another try.
                setProof(keepAfterFailure);
              }
            });
          }}
        >
          <p className="hint">
            {t(
              passwordProof
                ? 'security.proofAdd.password'
                : keyOnly
                  ? 'security.passkeys.proofKey'
                  : mailsCode
                    ? 'security.proofAdd.sent'
                    : 'security.passkeys.proofApp',
            )}
          </p>
          <ProofInput
            value={proof}
            onChange={setProof}
            keyProof={keyProof}
            busy={busy}
            required={false}
            masterPassword={passwordProof}
            passwordOnly
            keyOnly={keyOnly}
            {...codeLabel}
          />
          <div className="actions">
            <Button type="submit" variant="primary" isDisabled={busy || proofBlank(proof)}>
              {t('security.passkeys.add')}
            </Button>
            {mailsCode && !passwordProof ? (
              <Button isDisabled={busy} onPress={() => onAskProof?.()}>
                {t('security.proof.again')}
              </Button>
            ) : null}
            <Button
              onPress={() => {
                setAsking(false);
                onCancel?.();
              }}
            >
              {t('action.cancel')}
            </Button>
          </div>
        </form>
      ) : null}
      {removing ? (
        <form
          ref={reveal}
          className="panel-body"
          onSubmit={(event) => {
            event.preventDefault();
            void Promise.resolve(onRemove(removing.id, proofValue(removeProof))).then((done) => {
              if (done) {
                setRemoving(null);
                setRemoveProof('');
              } else {
                // A security key's answer works once, so it is not kept for another try.
                setRemoveProof(keepAfterFailure);
              }
            });
          }}
        >
          <p className="hint">
            {t(
              passwordProof
                ? 'security.passkeys.removeProofPassword'
                : keyOnly
                  ? 'security.passkeys.removeProofKey'
                  : mailsCode
                  ? 'security.passkeys.removeProof'
                  : 'security.passkeys.removeProofApp',
              { name: removing.name },
            )}
          </p>
          <ProofInput
            value={removeProof}
            onChange={setRemoveProof}
            keyProof={keyProof}
            busy={busy}
            masterPassword={passwordProof}
            passwordOnly
            keyOnly={keyOnly}
            {...codeLabel}
          />
          <div className="actions">
            <Button type="submit" variant="danger" isDisabled={busy || proofBlank(removeProof)}>
              {t('security.passkeys.removeConfirm')}
            </Button>
            {mailsCode && !passwordProof ? (
              <Button isDisabled={busy} onPress={() => onAskProof?.()}>
                {t('security.proof.again')}
              </Button>
            ) : null}
            <Button
              onPress={() => {
                setRemoving(null);
                setRemoveProof('');
              }}
            >
              {t('action.cancel')}
            </Button>
          </div>
        </form>
      ) : null}
      {passkeys?.map((passkey) => (
        <div className="row" key={passkey.id} data-testid="passkey">
          <div className="grow">{passkey.name}</div>
          {passkey.prf ? <span className="tag ok">{t('security.passkeys.opens')}</span> : null}
          <Button
            size="small"
            isDisabled={busy}
            aria-label={t('security.passkeys.remove', { name: passkey.name })}
            onPress={() => askToRemove(passkey)}
          >
            {t('security.passkeys.removeLabel')}
          </Button>
        </div>
      ))}
    </>
  );
}
