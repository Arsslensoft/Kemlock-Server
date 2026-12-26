import { useEffect, useState } from 'react';
import type { TotpEnrolResponse } from '@/api/types';
import { useT } from '@/i18n';
import { Button } from '@/ui/Button';
import { CodeForm } from '@/ui/CodeForm';
import { CopyButton } from '@/ui/CopyButton';
import { Notice } from '@/ui/Notice';
import { QrCode } from '@/ui/QrCode';
import { reveal } from '@/ui/reveal';
import { CryptoDetails } from '@/ui/TechnicalDetails';
import '@/styles/account.css';
import { FingerprintCard } from './FingerprintCard';
import { DeleteAccountCard, type DeleteAccountProps } from './DeleteAccountCard';
import { EmergencyCard, type EmergencyCardProps } from './EmergencyCard';
import { FirstPasswordCard, type FirstPasswordCardProps } from './FirstPasswordCard';
import { groupSecret } from './emergencyModel';
import { PasskeysCard, type PasskeysCardProps } from './PasskeysCard';
import { SignedWritesCard, type SignedWritesProps } from './SignedWritesCard';
import { RecoveryKitCard, type RecoveryKitProps } from './RecoveryKitCard';
import { RotateKeysCard, type RotateKeysProps } from './RotateKeysCard';
import { SecondStepsCard, type SecondStepsProps } from './SecondStepsCard';
import { ProofInput, type UiProof, keepAfterFailure, proofBlank, proofValue } from './ProofInput';
import { ProofHint, useProofMail } from './proofMail';
import type { Described } from './errors';

export interface TotpState {
  /** The enrolment panel is open. */
  open: boolean;
  /** The secret and URI, once the server has made them. */
  enrol: TotpEnrolResponse | undefined;
}

export interface SecurityViewProps {
  email: string;
  /** False for an account with no master password; undefined while loading. */
  hasPassword?: boolean | undefined;
  host: string;
  /** The methods the server lists for this account; undefined while loading. */
  methods: string[] | undefined;
  totp: TotpState;
  busy: boolean;
  error?: Described | undefined;
  totpError?: Described | undefined;
  /** A read of the second steps failed: said above, with a button that reads again. */
  loadFailed?: { retry: () => void } | undefined;
  /**
   * This account's key fingerprint, which the person reads out to someone who shares a space with them;
   * null when this browser can't work it out, undefined while it does.
   */
  ownFingerprint?: string | null | undefined;
  /** Turns the authenticator app off on a fresh proof; true when it went through. */
  onTurnOffTotp?: ((proof: UiProof) => Promise<boolean>) | undefined;
  onStartTotp: () => void;
  onCancelTotp: () => void;
  /** `proof` is the fresh proof the server asks for: the master password, or a proof of the step that is on. */
  onConfirmTotp: (code: string, proof?: UiProof) => void | Promise<boolean>;
  emergency: EmergencyCardProps;
  /** The account's passkeys; omitted where passkeys are not offered. */
  passkeys?: PasskeysCardProps | undefined;
  /**
   * Whether turning the app on asks a fresh proof. The server always does (an account with nothing
   * to prove with is let through); without this it is asked beside another second step only.
   */
  proofNeeded?: boolean | undefined;
  /** The account has nothing to prove it with yet: the app waits for its first passkey. */
  passkeyFirst?: boolean | undefined;
  /** Ends this session and goes to sign-in, for the refusal that asks a recent sign-in. */
  onSignInAgain?: (() => void) | undefined;
  /** No second step is on, so the master password is the proof for turning the app on. */
  passwordProof?: boolean | undefined;
  /** No password and no second step: a key is the one proof for turning the app on. */
  keyOnly?: boolean | undefined;
  /** The emailed code, security keys and the recovery code; omitted, they read "Later". */
  secondSteps?: SecondStepsProps | undefined;
  /** The Recovery Kit: make, make again, remove. */
  recoveryKit?: RecoveryKitProps | undefined;
  /** Rotating the root key: a new one, and everything it protects moved under it. */
  rotateKeys?: RotateKeysProps | undefined;
  /** Signed writes only for the account's own vault: turn on, turn off with the password. */
  /** Set for an account with no master password: where it can set its first one. */
  firstPassword?: FirstPasswordCardProps | undefined;
  /** Kept from another server: no new way to sign in until an admin allows it. */
  awaitsAdmin?: boolean | undefined;
  signedWrites?: SignedWritesProps | undefined;
  /** The danger zone: delete the account. */
  deleteAccount?: DeleteAccountProps | undefined;
  /** Goes to Profile, where the master password is changed. */
  onChangePassword?: (() => void) | undefined;
}

/** The methods drawn as "Later" where the screen is given no way to set them up. */
const LATER = ['email', 'recovery'] as const;

export function SecurityView({
  email,
  hasPassword,
  host,
  methods,
  totp,
  busy,
  error,
  totpError,
  loadFailed,
  onTurnOffTotp,
  onStartTotp,
  onCancelTotp,
  onConfirmTotp,
  emergency,
  passkeys,
  proofNeeded,
  passwordProof = false,
  keyOnly = false,
  passkeyFirst = false,
  onSignInAgain,
  secondSteps,
  recoveryKit,
  rotateKeys,
  firstPassword,
  awaitsAdmin,
  signedWrites,
  deleteAccount,
  ownFingerprint,
  onChangePassword,
}: SecurityViewProps) {
  const t = useT();
  const totpOn = methods?.includes('totp') ?? false;
  // Another second step that is on asks for the recovery code before an app is added beside it.
  const othersOn = methods?.some((m) => m !== 'totp') ?? false;
  const totpProofNeeded = proofNeeded ?? othersOn;
  const [recovery, setRecovery] = useState<UiProof>('');
  // Turning the app off asks a fresh proof, as turning the other methods off does.
  const [turningOff, setTurningOff] = useState(false);
  const [offProof, setOffProof] = useState<UiProof>('');
  // The app was turned on just now: the recovery code is what is left when the phone is lost.
  const [justOn, setJustOn] = useState(false);
  // The recovery code typed beside the app's panel is dropped when the panel closes, done or not.
  useEffect(() => {
    setRecovery(totp.open && passwordProof ? { masterPassword: '' } : '');
  }, [totp.open, passwordProof]);
  const canMail = secondSteps?.setup?.emailOffered ?? false;
  // Whether a proof code can come by mail: the switch ProofHint and ProofInput read too.
  const mailsProof = useProofMail();
  const later: readonly (typeof LATER)[number][] = secondSteps ? [] : LATER;

  return (
    <>
      <div>
        <h1 className="page-title">{t('security.title')}</h1>
        <p className="lede">{t(hasPassword === false ? 'security.signedInWithout' : 'security.signedInAs', { email })}</p>
      </div>

      {error ? (
        <Notice tone="error" live>
          <p>{t(error.id, error.values)}</p>
          {error.id === 'error.signInAgain' && onSignInAgain ? (
            <div>
              <Button size="small" onPress={onSignInAgain}>
                {t('security.signInAgain')}
              </Button>
            </div>
          ) : null}
        </Notice>
      ) : null}

      {loadFailed ? (
        <Notice tone="error" live>
          <p>{t('security.loadFailed')}</p>
          <div>
            <Button size="small" onPress={loadFailed.retry}>
              {t('action.retry')}
            </Button>
          </div>
        </Notice>
      ) : null}

      <div className="acct-grid">
        <div className="acct-col">
          <section className="card" aria-labelledby="h-keys">
            <div className="card-head">
              <div className="grow">
                <h2 id="h-keys">{t('security.keys.title')}</h2>
                <p className="hint">{t('security.keys.lede')}</p>
              </div>
            </div>
            <div className="row">
              <div className="grow">
                <div>{t('security.keys.pair')}</div>
                <div className="hint">{t('security.keys.pairHint')}</div>
              </div>
            </div>
            <div className="row">
              <div className="grow">
                <div>{t('security.keys.password')}</div>
                <div className="hint">
                  {t(hasPassword === false ? 'security.keys.passwordNone' : 'security.keys.passwordHint')}
                </div>
              </div>
              {onChangePassword && hasPassword !== false ? (
                <Button size="small" onPress={onChangePassword}>
                  {t('security.keys.passwordChange')}
                </Button>
              ) : null}
            </div>
            <CryptoDetails />
          </section>

          <section className="card" aria-labelledby="h-2fa">
            <div className="card-head">
              <div className="grow">
                <h2 id="h-2fa">{t('security.twoStep.title')}</h2>
                <p className="hint">{t('security.twoStep.lede')}</p>
              </div>
            </div>
            <div className="row">
              <div className="grow">
                <div>{t('security.twoStep.app')}</div>
                <div className="hint">{t('security.twoStep.appHint')}</div>
              </div>
              {methods === undefined ? null : (
                <span className={totpOn ? 'tag ok' : 'tag off'}>
                  {totpOn ? t('security.on') : t('security.off')}
                </span>
              )}
              {!totpOn && methods !== undefined && !totp.open ? (
                <Button size="small" isDisabled={busy || passkeyFirst} onPress={onStartTotp}>
                  {t('security.setUp')}
                </Button>
              ) : null}
              {totpOn && onTurnOffTotp && !turningOff ? (
                <Button
                  size="small"
                  isDisabled={busy}
                  onPress={() => {
                    setTurningOff(true);
                    setOffProof('');
                    // A code is mailed when the server can mail; else the app's own code is the proof.
                    if (canMail) void secondSteps?.actions.askProof();
                  }}
                >
                  {t('security.turnOff')}
                </Button>
              ) : null}
            </div>
            {passkeyFirst && !totpOn && methods !== undefined ? (
              <p className="hint">{t('security.secondSteps.passkeyFirst')}</p>
            ) : null}
            {totpOn && onTurnOffTotp && turningOff ? (
              <form
                ref={reveal}
                className="panel-body"
                onSubmit={(event) => {
                  event.preventDefault();
                  void onTurnOffTotp(proofValue(offProof)).then((done) => {
                    if (done) {
                      setTurningOff(false);
                      setOffProof('');
                    } else {
                      // A security key's answer works once, so it is not kept for another try.
                      setOffProof(keepAfterFailure);
                    }
                  });
                }}
              >
                {totpError ? (
                  <Notice tone="error" live>
                    <p>{t(totpError.id, totpError.values)}</p>
                  </Notice>
                ) : null}
                <ProofHint sent="security.totp.offProof" />
                <ProofInput value={offProof} onChange={setOffProof} keyProof={secondSteps?.keyProof} busy={busy} />
                <div className="actions">
                  <Button type="submit" variant="danger" isDisabled={busy || proofBlank(offProof)}>
                    {t('security.proof.confirm')}
                  </Button>
                  {canMail ? (
                    <Button isDisabled={busy} onPress={() => void secondSteps?.actions.askProof()}>
                      {t('security.proof.again')}
                    </Button>
                  ) : null}
                  <Button
                    onPress={() => {
                      setTurningOff(false);
                      setOffProof('');
                    }}
                  >
                    {t('action.cancel')}
                  </Button>
                </div>
              </form>
            ) : null}
            {totp.open ? (
              <div ref={reveal} className="panel-body">
                {totp.enrol ? (
                  <section className="scan" aria-labelledby="h-scan">
                    <h3 id="h-scan" className="sr">
                      {t('twoStep.scanTitle')}
                    </h3>
                    <QrCode text={totp.enrol.uri} label={t('twoStep.qr', { host, email })} />
                    <ol>
                      <li>{t('twoStep.scan', { host, email })}</li>
                      <li className="stack">
                        {t('twoStep.typeKey')}
                        <span className="cmd">
                          <code>{groupSecret(totp.enrol.secret)}</code>
                          <CopyButton value={totp.enrol.secret} label={t('twoStep.copyKey')} secret big />
                        </span>
                      </li>
                      <li>{t('twoStep.typeCode')}</li>
                    </ol>
                  </section>
                ) : (
                  <p role="status" className="muted">
                    {t('state.loading')}
                  </p>
                )}
                <p className="hint">{t('twoStep.keepApp')}</p>
                {totpProofNeeded ? (
                  <>
                    {passwordProof ? (
                      <p className="hint">{t('security.totp.proofPassword')}</p>
                    ) : keyOnly ? (
                      <p className="hint">{t('security.totp.proofKey')}</p>
                    ) : mailsProof ? (
                      <ProofHint sent="security.totp.proof" />
                    ) : (
                      // Nothing is mailed, and the app is the step being added: its code doesn't count yet.
                      <p className="hint">{t('security.totp.proofNoMail')}</p>
                    )}
                    <ProofInput
                      label={t(mailsProof ? 'security.totp.recovery' : 'security.totp.recoveryNoMail')}
                      value={recovery}
                      onChange={setRecovery}
                      keyProof={secondSteps?.keyProof}
                      required={false}
                      masterPassword={passwordProof}
                      passwordOnly
                      keyOnly={keyOnly}
                    />
                  </>
                ) : null}
                <CodeForm
                  label={t('twoStep.codeLabel')}
                  submitLabel={t('twoStep.submit')}
                  onSubmit={(code) => {
                    const answered = proofBlank(recovery) ? onConfirmTotp(code) : onConfirmTotp(code, proofValue(recovery));
                    // A security key's answer works once, so it is not kept for another try.
                    void Promise.resolve(answered).then((done) => {
                      if (done === false) setRecovery(keepAfterFailure);
                      else setJustOn(true);
                    });
                  }}
                  pending={busy || !totp.enrol || (totpProofNeeded && proofBlank(recovery))}
                  error={totpError}
                  focus={!totpProofNeeded}
                  onCancel={() => {
                    setRecovery('');
                    onCancelTotp();
                  }}
                />
              </div>
            ) : null}
            {justOn && totpOn && !turningOff ? (
              <Notice tone="info" live>
                <p>{t('security.totp.nowRecovery')}</p>
              </Notice>
            ) : null}
            {passkeys ? <PasskeysCard {...passkeys} /> : null}
            {secondSteps ? <SecondStepsCard {...secondSteps} accountEmail={email} /> : null}
            {recoveryKit ? <RecoveryKitCard {...recoveryKit} /> : null}
            {rotateKeys ? <RotateKeysCard {...rotateKeys} /> : null}
            {later.map((method) => (
              <div className="row" key={method}>
                <div className="grow">
                  <div>{t(`security.method.${method}`)}</div>
                  <div className="hint">{t(`security.method.${method}.hint`)}</div>
                </div>
                <span className="tag off">{t('security.later')}</span>
              </div>
            ))}
          </section>
        </div>

        <div className="acct-col">
          {awaitsAdmin ? <Notice tone="warn">{t('security.awaitsAdmin')}</Notice> : null}
          {firstPassword ? <FirstPasswordCard {...firstPassword} /> : null}
          <EmergencyCard {...emergency} />
          {ownFingerprint ? <FingerprintCard fingerprint={ownFingerprint} hint={t('security.fingerprint.hint')} /> : null}

          {signedWrites ? <SignedWritesCard {...signedWrites} /> : null}
          {deleteAccount ? <DeleteAccountCard {...deleteAccount} /> : null}
        </div>
      </div>
    </>
  );
}
