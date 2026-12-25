import { useEffect, useRef } from 'react';
import type { WebauthnProof } from '@/api/twoStep';
import { useT } from '@/i18n';
import { Button } from '@/ui/Button';
import { TextInput } from './controls';
import { useProofMail, useProofSecretKey } from './proofMail';

/** Asks for a security key or passkey and returns its answer; undefined when it was not given. */
export type KeyProof = () => Promise<WebauthnProof | undefined>;

/** What a second step gives as a proof: a code as typed, or a security key's or passkey's answer. */
export type StepProof = string | WebauthnProof;

/**
 * The master password (plus optional 2SKD Secret Key) as typed. It is held only until the request:
 * the hooks turn it into a fresh OPAQUE login (`wireProof`) right before the call, because that
 * proof works once.
 */
export type PasswordInputProof = { masterPassword: string; secretKey?: string };

/** What a screen holds while a proof is being entered. */
export type UiProof = StepProof | PasswordInputProof;

/** The master password typed, as the choice of a proof. */
export function isPasswordProof(proof: UiProof): proof is PasswordInputProof {
  return typeof proof === 'object' && 'masterPassword' in proof;
}

/** Whether a fresh proof has nothing in it yet. */
export function proofBlank(proof: UiProof): boolean {
  if (isPasswordProof(proof)) {
    return (
      proof.masterPassword === '' ||
      (proof.secretKey !== undefined && proof.secretKey.trim() === '')
    );
  }
  return typeof proof === 'string' && proof.trim() === '';
}

/** The proof as it goes on: a typed code without its spaces at the ends, or the answer. */
export function proofValue<P extends UiProof>(proof: P): P {
  return (typeof proof === 'string' ? proof.trim() : proof) as P;
}

/**
 * What a screen keeps of a proof after the call that used it failed: a typed code or password
 * stays for another try, a security key's answer is dropped (it works once).
 */
export function keepAfterFailure<P extends UiProof>(proof: P): P {
  return (typeof proof === 'string' || isPasswordProof(proof) ? proof : '') as P;
}

interface ProofInputProps<V extends UiProof> {
  /** A screen that takes no password proof (it asks the password beside the proof) holds a `StepProof`. */
  value: V;
  onChange: (next: V) => void;
  keyProof?: KeyProof | undefined;
  busy?: boolean;
  required?: boolean;
  /** Replaces the default label of the code field. */
  label?: string;
  /**
   * Offers the master password as a proof as well. Only where the account has no second step on:
   * with one on, the server takes that step or a mailed code, not the password. The value is then
   * a `UiProof`.
   */
  masterPassword?: boolean;
  /**
   * With `masterPassword`: this panel mails no code (no second step is on), so the master password
   * is its own state: it is never left for a code field, whatever the screen resets the value to
   * (a key's answer that was refused, say), and "Use a code instead" is not offered.
   */
  passwordOnly?: boolean;
  /**
   * The account has no password and no second step, only security keys or passkeys: the key's
   * answer is the one proof there is, so no code is asked or offered. Needs `keyProof`.
   */
  keyOnly?: boolean;
  /** Whether a password proof also asks for a 2SKD Secret Key; defaults to the page context. */
  secretKey?: boolean;
}

/**
 * Where a fresh proof is entered: the code, or, when the account has a security key or passkey
 * (`keyProof` is given), the key's answer in its place, or, with `masterPassword`, the master
 * password, which an account with no mail and no second step can always give. Where the server
 * can't mail a code, it opens on the password.
 */
export function ProofInput<V extends UiProof>(props: ProofInputProps<V>) {
  const t = useT();
  const mail = useProofMail();
  const contextSecretKey = useProofSecretKey();
  const { keyProof, busy = false, required = true, label, keyOnly = false, passwordOnly = false } = props;
  const password = props.masterPassword === true;
  const needsSecretKey = props.secretKey ?? contextSecretKey;
  const value: UiProof = props.value;
  // Any reset to an empty code lands on the password again, unless a code was chosen on purpose.
  const wantsCode = useRef(false);
  const preferPassword = password && (!mail || passwordOnly);
  const onChange = props.onChange as (next: UiProof) => void;
  useEffect(() => {
    if (preferPassword && value === '' && !wantsCode.current) {
      onChange(needsSecretKey ? { masterPassword: '', secretKey: '' } : { masterPassword: '' });
    } else if (needsSecretKey && isPasswordProof(value) && value.secretKey === undefined) {
      onChange({ ...value, secretKey: '' });
    }
  }, [preferPassword, needsSecretKey, value, onChange]);

  const useCode = () => {
    wantsCode.current = true;
    onChange('');
  };
  const usePassword = () => {
    wantsCode.current = false;
    onChange(needsSecretKey ? { masterPassword: '', secretKey: '' } : { masterPassword: '' });
  };
  // Where this panel mails no code (`passwordOnly`, or a key is all there is) "use a code" is not
  // offered: the password or a key is. Elsewhere a code field has its "send again" beside it.
  const useCodeButton =
    (password && passwordOnly) || keyOnly ? null : (
      <Button isDisabled={busy} onPress={useCode}>
        {t('security.proof.useCode')}
      </Button>
    );
  const useKey = keyProof ? (
    <Button
      isDisabled={busy}
      onPress={() => {
        void keyProof().then((answer) => {
          if (answer) onChange(answer);
        });
      }}
    >
      {t(keyOnly ? 'security.proof.useYourKey' : 'security.proof.useKey')}
    </Button>
  ) : null;
  const usePasswordButton = password ? (
    <Button isDisabled={busy} onPress={usePassword}>
      {t('security.proof.usePassword')}
    </Button>
  ) : null;

  if (isPasswordProof(value)) {
    return (
      <>
        <TextInput
          label={t('security.proof.password')}
          type="password"
          value={value.masterPassword}
          onChange={(masterPassword) =>
            onChange(
              needsSecretKey
                ? { masterPassword, secretKey: value.secretKey ?? '' }
                : { masterPassword },
            )
          }
          required={required}
          placeholder={t('ph.masterPassword')}
        />
        {needsSecretKey ? (
          <TextInput
            label={t('password.secretKeyLabel')}
            hint={t('password.secretKeyHint')}
            value={value.secretKey ?? ''}
            onChange={(secretKey) => onChange({ masterPassword: value.masterPassword, secretKey })}
            mono
            required={required}
            placeholder={t('ph.secretKey')}
          />
        ) : null}
        <div className="actions">
          {useCodeButton}
          {useKey}
        </div>
      </>
    );
  }
  if (typeof value !== 'string') {
    return (
      <div className="stack">
        <p className="hint" role="status">
          {t('security.proof.keyReady')}
        </p>
        <div className="actions">
          {useCodeButton}
          {usePasswordButton}
        </div>
      </div>
    );
  }
  if (keyOnly) {
    return <div className="actions">{useKey}</div>;
  }
  return (
    <>
      <TextInput
        label={label ?? t(mail ? 'security.proof.code' : 'security.proof.appCode')}
        value={value}
        onChange={(next) => onChange(next)}
        mono
        required={required}
        placeholder={t('ph.code')}
      />
      {useKey || usePasswordButton ? (
        <div className="actions">
          {useKey}
          {usePasswordButton}
        </div>
      ) : null}
    </>
  );
}
