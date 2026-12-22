import { createContext, useContext } from 'react';
import { type MessageId, useT } from '@/i18n';
import { Button } from '@/ui/Button';

/**
 * Whether this server can mail a code. Where it can't, a proof is not mailed, the screens don't
 * say a code was sent or offer another, and the master password is what a proof opens on. The
 * page gives the screens the answer (`TwoStepSetupDto.emailOffered`); with none given, a code may
 * be mailed.
 */
const MailContext = createContext(true);

export const ProofMailProvider = MailContext.Provider;

export function useProofMail(): boolean {
  return useContext(MailContext);
}

/**
 * Whether the signed-in account uses a 2SKD Secret Key (`secretKeyVersion >= 1`), so password
 * proofs also ask for the Secret Key.
 */
const SecretKeyContext = createContext(false);

export const ProofSecretKeyProvider = SecretKeyContext.Provider;

export function useProofSecretKey(): boolean {
  return useContext(SecretKeyContext);
}

/**
 * What a proof is asked with: `sent` says a code was mailed, where the server mails; where it
 * doesn't, the proof is the master password, a code of the app or the recovery code.
 */
export function ProofHint({
  sent,
  password = false,
  values,
}: {
  sent: MessageId;
  /** Whether the master password is a choice (no second step is on). */
  password?: boolean;
  values?: Record<string, string>;
}) {
  const t = useT();
  const mail = useProofMail();
  const noMail = password ? 'security.proof.noMail' : 'security.proof.noMailStep';
  return <p className="hint">{mail ? t(sent, values) : t(noMail)}</p>;
}

/** Asks for another mailed code; nothing where the server mails none. */
export function ProofAgain({ busy, onPress }: { busy: boolean; onPress: () => void }) {
  const t = useT();
  if (!useProofMail()) return null;
  return (
    <Button isDisabled={busy} onPress={onPress}>
      {t('security.proof.again')}
    </Button>
  );
}
