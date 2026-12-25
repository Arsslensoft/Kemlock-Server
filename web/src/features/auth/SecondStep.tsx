import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { isApiError } from '@/api/errors';
import { type MessageId, useT } from '@/i18n';
import { type Described, describeError } from '@/lib/errors';
import { normaliseCode } from '@/lib/schemas';
import { Button } from '@/ui/Button';
import { CodeForm } from '@/ui/CodeForm';
import { Icon } from '@/ui/Icon';
import { Notice } from '@/ui/Notice';
import { challengeExpired } from './describeSignIn';
import type { StepCode } from './signIn';

const NOTES = {
  password: {
    totp: 'password.codeNote',
    key: 'password.keyNote',
    either: 'password.eitherNote',
    email: 'password.mailNote',
    recovery: 'password.recoveryNote',
  },
  sso: {
    totp: 'sso.codeNote',
    key: 'sso.keyNote',
    either: 'sso.eitherNote',
    email: 'sso.mailNote',
    recovery: 'password.recoveryNote',
  },
} as const satisfies Record<string, Record<string, MessageId>>;

/** How long "send again" waits after a code was mailed. */
const RESEND_SECONDS = 30;

/** A mailed code's length is the server's setting, six digits or more. */
const mailedSchema = z.object({
  code: z.string().refine((v) => /^\d{6,19}$/.test(normaliseCode(v)), 'password.mailCodeShape'),
});
const recoverySchema = z.object({
  code: z.string().refine((v) => normaliseCode(v) !== '', 'password.recoveryShape'),
});

const FIELDS = {
  totp: { label: 'password.codeLabel', other: 'password.useApp' },
  email: { label: 'password.mailLabel', other: 'password.useMail' },
  recovery: { label: 'password.recoveryLabel', other: 'password.useRecovery' },
} as const satisfies Record<StepCode, Record<string, MessageId>>;

/**
 * The second step of a sign-in, with every method the account has on: a code from an authenticator
 * app (`totp`), a mailed code (`email`), a security key (`webauthn`), and the recovery code, which
 * is all there is when the server can answer none of them.
 */
export function SecondStep({
  methods,
  source,
  pending,
  error,
  onCode,
  onSendMail,
  onSecurityKey,
  onOver,
}: {
  methods: string[];
  /** Which sign-in this is: SSO says its provider did not ask for a second step. */
  source: keyof typeof NOTES;
  pending?: boolean;
  error?: { id: MessageId; values?: Record<string, string | number> } | undefined;
  onCode: (code: string, kind: StepCode) => void;
  /** Mails a code to the address set up for two-step login. */
  onSendMail: () => Promise<void>;
  onSecurityKey: () => void;
  /** No code can be mailed for this sign-in any more: the caller goes back to its first step. */
  onOver: (over: Described) => void;
}) {
  const t = useT();
  const key = methods.includes('webauthn');
  const kinds: StepCode[] = [
    ...(methods.includes('totp') ? (['totp'] as const) : []),
    ...(methods.includes('email') ? (['email'] as const) : []),
    'recovery',
  ];
  // A security key alone needs no code box; the recovery code stays one press away.
  const [kind, setKind] = useState<StepCode | undefined>(() => (key && kinds[0] === 'recovery' ? undefined : kinds[0]));
  const [sent, setSent] = useState(false);
  const [sending, setSending] = useState(false);
  const [wait, setWait] = useState(0);
  const [sendError, setSendError] = useState<Described>();
  const asked = useRef(false);
  // What the last try used: a failure is said under that one only.
  const [tried, setTried] = useState<StepCode | 'key'>();
  const codeError =
    tried === undefined
      ? error?.id === 'error.codeWrong'
        ? undefined
        : error
      : tried !== kind
        ? undefined
        : // The account has one recovery code: there is no new one to try.
          error?.id === 'error.codeWrong' && kind === 'recovery'
          ? { id: 'password.recoveryWrong' as const }
          : error;
  const keyError = tried === 'key' || (tried === undefined && !kind) ? error : undefined;

  async function send() {
    setSending(true);
    setSendError(undefined);
    try {
      await onSendMail();
      setSent(true);
      setWait(RESEND_SECONDS);
    } catch (caught) {
      if (isApiError(caught, 'rate-limited')) setWait(caught.retryAfter ?? RESEND_SECONDS);
      // An older server refuses an expired challenge as credentials.
      if (challengeExpired(caught) || (isApiError(caught) && caught.status === 401)) {
        onOver({ id: 'password.stepExpired' });
      } else setSendError(describeError(caught));
    } finally {
      setSending(false);
    }
  }

  // The first code goes out by itself once mail is the way shown; again only on a press.
  useEffect(() => {
    if (kind !== 'email' || asked.current) return;
    asked.current = true;
    void send();
    // `send` reads only state setters and the handler of this sign-in.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [kind]);

  useEffect(() => {
    if (wait <= 0) return;
    const timer = setTimeout(() => setWait(wait - 1), 1000);
    return () => clearTimeout(timer);
  }, [wait]);

  const notes = NOTES[source];
  const note = kind === undefined ? notes.key : kind === 'totp' && key ? notes.either : notes[kind];
  return (
    <>
      <Notice icon="shield">
        <p>{t(note)}</p>
      </Notice>
      {kind === 'email' ? (
        <>
          {sent ? (
            <p role="status" className="hint">
              {t('password.mailSent')}
            </p>
          ) : null}
          {sendError ? (
            <Notice tone="error" live>
              <p>{t(sendError.id, sendError.values)}</p>
            </Notice>
          ) : null}
        </>
      ) : null}
      {kind ? (
        <CodeForm
          key={kind}
          label={t(FIELDS[kind].label)}
          submitLabel={t('password.codeSubmit')}
          pending={pending}
          error={codeError}
          onSubmit={(code) => {
            setTried(kind);
            onCode(code, kind);
          }}
          {...(kind === 'email' ? { schema: mailedSchema } : {})}
          {...(kind === 'recovery' ? { schema: recoverySchema, text: true } : {})}
        />
      ) : null}
      {kind === 'email' ? (
        <Button block isDisabled={sending || wait > 0} onPress={() => void send()}>
          {wait > 0 ? t('password.mailWait', { seconds: wait }) : t('password.mailAgain')}
        </Button>
      ) : null}
      {key && kind ? <div className="or">{t('signIn.or')}</div> : null}
      {key ? (
        <>
          {keyError ? (
            <Notice tone="error" live>
              <p>{t(keyError.id, keyError.values)}</p>
            </Notice>
          ) : null}
          <Button
            variant={kind ? 'default' : 'primary'}
            size={kind ? 'medium' : 'large'}
            block
            isDisabled={pending}
            onPress={() => {
              setTried('key');
              onSecurityKey();
            }}
          >
            <Icon name="key" />
            {t('password.keySubmit')}
          </Button>
        </>
      ) : null}
      {kinds
        .filter((other) => other !== kind)
        .map((other) => (
          <Button key={other} block isDisabled={pending} onPress={() => setKind(other)}>
            {t(FIELDS[other].other)}
          </Button>
        ))}
    </>
  );
}
