// Where an invitation link lands (crates/kemlock-app/src/admin/users.rs, `link`): the person makes
// the account the invitation is for, here in the browser, and is signed in. The token was taken out
// of the address before the app started (token.ts); it goes to the two register calls and nowhere
// else. With sign-ups open the same page, at /sign-up, makes an account with no invitation.
import { zodResolver } from '@hookform/resolvers/zod';
import { Link } from '@tanstack/react-router';
import { useEffect, useState } from 'react';
import { useForm, useWatch } from 'react-hook-form';
import { isApiError } from '@/api/errors';
import { createSecurityKeyStepApi } from '@/api/passkeys';
import { api, session } from '@/app/services';
import { anotherTabSignedIn } from '@/app/tabKey';
import { vaultCrypto } from '@/crypto-port';
import { createSignIn } from '@/features/auth/signIn';
import { type Registered, registerAccount } from '@/features/setup/registerAccount';
import { useT } from '@/i18n';
import { wipe } from '@/lib/b64url';
import { thisDevice } from '@/lib/device';
import { type Described, describeError } from '@/lib/errors';
import { type InviteValues, inviteSchema } from '@/lib/schemas';
import { AuthPage } from '@/ui/AuthPage';
import { Button, buttonClass } from '@/ui/Button';
import { Field } from '@/ui/fields';
import { Notice } from '@/ui/Notice';
import { StrengthMeter } from '@/ui/StrengthMeter';
import { forgetInviteToken, heldInviteToken } from './token';

type Outcome =
  | { status: 'form' }
  | { status: 'ready' }
  | { status: 'check-mail'; email: string }
  | { status: 'sign-in'; message?: Described | undefined };

function describeRefusal(error: unknown, open: boolean): Described {
  // The server does not say which it was: used, expired, another address, or no invitation at all
  // (crates/kemlock-app/src/admin/invites.rs).
  if (isApiError(error, 'forbidden')) return { id: open ? 'signUp.refused' : 'invite.refused' };
  if (isApiError(error, 'already-exists')) return { id: 'invite.exists' };
  return describeError(error);
}

/** Signs the new account in, as SetupAdmin does. The sign-in takes the master key and wipes it. */
async function signInNew(email: string, registered: Registered): Promise<Outcome> {
  const signIn = createSignIn({
    api,
    securityKey: createSecurityKeyStepApi(api),
    crypto: vaultCrypto,
    session,
    device: thisDevice,
  });
  try {
    const result = await signIn.start(
      email,
      registered.masterKey,
      registered.wrappedRootKey,
      registered.sealedPrivateKeys,
    );
    if (result.status === 'signed-in') return { status: 'ready' };
    signIn.abandon();
    return { status: 'sign-in' };
  } catch (caught) {
    return { status: 'sign-in', message: describeError(caught) };
  }
}

function InviteForm({
  open,
  onSubmit,
  pending,
  error,
}: {
  open: boolean;
  onSubmit: (values: InviteValues) => void;
  pending: boolean;
  error: Described | undefined;
}) {
  const t = useT();
  const { control, handleSubmit } = useForm<InviteValues>({
    resolver: zodResolver(inviteSchema),
    defaultValues: { name: '', email: '', password: '', confirm: '' },
  });
  const [password, confirm] = useWatch({ control, name: ['password', 'confirm'] });
  return (
    <form className="stack" noValidate onSubmit={handleSubmit(onSubmit)}>
      <Field
        control={control}
        name="email"
        label={t(open ? 'field.email' : 'invite.email')}
        type="email"
        autoComplete="username"
        maxLength={254}
        large
        placeholder={t('ph.email')}
      />
      <Field control={control} name="name" label={t('invite.name')} autoComplete="name" maxLength={100} large placeholder={t('ph.personName')} />
      <div className="pair">
        <Field
          control={control}
          name="password"
          label={t('field.masterPassword')}
          type="password"
          autoComplete="new-password"
          large
          below={<StrengthMeter password={password} />}
          hint={t('setup.admin.passwordHint')}
          placeholder={t('ph.newPassword')}
        />
        <Field
          control={control}
          name="confirm"
          label={t('setup.admin.confirm')}
          type="password"
          autoComplete="new-password"
          large
          hint={confirm && confirm === password ? t('setup.admin.match') : undefined}
          placeholder={t('ph.again')}
        />
      </div>
      {error ? (
        <Notice tone="error" live>
          <p>{t(error.id, error.values)}</p>
        </Notice>
      ) : null}
      <Button type="submit" variant="primary" size="large" block isDisabled={pending}>
        {pending ? t('setup.admin.making') : t('setup.admin.submit')}
      </Button>
    </form>
  );
}

export default function Invite() {
  return <MakeAccount open={false} />;
}

/** The page at /sign-up, which the router shows only while the server takes sign-ups. */
export function SignUp() {
  return <MakeAccount open />;
}

function MakeAccount({ open }: { open: boolean }) {
  const t = useT();
  const [token] = useState(() => (open ? undefined : heldInviteToken()));
  // As the page opened: the sign-in this page makes must not turn it into "already signed in".
  const [signedInAs] = useState(() => {
    const { status, email } = session.getState();
    return status === 'signed-out' ? undefined : (email ?? '');
  });
  const [otherTab, setOtherTab] = useState(false);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<Described>();
  const [outcome, setOutcome] = useState<Outcome>({ status: 'form' });

  useEffect(() => {
    let live = true;
    void anotherTabSignedIn(session.currentTab()).then((yes) => {
      if (live) setOtherTab(yes);
    });
    return () => {
      live = false;
    };
  }, []);

  async function make(values: InviteValues) {
    if (!open && !token) return;
    setPending(true);
    setError(undefined);
    const email = values.email.trim();
    try {
      let registered: Registered;
      try {
        registered = await registerAccount(
          { api, crypto: vaultCrypto },
          {
            email,
            name: values.name.trim(),
            password: values.password,
            ...(token ? { inviteToken: token } : {}),
          },
        );
      } catch (caught) {
        setError(describeRefusal(caught, open));
        return;
      }
      forgetInviteToken();
      if (registered.emailConfirmationRequired) {
        // Nothing signs in until the address is confirmed: the key is not kept.
        void vaultCrypto.release(registered.masterKey.slice()).catch(() => undefined);
        wipe(registered.masterKey);
        setOutcome({ status: 'check-mail', email });
        return;
      }
      setOutcome(await signInNew(email, registered));
    } finally {
      setPending(false);
    }
  }

  const signInLink = (
    <Link to="/sign-in" className={buttonClass({ size: 'large' })}>
      {t('invite.signIn')}
    </Link>
  );

  let body;
  if (outcome.status === 'ready') {
    body = (
      <>
        <p>{t('invite.ready.body')}</p>
        <div className="actions">
          <Link to="/security" className={buttonClass({ variant: 'primary', size: 'large' })}>
            {t('invite.ready.security')}
          </Link>
          <Link to="/vault" className={buttonClass({ size: 'large' })}>
            {t('invite.ready.vault')}
          </Link>
        </div>
      </>
    );
  } else if (outcome.status === 'check-mail') {
    body = (
      <>
        <Notice icon="check" live>
          <p>{t('invite.checkMail', { email: outcome.email })}</p>
        </Notice>
        {signInLink}
      </>
    );
  } else if (outcome.status === 'sign-in') {
    body = (
      <>
        <Notice tone="warn" live>
          <p>{t('invite.made')}</p>
          {outcome.message ? <p>{t(outcome.message.id, outcome.message.values)}</p> : null}
        </Notice>
        {signInLink}
      </>
    );
  } else if (signedInAs !== undefined) {
    body = (
      <>
        <Notice tone="warn">
          <p>{t(open ? 'signUp.signedIn' : 'invite.signedIn', { email: signedInAs })}</p>
        </Notice>
        <Link to="/vault" className={buttonClass({ variant: 'primary', size: 'large' })}>
          {t('invite.ready.vault')}
        </Link>
      </>
    );
  } else if (!open && !token) {
    body = (
      <>
        <Notice tone="error">
          <p>{t('invite.missing')}</p>
        </Notice>
        {signInLink}
      </>
    );
  } else {
    body = (
      <>
        <p className="lede">{t(open ? 'signUp.lede' : 'invite.lede')}</p>
        {otherTab ? (
          <Notice>
            <p>{t('invite.otherTab')}</p>
          </Notice>
        ) : null}
        <InviteForm open={open} onSubmit={(values) => void make(values)} pending={pending} error={error} />
        {open ? null : <p className="hint">{t('invite.app')}</p>}
        <p className="hint">
          <Link to="/sign-in">{t('invite.have')}</Link>
        </p>
      </>
    );
  }

  return (
    <AuthPage width={560}>
      <h1>{t(outcome.status === 'ready' ? 'invite.ready.title' : 'invite.title')}</h1>
      {body}
    </AuthPage>
  );
}
