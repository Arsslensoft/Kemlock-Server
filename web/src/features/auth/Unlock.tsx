import { Link, getRouteApi, useNavigate, useRouter } from '@tanstack/react-router';
import { useEffect, useMemo, useState } from 'react';
import { createSecurityKeyStepApi } from '@/api/passkeys';
import { createProfileApi } from '@/api/profile';
import { signOut } from '@/app/actions';
import { api, session } from '@/app/services';
import { useSessionState } from '@/app/session';
import { vaultCrypto } from '@/crypto-port';
import { useT } from '@/i18n';
import { thisDevice } from '@/lib/device';
import { SecretKeyInvalidError, SecretKeyRequiredError } from '@/lib/errors';
import { safeNext } from '@/lib/safe-next';
import { AuthPage } from '@/ui/AuthPage';
import { Icon, type IconName } from '@/ui/Icon';
import { afterSignIn } from './afterSignIn';
import { describeSignInError, secondStepIsOver } from './describeSignIn';
import { PasswordForm } from './PasswordForm';
import { PasswordlessUnlock } from './PasswordlessUnlock';
import { kitAccount } from './kitUnlock';
import { RecoveryKitUnlock } from './RecoveryKitUnlock';
import { SecondStep } from './SecondStep';
import { type SignInStatus, createSignIn } from './signIn';

const route = getRouteApi('/unlock');
const securityKey = createSecurityKeyStepApi(api);
const profiles = createProfileApi(api);

/** Set for an account with no master password: what it signs in with. */
interface NoPassword {
  email: string;
  provider: string | undefined;
}

/** One of the other ways to open the vault; with no `onPress` it is drawn but off. */
export function Way({
  icon,
  title,
  hint,
  onPress,
}: {
  icon: IconName;
  title: string;
  hint: string;
  onPress?: () => void;
}) {
  return (
    <button type="button" className="way" disabled={!onPress} onClick={onPress}>
      <span className="ic" aria-hidden="true">
        <Icon name={icon} />
      </span>
      <span>
        <span className="t">{title}</span>
        <span className="d">{hint}</span>
      </span>
    </button>
  );
}

/**
 * The keys are gone (a lock, or this tab was reloaded with tokens kept) but the account is still
 * known: the master password opens the vault again by signing in once more, because OPAQUE's
 * export key only comes out of a sign-in. An account with no master password signs in again with
 * single sign-on or a passkey instead.
 */
export default function Unlock() {
  const t = useT();
  const router = useRouter();
  const navigate = useNavigate();
  const { next, kit } = route.useSearch();
  const state = useSessionState(session);
  // A sign-in that fails after the password was right ends the session, and the session forgets whose
  // it was. This page goes on with the same account: asked with no address, the right password is wrong.
  const [email, setEmail] = useState(state.email ?? '');
  if (state.email && state.email !== email) setEmail(state.email);
  // The kit opens one account's vault: wait until the session knows which, never ask with ''.
  const kitUser = kitAccount(state.userId);
  const signIn = useMemo(
    () =>
      createSignIn({
        api,
        securityKey,
        crypto: vaultCrypto,
        session,
        // The tab knows which account it holds, whatever address it was reached by.
        device: (known) => thisDevice({ ...known, userId: session.getState().userId }),
      }),
    [],
  );
  useEffect(() => () => signIn.abandon(), [signIn]);
  const [step, setStep] = useState<'password' | 'code'>('password');
  const [methods, setMethods] = useState<string[]>([]);
  const [needsSecretKey, setNeedsSecretKey] = useState(false);
  const [useKit, setUseKit] = useState(kit === true);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<ReturnType<typeof describeSignInError>>();
  // What the tab already knows, so the form of a password that does not exist is never shown first.
  const [noPassword, setNoPassword] = useState<NoPassword | undefined>(() =>
    session.passwordless.get() ? { email, provider: undefined } : undefined,
  );

  // The kept tokens still read the profile. If that fails, what the tab knows stands.
  useEffect(() => {
    let live = true;
    void (async () => {
      const profile = await profiles.get().catch(() => undefined);
      if (profile) session.passwordless.set(profile.hasPassword === false);
      if (!(profile ? profile.hasPassword === false : session.passwordless.get())) {
        if (live) setNoPassword(undefined);
        return;
      }
      const address = profile?.email || email;
      const info = await api.methodsInfo(address).catch(() => undefined);
      if (live) setNoPassword({ email: address, provider: info?.sso?.providerName });
    })().catch(() => undefined);
    return () => {
      live = false;
    };
  }, [email]);

  async function run(attempt: () => Promise<SignInStatus>) {
    setPending(true);
    setError(undefined);
    try {
      const result = await attempt();
      if (result.status === 'second-step') {
        setMethods(result.methods);
        setStep('code');
      } else await afterSignIn(router, result, next);
    } catch (caught) {
      if (caught instanceof SecretKeyRequiredError || caught instanceof SecretKeyInvalidError) {
        setNeedsSecretKey(true);
      }
      const described = describeSignInError(caught);
      // A challenge that has expired or been used can't be retried: start again from the password.
      if (step === 'code' && secondStepIsOver(caught, described)) setStep('password');
      // Only a password was asked here: no address and no code to be wrong about.
      // This screen has no single sign-on button, and one would only lead back here.
      if (described.id === 'error.ssoRequired') setError({ id: 'unlock.ssoRequired' });
      else setError(step === 'password' && described.id === 'error.credentials' ? { id: 'unlock.wrong' } : described);
    } finally {
      setPending(false);
    }
  }

  return (
    <AuthPage width={560}>
      <div>
        <h1>{t('unlock.title')}</h1>
        <p className="lede">{t(noPassword ? 'unlock.lede.noPassword' : 'unlock.lede', { email })}</p>
      </div>
      {useKit && kitUser ? (
        <RecoveryKitUnlock
          accountId={kitUser}
          hasPassword={!noPassword}
          onBack={() => setUseKit(false)}
          onUnlocked={() => {
            const target = safeNext(next);
            if (target) router.history.replace(target);
            else void navigate({ to: '/vault', replace: true });
          }}
        />
      ) : noPassword ? (
        <PasswordlessUnlock email={noPassword.email} provider={noPassword.provider} next={next} />
      ) : step === 'password' ? (
        <section className="stack" aria-label={t('unlock.password')}>
          <PasswordForm
            submitLabel={t('unlock.submit')}
            pending={pending}
            showSecretKey={needsSecretKey}
            error={error}
            onSubmit={(password, secretKey) =>
              void run(() => signIn.password(email, password, secretKey))
            }
          />
        </section>
      ) : (
        <SecondStep
          methods={methods}
          source="password"
          pending={pending}
          error={error}
          onCode={(code, kind) => void run(() => signIn.secondStep(code, kind))}
          onSendMail={() => signIn.sendMailedCode()}
          onSecurityKey={() => void run(() => signIn.securityKey())}
          onOver={(over) => {
            setStep('password');
            setError(over);
          }}
        />
      )}
      <div className="stack">
        <h2 className="hint">{t('unlock.other')}</h2>
        <Way
          icon="device"
          title={t('unlock.approve')}
          hint={t('unlock.approveHint')}
          onPress={() => void navigate({ to: '/sign-in/device', search: { email, next } })}
        />
        {useKit && kitUser ? null : (
          <Way icon="key" title={t('unlock.kit')} hint={t('unlock.kitHint')} onPress={kitUser ? () => setUseKit(true) : undefined} />
        )}
      </div>
      <p className="hint">
        <Link
          to="/sign-in"
          onClick={(event) => {
            event.preventDefault();
            void signOut().then(() => navigate({ to: '/sign-in' }));
          }}
        >
          {t('unlock.notYou')}
        </Link>
      </p>
    </AuthPage>
  );
}
