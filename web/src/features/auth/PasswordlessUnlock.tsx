// Opening the vault of an account with no master password (single sign-on or passkeys only), from
// the unlock screen: it signs in again the way the account does. Nothing opens without that fresh
// sign-in; this browser's trusted copy of the root key is used only after it, as on the sign-in
// screen.
import { useNavigate, useRouter } from '@tanstack/react-router';
import { useState } from 'react';
import { createDevicesApi } from '@/api/devices';
import { createPasskeySignInApi } from '@/api/passkeys';
import { createSsoApi } from '@/api/sso';
import { signOut } from '@/app/actions';
import { api, session } from '@/app/services';
import { vaultCrypto } from '@/crypto-port';
import { useT } from '@/i18n';
import { thisDevice } from '@/lib/device';
import { assertWithPasskeyAndPrf, passkeysAvailable } from '@/lib/passkey';
import { webAddress } from '@/lib/web-address';
import { Button } from '@/ui/Button';
import { Icon } from '@/ui/Icon';
import { Notice } from '@/ui/Notice';
import { afterSignIn } from './afterSignIn';
import { describePasskeySignInError, describeSignInError } from './describeSignIn';
import { signInWithPasskey } from './passkeySignIn';
import { beginSso } from './ssoFlow';
import { unlockWithTrustedDevice } from './trustedDevice';

const passkeyApi = createPasskeySignInApi(api);
const ssoApi = createSsoApi(api);
const devicesApi = createDevicesApi(api);

export function PasswordlessUnlock({
  email,
  provider,
  next,
}: {
  email: string;
  /** The single sign-on provider's name, when one is on for this address. */
  provider: string | undefined;
  next: string | undefined;
}) {
  const t = useT();
  const router = useRouter();
  const navigate = useNavigate();
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<ReturnType<typeof describeSignInError>>();

  async function withPasskey() {
    setPending(true);
    setError(undefined);
    const before = session.getState().userId;
    try {
      const result = await signInWithPasskey(
        { passkeys: passkeyApi, api, crypto: vaultCrypto, session, device: thisDevice, assert: assertWithPasskeyAndPrf },
        email,
      );
      // A passkey names its own account. This screen opens the locked one and no other.
      if (before && session.getState().userId !== before) {
        await signOut();
        await navigate({ to: '/sign-in' });
        return;
      }
      const opened =
        result.status === 'unlocked' ||
        (await unlockWithTrustedDevice({ devices: devicesApi, api, crypto: vaultCrypto, session }));
      if (opened) await afterSignIn(router, { status: 'signed-in', admin: result.admin }, next);
      else await navigate({ to: '/sign-in/device', search: { email, next } });
    } catch (caught) {
      setError(describePasskeySignInError(caught));
    } finally {
      setPending(false);
    }
  }

  async function withSso() {
    setPending(true);
    setError(undefined);
    try {
      const address = webAddress(await beginSso({ sso: ssoApi, origin: location.origin }, email, next), {
        httpsOnly: true,
      });
      if (!address) throw new Error('the sign-in provider returned an invalid authorization address');
      location.assign(address);
    } catch (caught) {
      setError(describeSignInError(caught));
      setPending(false);
    }
  }

  return (
    <section className="stack" aria-label={t('unlock.noPassword')}>
      <p>{t('unlock.noPassword')}</p>
      {error ? (
        <Notice tone="error" live>
          <p>{t(error.id, error.values)}</p>
        </Notice>
      ) : null}
      {provider !== undefined ? (
        <Button block isDisabled={pending} onPress={() => void withSso()}>
          <Icon name="key" />
          {t('signIn.ssoNamed', { provider })}
        </Button>
      ) : null}
      {passkeysAvailable() ? (
        <Button block isDisabled={pending} onPress={() => void withPasskey()}>
          <Icon name="login" />
          {t('signIn.passkey')}
        </Button>
      ) : null}
    </section>
  );
}
