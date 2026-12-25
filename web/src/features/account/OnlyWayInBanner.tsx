// An account that single sign-on made has no master password, and no passkey or Recovery Kit until
// its owner adds one: its key is only on the devices that are signed in. Lose those, or clear this
// browser's data, and nobody can open the vault again. Said above every vault screen until there is
// another way in.
import { useQuery } from '@tanstack/react-query';
import { Link, useRouterState } from '@tanstack/react-router';
import { api } from '@/app/services';
import { PROFILE_KEY } from '@/app/useAccountName';
import { useT } from '@/i18n';
import { buttonClass } from '@/ui/Button';
import { Icon } from '@/ui/Icon';
import '@/styles/tools.css';

export function OnlyWayInBanner() {
  const t = useT();
  // On the page where a way in is added, the button would lead nowhere.
  const there = useRouterState({ select: (state) => state.location.pathname === '/security' });
  // The APIs are loaded on demand: they stay out of the sign-in screen's scripts. The keys are the
  // ones Account security reads under, so a passkey or a kit made there ends this at once.
  const profile = useQuery({
    queryKey: PROFILE_KEY,
    queryFn: async () => (await import('@/api/profile')).createProfileApi(api).get(),
    staleTime: 60_000,
  });
  const enabled = profile.data?.hasPassword === false;
  const passkeys = useQuery({
    queryKey: ['security', 'passkeys'],
    queryFn: async () => (await import('@/api/passkeys')).createPasskeysApi(api).list(),
    enabled,
  });
  const kit = useQuery({
    queryKey: ['security', 'recovery-kit'],
    queryFn: async () => (await import('@/api/recoveryKit')).createRecoveryKitApi(api).show(),
    enabled,
  });
  // Only on answers that were read: a failed read is no reason to alarm anyone.
  if (!enabled || !passkeys.data || kit.data !== null) return null;
  if (passkeys.data.some((passkey) => passkey.prf)) return null;
  return (
    <div className="failover-banner" role="status">
      <Icon name="alert" />
      <p>{t('security.onlyWayIn')}</p>
      {there ? null : (
        <Link to="/security" className={buttonClass({ size: 'small' })}>
          {t('security.onlyWayIn.action')}
        </Link>
      )}
    </div>
  );
}
