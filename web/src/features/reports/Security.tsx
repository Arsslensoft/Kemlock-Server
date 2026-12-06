// The Security hub route: the reports of the open vault, the checks that use the network, and the
// data breach lookup by email. See useSecurity.ts for what it reads and SecurityView.tsx for how it looks.
import { useMemo } from 'react';
import { session } from '@/app/services';
import { useSessionState } from '@/app/session';
import { useT } from '@/i18n';
import { useVault } from '@/features/vault/hooks';
import { loginOf } from '@/features/vault/vault';
import { BreachByEmail } from './BreachByEmail';
import { emailsOf } from './emails';
import { reportsApi } from './client';
import { SecurityView } from './SecurityView';
import { useSecurity } from './useSecurity';

export default function Security() {
  const t = useT();
  const security = useSecurity();
  const { active } = useVault();
  const email = useSessionState(session).email ?? '';
  const vaultEmails = useMemo(
    () => emailsOf(active.filter((item) => item.kind === 'login').map((item) => loginOf(item).username)),
    [active],
  );
  if (security.isLoading) {
    return (
      <p className="empty" role="status">
        {t('main.loading')}
      </p>
    );
  }
  return (
    <SecurityView
      security={security}
      emailPanel={email === '' ? null : <BreachByEmail api={reportsApi} accountEmail={email} vaultEmails={vaultEmails} />}
    />
  );
}
