// A trusted contact's request for the vault, shown above every vault screen until it is answered:
// the server may send no mail, and the wait runs whether or not the owner opens Account security.
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { createEmergencyApi } from '@/api/emergency';
import { api } from '@/app/services';
import { useT } from '@/i18n';
import { Button } from '@/ui/Button';
import { Icon } from '@/ui/Icon';
import '@/styles/tools.css';
import { daysLeft } from './emergencyModel';
import { useRun } from './useRun';

const emergencyApi = createEmergencyApi(api);

/** As often as the failover banner reads. The web vault holds no socket for the server's nudges. */
const READ_EVERY = 30_000;

export function RecoveryRequestBanner() {
  const t = useT();
  const queryClient = useQueryClient();
  // The key Account security reads it under, so an answer given in either place shows in both.
  const overview = useQuery({
    queryKey: ['security', 'emergency'],
    queryFn: () => emergencyApi.overview(),
    refetchInterval: READ_EVERY,
    retry: false,
  });
  const { run, pending, error } = useRun();
  const requests = (overview.data?.trustedContacts ?? []).filter((view) => view.grant.state === 'recovery-initiated');

  async function refuse(id: string) {
    await run(() => emergencyApi.reject(id));
    // Read again however it ended: an answer that was lost may have been taken.
    await queryClient.invalidateQueries({ queryKey: ['security', 'emergency'] });
  }

  return (
    <>
      {requests.map(({ grant }) => {
        const left = daysLeft(grant.dueAt, new Date());
        return (
          <div className="failover-banner" role="alert" key={grant.id}>
            <Icon name="alert" />
            <p>
              {t('emergency.request.banner', { name: grant.granteeEmail })}
              {left !== null ? ` · ${t('emergency.due', { days: left })}` : ''}
              {error ? ` ${t(error.id, error.values)}` : ''}
            </p>
            <Button
              size="small"
              isDisabled={pending}
              aria-label={t('emergency.rejectFor', { name: grant.granteeEmail })}
              onPress={() => void refuse(grant.id)}
            >
              {t('emergency.reject')}
            </Button>
          </div>
        );
      })}
    </>
  );
}
