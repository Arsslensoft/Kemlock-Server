import { useQuery } from '@tanstack/react-query';
import { useCallback, useMemo } from 'react';
import { session } from '@/app/services';
import { useSessionState } from '@/app/session';
import { useRefreshVault, useVault, useVaultActions } from '@/features/vault/hooks';
import { vaultStore } from '@/features/vault/vault';
import {
  type ReportSettings,
  SETTINGS_KIND,
  type SettingsChange,
  changeSettings,
  defaultSettings,
  readSettings,
  settingsItemOf,
  settingsBody,
  settingsItemId,
} from './settings';

/**
 * The account's synced report settings (settings.ts): read from the `settings` item, which the vault
 * lists never show, and written back when the person changes one. A write that finds the item changed
 * under it (another device wrote first) reads it again and applies the change on top, once. `change`
 * answers the settings it wrote, whose `changedAt` is the stamp of this device's confirmation.
 */
export function useReportSettings(): { settings: ReportSettings; isLoading: boolean; change: (change: SettingsChange) => Promise<ReportSettings> } {
  const { settingsItems, isLoading } = useVault();
  const account = useSessionState(session).userId ?? '';
  const { save } = useVaultActions();
  const refresh = useRefreshVault();
  const id = useQuery({
    queryKey: ['reports', 'settings-id', account],
    queryFn: () => settingsItemId(account),
    enabled: account !== '',
    staleTime: Number.POSITIVE_INFINITY,
  });
  // The item the writes go to: found by its id, not as the first of its kind.
  const item = useMemo(() => settingsItemOf(settingsItems, id.data), [settingsItems, id.data]);
  const settings = useMemo(
    () => (item ? readSettings(item.data, item.id) : defaultSettings(id.data ?? '')),
    [item, id.data],
  );
  const { mutateAsync } = save;
  const change = useCallback(
    async (wanted: SettingsChange): Promise<ReportSettings> => {
      const settingsId = await settingsItemId(account);
      for (let attempt = 0; ; attempt += 1) {
        const existing = vaultStore.items.get(settingsId);
        const next = changeSettings(readSettings(existing?.data, settingsId), wanted, Date.now());
        try {
          await mutateAsync({
            id: settingsId,
            existing,
            kind: SETTINGS_KIND,
            owner: `user:${account}`,
            fields: settingsBody(next),
          });
          return next;
        } catch (error) {
          if (attempt >= 1) throw error;
          await refresh();
        }
      }
    },
    [account, mutateAsync, refresh],
  );
  return { settings, isLoading: isLoading || id.isPending, change };
}
