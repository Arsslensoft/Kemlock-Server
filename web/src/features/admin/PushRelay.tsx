// The push panel (`/admin/v1/push-relay`): the pushes the server sends itself (Apple, when it holds
// an APNs key, and UnifiedPush, always), and under them the push relay, an optional fallback for
// iPhones on a server with no Apple key, shown only when the server has a relay address. Turning the
// relay on registers the server; turning it off erases the installation at the relay and here. Both
// are writes, so both ask for a step-up check.
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import type { PushRelay } from '@/api/admin';
import { isApiError } from '@/api/errors';
import { useT } from '@/i18n';
import { Button } from '@/ui/Button';
import { ConfirmDialog } from '@/ui/ConfirmDialog';
import { Notice } from '@/ui/Notice';
import { admin } from './client';
import { useReauth } from './reauth';
import { ErrorNotice } from './ui';

export function PushRelayCard({
  relay,
  unavailable,
  busy,
  error,
  onEnable,
  onDisable,
  onRetry,
}: {
  relay?: PushRelay | undefined;
  /** This server has no relay to turn on or off (the server answers 409). */
  unavailable?: boolean | undefined;
  busy?: boolean | undefined;
  error?: unknown;
  onEnable: () => void;
  onDisable: () => void;
  /** Asks again after the panel's data didn't come. */
  onRetry?: (() => void) | undefined;
}) {
  const t = useT();
  const [confirm, setConfirm] = useState(false);
  return (
    <section className="card" aria-labelledby="h-push">
      <div className="card-head">
        <h2 id="h-push">{t('admin.push.title')}</h2>
      </div>
      <p className="hint">{t('admin.push.lede')}</p>
      {unavailable ? (
        <p className="row">{t('admin.push.unavailable')}</p>
      ) : relay ? (
        <>
          <div className="row">
            <div className="grow">
              <div>{t('admin.push.apple')}</div>
              {relay.apnsConfigured ? null : <div className="hint">{t('admin.push.apple.off')}</div>}
            </div>
            {relay.apnsConfigured && relay.apnsSandbox ? (
              <span className="tag mute">{t('admin.push.apple.sandbox')}</span>
            ) : null}
            <span className={relay.apnsConfigured ? 'tag ok' : 'tag mute'}>
              {relay.apnsConfigured ? t('admin.push.apple.on') : t('admin.push.apple.notSetUp')}
            </span>
          </div>
          <div className="row">
            <div className="grow">{t('admin.push.android')}</div>
            <span className="tag ok">{t('admin.push.android.on')}</span>
          </div>
          {relay.relayUrl ? (
            <div className="row" role="group" aria-labelledby="h-push-relay">
              <div className="grow">
                <h3 id="h-push-relay" className="row-title">{t('admin.push.relay.title')}</h3>
                <div className="hint">{relay.enabled ? t('admin.push.onBody') : t('admin.push.relay.lede')}</div>
                <div className="hint">
                  {t('admin.push.relay')} <span className="mono">{relay.relayUrl}</span>
                </div>
                {relay.enabled ? (
                  <div className="hint">
                    {t('admin.push.installation')} <span className="mono">{relay.installationId ?? '—'}</span>
                  </div>
                ) : null}
              </div>
              <span className={relay.enabled ? 'tag ok' : 'tag mute'}>
                {relay.enabled ? t('admin.push.on') : t('admin.push.off')}
              </span>
              {relay.enabled ? (
                <Button variant="danger" size="small" isDisabled={busy} onPress={() => setConfirm(true)}>
                  {t('admin.push.disable')}
                </Button>
              ) : (
                <Button size="small" isDisabled={busy} onPress={onEnable}>
                  {t('admin.push.enable')}
                </Button>
              )}
            </div>
          ) : null}
        </>
      ) : error ? null : (
        <p className="row" role="status">
          {t('state.loading')}
        </p>
      )}
      {error ? <ErrorNotice error={error} /> : null}
      {error && !relay && !unavailable && onRetry ? (
        <div className="row">
          <Button size="small" onPress={onRetry}>
            {t('action.retry')}
          </Button>
        </div>
      ) : null}
      <ConfirmDialog
        isOpen={confirm}
        onOpenChange={setConfirm}
        title={t('admin.push.disable.title')}
        confirmLabel={t('admin.push.disable')}
        onConfirm={() => {
          setConfirm(false);
          onDisable();
        }}
      >
        <Notice tone="warn">
          <p>{t('admin.push.disable.body')}</p>
        </Notice>
      </ConfirmDialog>
    </section>
  );
}

export function PushRelayPanel() {
  const queryClient = useQueryClient();
  const { guard, dialog } = useReauth(admin);
  const relay = useQuery({
    queryKey: ['admin', 'push-relay'],
    queryFn: () => admin.pushRelay(),
    retry: false,
  });
  const done = (result: PushRelay) => queryClient.setQueryData(['admin', 'push-relay'], result);
  const enable = useMutation({
    mutationFn: () => guard((token) => admin.enablePushRelay(token)),
    onSuccess: done,
  });
  const disable = useMutation({
    mutationFn: () => guard((token) => admin.disablePushRelay(token)),
    onSuccess: done,
  });
  // A server with no relay answers 409: say so, instead of showing it as a failure.
  const unavailable = isApiError(relay.error) && relay.error.status === 409;
  return (
    <>
      <PushRelayCard
        relay={relay.data}
        unavailable={unavailable}
        busy={enable.isPending || disable.isPending}
        error={enable.error ?? disable.error ?? (unavailable ? undefined : relay.error)}
        onEnable={() => enable.mutate()}
        onDisable={() => disable.mutate()}
        onRetry={() => void relay.refetch()}
      />
      {dialog}
    </>
  );
}
