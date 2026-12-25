import { Link, getRouteApi, useNavigate, useRouter } from '@tanstack/react-router';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { createNewDeviceApi } from '@/api/devices';
import { api, session } from '@/app/services';
import { useSessionState } from '@/app/session';
import { vaultCrypto } from '@/crypto-port';
import { type MessageId, useT } from '@/i18n';
import { type Described, describeError } from '@/lib/errors';
import { thisDevice } from '@/lib/device';
import { TextInput } from '@/features/account/controls';
import { AuthPage } from '@/ui/AuthPage';
import { Button } from '@/ui/Button';
import { Notice } from '@/ui/Notice';
import { Way } from './Unlock';
import { afterSignIn } from './afterSignIn';
import {
  ApprovalRefused,
  type ApprovalOutcome,
  type ApprovalProgress,
  type DeviceApprovalDeps,
  signInWithAnotherDevice,
} from './approvalFlow';

const route = getRouteApi('/sign-in/device');

type Ended = Exclude<ApprovalOutcome, { status: 'signed-in' }>;

/** How many of the fingerprint's groups are typed rather than shown. */
const ASKED = 4;

/** `ASKED` of the groups, numbered from 0 and ascending, picked at random. */
function pickGroups(count: number): number[] {
  const left = Array.from({ length: count }, (_, group) => group);
  const picked: number[] = [];
  while (picked.length < ASKED && left.length > 0) {
    const [value = 0] = globalThis.crypto.getRandomValues(new Uint32Array(1));
    // Of a range that divides evenly, so that no group is likelier than another.
    if (value < 2 ** 32 - (2 ** 32 % left.length)) picked.push(...left.splice(value % left.length, 1));
  }
  return picked.sort((x, y) => x - y);
}

/**
 * The comparison. Some of the fingerprint's groups are hidden here and typed as the approving device
 * shows them, so "the same" can't be pressed without looking. They are picked at random once the
 * keys have arrived (this is mounted then), so keys made up beforehand can't have been made to
 * agree in the groups asked.
 */
function FingerprintCompare({
  fingerprint,
  onCompare,
}: {
  fingerprint: string;
  onCompare?: ((matches: boolean) => void) | undefined;
}) {
  const t = useT();
  const groups = fingerprint.trim().split(/\s+/);
  const [asked] = useState(() => pickGroups(groups.length));
  const [typed, setTyped] = useState<Record<number, string>>({});
  const answers = asked.map((group) => ({ want: groups[group] ?? '', got: (typed[group] ?? '').replace(/\s+/g, '') }));
  const right = answers.every(({ want, got }) => got === want);
  const filled = answers.every(({ want, got }) => got.length >= want.length);
  return (
    <>
      <div className="stack">
        <p className="lbl" id="approval-fingerprint-label">
          {t('deviceApproval.fingerprint')}
        </p>
        <p
          className="mono phrase"
          aria-labelledby="approval-fingerprint-label"
          style={{ fontSize: '1.25rem', letterSpacing: '0.02em' }}
        >
          {groups.map((group, i) => (asked.includes(i) ? '\u2022'.repeat(group.length) : group)).join(' ')}
        </p>
        <p className="hint">{t('deviceApproval.fingerprint.hint')}</p>
        <p>{t('deviceApproval.fingerprint.typeGroups')}</p>
      </div>
      {asked.map((group) => (
        <TextInput
          key={group}
          label={t('deviceApproval.fingerprint.group', { n: group + 1 })}
          value={typed[group] ?? ''}
          onChange={(value) => setTyped((held) => ({ ...held, [group]: value }))}
          mono
          placeholder={t('ph.group')}
        />
      ))}
      {filled && !right ? (
        <Notice tone="warn" live>
          {t('deviceApproval.fingerprint.groupsWrong')}
        </Notice>
      ) : null}
      <Button variant="primary" size="large" block isDisabled={!right} onPress={() => onCompare?.(true)}>
        {t('deviceApproval.fingerprint.match')}
      </Button>
      <Button block onPress={() => onCompare?.(false)}>
        {t('deviceApproval.fingerprint.differ')}
      </Button>
    </>
  );
}

function refusedMessage(error: ApprovalRefused): MessageId {
  if (error.reason === 'fingerprint') return 'deviceApproval.fingerprintRefused';
  if (error.reason === 'keys') return 'deviceApproval.keysRefused';
  return 'deviceApproval.refused';
}

/** What the screen shows for a progress or an ending. Takes no router or network. */
export function DeviceApprovalView({
  email,
  progress,
  ended,
  onCancel,
  onRetry,
  onCompare,
  onKit,
  next,
}: {
  email: string;
  progress: ApprovalProgress;
  ended?: Ended | undefined;
  onCancel: () => void;
  onRetry: () => void;
  /** The person's answer to the fingerprint comparison: `true` when the two were the same. */
  onCompare?: ((matches: boolean) => void) | undefined;
  /** Opens the vault with a Recovery Kit instead; given once the person is signed in, vault shut. */
  onKit?: (() => void) | undefined;
  /** The page the person was headed for, kept when they go back to sign in. */
  next?: string | undefined;
}) {
  const t = useT();
  let failure: MessageId | undefined;
  let values: Described['values'];
  if (ended?.status === 'denied') failure = 'deviceApproval.denied';
  else if (ended?.status === 'expired') failure = 'deviceApproval.expired';
  else if (ended?.status === 'cancelled') failure = 'deviceApproval.cancelled';
  else if (ended?.status === 'failed') {
    const described: Described =
      ended.error instanceof ApprovalRefused ? { id: refusedMessage(ended.error) } : describeError(ended.error);
    failure = described.id === 'error.generic' ? 'deviceApproval.failed' : described.id;
    values = described.values;
  }
  return (
    <AuthPage>
      <div>
        <h1>{t('deviceApproval.title')}</h1>
        <p className="lede">{t('deviceApproval.lede', { email })}</p>
      </div>
      {ended ? (
        <>
          <Notice tone={ended.status === 'cancelled' ? 'info' : 'error'} live>
            <p>{t(failure ?? 'deviceApproval.failed', values)}</p>
          </Notice>
          <Button variant="primary" size="large" block onPress={onRetry}>
            {t('deviceApproval.retry')}
          </Button>
          <Link to="/sign-in" search={{ next }} className="hint">
            {t('deviceApproval.back')}
          </Link>
        </>
      ) : progress.step === 'waiting' ? (
        <>
          <div className="stack">
            <p className="lbl" id="approval-phrase-label">
              {t('deviceApproval.phrase')}
            </p>
            <p
              className="mono phrase"
              aria-labelledby="approval-phrase-label"
              style={{ fontSize: '1.5rem', letterSpacing: '0.02em' }}
            >
              {progress.phrase}
            </p>
            <p className="hint">{t('deviceApproval.phrase.hint')}</p>
          </div>
          <p role="status">
            {t('deviceApproval.waiting', {
              time: new Date(progress.expiresAt).toLocaleTimeString(),
            })}
          </p>
          <Button block onPress={onCancel}>
            {t('deviceApproval.cancel')}
          </Button>
        </>
      ) : progress.step === 'compare' ? (
        <FingerprintCompare key={progress.fingerprint} fingerprint={progress.fingerprint} onCompare={onCompare} />
      ) : (
        <p role="status">
          {t(progress.step === 'requesting' ? 'deviceApproval.requesting' : 'deviceApproval.signingIn')}
        </p>
      )}
      {onKit && (ended || progress.step === 'waiting') ? (
        <div className="stack">
          <h2 className="hint">{t('unlock.other')}</h2>
          <Way icon="key" title={t('unlock.kit')} hint={t('unlock.kitHint')} onPress={onKit} />
        </div>
      ) : null}
    </AuthPage>
  );
}

/** What the screen supplies itself: the person's answer to the fingerprint comparison. */
type ScreenDeps = Omit<DeviceApprovalDeps, 'confirmFingerprint'>;

const realDeps: ScreenDeps = {
  approval: createNewDeviceApi(api),
  api,
  crypto: vaultCrypto,
  session,
  device: thisDevice,
};

export default function DeviceApproval({ deps = realDeps }: { deps?: ScreenDeps }) {
  const router = useRouter();
  const navigate = useNavigate();
  // Single sign-on, or a passkey that opens nothing, has already said who this is: a kit will do.
  const signedIn = useSessionState(session).status === 'locked';
  const { email = '', next } = route.useSearch();
  const [progress, setProgress] = useState<ApprovalProgress>({ step: 'requesting' });
  const [ended, setEnded] = useState<Ended | undefined>();
  const [attempt, setAttempt] = useState(0);
  const controller = useRef<AbortController | undefined>(undefined);
  // Resolves the comparison the flow is waiting on; nothing waits for it outside the compare step.
  const answer = useRef<((matches: boolean) => void) | undefined>(undefined);
  const stable = useMemo<DeviceApprovalDeps>(
    () => ({
      ...deps,
      confirmFingerprint: (_fingerprint, signal) =>
        new Promise<boolean>((resolve) => {
          if (signal.aborted) {
            resolve(false);
            return;
          }
          answer.current = resolve;
          signal.addEventListener('abort', () => resolve(false), { once: true });
        }),
    }),
    [deps],
  );
  const compare = useCallback((matches: boolean) => {
    const resolve = answer.current;
    answer.current = undefined;
    resolve?.(matches);
  }, []);

  useEffect(() => {
    const abort = new AbortController();
    controller.current = abort;
    setEnded(undefined);
    setProgress({ step: 'requesting' });
    void signInWithAnotherDevice(stable, email, setProgress, abort.signal).then((outcome) => {
      if (outcome.status === 'signed-in') void afterSignIn(router, outcome, next);
      // Leaving the screen aborts the request; only a person's own cancel is worth saying.
      else if (!abort.signal.aborted || outcome.status === 'cancelled') setEnded(outcome);
    });
    return () => abort.abort();
  }, [stable, email, next, router, attempt]);

  const cancel = useCallback(() => controller.current?.abort(), []);
  return (
    <DeviceApprovalView
      email={email}
      progress={progress}
      ended={ended}
      onCancel={cancel}
      onRetry={() => setAttempt((n) => n + 1)}
      onCompare={compare}
      onKit={signedIn ? () => void navigate({ to: '/unlock', search: { next, kit: true } }) : undefined}
      next={next}
    />
  );
}
