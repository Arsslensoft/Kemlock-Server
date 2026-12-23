// The Security container's loading, error, passwordless and email-propagation guards (W-8, W-10).
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { ProfileDto } from '@/api/profile';
import type { RecoveryKitDto } from '@/api/recoveryKit';
import { I18nProvider } from '@/i18n';

const mocks = vi.hoisted(() => ({
  twoStepList: vi.fn(),
  passkeysList: vi.fn(),
  profileGet: vi.fn(),
  emergencyOverview: vi.fn(),
  useRotateKeys: vi.fn(),
  useSignedWrites: vi.fn(),
  useDeleteAccount: vi.fn(),
  useRecoveryKit: vi.fn(),
  secondStepsRetry: vi.fn(),
  securityKeysList: vi.fn(),
  /** What the card of the second steps holds: undefined in a browser with no WebAuthn. */
  stepKeys: { current: [] as unknown[] | undefined },
}));

const KIT: RecoveryKitDto = {
  kitId: 'ABCDEFGH',
  threshold: 2,
  shares: 3,
  keyVersion: 1,
  createdAt: '2026-11-28T10:00:00Z',
  current: true,
  wrappedKey: 'AAAA',
};

vi.mock('@tanstack/react-router', () => ({ useNavigate: () => vi.fn() }));
vi.mock('@/api/emergency', () => ({
  createEmergencyApi: () => ({ overview: mocks.emergencyOverview }),
}));
vi.mock('@/api/passkeys', () => ({
  createPasskeysApi: () => ({ list: mocks.passkeysList }),
}));
vi.mock('@/api/profile', () => ({
  createProfileApi: () => ({ get: mocks.profileGet }),
}));
vi.mock('@/api/twoStep', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/api/twoStep')>()),
  createTwoStepApi: () => ({ list: mocks.twoStepList }),
  createSecondStepsApi: () => ({ securityKeys: mocks.securityKeysList }),
}));
vi.mock('@/app/actions', () => ({ signOut: vi.fn(async () => undefined) }));
vi.mock('@/app/services', () => ({
  api: {},
  hostOf: () => 'vault.example.org',
  session: {},
  configQuery: { queryKey: ['config'], queryFn: async () => ({ domain: 'https://vault.example.org' }) },
}));
vi.mock('@/app/session', () => ({
  useSessionState: () => ({
    status: 'unlocked',
    email: 'old@example.org',
    userId: 'u1',
    deviceId: 'd1',
    admin: false,
  }),
}));
vi.mock('@/crypto-port', () => ({ vaultCrypto: {} }));
vi.mock('@/lib/passkey', () => ({ passkeysAvailable: () => true }));
vi.mock('@/sharing/crypto', () => ({ sharingCrypto: { available: true } }));
vi.mock('./useWireProof', () => ({
  useCanMail: () => false,
  useWireProof: () => vi.fn(),
}));
vi.mock('./useSecondSteps', () => ({
  useSecondSteps: () => ({
    props: {
      setup: { email: null, emailOffered: false },
      securityKeys: mocks.stepKeys.current,
      securityKeysAvailable: false,
      hasRecoveryCode: false,
      busy: false,
      actions: {
        addSecurityKey: vi.fn(async () => true),
        askProof: vi.fn(async () => true),
        removeSecurityKey: vi.fn(async () => true),
        emailBegin: vi.fn(async () => true),
        emailConfirm: vi.fn(async () => true),
        emailOff: vi.fn(async () => true),
        showRecoveryCode: vi.fn(async () => null),
      },
    },
    loadFailed: false,
    retry: mocks.secondStepsRetry,
    error: undefined,
  }),
}));
vi.mock('./useRecoveryKit', () => ({
  useRecoveryKit: (secondStepOn: boolean, hasPassword?: boolean) => {
    mocks.useRecoveryKit(secondStepOn, hasPassword);
    return {
      props: {
        kit: KIT,
        making: null,
        busy: false,
        secondStepOn,
        hasPassword,
        actions: {
          start: vi.fn(async () => undefined),
          cancel: vi.fn(),
          askProof: vi.fn(async () => true),
          confirm: vi.fn(async () => true),
          remove: vi.fn(async () => true),
        },
      },
      error: undefined,
    };
  },
}));
vi.mock('./useRotateKeys', () => ({
  useRotateKeys: (email: string, hasSecondStep: boolean, usesSecretKey?: boolean) => {
    mocks.useRotateKeys(email, hasSecondStep, usesSecretKey);
    return {
      props: {
        impact: undefined,
        blocked: null,
        twoStep: hasSecondStep,
        usesSecretKey,
        busy: false,
        progress: null,
        done: null,
        actions: {
          start: vi.fn(async () => true),
          askProof: vi.fn(async () => true),
          readdPasskey: vi.fn(async () => true),
          dismiss: vi.fn(),
        },
      },
      error: undefined,
    };
  },
}));
vi.mock('./useSignedWrites', () => ({
  useSignedWrites: (email: string, hasSecondStep: boolean, usesSecretKey?: boolean) => {
    mocks.useSignedWrites(email, hasSecondStep, usesSecretKey);
    return {
      props: {
        required: false,
        secondStep: hasSecondStep,
        usesSecretKey,
        busy: false,
        actions: {
          turnOn: vi.fn(async () => true),
          askProof: vi.fn(async () => true),
          turnOff: vi.fn(async () => true),
        },
      },
      error: undefined,
    };
  },
}));
vi.mock('./useDeleteAccount', () => ({
  useDeleteAccount: (email: string, hasSecondStep: boolean, _onGone: () => void, usesSecretKey?: boolean) => {
    mocks.useDeleteAccount(email, hasSecondStep, usesSecretKey);
    return {
      props: {
        email,
        secondStep: hasSecondStep,
        usesSecretKey,
        busy: false,
        actions: {
          askProof: vi.fn(async () => true),
          erase: vi.fn(async () => true),
        },
      },
      error: undefined,
    };
  },
}));

import Security from './Security';

const PASSWORDLESS_PROFILE: ProfileDto = {
  userId: 'u1',
  email: 'updated@example.org',
  name: 'Sam',
  sso: true,
  hasPassword: false,
  pendingEmail: null,
  twoStep: false,
  mail: false,
  secretKeyVersion: 0,
};

function openSecurity() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <I18nProvider>
      <QueryClientProvider client={client}>
        <Security />
      </QueryClientProvider>
    </I18nProvider>,
  );
}

describe('Security loading and profile guards', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.twoStepList.mockResolvedValue({ methods: [], recoveryCodes: false });
    mocks.passkeysList.mockResolvedValue([]);
    mocks.emergencyOverview.mockResolvedValue({ trustedContacts: [], grantors: [] });
    mocks.securityKeysList.mockResolvedValue({ keys: [] });
    mocks.stepKeys.current = [];
  });

  it('keeps actions disabled and shows no password proof while a passwordless profile is still loading', async () => {
    let resolveProfile: (profile: ProfileDto) => void = () => undefined;
    mocks.profileGet.mockImplementation(
      () =>
        new Promise<ProfileDto>((resolve) => {
          resolveProfile = resolve;
        }),
    );

    openSecurity();

    // Two-step list and passkeys resolved, but profile is still pending: stepsKnown stays false
    // and hasPassword stays undefined rather than defaulting to true.
    await waitFor(() => expect(mocks.twoStepList).toHaveBeenCalledOnce());
    await waitFor(() => expect(mocks.passkeysList).toHaveBeenCalledOnce());
    await waitFor(() => expect(screen.getByRole('button', { name: 'Set up' })).toBeDisabled());
    expect(screen.getByRole('button', { name: 'Add a passkey' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Remove' })).toBeDisabled();
    expect(mocks.useRecoveryKit).toHaveBeenLastCalledWith(false, undefined);
    expect(screen.queryByLabelText('Your master password, to prove it is you')).not.toBeInTheDocument();

    // Once the passwordless profile loads with a newer email, the page adopts profile.email and
    // still never shows a password proof.
    resolveProfile(PASSWORDLESS_PROFILE);
    await waitFor(() => expect(screen.getByText(/updated@example\.org/)).toBeInTheDocument());
    expect(mocks.useRotateKeys).toHaveBeenLastCalledWith('updated@example.org', false, false);
    expect(mocks.useSignedWrites).toHaveBeenLastCalledWith('updated@example.org', false, false);
    expect(mocks.useDeleteAccount).toHaveBeenLastCalledWith('updated@example.org', false, false);
    expect(mocks.useRecoveryKit).toHaveBeenLastCalledWith(false, false);

    await waitFor(() => expect(screen.getByRole('button', { name: 'Remove' })).toBeEnabled());
    await userEvent.setup({ delay: null }).click(screen.getByRole('button', { name: 'Remove' }));
    expect(screen.queryByLabelText('Your master password, to prove it is you')).not.toBeInTheDocument();
    expect(screen.queryByText(/Enter your master password/)).not.toBeInTheDocument();
  });

  it('offers a first master password only where the server says the account may have one', async () => {
    mocks.passkeysList.mockResolvedValue([{ id: 'p1', name: 'Laptop', createdAt: '2026-12-01T10:00:00Z' }]);
    mocks.profileGet.mockResolvedValue(PASSWORDLESS_PROFILE);
    const page = openSecurity();
    await waitFor(() => expect(screen.getByText(/updated@example\.org/)).toBeInTheDocument());
    await waitFor(() => expect(mocks.useRotateKeys).toHaveBeenLastCalledWith('updated@example.org', false, false));
    expect(screen.queryByRole('heading', { name: 'Master password' })).not.toBeInTheDocument();
    page.unmount();

    mocks.profileGet.mockResolvedValue({ ...PASSWORDLESS_PROFILE, canSetFirstPassword: true });
    openSecurity();
    expect(await screen.findByRole('heading', { name: 'Master password' })).toBeInTheDocument();
  });

  it('still counts the security keys in a browser whose second-step card reads none', async () => {
    mocks.stepKeys.current = undefined;
    mocks.securityKeysList.mockResolvedValue({ keys: [{ slot: 0, name: 'YubiKey' }] });
    mocks.profileGet.mockResolvedValue({ ...PASSWORDLESS_PROFILE, canSetFirstPassword: true });
    openSecurity();
    expect(await screen.findByRole('heading', { name: 'Master password' })).toBeInTheDocument();
    // It has a way to prove itself, so it is not told to add one first.
    expect(screen.queryByText(/Add a passkey or security key first/)).not.toBeInTheDocument();
  });

  it('shows the load error state and retries when the profile query fails', async () => {
    mocks.profileGet.mockRejectedValueOnce(new Error('profile unavailable'));
    mocks.profileGet.mockResolvedValueOnce(PASSWORDLESS_PROFILE);

    openSecurity();

    expect(
      await screen.findByText(/We could not read which second steps are on/),
    ).toBeInTheDocument();
    await userEvent.setup({ delay: null }).click(screen.getByRole('button', { name: 'Try again' }));
    await waitFor(() => expect(mocks.profileGet).toHaveBeenCalledTimes(2));
  });

  it('shows the load error state and retries when the passkeys query fails', async () => {
    mocks.profileGet.mockResolvedValue(PASSWORDLESS_PROFILE);
    mocks.passkeysList.mockRejectedValueOnce(new Error('passkeys unavailable'));
    mocks.passkeysList.mockResolvedValueOnce([]);

    openSecurity();

    expect(
      await screen.findByText(/We could not read which second steps are on/),
    ).toBeInTheDocument();
    await userEvent.setup({ delay: null }).click(screen.getByRole('button', { name: 'Try again' }));
    await waitFor(() => expect(mocks.passkeysList).toHaveBeenCalledTimes(2));
  });
});
