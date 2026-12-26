import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useNavigate } from '@tanstack/react-router';
import { useRef, useState } from 'react';
import { createEmergencyApi, type EmergencyKind, type GrantViewDto } from '@/api/emergency';
import { crypto as keyWorker } from '@/crypto';
import { createPasskeysApi } from '@/api/passkeys';
import { createProfileApi } from '@/api/profile';
import { createSecondStepsApi, createTwoStepApi, enabledMethods } from '@/api/twoStep';
import { signOut } from '@/app/actions';
import { api, hostOf, session, configQuery } from '@/app/services';
import { useSessionState } from '@/app/session';
import { useT } from '@/i18n';
import { vaultCrypto } from '@/crypto-port';
import { decodeB64 } from '@/lib/b64url';
import { passkeysAvailable } from '@/lib/passkey';
import { type PreparedPasskey, preparePasskey } from '@/lib/webauthn';
import { type Fingerprint, checkedFingerprint } from '@/sharing/bundle';
import { sharingCrypto } from '@/sharing/crypto';
import type { EmergencyConfirmState } from './EmergencyCard';
import { bundleIsGranteesOwn, confirmEmergencyContact } from './emergencyModel';
import { EmergencyVault } from './EmergencyVault';
import { passwordlessKind } from './passwordless';
import type { ReleasedGrant } from './emergencyVault';
import { useDeleteAccount } from './useDeleteAccount';
import { useFirstPassword } from './useFirstPassword';
import { useRecoveryKit } from './useRecoveryKit';
import { useRotateKeys } from './useRotateKeys';
import { useRun } from './useRun';
import { useSecondSteps } from './useSecondSteps';
import { useSignedWrites } from './useSignedWrites';
import { SecurityView, type TotpState } from './SecurityView';
import { ProofMailProvider, ProofSecretKeyProvider } from './proofMail';
import { useCanMail, useWireProof } from './useWireProof';

const emergencyApi = createEmergencyApi(api);
const passkeysApi = createPasskeysApi(api);
const twoStepApi = createTwoStepApi(api);
const secondStepsApi = createSecondStepsApi(api);
const profileApi = createProfileApi(api);

/** How long a made passkey is kept for another try: the server's registration lasts five minutes. */
const PREPARED_PASSKEY_MS = 4 * 60 * 1000;

export default function Security() {
  const t = useT();
  const queryClient = useQueryClient();
  const state = useSessionState(session);
  const config = useQuery(configQuery);
  const email = state.email ?? '';
  const twoStepList = useQuery({
    queryKey: ['security', 'methods', email],
    queryFn: () => twoStepApi.list(),
    enabled: email !== '',
  });
  const methods = twoStepList.data ? enabledMethods(twoStepList.data) : undefined;
  const passkeys = useQuery({ queryKey: ['security', 'passkeys'], queryFn: () => passkeysApi.list() });
  // Whether the account has a master password: an SSO or passkey-only account has none to prove with.
  const profile = useQuery({
    queryKey: ['profile'],
    queryFn: () => profileApi.get(),
    staleTime: 60_000,
    enabled: email !== '',
  });
  const hasPassword = profile.data?.hasPassword;
  const passkeyRun = useRun();
  // The passkey made for the proof being asked for, so a wrong code is retried without the
  // authenticator being touched again.
  const preparedPasskey = useRef<{ made: PreparedPasskey; at: number } | null>(null);
  // From the account's private keys, which this browser opened when it unlocked, not from the server.
  const fingerprint = useQuery({
    queryKey: ['own-fingerprint'],
    queryFn: () => vaultCrypto.ownFingerprint(),
    staleTime: Number.POSITIVE_INFINITY,
    retry: false,
  });
  // Always read again: the banner keeps a copy that may be from before someone named this person.
  const overview = useQuery({ queryKey: ['security', 'emergency'], queryFn: () => emergencyApi.overview(), refetchOnMount: 'always' });
  const [totp, setTotp] = useState<TotpState>({ open: false, enrol: undefined });
  const totpRun = useRun();
  const { run, pending, error } = useRun();
  const canMail = useCanMail();
  const wire = useWireProof();
  // Whether any second step is on, as the server lists them: the master password is a proof only
  // while none is. Until the list is read, one is assumed.
  const secondStepOn = methods === undefined || methods.length > 0;
  const secondSteps = useSecondSteps(twoStepList.data?.recoveryCodes, methods?.includes('totp') ?? false, secondStepOn);
  // The server asks a fresh proof to add a passkey, a security key or a second step, always: the
  // master password while no second step is on, else a proof of one. Only an account with nothing
  // to prove with (no password, no second step, no key or passkey) is let through.
  const proofNeeded =
    secondStepOn ||
    hasPassword !== false ||
    (passkeys.data?.length ?? 0) > 0 ||
    (secondSteps.props.securityKeys?.length ?? 0) > 0;
  const passwordProof = !secondStepOn && hasPassword === true;
  // No password and no second step: a passkey or key is all there is, and its answer is the proof.
  const keyOnly = !secondStepOn && hasPassword === false;
  // Nothing to prove it with at all: no password, no second step, no passkey or key. The server then
  // adds a first passkey on a fresh session and no second step, so those wait, with a hint.
  const passkeyFirst =
    !secondStepOn &&
    hasPassword === false &&
    passkeys.data !== undefined &&
    passkeys.data.length === 0 &&
    secondSteps.props.securityKeys !== undefined &&
    secondSteps.props.securityKeys.length === 0;
  const recoveryKit = useRecoveryKit(secondStepOn, hasPassword);
  // Wait until the second steps, profile (hasPassword) and passkeys are all loaded before
  // choosing a proof method or enabling actions that depend on them.
  const stepsKnown =
    methods !== undefined && profile.data !== undefined && passkeys.data !== undefined;
  const hasSecondStep = (methods?.length ?? 0) > 0;
  const accountEmail = profile.data?.email ?? state.email ?? '';
  const usesSecretKey = (profile.data?.secretKeyVersion ?? 0) >= 1;
  const rotation = useRotateKeys(accountEmail, hasSecondStep, usesSecretKey);
  // A browser with no WebAuthn can use no key and the card of the second steps reads none, but it
  // must still be known that there is one: else an account whose way in is a security key is sent to
  // single sign-on, which the server refuses for it.
  const hiddenKeys = useQuery({
    queryKey: ['security', 'security-keys'],
    queryFn: () => secondStepsApi.securityKeys().then((r) => r.keys),
    enabled:
      hasPassword === false &&
      secondSteps.props.securityKeys === undefined &&
      secondSteps.props.securityKeysAvailable === false,
  });
  const securityKeys = secondSteps.props.securityKeys ?? hiddenKeys.data;
  // With no password, deleting the account and clearing signed writes prove by a key, or by a fresh
  // single sign-on where there is none. Both lists have to be read to know which.
  const passwordless = passwordlessKind(hasPassword, (passkeys.data?.length ?? 0) + (securityKeys?.length ?? 0));
  const keysUnknown = hasPassword === false && securityKeys === undefined;
  // Only where the server says so, and once the keys are known, so the card can say whether there is one to prove with.
  const firstPassword = useFirstPassword(
    profile.data?.canSetFirstPassword === true && stepsKnown && !keysUnknown ? passwordless : undefined,
    usesSecretKey,
    accountEmail,
  );
  const signedWrites = useSignedWrites(accountEmail, hasSecondStep, usesSecretKey, passwordless);
  const navigate = useNavigate();
  const deleteAccount = useDeleteAccount(
    accountEmail,
    hasSecondStep,
    () => void navigate({ to: '/sign-in', state: { deleted: true } }),
    usesSecretKey,
    passwordless,
  );
  const loadFailed =
    twoStepList.isError || secondSteps.loadFailed || profile.isError || passkeys.isError;
  const [confirming, setConfirming] = useState<EmergencyConfirmState | null>(null);
  // A released key, still sealed to this account: the view opens it in the worker.
  const [released, setReleased] = useState<(ReleasedGrant & { grantor: string; kind: EmergencyKind }) | null>(null);

  async function change<T>(action: () => Promise<T>): Promise<T | undefined> {
    const result = await run(action);
    await queryClient.invalidateQueries({ queryKey: ['security', 'emergency'] });
    return result;
  }

  async function changePasskeys<T>(action: () => Promise<T>): Promise<T | undefined> {
    const result = await passkeyRun.run(action);
    await queryClient.invalidateQueries({ queryKey: ['security', 'passkeys'] });
    return result;
  }

  async function startConfirm(view: GrantViewDto) {
    setConfirming({ view, fingerprint: undefined });
    let fingerprint: Fingerprint | null = null;
    try {
      const keys = view.contactKeys;
      // A bundle that isn't signed by its own key, or isn't the grantee's, gets no fingerprint to
      // compare: nothing is sealed to it.
      fingerprint =
        keys &&
        bundleIsGranteesOwn(view) &&
        (await vaultCrypto.verifyBundle(decodeB64(keys.publicBundle), decodeB64(keys.bundleSignature)))
          ? await checkedFingerprint(decodeB64(keys.publicBundle), (bundle) => vaultCrypto.fingerprint(bundle))
          : null;
    } catch {
      fingerprint = null;
    }
    setConfirming({ view, fingerprint });
  }

  return (
    <ProofMailProvider value={canMail}>
      <ProofSecretKeyProvider value={usesSecretKey}>
        <SecurityView
        email={accountEmail}
        hasPassword={hasPassword}
        host={hostOf(config.data?.domain)}
        methods={methods}
        totp={totp}
        busy={
          pending ||
          totpRun.pending ||
          passkeyRun.pending ||
          secondSteps.props.busy ||
          recoveryKit.props.busy ||
          rotation.props.busy ||
          deleteAccount.props.busy ||
          signedWrites.props.busy ||
          firstPassword.card?.busy === true ||
          !stepsKnown
        }
        loadFailed={
          loadFailed
            ? {
                retry: () => {
                  if (twoStepList.isError) void twoStepList.refetch();
                  if (profile.isError) void profile.refetch();
                  if (passkeys.isError) void passkeys.refetch();
                  secondSteps.retry();
                },
              }
            : undefined
        }
        error={
          error ??
          passkeyRun.error ??
          secondSteps.error ??
          recoveryKit.error ??
          firstPassword.error ??
          rotation.error ??
          signedWrites.error ??
          deleteAccount.error
        }
        ownFingerprint={fingerprint.data}
        firstPassword={firstPassword.card}
        awaitsAdmin={profile.data?.awaitsAdmin}
        proofNeeded={proofNeeded}
        passwordProof={passwordProof}
        keyOnly={keyOnly}
        passkeyFirst={passkeyFirst}
        onChangePassword={() => void navigate({ to: '/profile' })}
        onSignInAgain={() => void signOut().then(() => navigate({ to: '/sign-in' }))}
        secondSteps={{
          ...secondSteps.props,
          proofNeeded,
          hasPassword: hasPassword === true,
          passkeyFirst,
          busy: secondSteps.props.busy || !stepsKnown,
        }}
        recoveryKit={{ ...recoveryKit.props, busy: recoveryKit.props.busy || !stepsKnown }}
        rotateKeys={{ ...rotation.props, busy: rotation.props.busy || !stepsKnown }}
        signedWrites={{ ...signedWrites.props, busy: signedWrites.props.busy || !stepsKnown || keysUnknown }}
        deleteAccount={{ ...deleteAccount.props, busy: deleteAccount.props.busy || !stepsKnown || keysUnknown }}
        totpError={totpRun.error}
        onTurnOffTotp={async (proof) => {
          const done = await totpRun.run(async () => api.totpOff(await wire(proof)).then(() => true));
          await Promise.all([
            queryClient.invalidateQueries({ queryKey: ['security', 'methods'] }),
            queryClient.invalidateQueries({ queryKey: ['security', 'setup'] }),
          ]);
          return done === true;
        }}
        onStartTotp={() => {
          setTotp({ open: true, enrol: undefined });
          // Beside another second step that is on, adding the app asks for a mailed code too.
          if (methods?.some((m) => m !== 'totp')) void secondSteps.props.actions.askProof();
          void totpRun.run(() => api.totpEnrol()).then((enrol) => {
            if (enrol) setTotp({ open: true, enrol });
          });
        }}
        onCancelTotp={() => setTotp({ open: false, enrol: undefined })}
        onConfirmTotp={async (code, proof) => {
          const done = await totpRun.run(async () =>
            api.totpConfirm(code, proof === undefined ? undefined : await wire(proof)).then(() => true),
          );
          if (!done) return false;
          setTotp({ open: false, enrol: undefined });
          await queryClient.invalidateQueries({ queryKey: ['security', 'methods'] });
          return true;
        }}
        passkeys={
          passkeysAvailable()
            ? {
                passkeys: passkeys.data,
                busy: passkeyRun.pending || !stepsKnown,
                // A passkey signs in without the second step, so it is added (and removed) on a fresh proof.
                proofNeeded,
                passwordProof,
                keyOnly,
                keyProof: secondSteps.props.keyProof,
                // A code is mailed only beside a second step other than the app, as for the app itself.
                mailsCode: canMail && (methods?.some((m) => m !== 'totp') ?? false),
                onAskProof: () => void secondSteps.props.actions.askProof(),
                onCancel: () => {
                  preparedPasskey.current = null;
                },
                onAdd: (proof) =>
                  changePasskeys(async () => {
                    // The proof is asked for first; the passkey is made once and stored again with a new
                    // proof if the server refuses the one given.
                    let held = preparedPasskey.current;
                    if (!held || Date.now() - held.at > PREPARED_PASSKEY_MS) {
                      held = {
                        made: await preparePasskey({ passkeys: passkeysApi, crypto: vaultCrypto }),
                        at: Date.now(),
                      };
                      preparedPasskey.current = held;
                    }
                    try {
                      const added = await held.made.register(
                        t('security.passkeys.defaultName'),
                        proof === undefined ? undefined : await wire(proof),
                      );
                      preparedPasskey.current = null;
                      return added;
                    } catch (error) {
                      // Without a proof there is nothing to retry: the server used the registration up.
                      if (proof === undefined) preparedPasskey.current = null;
                      throw error;
                    }
                  }).then((added) => added !== undefined),
                onRemove: (id, proof) =>
                  changePasskeys(async () => {
                    await passkeysApi.remove(id, await wire(proof));
                    return true;
                  }).then((done) => done === true),
              }
            : undefined
        }
        emergency={{
          trustedContacts: overview.data?.trustedContacts,
          mailConfigured: overview.data?.mailConfigured,
          grantors: overview.data?.grantors,
          confirming,
          released,
          releasedVault: released ? (
            <EmergencyVault
              key={released.grantId}
              grant={released}
              api={emergencyApi}
              crypto={keyWorker}
              onClose={() => setReleased(null)}
            />
          ) : undefined,
          keyProof: secondSteps.props.keyProof,
          passwordProof,
          askProof: () => void secondSteps.props.actions.askProof(),
          cryptoAvailable: sharingCrypto.available,
          busy: pending || !stepsKnown,
          actions: {
            invite: (input) => change(() => emergencyApi.invite(input)).then((made) => made !== undefined),
            revoke: (id) => void change(() => emergencyApi.revoke(id).then(() => true)),
            startConfirm: (view) => void startConfirm(view),
            cancelConfirm: () => setConfirming(null),
            confirm: () => {
              const current = confirming;
              if (!current?.fingerprint) return;
              const view = current.view;
              const fingerprint = current.fingerprint;
              void change(() =>
                confirmEmergencyContact(
                  { api: emergencyApi, crypto: sharingCrypto, keyVersion: () => vaultCrypto.ownKeyVersion() },
                  view,
                  fingerprint,
                ),
              ).then((done) => {
                if (done) setConfirming(null);
              });
            },
            approve: (id, proof) =>
              change(async () => emergencyApi.approve(id, await wire(proof))).then((done) => done !== undefined),
            reject: (id) => void change(() => emergencyApi.reject(id)),
            accept: (id) => void change(() => emergencyApi.accept(id)),
            initiate: (id) => void change(() => emergencyApi.initiate(id)),
            getKey: (id) =>
              void change(() => emergencyApi.key(id)).then((release) => {
                if (!release) return;
                const view = overview.data?.grantors.find((g) => g.grant.id === id);
                setReleased({
                  grantId: id,
                  grantorId: release.grantorId,
                  sealedKey: release.sealedKey,
                  grantor: view?.grantorEmail ?? release.grantorId,
                  kind: release.kind,
                });
              }),
          },
        }}
      />
      </ProofSecretKeyProvider>
    </ProofMailProvider>
  );
}
