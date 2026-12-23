import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useRef, useState } from 'react';
import { ApiError, isApiError } from '@/api/errors';
import { createPasskeysApi } from '@/api/passkeys';
import { type RotationPlanDto, createRotationApi } from '@/api/rotation';
import { createSendsApi } from '@/api/sends';
import { api, session } from '@/app/services';
import { useSessionState } from '@/app/session';
import { type CryptoPort, vaultCrypto } from '@/crypto-port';
import '@/local/stores';
import { assertWithPasskeyAndPrf } from '@/lib/passkey';
import { decodeB64, encodeB64 } from '@/lib/b64url';
import { isOneOf } from '@/lib/kitPiece';
import { manifestKeeper } from '@/manifest/instance';
import { parseBundle, uuidBytes } from '@/sharing/bundle';
import { describeProfileError } from './profileErrors';
import { useWireProof } from './useWireProof';
import type { StepProof } from './ProofInput';
import type { RotateContact, RotateDone, RotateImpact, RotateKeysProps } from './RotateKeysCard';
import {
  type RotationDeps,
  type RotationProgress,
  readdPasskeyUnlock,
  RotationBlockedError,
  RotationCancelled,
  RotationPasswordError,
  RotationProofSpentError,
  RotationUnknownError,
  rotateKeys,
  rotationSession,
} from './rotationModel';
import { useKeyProof } from './useKeyProof';
import { useRun } from './useRun';
import type { Described } from './errors';

const rotationApi = createRotationApi(api);
const sendsApi = createSendsApi(api);
const passkeysApi = createPasskeysApi(api);
const planKey = ['security', 'rotation-plan'] as const;

/** What the person is told of a failure of the rotation: its own cases first. */
function describeRotation(error: unknown): Described {
  if (error instanceof RotationUnknownError) return describeProfileError(error.cause);
  if (error instanceof RotationPasswordError) return { id: 'profile.error.wrong' };
  if (error instanceof RotationBlockedError) {
    if (error.reason === 'spaces') return { id: 'security.rotate.blocked.spaces' };
    if (error.reason === 'federated') return { id: 'security.rotate.blocked.federated' };
    return { id: 'security.rotate.error.items' };
  }
  if (error instanceof RotationProofSpentError) return { id: 'security.rotate.error.proof' };
  if (isApiError(error, 'rotation-incomplete')) return { id: 'security.rotate.error.incomplete' };
  if (isApiError(error, 'rotation-federated')) return { id: 'security.rotate.blocked.federated' };
  if (isApiError(error, 'spaces-need-rekey')) return { id: 'security.rotate.blocked.spaces' };
  // With no password, the new keys would leave nothing that opens the vault.
  if (isApiError(error, 'last-way-in')) return { id: 'security.rotate.error.lastWayIn' };
  return describeProfileError(error);
}

/**
 * A rotation plan's emergency contacts, each with its fingerprint, worked out here, when its bundle
 * carries a valid self-signature (`granteeBundleSignature`), names the grant's grantee, and does
 * not belong to this account. One that does not is listed without a bundle: the rotation removes it,
 * and the person has to be told which.
 */
export async function verifiedRotationContacts(
  emergency: RotationPlanDto['emergency'],
  ownUserId: string | null,
  crypto: Pick<CryptoPort, 'verifyBundle' | 'fingerprint'>,
): Promise<RotateContact[]> {
  return Promise.all(
    emergency.map(async (grant): Promise<RotateContact> => {
      const listed = { id: grant.id, email: grant.granteeEmail ?? '' };
      const unverified: RotateContact = { ...listed, bundle: null, fingerprint: null };
      if (!grant.granteeId || !grant.granteeBundle || !grant.granteeBundleSignature) return unverified;
      if (ownUserId !== null && grant.granteeId === ownUserId) return unverified;
      let bundleBytes: Uint8Array;
      let sigBytes: Uint8Array;
      let granteeBytes: Uint8Array;
      try {
        bundleBytes = decodeB64(grant.granteeBundle);
        sigBytes = decodeB64(grant.granteeBundleSignature);
        granteeBytes = uuidBytes(grant.granteeId);
      } catch {
        return unverified;
      }
      const parsed = parseBundle(bundleBytes);
      if (!parsed || !parsed.accountId.every((byte, i) => byte === granteeBytes[i])) return unverified;
      if (!(await crypto.verifyBundle(bundleBytes, sigBytes))) return unverified;
      return { ...listed, bundle: grant.granteeBundle, fingerprint: await crypto.fingerprint(bundleBytes) };
    }),
  );
}

/** "Rotate account keys" on Account security: the plan the server gives, and the rotation itself. */
export function useRotateKeys(email: string, twoStep: boolean, usesSecretKey = false) {
  const queryClient = useQueryClient();
  const state = useSessionState(session);
  const plan = useQuery({
    queryKey: planKey,
    queryFn: () => rotationApi.plan(),
    retry: false,
    enabled: email !== '',
  });
  // Each emergency contact's fingerprint, worked out here only after verifying the bundle's self-signature.
  const contacts = useQuery({
    queryKey: ['security', 'rotation-contacts', plan.dataUpdatedAt, state.userId],
    enabled: plan.data !== undefined,
    queryFn: () => verifiedRotationContacts(plan.data?.emergency ?? [], state.userId, vaultCrypto),
  });
  const { run, pending, error } = useRun(describeRotation);
  const keyProof = useKeyProof(run);
  const wire = useWireProof();
  const [progress, setProgress] = useState<RotationProgress | null>(null);
  const [done, setDone] = useState<RotateDone | null>(null);
  /** The new kit, shown before the install, and what takes the person's answer back to it. */
  const [confirming, setConfirming] = useState<{
    pieces: string[];
    askProof: boolean;
    refused?: Described;
    answer: (given: { proof?: StepProof } | false) => void;
  } | null>(null);
  /** A kit was shown and the rotation ended without installing it. */
  const [kitUnused, setKitUnused] = useState(false);
  // Its own run: a key's touch on the kit screen must not end the rotation's own `busy`.
  const kitRun = useRun(describeRotation);
  const kitKeyProof = useKeyProof(kitRun.run);
  // Leaving the page answers the kit screen "no", so the rotation ends instead of waiting for ever.
  const left = useRef(false);
  const waiting = useRef<((given: false) => void) | null>(null);
  useEffect(() => {
    left.current = false;
    return () => {
      left.current = true;
      waiting.current?.(false);
    };
  }, []);
  const askProof = () =>
    api
      .send({ method: 'POST', path: '/kem/v1/account/two-factor/proof' })
      .then(() => true)
      .catch(() => false);
  /** The passkeys whose unlock the last rotation removed, with the credential to touch for each. */
  const [removed, setRemoved] = useState<Array<{ id: string; credentialId: string }>>([]);

  const planError = plan.error instanceof ApiError ? plan.error : undefined;
  const blocked: RotateKeysProps['blocked'] =
    planError?.slug === 'rotation-federated'
      ? 'federated'
      : (plan.data?.spaces ?? 0) > 0
        ? 'spaces'
        : null;
  const impact: RotateImpact | undefined = plan.data
    ? {
        contacts: contacts.data ?? [],
        passkeys: plan.data.passkeys.length,
        emergency: plan.data.emergency.length,
        asContact: plan.data.asContact.length,
        recovery: plan.data.recovery.length,
        hasKit: plan.data.kit !== null,
        hasPassword: plan.data.hasPassword,
      }
    : undefined;

  const props: RotateKeysProps = {
    impact,
    blocked,
    twoStep,
    usesSecretKey,
    keyProof,
    busy: pending,
    progress,
    done,
    confirming: confirming
      ? {
          pieces: confirming.pieces,
          askProof: confirming.askProof,
          ...(confirming.refused ? { refused: confirming.refused } : {}),
          ...(kitKeyProof ? { keyProof: kitKeyProof } : {}),
          ...(kitRun.error ? { keyError: kitRun.error } : {}),
          busy: kitRun.pending,
        }
      : null,
    kitUnused,
    actions: {
      confirmKit: (typed, proof) => {
        if (!confirming || !isOneOf(typed, confirming.pieces)) return false;
        confirming.answer(proof === undefined ? {} : { proof });
        return true;
      },
      cancelKit: () => confirming?.answer(false),
      askProof,
      dismiss: () => setDone(null),
      readdPasskey: async (id, proof) => {
        const target = removed.find((passkey) => passkey.id === id);
        if (!target) return false;
        const kept = await run(async () => {
          // The proof is built only after the passkey touch succeeds, since a login state works once.
          await readdPasskeyUnlock(
            { api: passkeysApi, crypto: vaultCrypto, assert: assertWithPasskeyAndPrf },
            target,
            proof === undefined ? undefined : () => wire(proof),
          );
          return true;
        });
        if (kept) await queryClient.invalidateQueries({ queryKey: ['security', 'passkeys'] });
        return kept === true;
      },
      start: async ({ password, secretKey, makeKit, emergencyKeep, proof }) => {
        const { userId, deviceId } = state;
        if (!userId || !deviceId) return false;
        // The new Recovery Kit's pieces exist only here: kept from the moment the server has the keys,
        // so a failure after that, in this browser, does not lose them.
        const installed: { kit: { kitId: string; pieces: string[] } | null; seen: boolean } = {
          kit: null,
          seen: false,
        };
        // The kit the person was shown and may have saved, installed or not.
        const shown: { kit: { kitId: string; pieces: string[] } | null; unknown: boolean } = {
          kit: null,
          unknown: false,
        };
        setKitUnused(false);
        const needsKey = plan.data?.hasPassword === false;
        const deps: RotationDeps = {
          api: {
            ...rotationApi,
            prelogin: api.prelogin,
            ...(api.preloginInfo ? { preloginInfo: api.preloginInfo } : {}),
            opaqueStart: api.opaqueStart,
            sync: api.sync,
          },
          sends: sendsApi,
          crypto: vaultCrypto,
          userId,
          deviceId,
          manifest: (items) => manifestKeeper.rotationManifest(items),
          confirmKit: ({ kitId, pieces, refused }) =>
            new Promise<false | { proof?: StepProof }>((resolve) => {
              if (left.current) {
                resolve(false);
                return;
              }
              shown.kit = { kitId, pieces };
              const answer = (given: { proof?: StepProof } | false) => {
                waiting.current = null;
                setConfirming(null);
                resolve(given);
              };
              waiting.current = answer;
              // The code is mailed once the screen that asks for it is up.
              if (twoStep && !needsKey) void askProof();
              kitRun.clearError();
              setConfirming({
                pieces,
                askProof: twoStep || needsKey,
                ...(refused !== undefined ? { refused: describeRotation(refused) } : {}),
                answer,
              });
            }),
          onInstalled: ({ kit }) => {
            installed.kit = kit;
            installed.seen = true;
          },
          // The new security stamp ends this device's tokens with the install: it carries on with
          // the ones it is given, and nothing ends the session while the two are changed over.
          session: rotationSession(api, session),
        };
        setProgress({ phase: 'plan', done: 0, total: 1 });
        const result = await run(() =>
          rotateKeys(
            deps,
            {
              email,
              password,
              ...(secretKey !== undefined ? { secretKey } : {}),
              makeKit,
              emergencyKeep,
              ...(proof !== undefined ? { proof } : {}),
            },
            setProgress,
          ).catch((caught: unknown) => {
            // Cancelled at the kit: nothing was installed, and there is nothing to report.
            if (caught instanceof RotationCancelled) return undefined;
            if (caught instanceof RotationUnknownError) shown.unknown = true;
            throw caught;
          }),
        );
        setProgress(null);
        if (!result) {
          if (installed.seen) {
            // The server has the new keys and this browser could not finish: the other devices are
            // signed out and this one signs in again. Show the kit, which nothing else holds.
            setDone({
              fingerprint: '',
              failed: true,
              kit: installed.kit,
              removed: { passkeys: [], emergency: 0, recovery: 0 },
              passkeys: [],
            });
          } else if (shown.kit && shown.unknown) {
            // The server may have the new keys: the pieces stay on screen beside saying so.
            setDone({
              fingerprint: '',
              failed: true,
              unknown: true,
              kit: shown.kit,
              removed: { passkeys: [], emergency: 0, recovery: 0 },
              passkeys: [],
            });
          } else if (shown.kit) {
            setKitUnused(true);
          }
          return false;
        }
        // This tab's reload copy is for the old key version: make it again, or the next reload asks.
        try {
          const sealed = await vaultCrypto.deviceCopySeal(userId, deviceId, result.keyVersion, session.tabId());
          // Locked meanwhile: a copy kept now would open the vault again after a reload.
          if (session.getState().status === 'unlocked') {
            session.sealedRoot.set({ sealed: encodeB64(sealed), keyVersion: result.keyVersion });
          }
        } catch {
          session.sealedRoot.clear();
        }
        // The install stored a list the new key signed. Should it not have (none could be made),
        // the next is signed now, listing the re-encrypted items.
        try {
          await manifestKeeper.wrote(result.rewritten);
          await manifestKeeper.flush();
        } catch {
          // The keeper shows a failed publish itself, and tries again after the next write.
        }
        setRemoved(result.removed.passkeys);
        const names = new Map<string, string>();
        try {
          for (const passkey of await passkeysApi.list()) names.set(passkey.id, passkey.name);
        } catch {
          // Without the names the list says "Passkey".
        }
        setDone({
          fingerprint: result.fingerprint,
          kit: result.kit,
          removed: result.removed,
          passkeys: result.removed.passkeys.map((passkey) => ({
            id: passkey.id,
            name: names.get(passkey.id) ?? 'Passkey',
          })),
        });
        await queryClient.invalidateQueries();
        return true;
      },
    },
  };
  return { props, error };
}
