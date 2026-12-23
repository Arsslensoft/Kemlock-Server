import { useQuery, useQueryClient } from '@tanstack/react-query';
import { isApiError } from '@/api/errors';
import { createEraseAccountApi } from '@/api/eraseAccount';
import { createOwnerSigningApi } from '@/api/ownerSigning';
import { api, session } from '@/app/services';
import { useSessionState } from '@/app/session';
import { vaultCrypto } from '@/crypto-port';
import { type Described, describeAccountError } from './errors';
import type { SignedWritesProps } from './SignedWritesCard';
import { clearSignedWrites, ownVault, requireSignedWrites } from './signedWritesModel';
import type { Passwordless } from './passwordless';
import { useKeyProof } from './useKeyProof';
import { useRun } from './useRun';
import { useCanMail } from './useWireProof';

const owners = createOwnerSigningApi(api);
const eraseApi = createEraseAccountApi(api);

/** `sign-in-again` elsewhere is about a first passkey; here it is turning signed writes off. */
export function describeSignedWritesError(error: unknown): Described {
  if (isApiError(error, 'sign-in-again')) return { id: 'security.signed.signInAgain' };
  return describeAccountError(error);
}

/** The signed-writes card of Account security. `secondStep` is whether a second step is on. */
export function useSignedWrites(
  email: string,
  secondStep: boolean,
  usesSecretKey = false,
  passwordless?: Passwordless,
) {
  const queryClient = useQueryClient();
  const userId = useSessionState(session).userId;
  const state = useQuery({
    queryKey: ['security', 'signed-writes', userId],
    queryFn: () => owners.required(ownVault(userId ?? '')),
    enabled: userId != null,
  });
  const { run, pending, error } = useRun(describeSignedWritesError);
  const keyProof = useKeyProof(run);
  const canMail = useCanMail();
  const refresh = () => queryClient.invalidateQueries({ queryKey: ['security', 'signed-writes'] });
  const wiring = {
    api: {
      require: owners.require,
      clear: owners.clear,
      prelogin: api.prelogin,
      ...(api.preloginInfo ? { preloginInfo: api.preloginInfo } : {}),
      opaqueStart: api.opaqueStart,
    },
    crypto: vaultCrypto,
  };

  const props: SignedWritesProps = {
    required: state.isPending ? undefined : (state.data ?? false),
    secondStep,
    usesSecretKey,
    passwordless,
    busy: pending,
    keyProof,
    actions: {
      turnOn: async () => {
        if (userId == null) return false;
        const done = await run(() => requireSignedWrites(wiring, userId).then(() => true));
        await refresh();
        return done === true;
      },
      askProof: () =>
        canMail
          ? eraseApi
              .proofRequest()
              .then(() => true)
              .catch(() => false)
          : Promise.resolve(false),
      turnOff: async (password, proof, secretKey) => {
        if (userId == null) return false;
        const done = await run(() =>
          clearSignedWrites(wiring, { userId, email, password, secretKey, proof, secondStep, passwordless }),
        );
        await refresh();
        return done === true;
      },
    },
  };
  return { props, error };
}
