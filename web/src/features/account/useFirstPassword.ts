import { useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { isApiError } from '@/api/errors';
import { createProfileApi } from '@/api/profile';
import { api } from '@/app/services';
import { vaultCrypto } from '@/crypto-port';
import type { Described } from './errors';
import type { FirstPasswordCardProps } from './FirstPasswordCard';
import type { Passwordless } from './passwordless';
import { describeProfileError } from './profileErrors';
import { setFirstPassword } from './profileModel';
import { useKeyProof } from './useKeyProof';
import { useRun } from './useRun';

const profileApi = createProfileApi(api);

/** `no-password` here means the server does not give this account one. */
export function describeFirstPasswordError(error: unknown): Described {
  if (isApiError(error, 'no-password')) return { id: 'security.firstPassword.refused' };
  return describeProfileError(error);
}

/**
 * The first master password of an account that has none. `card` is undefined where there is
 * nothing to show: the account has a password and none was just set here.
 */
export function useFirstPassword(passwordless: Passwordless | undefined, usesSecretKey: boolean, email: string) {
  const queryClient = useQueryClient();
  const { run, pending, error } = useRun(describeFirstPasswordError);
  const keyProof = useKeyProof(run);
  const [done, setDone] = useState(false);

  const card: FirstPasswordCardProps | undefined =
    passwordless === undefined && !done
      ? undefined
      : {
          done,
          hasKey: passwordless === 'key',
          usesSecretKey,
          email,
          keyProof,
          busy: pending,
          set: async (password, proof, secretKey) => {
            const set = await run(() =>
              setFirstPassword(
                {
                  api: {
                    ...profileApi,
                    prelogin: api.prelogin,
                    ...(api.preloginInfo ? { preloginInfo: api.preloginInfo } : {}),
                    opaqueStart: api.opaqueStart,
                  },
                  crypto: vaultCrypto,
                },
                { password, proof, ...(secretKey !== undefined ? { secretKey } : {}) },
              ).then(() => true),
            );
            if (!set) return false;
            setDone(true);
            // The page's other proofs ask for the password from here on.
            await queryClient.invalidateQueries({ queryKey: ['profile'] });
            return true;
          },
        };
  return { card, error };
}
