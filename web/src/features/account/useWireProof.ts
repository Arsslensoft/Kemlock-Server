import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useCallback } from 'react';
import { createProfileApi } from '@/api/profile';
import { createSecondStepsApi, type Proof } from '@/api/twoStep';
import { api } from '@/app/services';
import { vaultCrypto } from '@/crypto-port';
import type { UiProof } from './ProofInput';
import { wireProof } from './proofWire';

const stepsApi = createSecondStepsApi(api);
const profileApi = createProfileApi(api);
const profileKey = ['profile'] as const;

/**
 * Makes what a screen holds for a proof into the wire proof, right before the request that uses it.
 * A password is turned into a fresh OPAQUE login for the account's address as the server holds it
 * (the profile's), not the one the session was opened with, which a change of address leaves behind.
 */
export function useWireProof(): (proof: UiProof) => Promise<Proof> {
  const queryClient = useQueryClient();
  return useCallback(
    async (proof) => {
      const email =
        typeof proof === 'object' && 'masterPassword' in proof
          ? (await queryClient.fetchQuery({ queryKey: profileKey, queryFn: () => profileApi.get(), staleTime: 60_000 })).email
          : '';
      return wireProof({ api, crypto: vaultCrypto }, email, proof);
    },
    [queryClient],
  );
}

/** Whether this server can mail a code: true until the server's setup says it can't. */
export function useCanMail(): boolean {
  const setup = useQuery({ queryKey: ['security', 'setup'], queryFn: () => stepsApi.setup() });
  return setup.data?.emailOffered !== false;
}
