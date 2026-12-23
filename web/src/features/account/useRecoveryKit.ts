import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { createRecoveryKitApi } from '@/api/recoveryKit';
import { api } from '@/app/services';
import { vaultCrypto } from '@/crypto-port';
import { describeKitError } from './errors';
import type { RecoveryKitProps } from './RecoveryKitCard';
import { type PendingKit, confirmsPiece, keepKit, makeKit } from './recoveryKitModel';
import { useKeyProof } from './useKeyProof';
import { useRun } from './useRun';
import { useCanMail, useWireProof } from './useWireProof';

const kitApi = createRecoveryKitApi(api);

/** The Recovery Kit row of Account security: what the server holds, and the steps that change it. */
export function useRecoveryKit(secondStepOn: boolean, hasPassword?: boolean) {
  const queryClient = useQueryClient();
  const kit = useQuery({ queryKey: ['security', 'recovery-kit'], queryFn: () => kitApi.show() });
  const { run, pending, error, clearError } = useRun(describeKitError);
  const keyProof = useKeyProof(run);
  const wire = useWireProof();
  const canMail = useCanMail();
  const [making, setMaking] = useState<PendingKit | null>(null);
  const [mismatch, setMismatch] = useState(false);

  const refresh = () => queryClient.invalidateQueries({ queryKey: ['security', 'recovery-kit'] });

  const props: RecoveryKitProps = {
    kit: kit.isPending ? undefined : (kit.data ?? null),
    making: making ? { pieces: making.pieces, mismatch } : null,
    busy: pending,
    secondStepOn,
    hasPassword,
    keyProof,
    actions: {
      start: async () => {
        setMismatch(false);
        const made = await run(() => makeKit(vaultCrypto));
        if (made) setMaking(made);
      },
      cancel: () => {
        setMaking(null);
        setMismatch(false);
        clearError();
      },
      // Mail may be off or out of reach: then the master password, an authenticator code or the
      // recovery code is the proof, so a failed request is not an error on the screen.
      askProof: () =>
        canMail
          ? kitApi
              .proofRequest()
              .then(() => true)
              .catch(() => false)
          : Promise.resolve(false),
      // The confirmation is the person typing a piece back; only then does the server get the kit.
      confirm: async (typed, proof) => {
        if (!making) return false;
        if (!confirmsPiece(making, typed)) {
          setMismatch(true);
          return false;
        }
        setMismatch(false);
        const kept = await run(async () => keepKit(kitApi, making, proof === undefined ? undefined : await wire(proof)));
        await refresh();
        if (kept) setMaking(null);
        return kept !== undefined;
      },
      remove: async (proof) => {
        const done = await run(async () => kitApi.remove(await wire(proof)).then(() => true));
        await refresh();
        return done === true;
      },
    },
  };
  return { props, error };
}
