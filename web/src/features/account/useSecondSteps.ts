import { useQuery, useQueryClient } from '@tanstack/react-query';
import { createSecondStepsApi } from '@/api/twoStep';
import { api } from '@/app/services';
import { useT } from '@/i18n';
import { passkeysAvailable } from '@/lib/passkey';
import type { SecondStepsProps } from './SecondStepsCard';
import { useKeyProof } from './useKeyProof';
import { useRun } from './useRun';
import { useWireProof } from './useWireProof';
import { createSecurityKey } from '@/lib/webauthn';

const stepsApi = createSecondStepsApi(api);

/** The second steps beyond an authenticator app and passkeys: what they read and how they change. */
export function useSecondSteps(hasRecoveryCode: boolean | undefined, totpOn = false, secondStepOn?: boolean) {
  const t = useT();
  const queryClient = useQueryClient();
  const setup = useQuery({ queryKey: ['security', 'setup'], queryFn: () => stepsApi.setup() });
  const keys = useQuery({
    queryKey: ['security', 'security-keys'],
    queryFn: () => stepsApi.securityKeys().then((r) => r.keys),
    enabled: passkeysAvailable(),
  });
  const { run, pending, error } = useRun();
  const keyProof = useKeyProof(run);
  const wire = useWireProof();
  // Where the server can't mail, nothing is asked for: the password, a code of the app or the
  // recovery code is the proof.
  const canMail = setup.data?.emailOffered !== false;
  // A read that failed is said, with a way to try again: its rows can't show their status.
  const loadFailed = setup.isError || (passkeysAvailable() && keys.isError);
  function retry() {
    if (setup.isError) void setup.refetch();
    if (passkeysAvailable() && keys.isError) void keys.refetch();
  }

  // A change refreshes everything a method touches: the list of methods, what was set up, the keys.
  async function change(action: () => Promise<unknown>): Promise<boolean> {
    const done = await run(() => action().then(() => true));
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: ['security', 'setup'] }),
      queryClient.invalidateQueries({ queryKey: ['security', 'security-keys'] }),
      queryClient.invalidateQueries({ queryKey: ['security', 'methods'] }),
    ]);
    return done === true;
  }

  const props: SecondStepsProps = {
    setup: setup.data,
    securityKeys: passkeysAvailable() ? keys.data : undefined,
    securityKeysAvailable: passkeysAvailable(),
    hasRecoveryCode,
    totpOn,
    secondStepOn,
    busy: pending,
    keyProof,
    actions: {
      addSecurityKey: (name, proof) =>
        change(async () => {
          const options = await stepsApi.securityKeyOptions();
          const credential = await createSecurityKey(options);
          return stepsApi.securityKeyConfirm(
            name || t('security.webauthn.defaultName'),
            credential,
            proof === undefined ? undefined : await wire(proof),
          );
        }),
      // Quiet: mail may be off or out of reach, and then the person has another proof to give, so a
      // failed request is not an error on the screen.
      askProof: () =>
        canMail
          ? stepsApi
              .proofRequest()
              .then(() => true)
              .catch(() => false)
          : Promise.resolve(false),
      removeSecurityKey: (slot, proof) => change(async () => stepsApi.securityKeyRemove(slot, await wire(proof))),
      emailBegin: (address) => change(() => stepsApi.emailBegin(address)),
      emailConfirm: (address, code, proof) =>
        change(async () => stepsApi.emailConfirm(address, code, proof === undefined ? undefined : await wire(proof))),
      emailOff: (proof) => change(async () => stepsApi.emailOff(await wire(proof))),
      yubikeySet: (otps, nfc, proof) =>
        change(async () => stepsApi.yubikeySet(otps, nfc, proof === undefined ? undefined : await wire(proof))),
      yubikeyOff: (proof) => change(async () => stepsApi.yubikeyOff(await wire(proof))),
      duoSet: (input, proof) =>
        change(async () => stepsApi.duoSet(input, proof === undefined ? undefined : await wire(proof))),
      duoOff: (proof) => change(async () => stepsApi.duoOff(await wire(proof))),
      showRecoveryCode: async (proof) => {
        const code = await run(async () => stepsApi.recoveryCode(await wire(proof)));
        // The server makes the code first when the account has none: the list says it has one now.
        if (code) await queryClient.invalidateQueries({ queryKey: ['security', 'methods'] });
        return code;
      },
    },
  };
  return { props, error, loadFailed, retry };
}
