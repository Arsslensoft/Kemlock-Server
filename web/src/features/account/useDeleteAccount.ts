import { createEraseAccountApi } from '@/api/eraseAccount';
import { signOut } from '@/app/actions';
import { api } from '@/app/services';
import { vaultCrypto } from '@/crypto-port';
import type { DeleteAccountProps } from './DeleteAccountCard';
import { deleteAccount } from './deleteAccountModel';
import type { Passwordless } from './passwordless';
import { useKeyProof } from './useKeyProof';
import { useRun } from './useRun';
import { useCanMail } from './useWireProof';

const eraseApi = createEraseAccountApi(api);

/**
 * The delete-account card of Account security. `secondStep` is whether a second step is on, which
 * asks a fresh proof beside the password. `onGone` runs once the server has erased the account and
 * the session is over: the page sends the person to the sign-in screen.
 */
export function useDeleteAccount(
  email: string,
  secondStep: boolean,
  onGone: () => void,
  usesSecretKey = false,
  passwordless?: Passwordless,
) {
  const { run, pending, error } = useRun();
  const keyProof = useKeyProof(run);
  const canMail = useCanMail();

  const props: DeleteAccountProps = {
    email,
    secondStep,
    usesSecretKey,
    passwordless,
    busy: pending,
    keyProof,
    actions: {
      askProof: () =>
        canMail
          ? eraseApi
              .proofRequest()
              .then(() => true)
              .catch(() => false)
          : Promise.resolve(false),
      erase: async (typed, password, proof, secretKey) => {
        const done = await run(() =>
          deleteAccount(
            {
              api: {
                erase: eraseApi.erase,
                prelogin: api.prelogin,
                ...(api.preloginInfo ? { preloginInfo: api.preloginInfo } : {}),
                opaqueStart: api.opaqueStart,
              },
              crypto: vaultCrypto,
              signOut: () => signOut({ server: false }),
            },
            { email, typed, password, secretKey, proof, secondStep, passwordless },
          ),
        );
        if (done) onGone();
        return done === true;
      },
    },
  };
  return { props, error };
}
