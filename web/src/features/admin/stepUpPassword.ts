// The step-up by master password: the admin's own OPAQUE login, run again against `step-up/password/*`.
// It is the way in for an admin whose second step is a mailed code, which the step-up does not take:
// the mail is often open on the same computer, so the code would prove nothing about who sits there.
import type { AdminApi } from '@/api/admin';
import { api, session } from '@/app/services';
import { vaultCrypto } from '@/crypto-port';
import { reauthenticate } from '@/features/account/reauth';
import { CredentialsError } from '@/lib/errors';

export type PasswordStepUpApi = Pick<AdminApi, 'stepUpPasswordStart' | 'stepUpPasswordFinish'>;

export async function stepUpWithPassword(admin: PasswordStepUpApi, password: string, secretKey?: string) {
  const email = session.getState().email;
  if (!email) throw new CredentialsError();
  const proof = await reauthenticate(
    {
      api: {
        prelogin: api.prelogin,
        preloginInfo: api.preloginInfo,
        opaqueStart: ({ request }) => admin.stepUpPasswordStart(request),
      },
      crypto: vaultCrypto,
    },
    email,
    password,
    secretKey,
  );
  return admin.stepUpPasswordFinish(proof.loginState, proof.finalization);
}
