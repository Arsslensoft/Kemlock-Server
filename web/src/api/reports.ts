// The security-report routes (docs/security-reports.md of kemlock-core, section 9;
// crates/kemlock-api-kem). Every one needs a signed-in account and is never cached.
//
//   GET  /kem/v1/reports/config                 what the operator turned on, and what this account has proven
//   POST /kem/v1/reports/breached-account       the breaches of one email (HIBP, through the server)
//   POST /kem/v1/reports/email-proof/start      emails a code to the account email
//   POST /kem/v1/reports/email-proof/finish     takes the code
//   GET  /kem/v1/reports/data/{list}            the breach, 2FA or passkey list the server holds
import type { Api } from './client';

export interface ReportsConfigDto {
  breachedAccount: {
    /** The operator turned the email lookup on and set a key. */
    enabled: boolean;
    /** Emails of the vault may be looked up, not only the account email. */
    vaultEmails: boolean;
    /** The server can mail a code, and the account email has to be proven first. */
    proofRequired: boolean;
    /** The account email is proven. */
    proven: boolean;
  };
  lists: {
    /** The operator lets the server fetch the lists from their sources. */
    fetch: boolean;
  };
}

export interface AccountBreachDto {
  name: string;
  title: string;
  domain: string;
  /** `YYYY-MM-DD`. */
  breachDate: string;
  dataClasses: string[];
  isVerified: boolean;
}

export type ReportListName = 'breaches' | 'two-factor' | 'passkeys';

/** The largest list body the web vault takes in (section 8). */
export const MAX_LIST_BYTES = 8 * 1024 * 1024;

type Http = Pick<Api, 'request' | 'send' | 'raw'>;

export function createReportsApi(http: Http) {
  const base = '/kem/v1/reports';
  return {
    config: () => http.request<ReportsConfigDto>({ method: 'GET', path: `${base}/config` }),
    breachedAccount: (email: string) =>
      http.request<{ breaches: AccountBreachDto[] }>({ method: 'POST', path: `${base}/breached-account`, body: { email } }),
    startEmailProof: () => http.send({ method: 'POST', path: `${base}/email-proof/start` }),
    finishEmailProof: (code: string) => http.send({ method: 'POST', path: `${base}/email-proof/finish`, body: { code } }),
    /** The upstream JSON of a list as the server holds it; checked by features/reports/data.ts before it is used. */
    list: async (name: ReportListName): Promise<unknown> => {
      const response = await http.raw({ method: 'GET', path: `${base}/data/${name}` });
      const text = await response.text();
      if (text.length > MAX_LIST_BYTES) throw new Error('the list is too large');
      return JSON.parse(text) as unknown;
    },
  };
}

export type ReportsApi = ReturnType<typeof createReportsApi>;
