// "Data breach by email" (docs/security-reports.md, section 9; plan 8): which known breaches an email
// address was in. The server asks Have I Been Pwned on the operator's key, so it and HIBP see the
// addresses checked, and the page says so before anything is sent. The account email is always
// offered; the emails found in the vault only when the operator allows them (`vaultEmails`).
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import type { AccountBreachDto, ReportsApi } from '@/api/reports';
import { isApiError } from '@/api/errors';
import { type MessageId, useT } from '@/i18n';
import { Checkbox } from 'react-aria-components';
import { Button } from '@/ui/Button';
import { Icon } from '@/ui/Icon';
import { Notice } from '@/ui/Notice';

type Http = Pick<ReportsApi, 'config' | 'breachedAccount' | 'startEmailProof' | 'finishEmailProof'>;

interface Outcome {
  email: string;
  breaches?: AccountBreachDto[];
  /** The message to show instead of a list. */
  error?: MessageId;
}

/** The ids of the messages for a failed lookup. */
function errorFor(error: unknown): { id: MessageId; proof: boolean } {
  if (isApiError(error, 'breach-lookup-off')) return { id: 'reports.email.error.off', proof: false };
  if (isApiError(error, 'email-not-allowed')) return { id: 'reports.email.error.notAllowed', proof: false };
  if (isApiError(error, 'email-proof-required')) return { id: 'reports.email.error.proof', proof: true };
  if (isApiError(error) && error.status === 429) return { id: 'reports.email.error.limit', proof: false };
  return { id: 'reports.email.error.generic', proof: false };
}

export function BreachByEmail({
  api,
  accountEmail,
  vaultEmails,
}: {
  api: Http;
  accountEmail: string;
  /** The addresses found in the vault (logins' usernames that look like emails), each once. */
  vaultEmails: string[];
}) {
  const t = useT();
  const client = useQueryClient();
  const config = useQuery({ queryKey: ['reports', 'config'], queryFn: () => api.config(), staleTime: 60_000, retry: false });
  const [picked, setPicked] = useState<Set<string>>(() => new Set([accountEmail]));
  const [outcomes, setOutcomes] = useState<Outcome[]>([]);
  const [needProof, setNeedProof] = useState(false);
  const [code, setCode] = useState('');
  const [sent, setSent] = useState(false);
  const [proofError, setProofError] = useState<MessageId>();

  const settings = config.data?.breachedAccount;
  const mayCheckVault = settings?.vaultEmails === true;
  const choices = [accountEmail, ...(mayCheckVault ? vaultEmails.filter((email) => email.toLowerCase() !== accountEmail.toLowerCase()) : [])].filter(
    (email) => email !== '',
  );
  const accountPicked = picked.has(accountEmail);
  const proofMissing = settings?.proofRequired === true && !settings.proven && accountPicked;

  const check = useMutation({
    mutationFn: async () => {
      const found: Outcome[] = [];
      let proof = false;
      // One address at a time: the server's limits count each, and a stop on the first failure keeps the rest unsent.
      for (const email of choices.filter((choice) => picked.has(choice))) {
        try {
          found.push({ email, breaches: (await api.breachedAccount(email)).breaches });
        } catch (error) {
          const failed = errorFor(error);
          found.push({ email, error: failed.id });
          proof ||= failed.proof;
          if (isApiError(error) && (error.status === 429 || error.slug === 'breach-lookup-off')) break;
        }
      }
      return { found, proof };
    },
    onSuccess: ({ found, proof }) => {
      setOutcomes(found);
      setNeedProof(proof);
    },
  });

  const start = useMutation({
    mutationFn: () => api.startEmailProof(),
    onSuccess: () => {
      setSent(true);
      setProofError(undefined);
    },
    onError: (error) => setProofError(isApiError(error, 'no-mail') ? 'reports.email.proof.noMail' : 'reports.email.error.generic'),
  });
  const finish = useMutation({
    mutationFn: () => api.finishEmailProof(code.trim()),
    onSuccess: async () => {
      setNeedProof(false);
      setSent(false);
      setCode('');
      setProofError(undefined);
      await client.invalidateQueries({ queryKey: ['reports', 'config'] });
    },
    onError: () => setProofError('reports.email.proof.wrong'),
  });

  return (
    <section className="card pad stack" aria-labelledby="h-email">
      <div className="card-head">
        <h2 id="h-email">{t('reports.email.title')}</h2>
      </div>
      <p className="hint">{t('reports.email.lede')}</p>

      {config.isPending ? (
        <p className="empty" role="status">
          {t('main.loading')}
        </p>
      ) : !settings?.enabled ? (
        <p className="hint">{t('reports.email.off')}</p>
      ) : (
        <>
          <Notice>
            <p>{t('reports.email.disclosure')}</p>
          </Notice>
          <fieldset className="stack">
            <legend className="sr">{t('reports.email.pick')}</legend>
            {choices.map((email) => (
              <Checkbox
                key={email}
                className="check"
                isSelected={picked.has(email)}
                onChange={(on) => {
                  const next = new Set(picked);
                  if (on) next.add(email);
                  else next.delete(email);
                  setPicked(next);
                }}
              >
                <span className="box">
                  <Icon name="check" />
                </span>
                <span className="t">{email === accountEmail ? t('reports.email.account', { email }) : email}</span>
              </Checkbox>
            ))}
          </fieldset>

          {proofMissing || needProof ? (
            <Notice tone="warn">
              <p>
                <b>{t('reports.email.proof.title')}</b>
              </p>
              <p>{t('reports.email.proof.body', { email: accountEmail })}</p>
              <div className="actions">
                <Button isDisabled={start.isPending} onPress={() => start.mutate()}>
                  {sent ? t('reports.email.proof.resend') : t('reports.email.proof.send')}
                </Button>
              </div>
              {sent ? (
                <form
                  className="actions"
                  onSubmit={(event) => {
                    event.preventDefault();
                    if (code.trim() !== '') finish.mutate();
                  }}
                >
                  <label className="field">
                    <span>{t('reports.email.proof.code')}</span>
                    <input
                      className="input mono"
                      inputMode="numeric"
                      autoComplete="one-time-code"
                      value={code}
                      onChange={(event) => setCode(event.target.value)}
                    />
                  </label>
                  <Button variant="primary" isDisabled={finish.isPending || code.trim() === ''} onPress={() => finish.mutate()}>
                    {t('reports.email.proof.confirm')}
                  </Button>
                </form>
              ) : null}
              {proofError ? (
                <p className="field-error" role="alert">
                  {t(proofError)}
                </p>
              ) : null}
            </Notice>
          ) : null}

          <div className="actions">
            <Button variant="primary" isDisabled={check.isPending || picked.size === 0 || proofMissing} onPress={() => check.mutate()}>
              {check.isPending ? t('reports.email.checking') : t('reports.email.check')}
            </Button>
          </div>

          <div aria-live="polite" className="stack">
            {outcomes.map((outcome) => (
              <div key={outcome.email} className="stack">
                {outcome.error ? (
                  <p className="warn-line">
                    {outcome.email}: {t(outcome.error)}
                  </p>
                ) : outcome.breaches && outcome.breaches.length > 0 ? (
                  <>
                    <h3>{t('reports.email.found', { count: outcome.breaches.length, email: outcome.email })}</h3>
                    {outcome.breaches.map((breach) => (
                      <div className="row" key={breach.name}>
                        <div className="grow">
                          <div>
                            {breach.title} <span className="hint">{breach.domain}</span>
                          </div>
                          <div className="hint">
                            {t('reports.email.breach', { date: breach.breachDate, classes: breach.dataClasses.join(', ') })}
                          </div>
                        </div>
                        {breach.isVerified ? null : <span className="tag warn">{t('reports.email.unverified')}</span>}
                      </div>
                    ))}
                  </>
                ) : (
                  <p className="row">
                    <span className="tag ok">{t('health.done')}</span>
                    <span>{t('reports.email.none', { email: outcome.email })}</span>
                  </p>
                )}
              </div>
            ))}
            {outcomes.length > 0 ? (
              <p className="hint">
                {t('reports.attr.breach.prefix')}{' '}
                <a href="https://haveibeenpwned.com" target="_blank" rel="noopener noreferrer">
                  {t('reports.attr.breach.link')}
                </a>
              </p>
            ) : null}
          </div>
        </>
      )}
    </section>
  );
}
