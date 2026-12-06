import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { type Mock, describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api/errors';
import type { AccountBreachDto, ReportsConfigDto } from '@/api/reports';
import { renderWithIntl } from '@/test/render';
import { BreachByEmail, retryMessage } from './BreachByEmail';

const breach = { name: 'Alpha', title: 'Alpha Site', domain: 'alpha.example', breachDate: '2021-03-04', dataClasses: ['Emails', 'Passwords'], isVerified: true };

function config(over: Partial<ReportsConfigDto['breachedAccount']> = {}): ReportsConfigDto {
  return { breachedAccount: { enabled: true, vaultEmails: false, proofRequired: false, proven: false, ...over }, lists: { fetch: false } };
}

function setup(cfg: ReportsConfigDto, api: Partial<Parameters<typeof BreachByEmail>[0]['api']> = {}, vaultEmails: string[] = []) {
  const breachedAccount = (api.breachedAccount ?? vi.fn(async () => ({ breaches: [breach] }))) as Mock<
    (email: string) => Promise<{ breaches: AccountBreachDto[] }>
  >;
  const http = {
    config: vi.fn(async () => cfg),
    breachedAccount,
    startEmailProof: vi.fn(async () => undefined),
    finishEmailProof: vi.fn(async () => undefined),
    ...(api.startEmailProof ? { startEmailProof: api.startEmailProof } : {}),
    ...(api.finishEmailProof ? { finishEmailProof: api.finishEmailProof } : {}),
  };
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  renderWithIntl(
    <QueryClientProvider client={client}>
      <BreachByEmail api={http} accountEmail="sam@example.org" vaultEmails={vaultEmails} />
    </QueryClientProvider>,
  );
  return { http, user: userEvent.setup({ delay: null }) };
}

describe('BreachByEmail', () => {
  it('says so when the operator has not turned it on, and offers nothing', async () => {
    setup(config({ enabled: false }));
    expect(await screen.findByText('The operator of this server has not turned on the email check.')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Check' })).not.toBeInTheDocument();
  });

  it('says who sees the email, then checks the account email and lists the breaches with the attribution', async () => {
    const { http, user } = setup(config());
    expect(await screen.findByText(/this server and Have I Been Pwned see the email addresses you choose/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Check' }));
    expect(await screen.findByText('1 breach for sam@example.org')).toBeInTheDocument();
    expect(http.breachedAccount).toHaveBeenCalledWith('sam@example.org');
    expect(screen.getByText('2021-03-04. Exposed: Emails, Passwords')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Have I Been Pwned (CC BY 4.0)' })).toHaveAttribute('rel', 'noopener noreferrer');
  });

  it('offers the emails of the vault only when the operator allows them', async () => {
    setup(config(), {}, ['alex@work.example']);
    await screen.findByRole('button', { name: 'Check' });
    expect(screen.queryByLabelText('alex@work.example')).not.toBeInTheDocument();
  });

  it('offers them, unticked, when allowed, and checks only what is ticked', async () => {
    const { http, user } = setup(config({ vaultEmails: true }), {}, ['alex@work.example']);
    const box = await screen.findByLabelText('alex@work.example');
    expect(box).not.toBeChecked();
    await user.click(box);
    await user.click(screen.getByRole('button', { name: 'Check' }));
    await waitFor(() => expect(http.breachedAccount).toHaveBeenCalledTimes(2));
    expect(http.breachedAccount.mock.calls.map((call) => call[0])).toEqual(['sam@example.org', 'alex@work.example']);
  });

  it('asks for the emailed code before the first check of the account email, and sends nothing until it is proven', async () => {
    const { http, user } = setup(config({ proofRequired: true, proven: false }));
    expect(await screen.findByText('Confirm your email first')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Check' })).toBeDisabled();
    await user.click(screen.getByRole('button', { name: 'Send the code' }));
    await user.type(await screen.findByLabelText('Code'), '123456');
    await user.click(screen.getByRole('button', { name: 'Confirm' }));
    await waitFor(() => expect(http.finishEmailProof).toHaveBeenCalledWith('123456'));
    expect(http.breachedAccount).not.toHaveBeenCalled();
  });

  it('shows a refusal in words, and stops at a rate limit', async () => {
    const limited = new ApiError(429, { type: 'urn:kemlock:problem:rate-limited', title: 'Slow down', status: 429 });
    const { http, user } = setup(config({ vaultEmails: true }), { breachedAccount: vi.fn(async () => { throw limited; }) }, ['alex@work.example']);
    await user.click(await screen.findByLabelText('alex@work.example'));
    await user.click(screen.getByRole('button', { name: 'Check' }));
    expect(await screen.findByText(/Too many checks for now/)).toBeInTheDocument();
    expect(http.breachedAccount).toHaveBeenCalledTimes(1);
  });

  it('says when to try again after a 429 that gave a wait', async () => {
    const limited = new ApiError(429, { type: 'urn:kemlock:problem:rate-limited', title: 'Slow down', status: 429, retryAfter: 90 });
    const { user } = setup(config(), { breachedAccount: vi.fn(async () => { throw limited; }) });
    await user.click(await screen.findByRole('button', { name: 'Check' }));
    expect(await screen.findByText(/Try again in 90 seconds/)).toBeInTheDocument();
  });

  it('counts a long wait in minutes and hours', () => {
    expect(retryMessage({ retryAfter: 1 }).id).toBe('reports.email.error.wait');
    expect(retryMessage({ retryAfter: 600 })).toEqual({ id: 'reports.email.error.waitMinutes', values: { count: 10 } });
    expect(retryMessage({ retryAfter: 86_400 })).toEqual({ id: 'reports.email.error.waitHours', values: { count: 24 } });
    expect(retryMessage({ retryAfter: undefined }).id).toBe('reports.email.error.limit');
  });

  describe('the code', () => {
    async function enter(finishing: Error) {
      const { user } = setup(config({ proofRequired: true, proven: false }), {
        finishEmailProof: vi.fn(async () => {
          throw finishing;
        }),
      });
      await user.click(await screen.findByRole('button', { name: 'Send the code' }));
      await user.type(await screen.findByLabelText('Code'), '123456');
      await user.click(screen.getByRole('button', { name: 'Confirm' }));
    }

    it('is "wrong" only for a code the server refused as wrong', async () => {
      await enter(new ApiError(400, { type: 'urn:kemlock:problem:invalid-request', title: 'Invalid', status: 400 }));
      expect(await screen.findByText('That code is wrong or has expired.')).toBeInTheDocument();
    });

    it('says when to try again after a 429', async () => {
      await enter(new ApiError(429, { type: 'urn:kemlock:problem:rate-limited', title: 'Slow down', status: 429, retryAfter: 30 }));
      expect(await screen.findByText(/Try again in 30 seconds/)).toBeInTheDocument();
    });

    it('is a plain failure for a server error', async () => {
      await enter(new ApiError(500, undefined, 'boom'));
      expect(await screen.findByText('The code could not be checked. Try again later.')).toBeInTheDocument();
      expect(screen.queryByText('That code is wrong or has expired.')).not.toBeInTheDocument();
    });
  });
});
