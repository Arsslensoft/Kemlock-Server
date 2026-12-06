import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { type MockInstance, afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api/errors';
import { I18nProvider } from '@/i18n';
import { ACCOUNT_REPORT } from './fixtures';

const accountReport = vi.hoisted(() => vi.fn());
const accountReportCsv = vi.hoisted(() => vi.fn());
const stepUpTotp = vi.hoisted(() => vi.fn());
vi.mock('./client', () => ({ admin: { accountReport, accountReportCsv, stepUpTotp } }));
vi.mock('./stepUpMethods', () => ({
  loadStepUpMethods: async () => ({ totp: true, passkey: false }),
}));

import AccountReport from './AccountReport';
import { forgetGrant } from './reauth';

const stepUpRequired = new ApiError(403, {
  type: 'urn:kemlock:problem:step-up-required',
  title: 'Confirm it is you',
  status: 403,
});

/** The fixture's three accounts as a page at `offset` of `total`; their ids differ per page. */
function page(total: number, offset: number) {
  return {
    ...ACCOUNT_REPORT,
    total,
    accounts: ACCOUNT_REPORT.accounts.map((a) => ({ ...a, userId: `${a.userId}-${offset}` })),
  };
}

function mount() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={client}>
      <I18nProvider>
        <AccountReport />
      </I18nProvider>
    </QueryClientProvider>,
  );
}

describe('the account security page', () => {
  let click: MockInstance;

  beforeEach(() => {
    forgetGrant();
    accountReport.mockReset();
    accountReportCsv.mockReset();
    stepUpTotp.mockReset();
    accountReport.mockImplementation(async ({ offset }: { offset?: number }) => page(120, offset ?? 0));
    vi.spyOn(URL, 'createObjectURL').mockReturnValue('blob:accounts');
    vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => undefined);
    click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);
  });

  afterEach(() => {
    vi.restoreAllMocks();
    forgetGrant();
  });

  it('reads the first page with no filter and the default threshold', async () => {
    mount();
    expect(await screen.findByText('jordan@example.co')).toBeInTheDocument();
    expect(accountReport).toHaveBeenCalledWith({ missing: [], staleDays: 90, limit: 50, offset: 0 });
  });

  it('asks again with a filter, and goes back to the first page', async () => {
    mount();
    const user = userEvent.setup();
    await screen.findByText('1–3 of 120');
    await user.click(screen.getByRole('button', { name: 'Next' }));
    await screen.findByText('51–53 of 120');
    expect(accountReport).toHaveBeenLastCalledWith({ missing: [], staleDays: 90, limit: 50, offset: 50 });
    await user.click(screen.getByRole('button', { name: 'Recovery Kit' }));
    await waitFor(() =>
      expect(accountReport).toHaveBeenLastCalledWith({ missing: ['recoveryKit'], staleDays: 90, limit: 50, offset: 0 }),
    );
    await user.click(screen.getByRole('button', { name: 'A recently used device' }));
    await waitFor(() =>
      expect(accountReport).toHaveBeenLastCalledWith({
        missing: ['recoveryKit', 'stale'],
        staleDays: 90,
        limit: 50,
        offset: 0,
      }),
    );
  });

  it('sends the stale days, kept between the bounds', async () => {
    mount();
    const user = userEvent.setup();
    const box = await screen.findByLabelText('A device is stale after');
    await user.clear(box);
    await user.type(box, '9999');
    await waitFor(() =>
      expect(accountReport).toHaveBeenLastCalledWith({ missing: [], staleDays: 3650, limit: 50, offset: 0 }),
    );
  });

  it('says so when no account matches', async () => {
    accountReport.mockResolvedValue({ ...ACCOUNT_REPORT, accounts: [], total: 0 });
    mount();
    expect(await screen.findByText('No accounts match.')).toBeInTheDocument();
  });

  it('shows a failed call', async () => {
    accountReport.mockRejectedValue(new ApiError(500, { type: 'about:blank', title: 'Server error', status: 500 }));
    mount();
    expect(await screen.findByRole('alert')).toBeInTheDocument();
  });

  it('asks for a code, then downloads the CSV with the same filters and the token', async () => {
    accountReportCsv.mockImplementation(async (_query: unknown, token: string | undefined) => {
      if (!token) throw stepUpRequired;
      return new Response('user_id,email\n', { headers: { 'Content-Type': 'text/csv' } });
    });
    stepUpTotp.mockResolvedValue({ token: 'T1', expiresAt: Math.floor(Date.now() / 1000) + 300 });
    mount();
    const user = userEvent.setup();
    await user.click(await screen.findByRole('button', { name: 'Recovery Kit' }));
    await user.click(await screen.findByRole('button', { name: 'Export CSV' }));
    await user.type(await screen.findByLabelText('Code from your authenticator app'), '123456');
    await user.click(screen.getByRole('button', { name: 'Confirm' }));
    await waitFor(() => expect(click).toHaveBeenCalledTimes(1));
    expect(stepUpTotp).toHaveBeenCalledWith('123456');
    expect(accountReportCsv).toHaveBeenCalledTimes(2);
    expect(accountReportCsv).toHaveBeenNthCalledWith(1, { missing: ['recoveryKit'], staleDays: 90 }, undefined);
    expect(accountReportCsv).toHaveBeenNthCalledWith(2, { missing: ['recoveryKit'], staleDays: 90 }, 'T1');
    expect(URL.createObjectURL).toHaveBeenCalledTimes(1);
    expect(screen.queryByText(/100,000 rows/)).not.toBeInTheDocument();
  });

  it('downloads nothing when the person backs out of the step-up', async () => {
    accountReportCsv.mockRejectedValue(stepUpRequired);
    mount();
    const user = userEvent.setup();
    await user.click(await screen.findByRole('button', { name: 'Export CSV' }));
    await user.click(await screen.findByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(click).not.toHaveBeenCalled();
    expect(accountReportCsv).toHaveBeenCalledTimes(1);
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('says when the server cut the CSV short', async () => {
    forgetGrant();
    accountReportCsv.mockResolvedValue(
      new Response('user_id,email\n', { headers: { 'X-Export-Truncated': 'true' } }),
    );
    mount();
    await userEvent.setup().click(await screen.findByRole('button', { name: 'Export CSV' }));
    expect(await screen.findByText(/The export stopped at 100,000 rows/)).toBeInTheDocument();
    expect(click).toHaveBeenCalledTimes(1);
  });
});
