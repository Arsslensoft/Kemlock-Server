import { describe, expect, it } from 'vitest';
import { type AccountReportPage, type AdminTransport, accountReportPath, createAdminApi } from './admin';
import type { FeatureCall } from './client';

const PAGE: AccountReportPage = {
  accounts: [
    {
      userId: 'u1',
      email: 'jordan@example.co',
      createdAt: 1_700_000_000,
      disabled: false,
      twoStep: false,
      securityKey: true,
      recoveryKit: false,
      devices: 2,
      lastDeviceActivity: 1_710_000_000,
      staleDevice: true,
    },
  ],
  total: 1,
  summary: { accounts: 4, missingTwoStep: 2, missingRecoveryKit: 3, stale: 1 },
  staleDays: 90,
};

function transport() {
  const calls: FeatureCall[] = [];
  const raws: FeatureCall[] = [];
  const api: AdminTransport = {
    request: (async (call: FeatureCall) => {
      calls.push(call);
      return PAGE;
    }) as AdminTransport['request'],
    send: async () => undefined,
    raw: async (call: FeatureCall) => {
      raws.push(call);
      return new Response('user_id,email\n', { headers: { 'X-Export-Truncated': 'true' } });
    },
  };
  return { calls, raws, admin: createAdminApi(api) };
}

describe('accountReportPath', () => {
  it('sends nothing when nothing is asked', () => {
    expect(accountReportPath('/reports/accounts', {})).toBe('/reports/accounts');
    expect(accountReportPath('/reports/accounts', { missing: [] })).toBe('/reports/accounts');
  });

  it('repeats missing, and carries the threshold and the page', () => {
    expect(
      accountReportPath('/reports/accounts', {
        missing: ['twoStep', 'stale'],
        staleDays: 30,
        limit: 25,
        offset: 50,
      }),
    ).toBe('/reports/accounts?missing=twoStep&missing=stale&staleDays=30&limit=25&offset=50');
  });
});

describe('the account report', () => {
  it('reads a page with the filters, with no step-up token', async () => {
    const { admin, calls } = transport();
    expect(await admin.accountReport({ missing: ['recoveryKit'], staleDays: 120, limit: 50, offset: 100 })).toEqual(PAGE);
    expect(calls[0]).toMatchObject({
      method: 'GET',
      path: '/admin/v1/reports/accounts?missing=recoveryKit&staleDays=120&limit=50&offset=100',
    });
    expect(calls[0]?.headers).toBeUndefined();
  });

  it('asks for the first page of every account by default', async () => {
    const { admin, calls } = transport();
    await admin.accountReport();
    expect(calls[0]?.path).toBe('/admin/v1/reports/accounts');
  });

  it('downloads the CSV with the step-up token and the same filters, but not the page', async () => {
    const { admin, raws } = transport();
    const response = await admin.accountReportCsv(
      { missing: ['twoStep', 'recoveryKit'], staleDays: 45, limit: 50, offset: 100 },
      'tok',
    );
    expect(raws[0]).toMatchObject({
      method: 'GET',
      path: '/admin/v1/reports/accounts.csv?missing=twoStep&missing=recoveryKit&staleDays=45',
      headers: { 'Step-Up-Token': 'tok' },
    });
    expect(response.headers.get('X-Export-Truncated')).toBe('true');
  });

  it('sends no header when it has no token yet, so the server can ask for one', async () => {
    const { admin, raws } = transport();
    await admin.accountReportCsv({});
    expect(raws[0]?.path).toBe('/admin/v1/reports/accounts.csv');
    expect(raws[0]?.headers).toBeUndefined();
  });
});
