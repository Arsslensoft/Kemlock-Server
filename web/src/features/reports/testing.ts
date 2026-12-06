// Helpers of the report tests: an estimator over the shared data and a login with every field set.
import data from './strength/strength_data.json';
import { type StrengthData, createEstimator } from './strength/estimator';
import type { ReportData, ReportInput, ReportLogin } from './types';

export const estimate = createEstimator(data as unknown as StrengthData);

export const NOW = 1_764_892_800_000;

export const EMPTY_DATA: ReportData = { breaches: [], twoFactor: {}, passkeySites: {} };

export function login(partial: Partial<ReportLogin> & { id: string }): ReportLogin {
  return {
    name: '',
    username: '',
    password: 'kL9#mQ2$vR7!zx',
    hiddenPassword: false,
    uris: [],
    domains: [],
    passwordChangedAt: null,
    addedAt: 1_690_000_000_000,
    imported: false,
    hasCode: false,
    linkedPasskeyIds: [],
    previousPasswords: [],
    pinned: false,
    healthIgnore: {},
    ...partial,
  };
}

export function input(logins: ReportLogin[], extra: Partial<ReportInput> = {}): ReportInput {
  return {
    now: NOW,
    settings: { oldPasswordDays: 365 },
    logins,
    passkeys: [],
    expiring: [],
    pwned: {},
    data: EMPTY_DATA,
    ...extra,
  };
}
