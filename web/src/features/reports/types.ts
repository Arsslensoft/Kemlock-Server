// The input and the result of the report engine, as docs/security-reports.md (kemlock-core) spells
// them in sections 2 and 3. The vectors in `vectors/` are in these shapes.

export type FindingKind =
  | 'exposed'
  | 'compromisedSite'
  | 'reused'
  | 'weak'
  | 'unsecured'
  | 'noTwoStep'
  | 'old'
  | 'expired'
  | 'historyReused'
  | 'passkeyAvailable'
  | 'expiring'
  | 'missingFields';

export type Severity = 'critical' | 'high' | 'medium' | 'info';

/** The kinds in the contract's order: the second sort key of the findings. */
export const KIND_ORDER: readonly FindingKind[] = [
  'exposed',
  'compromisedSite',
  'reused',
  'weak',
  'unsecured',
  'noTwoStep',
  'old',
  'expired',
  'historyReused',
  'passkeyAvailable',
  'expiring',
  'missingFields',
];

export const SEVERITY_OF: Record<FindingKind, Severity> = {
  exposed: 'critical',
  compromisedSite: 'critical',
  reused: 'high',
  weak: 'high',
  unsecured: 'high',
  noTwoStep: 'medium',
  old: 'medium',
  expired: 'medium',
  historyReused: 'info',
  passkeyAvailable: 'info',
  expiring: 'info',
  missingFields: 'info',
};

export const SEVERITY_ORDER: readonly Severity[] = ['critical', 'high', 'medium', 'info'];

/** The kinds that depend on the password: changing the password retires their dismissals. */
export const PASSWORD_KINDS: readonly FindingKind[] = [
  'exposed',
  'reused',
  'weak',
  'old',
  'historyReused',
  'compromisedSite',
];

export interface Dismissal {
  at: number;
  context: string;
}

/** `healthIgnore` as an item carries it (section 6). */
export type HealthIgnore = Record<string, Dismissal>;

export interface ReportUri {
  uri: string;
  /** A `WebsiteMatch` number, or null for the default. 4 is a regular expression, 5 is never. */
  match: number | null;
}

export interface ReportLogin {
  id: string;
  name: string;
  username: string;
  password: string | null;
  hiddenPassword: boolean;
  uris: ReportUri[];
  /** Registrable domains of the login's sites, lower case, de-duplicated. */
  domains: string[];
  passwordChangedAt: number | null;
  addedAt: number | null;
  imported: boolean;
  hasCode: boolean;
  linkedPasskeyIds: string[];
  previousPasswords: string[];
  pinned: boolean;
  healthIgnore: HealthIgnore;
  /** This device's own dismissals of a read-only shared item, never merged into `healthIgnore`; absent is `{}`. */
  localIgnore?: HealthIgnore;
}

export interface ReportPasskey {
  id: string;
  rpId: string;
  domains: string[];
}

/** The kinds of item that carry an expiry (section 2, `ReportDated`). */
export type DatedType = 'card' | 'identity' | 'passport' | 'pgpKey' | 'sshKey';

/** The lead time of each dated type, in whole days: an item is `expiring` when it has this many days left or fewer (section 4). */
export const LEAD_DAYS: Record<DatedType, number> = { card: 61, identity: 183, passport: 274, pgpKey: 60, sshKey: 60 };

/** The length of a day in ms: the report counts whole days of this length. */
export const DAY_MS = 86_400_000;

/** The largest `expiresAt` the engine accepts: 9999-12-31T23:59:59.999Z. */
export const MAX_EXPIRES_AT = 253_402_300_799_999;

export interface ReportDated {
  id: string;
  type: DatedType;
  /** Epoch ms of the last instant at which the item is still valid, inclusive. */
  expiresAt: number;
  pinned: boolean;
  healthIgnore: HealthIgnore;
  /** This device's own dismissals of a read-only shared item, as on a login; absent is `{}`. */
  localIgnore?: HealthIgnore;
}

/** `[name, title, domain, breachDate, addedDate, pwnCount, passwords]`, dates as `YYYY-MM-DD`, `passwords` 1 or 0. */
export type BreachRow = [string, string, string, string, string, number, number];

export interface SiteEntry {
  documentation?: string | null;
}

export interface ReportData {
  breaches: BreachRow[];
  twoFactor: Record<string, SiteEntry>;
  passkeySites: Record<string, SiteEntry>;
}

export interface ReportInput {
  now: number;
  settings: { oldPasswordDays: number };
  logins: ReportLogin[];
  passkeys: ReportPasskey[];
  expiring: ReportDated[];
  /** How many times each password is in Pwned Passwords. `{}` while the check is off or not confirmed here. */
  pwned: Record<string, number>;
  data: ReportData;
}

export interface Finding {
  kind: FindingKind;
  severity: Severity;
  itemIds: string[];
  context: string;
  id: string;
  detail: Record<string, unknown>;
}

export interface ReportResult {
  findings: Finding[];
  counts: Partial<Record<FindingKind, number>>;
  dismissed: string[];
  score: number | null;
}
