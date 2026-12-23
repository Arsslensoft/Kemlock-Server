// A one-time code as an export gives it (a bare base32 seed, an `otpauth://` link or Steam's
// `steam://SEED`) as the members a code item holds (kemlock-core `OtpAccount`): `secret` is the
// bare seed, and the settings the link carried stand beside it.
import type { ItemData } from '@/features/vault/vault';

const ALGORITHMS = ['SHA1', 'SHA256', 'SHA512'] as const;

export interface OtpValue {
  secret: string;
  type: 'totp' | 'hotp' | 'steam';
  algorithm: (typeof ALGORITHMS)[number];
  digits: number;
  period: number;
  counter?: number;
  issuer: string;
  label: string;
}

/** The seed in canonical form, or undefined when it isn't base32. */
function seedOf(text: string): string | undefined {
  const clean = text.replace(/[\s=-]/g, '').toUpperCase();
  return /^[A-Z2-7]+$/.test(clean) ? clean : undefined;
}

function decoded(text: string): string {
  try {
    return decodeURIComponent(text);
  } catch {
    return text;
  }
}

function whole(value: string | null, min: number, max: number, fallback: number): number {
  const n = value !== null && /^\d+$/.test(value.trim()) ? Number(value) : NaN;
  return n >= min && n <= max ? n : fallback;
}

/**
 * Reads an export's code value. Undefined when its codes can't be made here: a seed that isn't
 * base32, another scheme, or a hash algorithm other than SHA-1, SHA-256 and SHA-512.
 */
export function parseOtp(value: string): OtpValue | undefined {
  const text = value.trim();
  const defaults = { algorithm: 'SHA1' as const, digits: 6, period: 30, issuer: '', label: '' };
  const steam = /^steam:\/\/(.+)$/i.exec(text);
  if (steam) {
    const secret = seedOf(steam[1] ?? '');
    return secret ? { ...defaults, secret, type: 'steam', digits: 5, issuer: 'Steam' } : undefined;
  }
  const link = /^otpauth:\/\/(totp|hotp|steam)(?:\/([^?#]*))?\?([^#]*)$/i.exec(text);
  if (!link) {
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) return undefined;
    const secret = seedOf(text);
    return secret ? { ...defaults, secret, type: 'totp' } : undefined;
  }
  const params = new Map<string, string>();
  for (const [key, entry] of new URLSearchParams(link[3] ?? '')) params.set(key.toLowerCase(), entry);
  const secret = seedOf(params.get('secret') ?? '');
  const wanted = (params.get('algorithm') ?? 'SHA1').replace(/-/g, '').toUpperCase();
  const algorithm = ALGORITHMS.find((name) => name === wanted);
  if (!secret || !algorithm) return undefined;

  // The path is `Issuer:account`, or the account alone.
  const path = decoded(link[2] ?? '');
  const colon = path.indexOf(':');
  const issuer = params.get('issuer') ?? (colon > 0 ? path.slice(0, colon) : '');
  const label = colon > 0 ? path.slice(colon + 1).trim() : path;

  const host = (link[1] ?? '').toLowerCase();
  const digits = whole(params.get('digits') ?? null, 4, 10, 6);
  const steamName = /^steam$/i.test(issuer || label);
  const isSteam =
    host === 'steam' || params.get('encoder')?.toLowerCase() === 'steam' || (host === 'totp' && digits === 5 && steamName);
  const type = isSteam ? 'steam' : host === 'hotp' ? 'hotp' : 'totp';
  return {
    secret,
    type,
    algorithm: type === 'steam' ? 'SHA1' : algorithm,
    digits: type === 'steam' ? 5 : digits,
    period: whole(params.get('period') ?? null, 1, 86_400, 30),
    ...(type === 'hotp' ? { counter: whole(params.get('counter') ?? null, 0, Number.MAX_SAFE_INTEGER, 0) } : {}),
    issuer,
    label,
  };
}

/** The members of a code item for `value`, with `issuer` and `label` where the value names none. */
export function codeMembers(value: OtpValue, issuer: string, label: string): ItemData {
  return {
    secret: value.secret,
    type: value.type,
    algorithm: value.algorithm,
    digits: value.digits,
    period: value.period,
    ...(value.counter === undefined ? {} : { counter: value.counter }),
    issuer: value.issuer || issuer,
    label: value.label || label,
  };
}
