// What this browser calls itself to the server, and the device id it keeps between sign-ins.
import type { DeviceDto } from '@/api/types';

// Each account has its own device id here: two accounts sharing one would take the id from each
// other, and the one that lost it would have to be approved again. `localStorage` is per origin,
// so per server too. An address is kept as a hash, only to find its account before signing in.

/** The one id this browser kept before each account had its own. */
const SHARED_KEY = 'kemlock.deviceId';
const ID_PREFIX = 'kemlock.deviceId.';
const ACCOUNT_PREFIX = 'kemlock.deviceAccount.';

/** What is known of the account before the server answers: its id, its address, or neither. */
export interface DeviceAccount {
  userId?: string | null | undefined;
  email?: string | null | undefined;
}

function read(key: string): string | null {
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
}

function write(key: string, value: string): void {
  try {
    localStorage.setItem(key, value);
  } catch {
    // Storage is blocked: the server just makes a new device next time.
  }
}

/** FNV-1a, so the addresses that used this browser are not left readable in its storage. */
function addressKey(email: string): string {
  let hash = 0xcbf29ce484222325n;
  for (const byte of new TextEncoder().encode(email.trim().toLowerCase())) {
    hash = BigInt.asUintN(64, (hash ^ BigInt(byte)) * 0x100000001b3n);
  }
  return `${ACCOUNT_PREFIX}${hash.toString(16)}`;
}

/**
 * The id to send for an account. With none of its own yet it is the shared one of before, which
 * the server replaces when it turns out to be another account's.
 */
export function getDeviceId(account: DeviceAccount = {}): string | null {
  const userId = account.userId || (account.email ? read(addressKey(account.email)) : null);
  return (userId ? read(`${ID_PREFIX}${userId}`) : null) ?? read(SHARED_KEY);
}

/** Keeps the id the server answered with; the shared one, if it is this one, is now this account's. */
export function rememberDeviceId(id: string, account: { userId: string; email?: string }): void {
  write(`${ID_PREFIX}${account.userId}`, id);
  if (account.email) write(addressKey(account.email), account.userId);
  if (read(SHARED_KEY) === id) {
    try {
      localStorage.removeItem(SHARED_KEY);
    } catch {
      // Sent again for another account, where the server replaces it.
    }
  }
}

/**
 * Notes that an address is an account's, when nothing says otherwise yet: an address asked for in
 * an email change, or typed beside a passkey (which may be another account's, so a sign-in that
 * proves the address overwrites this).
 */
export function rememberAddress(email: string, userId: string): void {
  const key = addressKey(email);
  if (email.trim() && !read(key)) write(key, userId);
}

/** Whether any account has signed in from this browser. */
export function hasDeviceId(): boolean {
  try {
    for (let i = 0; i < localStorage.length; i += 1) {
      const key = localStorage.key(i);
      if (key === SHARED_KEY || key?.startsWith(ID_PREFIX)) return true;
    }
  } catch {
    // Blocked storage remembers nothing.
  }
  return false;
}

/** "Firefox on Linux", from the user agent: good enough for a device list. */
export function browserName(userAgent: string = navigator.userAgent): string {
  const browser = /Edg\//.test(userAgent)
    ? 'Edge'
    : /OPR\//.test(userAgent)
      ? 'Opera'
      : /Firefox\//.test(userAgent)
        ? 'Firefox'
        : /Chrome\//.test(userAgent)
          ? 'Chrome'
          : /Safari\//.test(userAgent)
            ? 'Safari'
            : 'a browser';
  const system = /Windows/.test(userAgent)
    ? 'Windows'
    : /Android/.test(userAgent)
      ? 'Android'
      : /iPhone|iPad/.test(userAgent)
        ? 'iOS'
        : /Mac OS X/.test(userAgent)
          ? 'macOS'
          : /Linux/.test(userAgent)
            ? 'Linux'
            : null;
  return system ? `${browser} on ${system}` : browser;
}

export function thisDevice(account?: DeviceAccount): DeviceDto {
  return { id: getDeviceId(account), name: `Web vault, ${browserName()}`, kind: 'kemlock-web' };
}
