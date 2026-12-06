// The key checks of the Security page, worked out in this browser from the opened vault: a key that
// expires soon (PGP) and keys with weak or classical cryptography. The password and site reports
// (exposed, reused, weak, unsecured, no two-step, compromised sites) are the report engine's:
// features/reports/engine.ts.
import type { MessageId } from '@/i18n';
import { warningsForVaultKeyItem } from '@/features/vault/keyWarnings';
import { type VaultItem, itemName } from '@/features/vault/vault';

export type IssueKind = 'expiring' | 'weakCrypto' | 'notPostQuantum';
export type Severity = 'bad' | 'warn';

export interface Issue {
  /** Stable across runs, so "dealt with" sticks: the kind and the item ids. */
  id: string;
  kind: IssueKind;
  severity: Severity;
  itemIds: string[];
  /** The item, or what the issue is about. */
  title: string;
  detail: { id: MessageId; values: Record<string, string | number> };
}

const EXPIRY_WINDOW_DAYS = 60;

export function issueId(kind: IssueKind, ids: string[]): string {
  return `${kind}:${[...ids].sort().join('+')}`;
}

/** Every key problem the vault itself shows. `now` is a parameter so the expiry check is testable. */
export function analyse(items: VaultItem[], now: Date): Issue[] {
  const issues: Issue[] = [];

  for (const item of items) {
    if (item.kind !== 'pgp-key') continue;
    const raw = item.data?.['expiresAt'] ?? item.data?.['expires'];
    if (typeof raw !== 'string') continue;
    const at = new Date(raw);
    if (Number.isNaN(at.getTime())) continue;
    const days = Math.ceil((at.getTime() - now.getTime()) / 86_400_000);
    if (days > EXPIRY_WINDOW_DAYS) continue;
    issues.push({
      id: issueId('expiring', [item.id]),
      kind: 'expiring',
      severity: 'warn',
      itemIds: [item.id],
      title: itemName(item),
      detail: {
        id: days < 0 ? 'health.expired.detail' : 'health.expiring.detail',
        values: { date: at.toISOString().slice(0, 10), days: Math.abs(days) },
      },
    });
  }

  for (const item of items) {
    const warnings = warningsForVaultKeyItem(item);
    if (warnings.length === 0) continue;
    const weakWarning = warnings.find((w) => w.severity === 'weak');
    if (weakWarning) {
      issues.push({
        id: issueId('weakCrypto', [item.id]),
        kind: 'weakCrypto',
        severity: 'bad',
        itemIds: [item.id],
        title: itemName(item),
        detail: { id: 'health.weakCrypto.detail', values: { detail: weakWarning.detail } },
      });
    } else {
      issues.push({
        id: issueId('notPostQuantum', [item.id]),
        kind: 'notPostQuantum',
        severity: 'warn',
        itemIds: [item.id],
        title: itemName(item),
        detail: { id: 'health.notPostQuantum.detail', values: { detail: warnings[0]!.detail } },
      });
    }
  }
  return issues;
}

/** Counts by kind, for the tiles. */
export function countByKind(issues: Issue[]): Record<IssueKind, number> {
  const counts: Record<IssueKind, number> = { expiring: 0, weakCrypto: 0, notPostQuantum: 0 };
  for (const issue of issues) counts[issue.kind] += 1;
  return counts;
}
