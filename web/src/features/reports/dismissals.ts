// What dismissing, restoring and migrating do to items (docs/security-reports.md, section 6). The
// plans are pure: they say which items to write and which dismissals stay on this device, so the hub
// does the writing (one batch) and the tests need no vault.
import type { ItemData, SaveInput, VaultItem } from '@/features/vault/vault';
import { dismissFields, readHealthIgnore, restoreFields } from './healthIgnore';
import type { Dismissal, Finding, FindingKind } from './types';

/** What a dismissal writes: when, and what it was dismissed for (a reuse group's ids, a breach's date, else nothing). */
export function dismissalEntry(finding: Pick<Finding, 'kind' | 'itemIds' | 'context'>, now: number): Dismissal {
  return { at: now, context: finding.kind === 'reused' ? finding.itemIds.join(',') : finding.context };
}

export interface DismissalPlan {
  /** Items to write, each with its fields to merge. */
  writes: SaveInput[];
  /** Items whose dismissal stays on this device: the person may not edit them. */
  local: Array<{ itemId: string; kind: FindingKind; entry: Dismissal }>;
}

function write(item: VaultItem, fields: ItemData): SaveInput {
  return { existing: item, kind: item.kind, owner: item.owner, fields };
}

/**
 * Dismisses a finding: an item the person may edit gets `healthIgnore` (and `codeWarning: false` for
 * `noTwoStep`), every member of a reuse group alike; a read-only item gets a device-local entry.
 */
export function planDismiss(
  finding: Pick<Finding, 'kind' | 'itemIds' | 'context'>,
  items: ReadonlyMap<string, VaultItem>,
  canWrite: (item: VaultItem) => boolean,
  now: number,
): DismissalPlan {
  const entry = dismissalEntry(finding, now);
  const plan: DismissalPlan = { writes: [], local: [] };
  for (const id of finding.itemIds) {
    const item = items.get(id);
    if (!item) continue;
    if (canWrite(item)) plan.writes.push(write(item, dismissFields(item.data, finding.kind, entry)));
    else plan.local.push({ itemId: id, kind: finding.kind, entry });
  }
  return plan;
}

/** The kind and the item ids a finding id names (`reused:a,b`, `compromisedSite:a@2022-01-01`). */
export function parseFindingId(id: string): { kind: FindingKind; itemIds: string[] } | undefined {
  const colon = id.indexOf(':');
  if (colon <= 0) return undefined;
  const rest = id.slice(colon + 1);
  const at = rest.indexOf('@');
  const ids = (at === -1 ? rest : rest.slice(0, at)).split(',').filter((item) => item !== '');
  return ids.length > 0 ? { kind: id.slice(0, colon) as FindingKind, itemIds: ids } : undefined;
}

export interface RestorePlan {
  writes: SaveInput[];
  /** Items whose device-local dismissal is removed. */
  local: Array<{ itemId: string; kind: FindingKind }>;
}

/** Brings a dismissed finding back: the synced entry goes from items the person may edit, the local one from this device. */
export function planRestore(
  kind: FindingKind,
  itemIds: readonly string[],
  items: ReadonlyMap<string, VaultItem>,
  canWrite: (item: VaultItem) => boolean,
): RestorePlan {
  const plan: RestorePlan = { writes: [], local: [] };
  for (const id of itemIds) {
    plan.local.push({ itemId: id, kind });
    const item = items.get(id);
    if (!item || !canWrite(item)) continue;
    const fields = restoreFields(item.data, kind);
    if (fields) plan.writes.push(write(item, fields));
  }
  return plan;
}

// ---- the old "dealt with" list ---------------------------------------------------------------

export interface MigrationPlan extends DismissalPlan {
  /** The old ids that were carried over, or that name an item that is gone: they leave the old list. */
  done: string[];
  /** The old ids that stay in the old list (another kind of issue). */
  kept: string[];
}

const MIGRATED: Record<string, FindingKind> = { exposed: 'exposed', weak: 'weak', reused: 'reused', noCode: 'noTwoStep' };

/**
 * Carries the old local "dealt with" ids (`kind:id+id`, kept in `kemlock.health.dealtWith`) into
 * `healthIgnore`: for the items the person may edit, the entry is written into the item; for a
 * read-only one it stays on this device in the new shape. Issues of other kinds (the key checks) stay
 * where they were.
 */
export function planMigration(
  oldIds: readonly string[],
  items: ReadonlyMap<string, VaultItem>,
  canWrite: (item: VaultItem) => boolean,
  now: number,
): MigrationPlan {
  const plan: MigrationPlan = { writes: [], local: [], done: [], kept: [] };
  // The data each item will have, so two old ids for one item add up in one write.
  const working = new Map<string, ItemData>();
  const fieldsOf = new Map<string, ItemData>();
  for (const old of oldIds) {
    const colon = old.indexOf(':');
    const kind = colon > 0 ? MIGRATED[old.slice(0, colon)] : undefined;
    if (!kind) {
      plan.kept.push(old);
      continue;
    }
    plan.done.push(old);
    const ids = old.slice(colon + 1).split('+').filter((id) => id !== '');
    const entry = dismissalEntry({ kind, itemIds: [...ids].sort(), context: '' }, now);
    for (const id of ids) {
      const item = items.get(id);
      if (!item) continue;
      if (!canWrite(item)) {
        plan.local.push({ itemId: id, kind, entry });
        continue;
      }
      const data = working.get(id) ?? item.data ?? {};
      if (Object.hasOwn(readHealthIgnore(data), kind)) continue;
      const fields = dismissFields(data, kind, entry);
      working.set(id, { ...data, ...fields });
      fieldsOf.set(id, { ...(fieldsOf.get(id) ?? {}), ...fields });
    }
  }
  for (const [id, fields] of fieldsOf) {
    const item = items.get(id);
    if (item) plan.writes.push(write(item, fields));
  }
  return plan;
}
