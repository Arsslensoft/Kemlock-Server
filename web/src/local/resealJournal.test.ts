// What a key replacement cut short leaves to do, and what the next unlock makes of it.
import { afterEach, describe, expect, it } from 'vitest';
import { registerLocalStore } from './registry';
import { createResealJournal } from './resealJournal';

const ACCOUNT = '99999999-9999-4999-8999-999999999999';

/** Just enough of IndexedDB for the journal. */
function storage(data = new Map<string, string>()): IDBFactory {
  const db = {
    close: () => undefined,
    transaction: () => {
      const tx: { oncomplete?: () => void; objectStore?: () => unknown } = {};
      tx.objectStore = () => ({
        get: (key: string) => ({ result: data.get(key) }),
        put: (value: string, key: string) => ({ result: void data.set(key, value) }),
        delete: (key: string) => ({ result: void data.delete(key) }),
      });
      queueMicrotask(() => tx.oncomplete?.());
      return tx;
    },
  };
  return {
    open: () => {
      const opening: { onsuccess?: () => void; result?: unknown } = {};
      queueMicrotask(() => {
        opening.result = db;
        opening.onsuccess?.();
      });
      return opening;
    },
  } as unknown as IDBFactory;
}

const removers: Array<() => void> = [];
afterEach(() => {
  for (const remove of removers.splice(0)) remove();
});

/** A store of sealed values, which leaves one it is refused as it is. */
function sealedStore(values: Map<string, string>) {
  removers.push(
    registerLocalStore({
      name: 'journal-test',
      async resealAll(_account, reseal) {
        for (const [label, sealed] of values) {
          try {
            values.set(label, await reseal(label, sealed));
          } catch {
            // Left as it is.
          }
        }
      },
    }),
  );
}

const reseal = async (_label: string, sealed: string) => sealed.replace('old:', 'new:');
/** What opens once the keys are the new ones. */
const opensNew = async (_label: string, sealed: string) => {
  if (!sealed.startsWith('new:')) throw new Error('shut');
};
const opensOld = async (_label: string, sealed: string) => {
  if (!sealed.startsWith('old:')) throw new Error('shut');
};

describe('the copies under the new keys', () => {
  it('change nothing before the install, and are written at the next unlock if the resealing never ran', async () => {
    const values = new Map([
      ['anchor', 'old:anchor'],
      ['outbox', 'old:outbox'],
    ]);
    sealedStore(values);
    const data = new Map<string, string>();
    const journal = createResealJournal(() => storage(data));
    await journal.prepare(ACCOUNT, reseal);
    expect([...values.values()]).toEqual(['old:anchor', 'old:outbox']);

    // Written since with the old key: not the kept copy's to replace.
    values.set('anchor', 'old:later');
    await journal.finish(ACCOUNT, opensNew);
    expect([...values]).toEqual([
      ['anchor', 'old:later'],
      ['outbox', 'new:outbox'],
    ]);
    expect(data.size).toBe(0);
  });

  it('are kept while one matched nothing', async () => {
    const values = new Map([
      ['anchor', 'old:anchor'],
      ['outbox', 'old:outbox'],
    ]);
    sealedStore(values);
    const data = new Map<string, string>();
    const journal = createResealJournal(() => storage(data));
    await journal.prepare(ACCOUNT, reseal);
    values.delete('anchor');
    await journal.finish(ACCOUNT, opensNew);
    expect(values.get('outbox')).toBe('new:outbox');
    expect(data.size).toBe(1);
  });

  it('are not written where the keys never changed, and wait', async () => {
    const values = new Map([['outbox', 'old:outbox']]);
    sealedStore(values);
    const data = new Map<string, string>();
    const journal = createResealJournal(() => storage(data));
    await journal.prepare(ACCOUNT, reseal);
    await journal.finish(ACCOUNT, opensOld);
    expect(values.get('outbox')).toBe('old:outbox');
    expect(data.size).toBe(1);
    await journal.forget(ACCOUNT);
    expect(data.size).toBe(0);
  });
});
