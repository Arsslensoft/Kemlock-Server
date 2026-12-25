// The server was updated under this open page, and a part of the app the page needs is gone from it.
// Only a reload has the new one, so the page says so and offers it (app/Root.tsx).
type Part = 'reseal' | 'worker';

const gone = new Set<Part>();
const listeners = new Set<() => void>();

export function setStranded(part: Part, now: boolean): void {
  if (gone.has(part) === now) return;
  if (now) gone.add(part);
  else gone.delete(part);
  for (const listener of listeners) listener();
}

export const isStranded = (): boolean => gone.size > 0;

export function subscribeStranded(listener: () => void): () => void {
  listeners.add(listener);
  return () => void listeners.delete(listener);
}
