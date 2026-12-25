/**
 * Reads a query again every `ms`, once there is something to show. A query that has nothing yet goes
 * back to "pending" each time it asks, so a page that couldn't load would swap its reason and its
 * Try again button for "Loading" and back, over and over.
 */
export function readEvery(ms: number) {
  return (query: { state: { data?: unknown } }): number | false => (query.state.data === undefined ? false : ms);
}
