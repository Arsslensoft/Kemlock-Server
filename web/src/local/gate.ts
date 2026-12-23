// Nothing reads or writes what this browser keeps sealed before a key replacement that was cut
// short has been finished (`./resealJournal`): read too early, a value still under the old keys
// passes for one no key opens any more, and is dropped. Every such store waits here first. The app
// says what finishing is (`main.tsx`); it runs once for each time the vault opens.
type Finisher = (account: string) => Promise<void>;

let finish: Finisher | undefined;
const runs = new Map<string, Promise<void>>();

export function setResealFinisher(run: Finisher | undefined): void {
  finish = run;
  runs.clear();
}

/** The vault opened again, under keys that may be new: the next access looks once more. */
export function resealAgain(): void {
  runs.clear();
}

/** Resolves once nothing is left to finish for `account`; rejects where that couldn't be done. */
export function localReady(account: string | undefined): Promise<void> {
  if (!finish || !account) return Promise.resolve();
  let run = runs.get(account);
  if (!run) {
    run = finish(account);
    runs.set(account, run);
    run.catch(() => runs.delete(account));
  }
  return run;
}
