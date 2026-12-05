import { useEffect, useMemo, useState } from 'react';
import { loadEstimator, loadedEstimator } from '@/features/reports/strength';
import { type Strength, passwordStrength } from './password';

/**
 * The strength of a password as the meters show it: the reports' estimator, which loads its data
 * the first time a password is typed. It scores again once the data is there.
 */
export function useStrength(password: string, userInputs: readonly string[] = []): Strength {
  const [ready, setReady] = useState(() => loadedEstimator() !== undefined);
  const typed = password !== '';
  useEffect(() => {
    if (ready || !typed) return undefined;
    let live = true;
    loadEstimator().then(
      () => {
        if (live) setReady(true);
      },
      () => {
        // The rough score stays; the next password typed tries the load again.
      },
    );
    return () => {
      live = false;
    };
  }, [ready, typed]);
  const inputs = userInputs.join('\n');
  // `ready` is read inside passwordStrength: it is why the score is worked out again.
  return useMemo(() => passwordStrength(password, inputs === '' ? [] : inputs.split('\n')), [password, inputs, ready]);
}
