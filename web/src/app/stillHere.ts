import { useEffect, useRef } from 'react';

/**
 * Says whether the page that uses it is still open. What moves on to another page after a wait asks it
 * first, so nobody is pulled away from the page they opened meanwhile.
 */
export function useStillHere(): () => boolean {
  const here = useRef(false);
  useEffect(() => {
    here.current = true;
    return () => {
      here.current = false;
    };
  }, []);
  return () => here.current;
}
