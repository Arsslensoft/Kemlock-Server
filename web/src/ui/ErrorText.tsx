import { useT } from '@/i18n';
import { describeError } from '@/lib/errors';

/** The words for a failure, with the numbers its message takes (how long to wait, say). */
export function ErrorText({ error }: { error: unknown }) {
  const t = useT();
  const described = describeError(error);
  return <>{t(described.id, described.values)}</>;
}
