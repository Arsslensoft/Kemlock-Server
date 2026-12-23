// How strong the password being made is: four bars and a sentence, under the master password of a
// new account.
import { type MessageId, useT } from '@/i18n';
import { useStrength } from '@/lib/useStrength';

export function StrengthMeter({ password }: { password: string }) {
  const t = useT();
  const strength = useStrength(password);
  return (
    <>
      <div className="meter" aria-hidden="true">
        {[1, 2, 3, 4].map((n) => (
          <span key={n} className={n <= strength ? 'on' : undefined} />
        ))}
      </div>
      {password ? (
        <span className="hint" aria-live="polite">
          {t(`setup.admin.strength.${strength}` as MessageId)}
        </span>
      ) : null}
    </>
  );
}
