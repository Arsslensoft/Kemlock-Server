// The summary ring of the Security hub (plan 17 and 18): the score, 0 to 100, as a ring and a
// number, or "No score yet" for a vault with no logins.
import { useT } from '@/i18n';

const RADIUS = 42;
const CIRCUMFERENCE = 2 * Math.PI * RADIUS;

/** The colour band of a score: good from 80, middling from 50, poor below. */
export function scoreTone(score: number): 'good' | 'fair' | 'poor' {
  return score >= 80 ? 'good' : score >= 50 ? 'fair' : 'poor';
}

export function ScoreRing({ score }: { score: number | null }) {
  const t = useT();
  const shown = score === null ? 0 : Math.max(0, Math.min(100, score));
  return (
    <div className="score-ring" data-tone={score === null ? 'none' : scoreTone(score)}>
      <svg viewBox="0 0 100 100" role="img" aria-label={score === null ? t('reports.score.none') : t('reports.score.label', { score })}>
        <circle className="track" cx="50" cy="50" r={RADIUS} fill="none" strokeWidth="9" />
        <circle
          className="bar"
          cx="50"
          cy="50"
          r={RADIUS}
          fill="none"
          strokeWidth="9"
          strokeLinecap="round"
          strokeDasharray={`${(CIRCUMFERENCE * shown) / 100} ${CIRCUMFERENCE}`}
          transform="rotate(-90 50 50)"
        />
      </svg>
      <div className="score-text">
        {score === null ? (
          <span>{t('reports.score.none')}</span>
        ) : (
          <>
            <b>{score}</b>
            <span>{t('reports.score.of')}</span>
          </>
        )}
      </div>
    </div>
  );
}
