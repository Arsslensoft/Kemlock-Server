import { screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { I18nProvider } from '@/i18n';
import { renderWithIntl } from '@/test/render';
import { ScoreRing, scoreTone } from './ScoreRing';

describe('scoreTone', () => {
  it('is good from 80, fair from 50 and poor below', () => {
    expect([100, 80, 79, 50, 49, 0, -20].map(scoreTone)).toEqual(['good', 'good', 'fair', 'fair', 'poor', 'poor', 'poor']);
  });
});

describe('ScoreRing', () => {
  it('shows the score as a number and as a ring a screen reader can name', () => {
    const { container } = renderWithIntl(<ScoreRing score={41} />);
    expect(screen.getByRole('img', { name: 'Security score 41 out of 100' })).toBeInTheDocument();
    expect(screen.getByText('41')).toBeInTheDocument();
    expect(container.querySelector('.score-ring')).toHaveAttribute('data-tone', 'poor');
  });

  it('fills the ring in proportion, and never past full', () => {
    const { container, rerender } = renderWithIntl(<ScoreRing score={50} />);
    const bar = () => container.querySelector('.bar')?.getAttribute('stroke-dasharray')?.split(' ').map(Number) ?? [];
    const [half, whole] = bar();
    expect(half).toBeCloseTo((whole ?? 0) / 2, 5);
    rerender(
      <I18nProvider>
        <ScoreRing score={250} />
      </I18nProvider>,
    );
    const [over, circumference] = bar();
    expect(over).toBeCloseTo(circumference ?? 0, 5);
  });

  it('says there is no score yet, with an empty ring', () => {
    const { container } = renderWithIntl(<ScoreRing score={null} />);
    expect(screen.getByRole('img', { name: 'No score yet' })).toBeInTheDocument();
    expect(screen.getByText('No score yet')).toBeInTheDocument();
    expect(container.querySelector('.score-ring')).toHaveAttribute('data-tone', 'none');
    expect(container.querySelector('.bar')?.getAttribute('stroke-dasharray')?.startsWith('0 ')).toBe(true);
  });
});
