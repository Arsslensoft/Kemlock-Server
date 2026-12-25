import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { Wordmark } from './Icon';

describe('Wordmark', () => {
  it('is one image named Klavidor', () => {
    render(<Wordmark />);
    expect(screen.getByRole('img', { name: 'Klavidor' })).toBeInTheDocument();
  });

  it('hides both drawings from assistive tech and tags them by theme', () => {
    const { container } = render(<Wordmark />);
    const svgs = [...container.querySelectorAll('svg')];
    expect(svgs).toHaveLength(2);
    for (const svg of svgs) expect(svg).toHaveAttribute('aria-hidden', 'true');
    expect(svgs[0]).toHaveClass('wm-dark');
    expect(svgs[1]).toHaveClass('wm-light');
  });

  it('draws the letters of "lavidor" after the K', () => {
    const { container } = render(<Wordmark />);
    // The letters' outline ends before the old word's did: the box is 331 wide, not 354.
    for (const svg of container.querySelectorAll('svg')) {
      expect(svg).toHaveAttribute('viewBox', '18 12 331 76');
      expect(svg.querySelector(':scope > path')?.getAttribute('d')).toMatch(/^M99\.028 80/);
    }
  });

  it('is 28px tall by default and takes a height', () => {
    const { container, rerender } = render(<Wordmark />);
    expect(container.querySelector('svg')).toHaveAttribute('height', '28');
    rerender(<Wordmark height={40} />);
    expect(container.querySelector('svg')).toHaveAttribute('height', '40');
  });

  it('has plain light letters on the dark theme', () => {
    const { container } = render(<Wordmark />);
    const letters = container.querySelector('svg.wm-dark > path');
    expect(letters).toHaveAttribute('fill', '#F3F4F6');
  });

  it('draws the letters of the light theme with a gradient id no other wordmark shares', () => {
    const { container } = render(
      <>
        <Wordmark />
        <Wordmark />
      </>,
    );
    const ids = [...container.querySelectorAll('linearGradient')].map((g) => g.id);
    expect(ids).toHaveLength(2);
    expect(new Set(ids).size).toBe(2);
    for (const id of ids) {
      expect(container.querySelector(`path[fill="url(#${id})"]`)).not.toBeNull();
    }
  });
});
