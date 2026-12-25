import { screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { AdminOverview } from '@/api/admin';
import { renderWithIntl } from '@/test/render';
import { OverviewStats } from './Overview';

const OVERVIEW: AdminOverview = {
  users: 42,
  admins: 2,
  disabledUsers: 1,
  devices: 97,
  spaces: 3,
  liveItems: 6118,
  events24h: 1204,
  pendingInvites: 3,
  openRequests: 1,
  overdueRequests: 0,
  mailConfigured: false,
};


/** The stat cards, each as its label and what is in it. */
function cards(): HTMLElement[] {
  return Array.from(document.querySelectorAll<HTMLElement>('.stat'));
}

describe('the Overview numbers', () => {
  it('are one row of four: users, devices, spaces and events', () => {
    renderWithIntl(<OverviewStats overview={OVERVIEW} />);
    const labels = cards().map((card) => card.querySelector('span:not(.si):not(.hint)')?.textContent);
    expect(labels).toEqual(['Users', 'Devices', 'Spaces', 'Events in the last 24 hours']);
    expect(document.querySelectorAll('.stats')).toHaveLength(1);
  });

  it('have no Version and no Setup card', () => {
    renderWithIntl(<OverviewStats overview={OVERVIEW} />);
    expect(screen.queryByText('Version')).toBeNull();
    expect(screen.queryByText('Setup')).toBeNull();
    expect(screen.queryByText('Anyone can sign up')).toBeNull();
  });

  it('give every card an icon', () => {
    renderWithIntl(<OverviewStats overview={OVERVIEW} />);
    for (const card of cards()) {
      const icon = card.querySelector('.si');
      expect(icon, card.textContent ?? '').not.toBeNull();
      expect(icon?.querySelector('svg')).not.toBeNull();
      // Decoration: the label names the card.
      expect(icon).toHaveAttribute('aria-hidden', 'true');
    }
  });

  it('show the real counts, with the admins and the live items beneath', () => {
    renderWithIntl(<OverviewStats overview={OVERVIEW} />);
    const [users, devices, spaces, events] = cards() as [HTMLElement, HTMLElement, HTMLElement, HTMLElement];
    expect(within(users).getByText('42')).toBeInTheDocument();
    expect(within(users).getByText('2 admins')).toBeInTheDocument();
    expect(within(devices).getByText('97')).toBeInTheDocument();
    expect(within(spaces).getByText('3')).toBeInTheDocument();
    expect(within(spaces).getByText('6,118 live items')).toBeInTheDocument();
    expect(within(events).getByText('1,204')).toBeInTheDocument();
  });

  it('show nothing before the counts are there', () => {
    renderWithIntl(<OverviewStats overview={undefined} />);
    expect(cards()).toHaveLength(0);
  });
});
