import { screen } from '@testing-library/react';
import type { ReactNode } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { ManifestWarning } from '@/manifest/keeper';
import { renderWithIntl } from '@/test/render';
import { ItemMissing } from './ItemMissing';

const state = vi.hoisted(() => ({ warning: {} as ManifestWarning }));

vi.mock('@tanstack/react-router', () => ({
  Link: ({ to, children }: { to: string; children: ReactNode }) => <a href={to}>{children}</a>,
}));
vi.mock('@/manifest/instance', () => ({
  manifestKeeper: { subscribe: () => () => undefined, getWarning: () => state.warning },
}));

beforeEach(() => {
  state.warning = { manifests: [], items: [], publishFailed: false };
});

describe('ItemMissing', () => {
  it('says nothing of spaces when every one is checked', () => {
    renderWithIntl(<ItemMissing />);
    expect(screen.getByRole('heading', { name: 'Item not found' })).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'Go to Spaces' })).not.toBeInTheDocument();
  });

  it('says the item may be in a space not checked yet, with the way there', () => {
    state.warning = { ...state.warning, manifests: [{ owner: 'space:1', problem: 'uncompared' }] };
    renderWithIntl(<ItemMissing />);
    expect(screen.getByText(/A shared space isn't checked in this browser yet\. The item may be in it\./)).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Go to Spaces' })).toHaveAttribute('href', '/spaces');
  });

  it('counts each such space once', () => {
    const held = { owner: 'space:1', id: 'i1', verdict: 'forged' } as NonNullable<ManifestWarning['unchecked']>[number];
    state.warning = {
      ...state.warning,
      unchecked: [held, { ...held, id: 'i2' }],
      manifests: [
        { owner: 'space:1', problem: 'uncompared' },
        { owner: 'space:2', problem: 'uncompared' },
      ],
    };
    renderWithIntl(<ItemMissing />);
    expect(screen.getByText(/2 shared spaces aren't checked in this browser yet/)).toBeInTheDocument();
  });
});
