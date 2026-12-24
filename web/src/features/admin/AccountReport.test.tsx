import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { renderWithIntl } from '@/test/render';
import {
  AccountReportView,
  type AccountReportViewProps,
  PAGE_SIZE,
  clampStaleDays,
  downloadAccountsCsv,
  rangeOf,
  toggleMissing,
} from './AccountReport';
import { ACCOUNT_REPORT, NOW, accountRow } from './fixtures';

describe('clampStaleDays', () => {
  it('keeps the days between 1 and 3650, as whole days', () => {
    expect(clampStaleDays(0)).toBe(1);
    expect(clampStaleDays(-5)).toBe(1);
    expect(clampStaleDays(30)).toBe(30);
    expect(clampStaleDays(45.9)).toBe(45);
    expect(clampStaleDays(3650)).toBe(3650);
    expect(clampStaleDays(99_999)).toBe(3650);
    expect(clampStaleDays(Number.NaN)).toBe(90);
  });
});

describe('toggleMissing', () => {
  it('adds and removes a kind, in the order the server names them', () => {
    expect(toggleMissing([], 'stale')).toEqual(['stale']);
    expect(toggleMissing(['stale'], 'twoStep')).toEqual(['twoStep', 'stale']);
    expect(toggleMissing(['twoStep', 'stale'], 'twoStep')).toEqual(['stale']);
  });
});

describe('rangeOf', () => {
  it('counts rows from 1, and is empty for no rows', () => {
    expect(rangeOf(0, 50)).toEqual([1, 50]);
    expect(rangeOf(100, 7)).toEqual([101, 107]);
    expect(rangeOf(0, 0)).toEqual([0, 0]);
  });
});

describe('AccountReportView', () => {
  function view(props: Partial<AccountReportViewProps> = {}) {
    const handlers = {
      onMissing: vi.fn(),
      onStaleDays: vi.fn(),
      onOffset: vi.fn(),
      onExport: vi.fn(),
    };
    renderWithIntl(
      <AccountReportView
        report={ACCOUNT_REPORT}
        missing={[]}
        staleDays={90}
        offset={0}
        now={NOW}
        {...handlers}
        {...props}
      />,
    );
    return handlers;
  }

  it('shows the four counts, over every account', () => {
    view();
    const tile = (label: string) => screen.getByText(label).closest('.stat') as HTMLElement;
    expect(within(tile('Accounts')).getByText('42')).toBeInTheDocument();
    expect(within(tile('Without two-step')).getByText('7')).toBeInTheDocument();
    expect(within(tile('Without a Recovery Kit')).getByText('11')).toBeInTheDocument();
    expect(within(tile('With a device unused for 90 days')).getByText('5')).toBeInTheDocument();
  });

  it('shows each account as flags and counts, and words what is off', () => {
    view();
    const rows = screen.getAllByRole('row').slice(1);
    expect(rows).toHaveLength(3);
    const [jordan, sam, lee] = rows as [HTMLElement, HTMLElement, HTMLElement];
    expect(within(jordan).getByText('jordan@example.co')).toBeInTheDocument();
    expect(within(jordan).getByText('Two-step on')).toBeInTheDocument();
    expect(within(jordan).getByText('Set up')).toBeInTheDocument();
    expect(within(jordan).getByText('3 days ago')).toBeInTheDocument();
    expect(within(jordan).queryByText('Stale')).not.toBeInTheDocument();
    expect(within(sam).getByText('No two-step')).toBeInTheDocument();
    expect(within(sam).getByText('Security key')).toBeInTheDocument();
    expect(within(sam).getByText('Missing')).toBeInTheDocument();
    expect(within(sam).getByText('Stale')).toBeInTheDocument();
    expect(within(lee).getByText('Disabled')).toBeInTheDocument();
    expect(within(lee).getByText('No device')).toBeInTheDocument();
  });

  it('shows an email as text, never as markup', () => {
    const hostile = '<img src=x onerror="window.__xss=1">@example.co';
    const { container } = renderWithIntl(
      <AccountReportView
        report={{ ...ACCOUNT_REPORT, accounts: [accountRow({ email: hostile })] }}
        missing={[]}
        onMissing={vi.fn()}
        staleDays={90}
        onStaleDays={vi.fn()}
        offset={0}
        onOffset={vi.fn()}
        onExport={vi.fn()}
        now={NOW}
      />,
    );
    expect(container.querySelector('tbody img')).toBeNull();
    expect(screen.getAllByText(hostile).length).toBeGreaterThan(0);
  });

  it('marks the chips that are on, and toggles one without losing the others', async () => {
    const { onMissing } = view({ missing: ['twoStep'] });
    const chips = within(screen.getByRole('group', { name: 'Show accounts that lack' }));
    expect(chips.getByRole('button', { name: 'Two-step' })).toHaveAttribute('aria-pressed', 'true');
    expect(chips.getByRole('button', { name: 'Recovery Kit' })).toHaveAttribute('aria-pressed', 'false');
    const user = userEvent.setup();
    await user.click(chips.getByRole('button', { name: 'A recently used device' }));
    expect(onMissing).toHaveBeenLastCalledWith(['twoStep', 'stale']);
    await user.click(chips.getByRole('button', { name: 'Two-step' }));
    expect(onMissing).toHaveBeenLastCalledWith([]);
  });

  it('keeps the stale days between 1 and 3650, and ignores an empty box', async () => {
    const { onStaleDays } = view();
    const box = screen.getByLabelText('A device is stale after');
    const user = userEvent.setup();
    await user.clear(box);
    expect(onStaleDays).not.toHaveBeenCalled();
    await user.type(box, '5000');
    expect(onStaleDays).toHaveBeenLastCalledWith(3650);
    await user.clear(box);
    await user.type(box, '0');
    expect(onStaleDays).toHaveBeenLastCalledWith(1);
    await user.clear(box);
    await user.type(box, '30');
    expect(onStaleDays).toHaveBeenLastCalledWith(30);
  });

  it('pages by offset, and stops at both ends', async () => {
    const report = { ...ACCOUNT_REPORT, total: 120 };
    const { onOffset } = view({ report, offset: 0 });
    expect(screen.getByText('1–3 of 120')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Previous' })).toBeDisabled();
    await userEvent.setup().click(screen.getByRole('button', { name: 'Next' }));
    expect(onOffset).toHaveBeenCalledWith(PAGE_SIZE);
  });

  it('goes back a page, and has no next page on the last one', async () => {
    const report = { ...ACCOUNT_REPORT, total: 103 };
    const { onOffset } = view({ report, offset: 100 });
    expect(screen.getByText('101–103 of 103')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Next' })).toBeDisabled();
    await userEvent.setup().click(screen.getByRole('button', { name: 'Previous' }));
    expect(onOffset).toHaveBeenCalledWith(50);
  });

  it('says when no account matches, and has nothing to export', () => {
    view({ report: { ...ACCOUNT_REPORT, accounts: [], total: 0 } });
    expect(screen.getByText('No accounts match.')).toBeInTheDocument();
    expect(screen.queryByRole('table')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Next' })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Export CSV' })).toBeDisabled();
  });

  it('shows the filters, and no table, while the first page has not come', () => {
    view({ report: undefined });
    expect(screen.getByLabelText('A device is stale after')).toBeInTheDocument();
    expect(screen.queryByText('No accounts match.')).not.toBeInTheDocument();
  });

  it('asks for the CSV, and says when it was cut short', async () => {
    const { onExport } = view({ truncated: true });
    await userEvent.setup().click(screen.getByRole('button', { name: 'Export CSV' }));
    expect(onExport).toHaveBeenCalledTimes(1);
    expect(screen.getByText(/100,000 rows/)).toBeInTheDocument();
  });

  it('says nothing about truncation when the export was whole', () => {
    view({ truncated: false });
    expect(screen.queryByText(/100,000 rows/)).not.toBeInTheDocument();
  });

  it('does not export while an export runs', () => {
    view({ exporting: true });
    expect(screen.getByRole('button', { name: 'Export CSV' })).toBeDisabled();
  });
});

describe('downloadAccountsCsv', () => {
  it('names the file, and defers URL.revokeObjectURL instead of revoking synchronously', () => {
    vi.useFakeTimers();
    const createUrl = vi.spyOn(URL, 'createObjectURL').mockReturnValue('blob:accounts');
    const revokeUrl = vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => undefined);
    let name = '';
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      name = this.download;
    });
    try {
      downloadAccountsCsv('user_id,email\n');
      expect(name).toMatch(/^klavidor-accounts-\d{4}-\d{2}-\d{2}\.csv$/);
      expect(revokeUrl).not.toHaveBeenCalled();
      vi.advanceTimersByTime(10_000);
      expect(revokeUrl).toHaveBeenCalledWith('blob:accounts');
    } finally {
      createUrl.mockRestore();
      revokeUrl.mockRestore();
      click.mockRestore();
      vi.useRealTimers();
    }
  });
});
