import { QueryClient, QueryClientProvider, useQuery } from '@tanstack/react-query';
import { act, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { readEvery } from './readEvery';

function Page({ ask }: { ask: () => Promise<string> }) {
  const query = useQuery({ queryKey: ['page'], queryFn: ask, refetchInterval: readEvery(3000), retry: false });
  if (query.isPending) return <p>Loading</p>;
  return <p>{query.data ?? 'It did not load'}</p>;
}

const show = async (ask: () => Promise<string>) => {
  render(
    <QueryClientProvider client={new QueryClient()}>
      <Page ask={ask} />
    </QueryClientProvider>,
  );
  await act(() => vi.advanceTimersByTimeAsync(10));
};

describe('readEvery', () => {
  beforeEach(() => void vi.useFakeTimers());
  afterEach(() => void vi.useRealTimers());

  it('leaves a page that could not load alone, with its reason', async () => {
    const ask = vi.fn(() => Promise.reject(new Error('unreachable')));
    await show(ask);
    expect(screen.getByText('It did not load')).toBeInTheDocument();
    await act(() => vi.advanceTimersByTimeAsync(10_000));
    expect(ask).toHaveBeenCalledTimes(1);
    expect(screen.getByText('It did not load')).toBeInTheDocument();
  });

  it('keeps a page that loaded up to date', async () => {
    let n = 0;
    await show(() => Promise.resolve(`answer ${++n}`));
    expect(screen.getByText('answer 1')).toBeInTheDocument();
    await act(() => vi.advanceTimersByTimeAsync(3100));
    expect(screen.getByText('answer 2')).toBeInTheDocument();
  });
});
