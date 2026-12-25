import { render, screen } from '@testing-library/react';
import { type ComponentType, Suspense } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { lazyPage, pageFileGone } from './lazyPage';

const CSS = 'https://vault.example/assets/account-old.css';
const stylesGone = () => new Error(`Unable to preload CSS for ${CSS}`);

async function show(load: () => Promise<{ default: ComponentType }>) {
  const Page = lazyPage(load) as ComponentType & { preload: () => Promise<void> };
  await Page.preload();
  return render(
    <Suspense fallback="waiting">
      <Page />
    </Suspense>,
  );
}

describe('lazyPage', () => {
  it('shows the page', async () => {
    await show(() => Promise.resolve({ default: () => <h1>Spaces</h1> }));
    expect(screen.getByRole('heading', { name: 'Spaces' })).toBeInTheDocument();
  });

  // The router then loads the document again, once. Under Vitest it takes itself for a server and doesn't.
  it('reports a style sheet that is gone as the router knows a page that is gone', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => undefined);
    await expect(show(() => Promise.reject(stylesGone()))).rejects.toThrow(`Failed to fetch dynamically imported module: ${CSS}`);
  });

  it('leaves any other failure as it is', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => undefined);
    await expect(show(() => Promise.reject(new Error('broken')))).rejects.toThrow('broken');
  });
});

describe('pageFileGone', () => {
  it.each([
    'Failed to fetch dynamically imported module: https://vault.example/assets/Send-old.js',
    'error loading dynamically imported module: https://vault.example/assets/Send-old.js',
    'Importing a module script failed.',
    `Unable to preload CSS for ${CSS}`,
  ])('knows "%s"', (message) => {
    expect(pageFileGone(new TypeError(message))).toBe(true);
  });

  it('is not said of anything else', () => {
    expect(pageFileGone(new Error('broken'))).toBe(false);
    expect(pageFileGone('Unable to preload CSS for it')).toBe(false);
  });
});
