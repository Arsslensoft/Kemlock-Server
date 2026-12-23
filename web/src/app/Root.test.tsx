import { screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { renderWithIntl } from '@/test/render';
import { Root } from './Root';
import type { createAppRouter } from './router';

const router = {} as ReturnType<typeof createAppRouter>;

const code = vi.hoisted(() => ({ gone: false }));
vi.mock('./keyWiring', () => ({ isStranded: () => code.gone, subscribeStranded: () => () => undefined }));

afterEach(() => {
  window.location.hash = '';
  code.gone = false;
});

describe('Root', () => {
  it('shows a spinner, not a blank page, while the session is being restored', () => {
    renderWithIntl(<Root router={router} restored={new Promise(() => undefined)} />);
    expect(screen.getByRole('status')).toBeInTheDocument();
  });

  it('offers a reload where a part of the app is gone from the server', () => {
    code.gone = true;
    renderWithIntl(<Root router={router} restored={new Promise(() => undefined)} />);
    expect(screen.getByRole('alert')).toHaveTextContent("This page didn't load");
    expect(screen.getByRole('button', { name: 'Try again' })).toBeInTheDocument();
  });
});
