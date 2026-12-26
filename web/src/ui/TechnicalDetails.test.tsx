import { screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { renderWithIntl } from '@/test/render';
import { CryptoDetails } from './TechnicalDetails';

describe('CryptoDetails', () => {
  it('is closed at first and names what the web vault uses', () => {
    renderWithIntl(<CryptoDetails />);
    const details = screen.getByText('Technical details').closest('details');
    expect(details).not.toHaveAttribute('open');
    for (const name of ['AES-256-GCM', 'ML-KEM-1024', 'ML-DSA-65', 'Argon2id', 'OPAQUE']) {
      expect(details).toHaveTextContent(name);
    }
  });
});
