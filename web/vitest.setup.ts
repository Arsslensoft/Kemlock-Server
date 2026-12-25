import '@testing-library/jest-dom/vitest';
import { cleanup } from '@testing-library/react';
import { afterEach } from 'vitest';
// The app adds the admin console's words when it loads the console; a test renders its pages alone.
import '@/i18n/admin';

afterEach(() => {
  cleanup();
});
