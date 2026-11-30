import { describe, expect, it, vi } from 'vitest';
import { utf8 } from '@/lib/b64url';
import { saveBytes } from './fileDownload';

describe('saveBytes', () => {
  it('forces application/octet-stream regardless of untrusted file MIME type', () => {
    const blobs: Blob[] = [];
    const createUrl = vi.spyOn(URL, 'createObjectURL').mockImplementation((obj) => {
      blobs.push(obj as Blob);
      return 'blob:test';
    });
    const revokeUrl = vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => undefined);
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);
    try {
      saveBytes('poc.html', 'text/html', utf8('<html></html>'));
      saveBytes('poc.svg', 'image/svg+xml', utf8('<svg/>'));
      expect(blobs.map((b) => b.type)).toEqual(['application/octet-stream', 'application/octet-stream']);
    } finally {
      createUrl.mockRestore();
      revokeUrl.mockRestore();
      click.mockRestore();
    }
  });
});
