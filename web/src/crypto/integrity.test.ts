import { createHash } from 'node:crypto';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { type WebAssetManifest, integrityPlugin } from '../../scripts/vite-integrity';

describe('integrityPlugin (SRI + web-manifest.json)', () => {
  it('stamps sha384 SRI onto script/link tags and writes web-manifest.json with sha256 + sha384 digests', () => {
    const dir = mkdtempSync(join(tmpdir(), 'kemlock-web-integrity-'));
    try {
      mkdirSync(join(dir, 'assets'));
      const jsBytes = Buffer.from('console.log("kemlock-web");\n', 'utf8');
      const cssBytes = Buffer.from('body { margin: 0; }\n', 'utf8');
      writeFileSync(join(dir, 'assets/index-abc.js'), jsBytes);
      writeFileSync(join(dir, 'assets/index-abc.css'), cssBytes);
      writeFileSync(join(dir, 'assets/index-abc.js.br'), Buffer.from('compressed'));
      writeFileSync(
        join(dir, 'index.html'),
        '<!doctype html><html><head><script type="module" src="/assets/index-abc.js"></script><link rel="stylesheet" href="/assets/index-abc.css"></head></html>\n',
      );

      const plugin = integrityPlugin();
      const wb = plugin.writeBundle as { handler: (opts: { dir?: string }) => void };
      wb.handler({ dir });

      const stamped = readFileSync(join(dir, 'index.html'), 'utf8');
      const expectedJs384 = createHash('sha384').update(jsBytes).digest('base64');
      const expectedCss384 = createHash('sha384').update(cssBytes).digest('base64');
      expect(stamped).toContain(`integrity="sha384-${expectedJs384}"`);
      expect(stamped).toContain(`integrity="sha384-${expectedCss384}"`);

      const manifest = JSON.parse(readFileSync(join(dir, 'web-manifest.json'), 'utf8')) as WebAssetManifest;
      expect(manifest.version).toBe(1);
      expect(Object.keys(manifest.files)).toEqual([
        'assets/index-abc.css',
        'assets/index-abc.js',
        'index.html',
      ]);
      expect(manifest.files['assets/index-abc.js']).toEqual({
        sha256: createHash('sha256').update(jsBytes).digest('hex'),
        sha384: expectedJs384,
      });
      expect(manifest.files['index.html']).toEqual({
        sha256: createHash('sha256').update(Buffer.from(stamped, 'utf8')).digest('hex'),
        sha384: createHash('sha384').update(Buffer.from(stamped, 'utf8')).digest('base64'),
      });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
