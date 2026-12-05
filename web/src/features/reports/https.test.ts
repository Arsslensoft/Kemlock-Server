import { describe, expect, it } from 'vitest';
import { httpsFields } from './https';

describe('httpsFields', () => {
  it('changes only the flagged http addresses, in uris and urls', () => {
    const data = {
      uris: [{ uri: 'http://a.example/login', match: 1 }, { uri: 'http://localhost:3000' }, { uri: 'https://b.example' }, 'http://c.example'],
      urls: ['http://a.example/login', 'http://localhost:3000', 'https://b.example'],
      websites: ['a.example'],
      notes: 'keep',
    };
    expect(httpsFields(data, ['http://a.example/login', 'http://c.example'])).toEqual({
      uris: [{ uri: 'https://a.example/login', match: 1 }, { uri: 'http://localhost:3000' }, { uri: 'https://b.example' }, 'https://c.example'],
      urls: ['https://a.example/login', 'http://localhost:3000', 'https://b.example'],
    });
  });

  it('keeps the case of the rest of the address and leading space', () => {
    expect(httpsFields({ urls: [' HTTP://Example.com/Path'] }, [' HTTP://Example.com/Path'])).toEqual({ urls: [' https://Example.com/Path'] });
  });

  it('is undefined when nothing changes', () => {
    expect(httpsFields({ urls: ['https://a.example'] }, ['http://a.example'])).toBeUndefined();
    expect(httpsFields(null, ['http://a.example'])).toBeUndefined();
  });
});
