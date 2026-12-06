import { describe, expect, it } from 'vitest';
import { emailsOf } from './emails';

describe('emailsOf', () => {
  it('keeps the usernames that look like emails, lower case, each once, sorted', () => {
    expect(emailsOf(['Sam@Example.org', 'sam@example.org', 'not an email', 'a@b', ' z@y.example ', ''])).toEqual(['sam@example.org', 'z@y.example']);
  });
});
