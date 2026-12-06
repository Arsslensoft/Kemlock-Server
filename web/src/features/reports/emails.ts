const EMAIL = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;
/** The most addresses the page offers from the vault. */
const MAX_VAULT_EMAILS = 50;

/** The usernames of the logins that look like email addresses, lower case, each once, sorted. */
export function emailsOf(usernames: readonly string[]): string[] {
  const found = new Set<string>();
  for (const username of usernames) {
    const email = username.trim().toLowerCase();
    if (EMAIL.test(email)) found.add(email);
  }
  return [...found].sort().slice(0, MAX_VAULT_EMAILS);
}
