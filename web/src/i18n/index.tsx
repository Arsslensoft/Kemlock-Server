// ICU messages (FormatJS) keyed by message id. The ids are the keys of en.json; Klavidor's
// translations carry over by id. `t` is typed, so an unknown id is a compile error.
import { Children, type ReactNode, useCallback } from 'react';
import { IntlProvider, useIntl } from 'react-intl';
import en from './en.json';
import about from './en.about.json';
import account from './en.account.json';
import type admin from './en.admin.json';
import tools from './en.tools.json';
import entries from './en.entries.json';
import keyItems from './en.keyItems.json';
import detail from './en.detail.json';
import itemForms from './en.itemForms.json';
import lists from './en.lists.json';
import shell from './en.shell.json';
import reports from './en.reports.json';

// One catalogue per area, so areas built side by side never edit the same file. An id lives in
// exactly one of them (the catalogue test checks it). The admin console's is not here: it is
// added when the console is loaded (./admin.ts), so the sign-in page does not carry it.
export const catalogues = { en, about, account, tools, entries, keyItems, detail, itemForms, lists, shell, reports } as const;

export type MessageId =
  | keyof typeof en
  | keyof typeof about
  | keyof typeof account
  | keyof typeof admin
  | keyof typeof tools
  | keyof typeof entries
  | keyof typeof keyItems
  | keyof typeof detail
  | keyof typeof itemForms
  | keyof typeof lists
  | keyof typeof shell
  | keyof typeof reports
  // Loaded by the space page alone (features/spaces/SpaceRules.tsx), to keep it off the sign-in page.
  | keyof typeof import('./en.rules.json');
export type Values = Record<string, string | number>;

export const messages: Record<string, string> = {
  ...en,
  ...about,
  ...account,
  ...tools,
  ...entries,
  ...keyItems,
  ...detail,
  ...itemForms,
  ...lists,
  ...shell,
  ...reports,
};

export function I18nProvider({ children }: { children: ReactNode }) {
  return (
    <IntlProvider
      locale="en"
      defaultLocale="en"
      messages={messages}
      onError={(error) => {
        // A missing translation falls back to the id; a malformed message is a bug to see.
        if (String(error.code) !== 'MISSING_TRANSLATION') console.error(error);
      }}
    >
      {children}
    </IntlProvider>
  );
}

/** Plain text for an id: `t('signIn.title')`. */
export function useT(): (id: MessageId, values?: Values) => string {
  const intl = useIntl();
  return useCallback((id, values) => intl.formatMessage({ id }, values), [intl]);
}

/** Text with `<b>`, `<code>` and `<mono>` tags in the message, as React nodes. */
export function useRich(): (id: MessageId, values?: Values) => ReactNode {
  const intl = useIntl();
  return useCallback(
    (id, values) =>
      Children.toArray(
        intl.formatMessage(
          { id },
          {
            ...values,
            b: (chunks: ReactNode[]) => <b>{chunks}</b>,
            code: (chunks: ReactNode[]) => <code className="mono">{chunks}</code>,
            mono: (chunks: ReactNode[]) => <span className="mono">{chunks}</span>,
          },
        ),
      ),
    [intl],
  );
}
