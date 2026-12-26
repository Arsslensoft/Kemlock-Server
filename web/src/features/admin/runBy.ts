import type { ServerView } from '@/api/admin';
import type { MessageId } from '@/i18n';

/**
 * Who runs a paired server, as the console says it. Two servers with no operator name sign the same
 * one, which says nothing about whose they are.
 */
export function runBy(server: ServerView): [MessageId, { name: string }] {
  const name = server.operatorName ?? '';
  if (server.unnamed) return [server.operator === 'own' ? 'admin.fed.runByUnnamed' : 'admin.fed.runByUnnamedOther', { name }];
  return [server.operator === 'own' ? 'admin.fed.runByYou' : 'admin.fed.runByOther', { name }];
}
