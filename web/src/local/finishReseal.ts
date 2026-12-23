// What a key replacement cut short left to do (`./resealJournal`), at the next unlock. Loaded then,
// not at start: it brings the stores with it.
import { spaceDeps } from '@/features/spaces/deps';
import { resealJournal } from './resealJournal';
import './stores';

export const finishReseal = (account: string): Promise<void> =>
  resealJournal.finish(account, (label, sealed) => spaceDeps.crypto.openLocal(label, sealed));
