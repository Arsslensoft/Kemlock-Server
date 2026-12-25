// Imported before anything that makes a schema. Zod would otherwise try `new Function` once, to see
// whether it may compile its checks; the page's policy blocks that and logs an error at every load.
import { config } from 'zod';

config({ jitless: true });
