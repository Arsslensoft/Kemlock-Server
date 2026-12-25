// The admin console's words, added when the console is loaded so that the sign-in page does not
// carry them. `t` reads the same object, so they are there as soon as this has run.
import admin from './en.admin.json';
import { messages } from './index';

Object.assign(messages, admin);
