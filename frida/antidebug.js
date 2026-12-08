// Test mode: init() runs untouched, and only libfoo.so's fork/waitpid PLT
// entries are adjusted so the monitor thread sees the status a release build
// would produce. See frida/ANTIDEBUG.md.
import { start } from './agent.js';

start({ mode: 'antidebug', interceptInit: false, antiDebug: true });
