// Control mode: nothing about the anti-debug is touched. init() runs its real
// fork/ptrace monitor and the app is expected to die (or never reach the form).
import { start } from './agent.js';

start({ mode: 'control', interceptInit: false, antiDebug: false });
