// Lab mode: MainActivity.init() is intercepted, so the native anti-debug never
// starts and the agent writes the g_initialized flag itself.
import { start } from './agent.js';

start({ mode: 'observe', interceptInit: true, antiDebug: false });
