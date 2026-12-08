// Core Frida agent for OWASP UnCrackable Level 2 (training target).
//
// Frida 17 removed the Java bridge from the GumJS runtime, so a script loaded
// through session.create_script() has no global `Java`. The bridge has to be
// pulled in explicitly and the agent compiled with frida-compile:
//     npm ci && npm run build
//
// Three entry points share this file, so the only difference between runs is
// the anti-debug handling (see frida/ANTIDEBUG.md):
//     observe.js    init() is intercepted, g_initialized is set by the agent
//     control.js    init() runs untouched, nothing is hooked at the native level
//     antidebug.js  init() runs untouched, libfoo.so's fork/waitpid are adjusted
//
// Stages, in order:
//   1. bootstrap  - process and module facts (no Java needed)
//   2. java       - runtime + class facts, then hooks; ends with a `ready` signal
//   3. observations - every hook reports what it actually saw

import Java from 'frida-java-bridge';

const APP_CLASS_PREFIX = 'sg.vantagepoint';

// `g_initialized` byte that MainActivity.init() sets (movb $1, bss+4) and that
// CodeCheck.bar() requires (cmpb $1, bss+4). Verified in the shipped libfoo.so:
// x86_64 .bss at 0x4008 -> 0x400c; arm64 .bss at 0x13000 -> 0x1300c.
// Keys are Frida's Process.arch values.
const INIT_FLAG_OFFSET = { x64: 0x400c, arm64: 0x1300c };

// x86_64 layout of libfoo.so, read off the shipped binary (frida/ANTIDEBUG.md
// has the disassembly and the reasoning):
//   0x8a0  anti_debug(): fork, pthread_create(monitor), child ptraces the parent
//   0x870  monitor thread: waitpid(child, &status, 0); status == 11 -> exit thread
//   0x8b5  the only call to fork@plt (0x7c0)
//   0x87e  the monitor's call to waitpid@plt (0x790)
//   0x10d0 Java_..._MainActivity_init: call anti_debug, then g_initialized = 1
const LAYOUT = {
  x64: {
    antiDebug: 0x8a0,
    init: 0x10d0,
    forkPlt: 0x7c0,
    waitpidPlt: 0x790,
    forkCallSite: 0x8ba,
    monitorWaitpid: 0x883,
    monitorStatusCompare: 0x883
  }
};

// What the monitor thread expects to see when the child dies the way it does in
// a release build: raw wait status 11 (killed by SIGSEGV, no core dump).
const FAKE_CHILD_PID = 0x7fffff00;
const FAKE_CHILD_STATUS = 11;

const options = { mode: 'observe', interceptInit: true, antiDebug: false };

let ready = false;
let nativeHooksInstalled = false;
let libfooBase = null;
// Interceptor.replace keeps a pointer to these callbacks; without a JS reference
// the GC can free them and the next call through the PLT stub jumps into freed
// memory (that is what killed run 47984527008's antidebug mode 0.6s in).
let forkReplacement = null;
let waitpidReplacement = null;

function send_(type, payload) {
  send(Object.assign({ type: type, mode: options.mode }, payload));
}

function note(message) {
  send_('lab', { message: message });
}

function safe(fn, fallback) {
  try {
    return fn();
  } catch (error) {
    return fallback;
  }
}

function libfoo() {
  return safe(function () {
    return Process.getModuleByName('libfoo.so');
  }, null);
}

// Frida 17 moved enumeration onto the Module object; keep the old form as a
// fallback so the agent also runs on 16.x.
function moduleExports(name) {
  return safe(function () {
    const module = Process.getModuleByName(name);
    if (typeof module.enumerateExports === 'function') {
      return module.enumerateExports();
    }
    return Module.enumerateExports(name);
  }, []);
}

function moduleImports(name) {
  return safe(function () {
    const module = Process.getModuleByName(name);
    if (typeof module.enumerateImports === 'function') {
      return module.enumerateImports();
    }
    return Module.enumerateImports(name);
  }, []);
}

function initFlag() {
  const lib = libfoo();
  const offset = INIT_FLAG_OFFSET[Process.arch];
  if (lib === null || offset === undefined) {
    return null;
  }
  return safe(function () {
    return lib.base.add(offset).readU8();
  }, null);
}

// ---------------------------------------------------------------- stage 1

function bootstrap() {
  const modules = Process.enumerateModules();
  send_('bootstrap', {
    fridaVersion: safe(function () { return Frida.version; }, 'unknown'),
    scriptRuntime: safe(function () { return Script.runtime; }, 'unknown'),
    pid: Process.id,
    arch: Process.arch,
    platform: Process.platform,
    pageSize: Process.pageSize,
    pointerSize: Process.pointerSize,
    threadCount: Process.enumerateThreads().length,
    moduleCount: modules.length,
    modules: modules.map(function (m) {
      return { name: m.name, base: m.base.toString(), size: m.size, path: m.path };
    })
  });
}

// ---------------------------------------------------------------- stage 2

function javaFacts() {
  const facts = {
    available: Java.available,
    androidVersion: null,
    classLoader: null,
    classCount: null,
    appClasses: [],
    libfoo: null,
    moduleCount: null
  };
  if (!Java.available) {
    return facts;
  }
  facts.androidVersion = safe(function () { return Java.androidVersion; }, null);
  facts.classLoader = safe(function () {
    const loader = Java.classFactory.loader;
    return loader === null ? null : loader.toString();
  }, 'unreadable');
  const classes = safe(function () { return Java.enumerateLoadedClassesSync(); }, []);
  facts.classCount = classes.length;
  facts.appClasses = classes.filter(function (name) {
    return name.indexOf(APP_CLASS_PREFIX) === 0;
  });
  const lib = libfoo();
  if (lib !== null) {
    libfooBase = lib.base;
    facts.libfoo = {
      name: lib.name,
      base: lib.base.toString(),
      size: lib.size,
      path: lib.path,
      exports: moduleExports('libfoo.so').map(function (e) {
        return { name: e.name, type: e.type, address: e.address.toString() };
      }),
      imports: moduleImports('libfoo.so').map(function (e) {
        return { name: e.name, type: e.type, address: e.address === null ? null : e.address.toString() };
      })
    };
  }
  facts.moduleCount = Process.enumerateModules().length;
  return facts;
}

// ---------------------------------------------------------------- native anti-debug

function installAntiDebugHooks(baseOverride) {
  if (nativeHooksInstalled) {
    return true;
  }
  const layout = LAYOUT[Process.arch];
  if (layout === undefined) {
    nativeHooksInstalled = true;
    send_('error', {
      stage: 'anti-debug',
      message: 'no libfoo.so layout for Process.arch=' + Process.arch + '; only x64 is implemented'
    });
    return true;
  }
  let base = baseOverride || null;
  if (base === null) {
    const lib = libfoo();
    if (lib === null) {
      return false;
    }
    base = lib.base;
  }

  libfooBase = base;
  note('installing anti-debug hooks on libfoo.so at ' + base);

  // Observe the real anti_debug() and the real init() without replacing them.
  Interceptor.attach(base.add(layout.antiDebug), {
    onEnter: function () {
      note('anti_debug() entered at libfoo.so+' + layout.antiDebug.toString(16));
    },
    onLeave: function () {
      note('anti_debug() returned; g_initialized=' + initFlag());
    }
  });
  Interceptor.attach(base.add(layout.init), {
    onEnter: function () {
      note('init() entered at libfoo.so+' + layout.init.toString(16) + ', g_initialized=' + initFlag());
    },
    onLeave: function () {
      note('init() returned; g_initialized=' + initFlag() + ' (written by the app, never by the agent)');
    }
  });

  // 0x8b5 calls fork@plt, and libfoo.so has no other fork call. Replacing the
  // stub keeps this scoped to libfoo instead of changing fork for the whole
  // process (ART and Frida use it too).
  try {
    forkReplacement = new NativeCallback(function () {
      note('fork() from libfoo.so+' + layout.forkCallSite.toString(16) + ' -> returning fake child pid ' +
        FAKE_CHILD_PID + ', so the child branch at +0x8de never runs and no process is created');
      return FAKE_CHILD_PID;
    }, 'int', []);
    Interceptor.replace(base.add(layout.forkPlt), forkReplacement);
  } catch (error) {
    send_('error', { stage: 'anti-debug', message: 'fork@plt replace failed: ' + error });
  }

  // The monitor thread's waitpid is the only one that runs once fork is
  // neutralised. Report the raw status the monitor compares against 11 at
  // 0x883, so it takes the pthread_exit branch at 0x88a instead of _exit at
  // 0x891. Any other caller still reaches the real waitpid.
  try {
    const waitpidAddress = Module.getGlobalExportByName('waitpid');
    const realWaitpid = new NativeFunction(waitpidAddress, 'int', ['int', 'pointer', 'int']);
    waitpidReplacement = new NativeCallback(function (pid, statusPtr, flags) {
      if (pid === FAKE_CHILD_PID && statusPtr !== null) {
        statusPtr.writeInt(FAKE_CHILD_STATUS);
        note('monitor waitpid(' + pid + ') at libfoo.so+' + layout.monitorWaitpid.toString(16) +
          ' -> status ' + FAKE_CHILD_STATUS + ' (SIGSEGV), so the thread takes pthread_exit at +0x88a');
        return FAKE_CHILD_PID;
      }
      return realWaitpid(pid, statusPtr, flags);
    }, 'int', ['int', 'pointer', 'int']);
    Interceptor.replace(base.add(layout.waitpidPlt), waitpidReplacement);
  } catch (error) {
    send_('error', { stage: 'anti-debug', message: 'waitpid@plt replace failed: ' + error });
  }

  nativeHooksInstalled = true;
  return true;
}

// The library's load base, derived from a dlopen handle: dlsym gives the JNI
// entry point, whose vaddr is the fixed offset in LAYOUT. This does not depend
// on Frida's module list having caught up with the load yet.
function baseFromHandle(handle) {
  const layout = LAYOUT[Process.arch];
  if (layout === undefined || handle === null || handle.isNull()) {
    return null;
  }
  const dlsymAddress = Module.getGlobalExportByName('dlsym');
  const dlsym = new NativeFunction(dlsymAddress, 'pointer', ['pointer', 'pointer']);
  const symbol = Memory.allocUtf8String('Java_sg_vantagepoint_uncrackable2_MainActivity_init');
  const initAddress = dlsym(handle, symbol);
  if (initAddress.isNull()) {
    return null;
  }
  return initAddress.sub(layout.init);
}

function watchLibraryLoad() {
  ['android_dlopen_ext', 'dlopen'].forEach(function (name) {
    const address = safe(function () { return Module.getGlobalExportByName(name); }, null);
    if (address === null) {
      return;
    }
    Interceptor.attach(address, {
      onEnter: function (args) {
        this.path = safe(function () { return args[0].readCString(); }, null);
      },
      onLeave: function (retval) {
        if (this.path !== null && this.path.indexOf('libfoo.so') !== -1) {
          note('libfoo.so loaded through ' + name + ': ' + this.path);
          const base = safe(function () { return baseFromHandle(retval); }, null);
          if (base !== null) {
            note('libfoo.so base from dlsym: ' + base);
          }
          safe(function () { installAntiDebugHooks(base); }, false);
        }
      }
    });
  });
  // Safety net in case the library is mapped through a path the hooks above miss.
  let attempts = 0;
  const timer = setInterval(function () {
    attempts += 1;
    const done = safe(function () { return installAntiDebugHooks(); }, true);
    if (done || attempts > 100) {
      clearInterval(timer);
    }
  }, 100);
}

// ---------------------------------------------------------------- java hooks

function setInitFlag() {
  const lib = libfoo();
  const offset = INIT_FLAG_OFFSET[Process.arch];
  if (!lib || offset === undefined) {
    note('cannot set g_initialized: libfoo.so=' + (lib ? 'found' : 'missing') + ', arch=' + Process.arch);
    return;
  }
  const address = lib.base.add(offset);
  const before = safe(function () { return address.readU8(); }, -1);
  safe(function () { address.writeU8(1); });
  note('g_initialized at libfoo.so+' + offset.toString(16) + ': ' + before + ' -> ' +
    safe(function () { return address.readU8(); }, -1));
}

function hookStrncmp() {
  // libc's strncmp is the address libfoo.so's PLT resolves to, and libc is
  // always loaded, so this can be attached before the app starts.
  const global = safe(function () { return Module.getGlobalExportByName('strncmp'); }, null) ||
    safe(function () { return Module.getExportByName(null, 'strncmp'); }, null);
  if (global === null) {
    note('strncmp not resolvable; the native compare will not be observed');
    return;
  }
  const owner = safe(function () {
    const module = Process.findModuleByAddress(global);
    return module === null ? '?' : module.name;
  }, '?');
  Interceptor.attach(global, {
    onEnter: function (args) {
      const length = args[2].toInt32();
      this.length = length;
      if (length === 23) {
        note('strncmp(n=23) input="' + safe(function () { return args[0].readUtf8String(23); }, '?') +
          '" expected="' + safe(function () { return args[1].readUtf8String(23); }, '?') + '"');
      }
    },
    onLeave: function (retval) {
      if (this.length === 23) {
        note('strncmp returned ' + retval.toInt32() + ' (0 means the input matched)');
      }
    }
  });
  note('strncmp hooked at ' + global + ' in ' + owner);
}

function install() {
  const RootChecks = Java.use('sg.vantagepoint.a.b');
  ['a', 'b', 'c'].forEach(function (name) {
    const method = RootChecks[name].overload();
    method.implementation = function () {
      const real = method.call(this);
      note('root heuristic ' + name + '() returned ' + real + '; hook returns false for the lab');
      return false;
    };
  });

  const DebuggableCheck = Java.use('sg.vantagepoint.a.a');
  const debuggable = DebuggableCheck.a.overload('android.content.Context');
  debuggable.implementation = function (context) {
    const real = debuggable.call(this, context);
    note('debuggable check returned ' + real + '; hook returns false for the lab');
    return false;
  };

  const MainActivity = Java.use('sg.vantagepoint.uncrackable2.MainActivity');
  const onCreate = MainActivity.onCreate.overload('android.os.Bundle');
  onCreate.implementation = function (bundle) {
    note('MainActivity.onCreate entered');
    if (options.antiDebug) {
      safe(function () { installAntiDebugHooks(); }, false);
    }
    return onCreate.call(this, bundle);
  };

  if (options.interceptInit) {
    // Lab mode: skip the fork/ptrace anti-debug and set the flag it would set.
    const init = MainActivity.init.overload();
    init.implementation = function () {
      note('MainActivity.init() intercepted: native anti-debug not started');
      setInitFlag();
    };
  } else {
    note('MainActivity.init() left alone: the anti-debug runs for real');
  }

  const Debug = Java.use('android.os.Debug');
  const isDebuggerConnected = Debug.isDebuggerConnected.overload();
  isDebuggerConnected.implementation = function () {
    return false;
  };

  const CodeCheck = Java.use('sg.vantagepoint.uncrackable2.CodeCheck');
  const check = CodeCheck.a.overload('java.lang.String');
  check.implementation = function (input) {
    const result = check.call(this, input);
    note('CodeCheck.a("' + input + '") -> ' + result + ' (native result, not overridden)');
    return result;
  };

  hookStrncmp();
  if (options.antiDebug) {
    watchLibraryLoad();
  }
  note('hooks installed');
}

function installWithRetry(attempt) {
  const MAX = 60;
  try {
    install();
    send_('java', javaFacts());
    ready = true;
    send_('ready', { attempts: attempt + 1 });
  } catch (error) {
    if (attempt >= MAX) {
      send_('error', {
        stage: 'install',
        message: String(error),
        stack: String(error && error.stack ? error.stack : ''),
        attempts: attempt + 1
      });
      return;
    }
    if (attempt === 0 || attempt % 10 === 0) {
      note('install attempt ' + (attempt + 1) + ' failed (' + error + '), retrying');
    }
    setTimeout(function () {
      installWithRetry(attempt + 1);
    }, 250);
  }
}

// ---------------------------------------------------------------- entry

export function start(overrides) {
  Object.assign(options, overrides || {});
  bootstrap();

  // Java.perform() queues the callback until the app's class loader exists,
  // which the bridge learns from ActivityThread.getPackageInfo. That call
  // happens while the app is starting up, so the process must be resumed for
  // the hooks to install: gating the resume on this callback would deadlock.
  // The bridge installs its getPackageInfo hook while the process is still
  // suspended, so the callback still runs before MainActivity.onCreate.
  if (!Java.available) {
    send_('error', { stage: 'java', message: 'Java.available is false: ART is not present in this process' });
  } else {
    Java.perform(function () {
      installWithRetry(0);
    });
  }

  rpc.exports = {
    isready: function () {
      return ready;
    }
  };
}
