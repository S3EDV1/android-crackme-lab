// Frida agent for OWASP UnCrackable Level 2 (training target).
//
// Frida 17 removed the Java bridge from the GumJS runtime, so a script loaded
// through session.create_script() has no global `Java`. The bridge has to be
// pulled in explicitly and the agent compiled with frida-compile:
//     npm install frida-java-bridge && npx frida-compile frida/observe.js -o frida/observe.bundle.js -c
//
// Stages, in order:
//   1. bootstrap  - process and module facts (no Java needed)
//   2. java       - runtime + class facts, then hooks; ends with a `ready` signal
//   3. observations - every hook reports what it actually saw

import Java from 'frida-java-bridge';

const APP_CLASS_PREFIX = 'sg.vantagepoint';
// `g_initialized` byte that MainActivity.init() sets and CodeCheck.bar() requires.
// Offsets verified from the shipped libfoo.so (see FINDINGS.md §4).
const INIT_FLAG_OFFSET = { x86_64: 0x400c, arm64: 0x1300c };

let ready = false;

function send_(type, payload) {
  send(Object.assign({ type: type }, payload));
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

// ---------------------------------------------------------------- stage 1

function bootstrap() {
  const modules = Process.enumerateModules();
  const lib = libfoo();
  const facts = {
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
    }),
    libfoo: null,
    libfooExports: []
  };
  if (lib) {
    facts.libfoo = { name: lib.name, base: lib.base.toString(), size: lib.size, path: lib.path };
    facts.libfooExports = safe(function () {
      return Module.enumerateExports('libfoo.so').map(function (e) {
        return { name: e.name, type: e.type, address: e.address.toString() };
      });
    }, []);
  }
  send_('bootstrap', facts);
}

// ---------------------------------------------------------------- stage 2

function javaFacts() {
  const facts = { available: Java.available, androidVersion: null, classLoader: null, classCount: null, appClasses: [] };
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
  return facts;
}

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
  const after = safe(function () { return address.readU8(); }, -1);
  note('g_initialized at libfoo.so+' + offset.toString(16) + ': ' + before + ' -> ' + after);
}

function hookStrncmp() {
  const address = safe(function () { return Module.findExportByName('libfoo.so', 'strncmp'); }, null);
  if (!address) {
    note('libfoo.so strncmp import not resolved; comparison will not be observed');
    return;
  }
  Interceptor.attach(address, {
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
  note('libfoo.so strncmp import hooked at ' + address);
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

  // init() forks and ptrace-attaches the parent. That is exactly the case a
  // tracer creates, so the lab replaces the call and sets the flag it would
  // have set, which keeps CodeCheck.bar() working.
  const MainActivity = Java.use('sg.vantagepoint.uncrackable2.MainActivity');
  const onCreate = MainActivity.onCreate.overload('android.os.Bundle');
  onCreate.implementation = function (bundle) {
    note('MainActivity.onCreate entered: hooks were installed before the app ran its checks');
    return onCreate.call(this, bundle);
  };

  const init = MainActivity.init.overload();
  init.implementation = function () {
    note('MainActivity.init() intercepted: native anti-debug not started');
    setInitFlag();
  };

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

bootstrap();

// Java.perform() queues the callback until the app's class loader exists, which
// the bridge learns from ActivityThread.getPackageInfo. That call happens while
// the app is starting up, so the process must be resumed for the hooks to
// install: gating the resume on this callback would deadlock. The bridge
// installs its getPackageInfo hook while the process is still suspended, so the
// callback still runs before MainActivity.onCreate.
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
