'use strict';

function note(message) {
  send({ type: 'lab', message: message });
}

Java.perform(function () {
  try {
    const RootChecks = Java.use('sg.vantagepoint.a.b');
    ['a', 'b', 'c'].forEach(function (name) {
      const method = RootChecks[name].overload();
      method.implementation = function () {
        note('Root heuristic ' + name + ' observed; returning false in OWASP lab process');
        return false;
      };
    });

    const DebuggableCheck = Java.use('sg.vantagepoint.a.a');
    const isDebuggable = DebuggableCheck.a.overload('android.content.Context');
    isDebuggable.implementation = function (context) {
      note('Debuggable-flag check observed; returning false in OWASP lab process');
      return false;
    };

    const MainActivity = Java.use('sg.vantagepoint.uncrackable2.MainActivity');
    MainActivity.init.implementation = function () {
      note('MainActivity.init native anti-debug entry observed; skipped for this lab session');
    };

    const Debug = Java.use('android.os.Debug');
    Debug.isDebuggerConnected.implementation = function () {
      return false;
    };

    const CodeCheck = Java.use('sg.vantagepoint.uncrackable2.CodeCheck');
    const check = CodeCheck.a.overload('java.lang.String');
    check.implementation = function (input) {
      const result = check.call(this, input);
      note('CodeCheck.a called: inputLength=' + input.length() + ', result=' + result);
      return result;
    };

    note('Java hooks installed');
  } catch (error) {
    send({ type: 'error', stack: String(error.stack || error) });
  }
});
