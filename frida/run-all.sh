#!/usr/bin/env bash
# Runs the three Frida modes in order. Each mode asserts its own expectation;
# this script only collects the exit codes and fails if any of them failed.
# The emulator action runs one shell command, so the sequence lives here.
set +e

python3 drive.py
echo "drive.py exit=$?"

python3 frida/test.py control
control=$?

python3 frida/test.py antidebug
antidebug=$?

python3 frida/test.py observe
observe=$?

echo "RESULT control=$control antidebug=$antidebug observe=$observe"

if [ "$control" -ne 0 ] || [ "$antidebug" -ne 0 ] || [ "$observe" -ne 0 ]; then
  exit 1
fi
exit 0
