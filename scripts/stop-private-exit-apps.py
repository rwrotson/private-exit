#!/usr/bin/env python3
"""Close only the current user's protected apps before a LuLu rule reload."""

import argparse
import os
from pathlib import Path
import signal
import subprocess
import sys
import time


def targets():
    output = subprocess.check_output(['/bin/ps', '-axww', '-o', 'pid=,uid=,comm='], text=True)
    found = {'chrome': [], 'claude': []}
    for line in output.splitlines():
        fields = line.strip().split(None, 2)
        if len(fields) != 3 or int(fields[1]) != os.getuid():
            continue
        pid, _, command = fields
        if '/Google Chrome.app/Contents/' in command:
            found['chrome'].append(int(pid))
        elif Path(command).name == 'claude' or '/.local/share/claude/versions/' in command:
            found['claude'].append(int(pid))
    return found


def stop(chrome, claude, force=False):
    active = targets()
    if chrome and active['chrome']:
        # Ask Chrome to save its session first. SIGTERM is a bounded fallback
        # when Apple Events permission is unavailable.
        try:
            subprocess.run(['/usr/bin/osascript', '-e',
                            'tell application id "com.google.Chrome" to quit'],
                           check=True, capture_output=True, timeout=8)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            pass
    deadline = time.monotonic() + 30
    while True:
        active = targets()
        if (not chrome or not active['chrome']) and (not claude or not active['claude']):
            return
        now = time.monotonic()
        if now >= deadline:
            break
        if now >= deadline - 20:
            stop_signal = signal.SIGKILL if force and now >= deadline - 5 else signal.SIGTERM
            for kind, enabled in (('chrome', chrome), ('claude', claude)):
                if enabled:
                    for pid in active[kind]:
                        try:
                            os.kill(pid, stop_signal)
                        except ProcessLookupError:
                            pass
        time.sleep(0.5)
    last_signal = 'SIGKILL' if force else 'SIGTERM'
    raise RuntimeError(f'Protected apps did not exit after {last_signal}: {active}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--chrome', action='store_true')
    parser.add_argument('--claude', action='store_true')
    parser.add_argument('--force', action='store_true')
    args = parser.parse_args()
    try:
        stop(args.chrome, args.claude, args.force)
    except (OSError, RuntimeError, subprocess.CalledProcessError) as exc:
        print(f'Cannot close protected apps: {exc}', file=sys.stderr)
        sys.exit(1)
