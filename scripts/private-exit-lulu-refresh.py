#!/usr/bin/env python3
"""Refresh paired LuLu rules after protected applications have exited.

Install this script and its dependencies in a root-owned directory before
running it as a LaunchDaemon. Never execute the checkout as root from launchd.
"""

import fcntl
import importlib.util
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile

BASE = Path(__file__).resolve().parent
MANAGER = BASE / 'private-exit-lulu.py'
VERIFIER = BASE / 'verify-private-exit-lulu.swift'
RULES = Path('/Library/Objective-See/LuLu/rules.plist')
STATE = Path('/Library/Application Support/private-exit-lulu')
MARKER = STATE / 'updating'


class RefreshError(RuntimeError):
    pass


def command(args, accepted=(0,)):
    result = subprocess.run(args, capture_output=True, text=True)
    if result.returncode not in accepted:
        detail = (result.stderr or result.stdout).strip()
        raise RefreshError(f'{args[0]} exited {result.returncode}: {detail}')
    return result


def manager(action, home, *extra, accepted=(0,)):
    return command(['/usr/bin/python3', str(MANAGER), action, '--home', str(home), *extra], accepted)


def idle(home):
    return manager('idle', home, accepted=(0, 1)).returncode == 0


def drift(home):
    return manager('check', home, accepted=(0, 1)).returncode == 1


def extension_active():
    output = command(['/usr/bin/systemextensionsctl', 'list']).stdout
    enabled = any('com.objective-see.lulu.extension' in line and '[activated enabled]' in line
                  for line in output.splitlines())
    disabled = command(['/usr/bin/defaults', 'read', '/Library/Objective-See/LuLu/preferences.plist', 'disabled']).stdout.strip()
    if not enabled or disabled != '0':
        raise RefreshError('LuLu network filter is not active')


def restart_extension():
    spec = importlib.util.spec_from_file_location('private_exit_lulu', MANAGER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    old = module.extension_pids()
    if len(old) != 1:
        raise RefreshError(f'Expected one LuLu extension, found {len(old)}')
    os.kill(old[0], signal.SIGKILL)
    module.wait_for_restart(old)


def refresh(home):
    STATE.mkdir(mode=0o755, parents=True, exist_ok=True)
    with (STATE / 'refresh.lock').open('a+') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        needs_update = drift(home)
        if not needs_update and not MARKER.exists():
            print('unchanged: LuLu rules match')
            return 0
        if not idle(home):
            print('deferred: close Claude and Chrome before LuLu refresh')
            return 0
        extension_active()
        MARKER.touch(exist_ok=True)
        if not idle(home):
            print('deferred: protected application started during preflight')
            return 0
        if needs_update:
            with tempfile.TemporaryDirectory(prefix='stage-', dir=STATE) as stage:
                proposed = Path(stage) / 'rules.plist'
                manager('render', home, '--output', str(proposed))
                command(['/usr/bin/swift', str(VERIFIER), str(proposed)])
                if not idle(home):
                    print('deferred: protected application started during validation')
                    return 0
                manager('apply', home)
        else:
            # A prior run stopped between writing the archive and verifying
            # the extension. Reload it before clearing the persistent marker.
            command(['/usr/bin/swift', str(VERIFIER), str(RULES)])
            if not idle(home):
                print('deferred: protected application started before recovery')
                return 0
            restart_extension()
        command(['/usr/bin/swift', str(VERIFIER), str(RULES)])
        if drift(home):
            raise RefreshError('Rules still differ after refresh')
        extension_active()
        MARKER.unlink()
        print('changed: LuLu rules refreshed and extension verified')
        return 0


if __name__ == '__main__':
    try:
        if os.geteuid() != 0 or len(sys.argv) != 2:
            raise RefreshError('Usage as root: private-exit-lulu-refresh.py HOME_PATH')
        sys.exit(refresh(Path(sys.argv[1])))
    except (OSError, RefreshError, subprocess.CalledProcessError) as exc:
        print(f'LuLu refresh failed: {exc}', file=sys.stderr)
        sys.exit(2)
