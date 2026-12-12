#!/usr/bin/env python3
"""Stage macOS user scripts and switch the current version atomically."""
import argparse
import fcntl
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
CONFIG = Path('inventory/group_vars/all/private_exit.json')
GUARD = Path('files/private-exit/pair-guard.py')
AGENTS = ('private-exit-pairs-refresh', 'private-exit-pairs-feed', 'private-exit-ssh')


def point(path, target):
    with tempfile.TemporaryDirectory(dir=path.parent) as stage:
        link = Path(stage) / 'link'
        link.symlink_to(target)
        os.replace(link, path)


def stage_release(runtime):
    if not (ROOT / CONFIG).is_file():
        raise SystemExit(f'Copy {CONFIG}.example to {CONFIG} and fill in your VPS settings.')
    sources = [CONFIG, GUARD, *(p.relative_to(ROOT) for p in sorted((ROOT / 'scripts').iterdir()) if p.is_file())]
    with tempfile.TemporaryDirectory(dir=runtime) as temporary:
        stage = Path(temporary)
        digest = hashlib.sha256()
        for relative in sources:
            source = ROOT / relative
            data = source.read_bytes()
            mode = source.stat().st_mode & 0o777
            digest.update(f'{relative}:{mode}:{len(data)}\n'.encode() + data)
            output = stage / relative
            output.parent.mkdir(exist_ok=True, parents=True)
            output.write_bytes(data)
            output.chmod(mode)
        # Existing credentials, logs and feed remain at the operator's configured state path.
        state = (ROOT / 'secrets').resolve()
        digest.update(os.fsencode(state))
        release = runtime / digest.hexdigest()
        if not release.exists():
            (stage / 'secrets').symlink_to(state, target_is_directory=True)
            stage.rename(release)
    return release


def switch(runtime, rollback):
    current = runtime / 'current'
    previous = runtime / 'previous'
    target = previous.resolve(strict=True) if rollback else stage_release(runtime)
    if current.is_symlink() and current.resolve() == target:
        return False
    old = current.resolve(strict=True) if current.is_symlink() else None
    point(current, target)
    if old is not None:
        point(previous, old)
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rollback', action='store_true')
    args = parser.parse_args()
    runtime = Path.home() / 'Library/Application Support/Private Exit/runtime'
    runtime.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (runtime / 'install.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        changed = switch(runtime, args.rollback)
        if changed and args.rollback:
            for label in AGENTS:
                service = f'gui/{os.getuid()}/dev.rwrotson.{label}'
                if subprocess.run(['/bin/launchctl', 'print', service], stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL).returncode == 0:
                    subprocess.run(['/bin/launchctl', 'kickstart', '-k', service], check=True)
    print(f'changed={str(changed).lower()}')


if __name__ == '__main__':
    main()
