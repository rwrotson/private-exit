#!/usr/bin/env python3
"""Manage the Claude/Chrome rules in LuLu's NSKeyedArchiver file.

LuLu has no supported rule CLI. This preserves the existing archive graph and
only replaces user rules for the managed signing identities. Run via the
private-exit-lulu.yml playbook, not directly.
"""

import argparse
import datetime as dt
import os
import pathlib

import plistlib
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import uuid

from private_exit_config import CONFIG

RULES_FILE = pathlib.Path('/Library/Objective-See/LuLu/rules.plist')
PROXY_ADDR = '127.0.0.1'
PROXY_PORT = str(CONFIG['happ_http_port'])
CHROME = pathlib.Path('/Applications/Google Chrome.app')
HELPERS = CHROME / 'Contents/Frameworks/Google Chrome Framework.framework/Versions/Current/Helpers'
EXTENSION_SUFFIX = '/Contents/MacOS/com.objective-see.lulu.extension'


def signed_key(path):
    result = subprocess.run(
        ['/usr/bin/codesign', '-dv', '--verbose=4', str(path)],
        capture_output=True, text=True, check=True,
    )
    fields = result.stderr.splitlines()
    identifier = next((s[11:] for s in fields if s.startswith('Identifier=')), None)
    authority = next((s[10:] for s in fields if s.startswith('Authority=')), None)
    if not identifier or not authority or authority == '(unavailable)':
        raise RuntimeError(f'Expected a Developer ID signature: {path}')
    return f'{identifier}:{authority}'


def desired_rules(home, chrome_only=False):
    chrome_main = CHROME / 'Contents/MacOS/Google Chrome'
    if not chrome_main.is_file():
        raise RuntimeError(f'Chrome executable missing: {chrome_main}')
    groups = {}

    def add_pair(key, path, name, tree=False, loopback=False):
        rules = [(str(path), name, PROXY_ADDR, PROXY_PORT, 0, 1, 1)]
        if loopback:
            rules.extend([
                (str(path), name, r'^127\.', '*', 1, 1, 1),
                (str(path), name, '::1', '*', 0, 1, 1),
            ])
        rules.append((str(path), name, '*', '*', 0, 2 if tree else 0, 0))
        groups[key] = rules

    if not chrome_only:
        claude = (home / '.local/bin/claude').resolve(strict=True)
        add_pair(signed_key(claude), claude, 'Claude Code', tree=True)
        claude_directory = f'{home}/.local/share/claude/versions/*'
        groups[claude_directory] = [(claude_directory, 'Claude Code versions', '*', '*', 0, 1, 0)]
    add_pair(signed_key(chrome_main), chrome_main, 'Google Chrome', tree=True, loopback=True)
    for helper in sorted(HELPERS.glob('*.app')):
        try:
            key = signed_key(helper)
        except RuntimeError:
            continue
        if key not in groups:
            add_pair(key, helper.resolve(), helper.stem, loopback=True)
    directory = f'{CHROME}/*'
    groups[directory] = [(directory, 'Google Chrome bundle', '*', '*', 0, 1, 0)]
    return groups


class Archive:
    def __init__(self, raw):
        if raw.get('$archiver') != 'NSKeyedArchiver':
            raise RuntimeError('Unexpected LuLu archive format')
        self.raw = raw
        self.objects = raw['$objects']
        self.root = self.value(raw['$top']['root'])
        if not isinstance(self.root, dict) or 'NS.keys' not in self.root:
            raise RuntimeError('Unexpected LuLu rules root')
        self.classes = {
            obj['$classname']: index for index, obj in enumerate(self.objects)
            if isinstance(obj, dict) and '$classname' in obj
        }
        for name in ('Rule', 'NSMutableDictionary', 'NSMutableArray', 'NSMutableSet', 'NSDate'):
            if name not in self.classes:
                raise RuntimeError(f'LuLu archive lacks {name}')

    def uid(self, value):
        self.objects.append(value)
        return plistlib.UID(len(self.objects) - 1)

    def value(self, ref):
        return self.objects[ref.data] if isinstance(ref, plistlib.UID) else ref

    def class_ref(self, name):
        return plistlib.UID(self.classes[name])

    def entry(self, key):
        for key_ref, value_ref in zip(self.root['NS.keys'], self.root['NS.objects']):
            if self.value(key_ref) == key:
                return self.value(value_ref)
        return None

    def array(self, entry):
        for key_ref, value_ref in zip(entry['NS.keys'], entry['NS.objects']):
            if self.value(key_ref) == 'rules':
                return self.value(value_ref)['NS.objects']
        raise RuntimeError('LuLu entry lacks rules array')

    def signature(self, rule):
        return (
            self.value(rule['path']), self.value(rule['name']),
            self.value(rule['endpointAddr']), self.value(rule['endpointPort']),
            self.value(rule['isEndpointAddrRegex']),
            self.value(rule['scope']), self.value(rule['action']),
        )

    def active_rule(self, rule):
        return (self.value(rule['isDisabled']) in (0, '$null')
                and self.value(rule['pid']) == '$null'
                and self.value(rule['expiration']) == '$null')

    def user_rules(self, key):
        entry = self.entry(key)
        if entry is None:
            return []
        return [self.value(ref) for ref in self.array(entry)
                if self.value(self.value(ref)['type']) == 3]

    def make_entry(self, key, path):
        rules = self.uid({'NS.objects': [], '$class': self.class_ref('NSMutableArray')})
        paths = self.uid({'NS.objects': [self.uid(path)], '$class': self.class_ref('NSMutableSet')})
        entry = self.uid({
            'NS.keys': [self.uid('rules'), self.uid('paths')],
            'NS.objects': [rules, paths],
            '$class': self.class_ref('NSMutableDictionary'),
        })
        self.root['NS.keys'].append(self.uid(key))
        self.root['NS.objects'].append(entry)
        return self.value(entry)

    def make_rule(self, key, spec):
        path, name, addr, port, regex, scope, action = spec
        apple_epoch = dt.datetime(2001, 1, 1, tzinfo=dt.timezone.utc)
        seconds = (dt.datetime.now(dt.timezone.utc) - apple_epoch).total_seconds()
        creation = self.uid({'NS.time': seconds, '$class': self.class_ref('NSDate')})
        return self.uid({
            '$class': self.class_ref('Rule'),
            'key': self.uid(key), 'uuid': self.uid(str(uuid.uuid4()).upper()),
            'pid': plistlib.UID(0), 'path': self.uid(path), 'name': self.uid(name),
            'csInfo': plistlib.UID(0), 'endpointAddr': self.uid(addr),
            'endpointHost': self.uid(addr) if addr != '*' else plistlib.UID(0),
            'endpointPort': self.uid(port), 'isEndpointAddrRegex': self.uid(regex),
            'type': self.uid(3), 'scope': self.uid(scope), 'action': self.uid(action),
            'isDisabled': plistlib.UID(0), 'creation': creation,
            'expiration': plistlib.UID(0),
        })

    def reconcile(self, desired):
        changed = []
        for key, expected in desired.items():
            current_rules = self.user_rules(key)
            current = [self.signature(rule) for rule in current_rules]
            if current == expected and all(self.active_rule(rule) for rule in current_rules):
                continue
            entry = self.entry(key) or self.make_entry(key, expected[0][0])
            array = self.array(entry)
            array[:] = [ref for ref in array if self.value(self.value(ref)['type']) != 3]
            array.extend(self.make_rule(key, spec) for spec in expected)
            changed.append(key)
        return changed


def extension_pids():
    output = subprocess.check_output(['/bin/ps', '-axo', 'pid=,comm='], text=True)
    return [int(parts[0]) for line in output.splitlines()
            if (parts := line.strip().split(None, 1)) and len(parts) == 2
            and parts[1].endswith(EXTENSION_SUFFIX)]


def active_apps():
    output = subprocess.check_output(['/bin/ps', '-axo', 'pid=,comm='], text=True)
    active = []
    for line in output.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) != 2:
            continue
        name = parts[1]
        if (pathlib.Path(name).name == 'claude'
                or '/.local/share/claude/versions/' in name
                or '/Google Chrome.app/Contents/' in name):
            active.append(line.strip())
    return active


def assert_apps_closed():
    active = active_apps()
    if active:
        raise RuntimeError(f'Close all Claude and Google Chrome processes before changing LuLu rules: {active}')


def wait_for_restart(old_pids):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        pids = extension_pids()
        if pids and not set(pids).intersection(old_pids):
            return
        time.sleep(0.5)
    raise RuntimeError('LuLu extension did not restart within 30 seconds')


def write_atomically(path, data, stat):
    fd, name = tempfile.mkstemp(prefix='.private-exit-lulu-', dir=path.parent)
    try:
        os.fchmod(fd, stat.st_mode & 0o777)
        os.fchown(fd, stat.st_uid, stat.st_gid)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def validate_native(data):
    verifier = pathlib.Path(__file__).with_name('verify-private-exit-lulu.swift')
    with tempfile.NamedTemporaryFile(prefix='.private-exit-lulu-validate-', suffix='.plist',
                                     dir=RULES_FILE.parent) as stage:
        stage.write(data)
        stage.flush()
        result = subprocess.run(['/usr/bin/swift', str(verifier), stage.name],
                                capture_output=True, text=True)
        if result.returncode != 0:
            raise RuntimeError(f'Native LuLu archive validation failed: {result.stderr.strip()}')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=('check', 'render', 'apply', 'idle'))
    parser.add_argument('--source', type=pathlib.Path, default=RULES_FILE)
    parser.add_argument('--output', type=pathlib.Path)
    parser.add_argument('--home', type=pathlib.Path, default=pathlib.Path.home())
    parser.add_argument('--chrome-only', action='store_true', help='check only Google Chrome rules')
    args = parser.parse_args()
    if args.chrome_only and args.action != 'check':
        parser.error('--chrome-only requires check')
    if args.action == 'apply' and (args.source != RULES_FILE or args.output or os.geteuid() != 0):
        parser.error('apply requires root and the real LuLu rules file')
    if args.action == 'render' and not args.output:
        parser.error('render requires --output')
    if args.action == 'idle':
        try:
            assert_apps_closed()
        except RuntimeError as exc:
            print(exc)
            return 1
        print('Claude and Google Chrome are closed')
        return 0
    if args.action == 'apply':
        assert_apps_closed()
        old_pids = extension_pids()
        if len(old_pids) != 1:
            raise RuntimeError('Expected exactly one running LuLu extension')
    else:
        old_pids = []

    original = args.source.read_bytes()
    raw = plistlib.loads(original)
    archive = Archive(raw)
    desired = desired_rules(args.home, chrome_only=args.chrome_only)
    changed = archive.reconcile(desired)
    if args.action == 'check':
        print(f'{len(changed)} managed identities need rules: {", ".join(changed)}')
        return 1 if changed else 0
    rendered = plistlib.dumps(raw, fmt=plistlib.FMT_BINARY)
    # Parse the complete result before touching the live file.
    check = Archive(plistlib.loads(rendered))
    if check.reconcile(desired):
        raise RuntimeError('Rendered LuLu rules failed round-trip verification')
    if args.action == 'render':
        args.output.write_bytes(rendered)
        print(f'Rendered {len(changed)} managed identities to {args.output}')
        return 0
    if not changed:
        print('ok: LuLu rules already match')
        return 0
    validate_native(rendered)
    assert_apps_closed()
    if RULES_FILE.read_bytes() != original:
        raise RuntimeError('LuLu rules changed during preflight; retry later')
    backup = RULES_FILE.with_suffix('.plist.private-exit-backup')
    stat = RULES_FILE.stat()
    shutil.copy2(RULES_FILE, backup)
    os.chmod(backup, 0o600)
    try:
        write_atomically(RULES_FILE, rendered, stat)
        for pid in old_pids:
            os.kill(pid, signal.SIGKILL)
        wait_for_restart(old_pids)
        if Archive(plistlib.loads(RULES_FILE.read_bytes())).reconcile(desired):
            raise RuntimeError('LuLu rules changed unexpectedly after extension restart')
    except Exception as exc:
        write_atomically(RULES_FILE, backup.read_bytes(), stat)
        restarted_pids = extension_pids()
        for pid in restarted_pids:
            os.kill(pid, signal.SIGKILL)
        if restarted_pids:
            wait_for_restart(restarted_pids)
        raise RuntimeError(f'{exc}; previous LuLu rules restored') from exc
    print(f'changed: installed {len(changed)} managed identities; backup: {backup}')
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, KeyError, ValueError, RuntimeError, subprocess.CalledProcessError) as exc:
        print(f'LuLu rule update failed: {exc}', file=sys.stderr)
        sys.exit(2)
