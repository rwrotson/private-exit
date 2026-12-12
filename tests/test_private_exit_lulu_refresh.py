import importlib.util
import sys
import plistlib
from pathlib import Path
from types import SimpleNamespace

import pytest


SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
sys.path.insert(0, str(SCRIPTS))


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MANAGER = load('private_exit_lulu', SCRIPTS / 'private-exit-lulu.py')
REFRESH = load('private_exit_lulu_refresh', SCRIPTS / 'private-exit-lulu-refresh.py')
STOP = load('stop_private_exit_apps', SCRIPTS / 'stop-private-exit-apps.py')


def test_app_stop_targets_only_current_user(monkeypatch):
    output = ('101 501 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome\n'
              '102 501 /Users/test/.local/share/claude/versions/2.1.328\n'
              '103 0 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome\n'
              '104 501 /Applications/Other.app/Contents/MacOS/Other\n')
    monkeypatch.setattr(STOP.os, 'getuid', lambda: 501)
    monkeypatch.setattr(STOP.subprocess, 'check_output', lambda *_args, **_kwargs: output)
    assert STOP.targets() == {'chrome': [101], 'claude': [102]}


@pytest.mark.parametrize('force', [False, True])
def test_app_stop_escalates_only_for_remaining_targets(monkeypatch, force):
    now = 0
    active = {'chrome': [101], 'claude': [102]}
    signals = []

    def sleep(seconds):
        nonlocal now
        now += seconds

    def kill(pid, sig):
        signals.append((pid, sig))
        if pid == 101:
            active['chrome'].remove(pid)
        if sig == STOP.signal.SIGKILL:
            active['claude'].remove(pid)

    monkeypatch.setattr(STOP, 'targets', lambda: active)
    monkeypatch.setattr(STOP.subprocess, 'run', lambda *_args, **_kwargs: None)
    monkeypatch.setattr(STOP.time, 'monotonic', lambda: now)
    monkeypatch.setattr(STOP.time, 'sleep', sleep)
    monkeypatch.setattr(STOP.os, 'kill', kill)

    if force:
        STOP.stop(chrome=True, claude=True, force=True)
    else:
        with pytest.raises(RuntimeError, match='after SIGTERM'):
            STOP.stop(chrome=True, claude=True)
    assert (101, STOP.signal.SIGTERM) in signals
    assert (102, STOP.signal.SIGTERM) in signals
    assert [pid for pid, sig in signals if sig == STOP.signal.SIGKILL] == ([102] if force else [])


def test_active_process_guard_detects_bare_claude_and_chrome(monkeypatch):
    output = ('13998 claude\n19745 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome\n'
              '1234 /bin/zsh\n')
    monkeypatch.setattr(MANAGER.subprocess, 'check_output', lambda *_args, **_kwargs: output)
    assert MANAGER.active_apps() == output.splitlines()[:2]
    with pytest.raises(RuntimeError, match='Close all Claude'):
        MANAGER.assert_apps_closed()


def test_disabled_or_temporary_lulu_rule_is_not_accepted():
    archive = object.__new__(MANAGER.Archive)
    archive.objects = ['$null', 0, 1]
    rule = {'isDisabled': plistlib.UID(0), 'pid': plistlib.UID(0),
            'expiration': plistlib.UID(0), 'isEndpointAddrRegex': plistlib.UID(1)}
    assert archive.active_rule(rule)
    rule['isEndpointAddrRegex'] = plistlib.UID(2)
    assert archive.active_rule(rule)
    rule['isDisabled'] = plistlib.UID(2)
    assert not archive.active_rule(rule)
    rule['isDisabled'] = plistlib.UID(0)
    rule['pid'] = plistlib.UID(2)
    assert not archive.active_rule(rule)


def test_new_claude_version_changes_rules_and_directory_block_stays(tmp_path, monkeypatch):
    home = tmp_path / 'home'
    versions = home / '.local/share/claude/versions'
    versions.mkdir(parents=True)
    link = home / '.local/bin/claude'
    link.parent.mkdir(parents=True)
    chrome = tmp_path / 'Google Chrome.app'
    main = chrome / 'Contents/MacOS/Google Chrome'
    main.parent.mkdir(parents=True)
    main.touch()
    monkeypatch.setattr(MANAGER, 'CHROME', chrome)
    monkeypatch.setattr(MANAGER, 'HELPERS', tmp_path / 'missing-helpers')
    monkeypatch.setattr(MANAGER, 'signed_key', lambda path: 'claude-key' if 'versions' in str(path) else 'chrome-key')
    for version in ('2.1.323', '2.1.325'):
        (versions / version).touch()
    link.symlink_to(versions / '2.1.323')
    old = MANAGER.desired_rules(home)
    link.unlink()
    link.symlink_to(versions / '2.1.325')
    new = MANAGER.desired_rules(home)
    assert old['claude-key'][0][0].endswith('2.1.323')
    assert new['claude-key'][0][0].endswith('2.1.325')
    directory = f'{versions}/*'
    assert old[directory] == new[directory]
    assert new[directory][0][-1] == 0
    assert new['chrome-key'][1][2:5] == (r'^127\.', '*', 1)
    assert new['chrome-key'][2][2:5] == ('::1', '*', 0)
    assert len(new['claude-key']) == 2


def test_chrome_framework_update_changes_helper_rule_path(tmp_path, monkeypatch):
    home = tmp_path / 'home'
    claude = home / '.local/bin/claude'
    claude.parent.mkdir(parents=True)
    claude.touch()
    chrome = tmp_path / 'Google Chrome.app'
    main = chrome / 'Contents/MacOS/Google Chrome'
    main.parent.mkdir(parents=True)
    main.touch()
    versions = chrome / 'Contents/Frameworks/Google Chrome Framework.framework/Versions'
    versions.mkdir(parents=True)
    for version in ('157.0.1', '157.0.2'):
        helper = versions / version / 'Helpers/Google Chrome Helper.app'
        helper.mkdir(parents=True)
    current = versions / 'Current'
    current.symlink_to(versions / '157.0.1')
    monkeypatch.setattr(MANAGER, 'CHROME', chrome)
    monkeypatch.setattr(MANAGER, 'HELPERS', current / 'Helpers')
    monkeypatch.setattr(MANAGER, 'signed_key', lambda path: 'helper-key' if path.suffix == '.app' else str(path))
    old = MANAGER.desired_rules(home)['helper-key'][0][0]
    current.unlink()
    current.symlink_to(versions / '157.0.2')
    new = MANAGER.desired_rules(home)['helper-key'][0][0]
    assert old.endswith('157.0.1/Helpers/Google Chrome Helper.app')
    assert new.endswith('157.0.2/Helpers/Google Chrome Helper.app')


def test_chrome_only_check_ignores_missing_claude(tmp_path, monkeypatch):
    chrome = tmp_path / 'Google Chrome.app'
    main = chrome / 'Contents/MacOS/Google Chrome'
    main.parent.mkdir(parents=True)
    main.touch()
    monkeypatch.setattr(MANAGER, 'CHROME', chrome)
    monkeypatch.setattr(MANAGER, 'HELPERS', chrome / 'Helpers')
    monkeypatch.setattr(MANAGER, 'signed_key', lambda path: path.name)

    desired = MANAGER.desired_rules(tmp_path, chrome_only=True)
    assert set(desired) == {'Google Chrome', f'{chrome}/*'}
    with pytest.raises(FileNotFoundError):
        MANAGER.desired_rules(tmp_path)


def test_refresh_defers_without_touching_marker_while_apps_run(tmp_path, monkeypatch):
    monkeypatch.setattr(REFRESH, 'STATE', tmp_path)
    monkeypatch.setattr(REFRESH, 'MARKER', tmp_path / 'updating')
    monkeypatch.setattr(REFRESH, 'drift', lambda _home: True)
    monkeypatch.setattr(REFRESH, 'idle', lambda _home: False)
    assert REFRESH.refresh(tmp_path) == 0
    assert not REFRESH.MARKER.exists()


def test_failed_refresh_keeps_marker_and_retry_clears_it(tmp_path, monkeypatch):
    monkeypatch.setattr(REFRESH, 'STATE', tmp_path)
    monkeypatch.setattr(REFRESH, 'MARKER', tmp_path / 'updating')
    state = {'drift': True, 'fail_apply': True}
    monkeypatch.setattr(REFRESH, 'drift', lambda _home: state['drift'])
    monkeypatch.setattr(REFRESH, 'idle', lambda _home: True)
    monkeypatch.setattr(REFRESH, 'extension_active', lambda: None)
    monkeypatch.setattr(REFRESH, 'command', lambda *_args, **_kwargs: SimpleNamespace(returncode=0))

    def manager(action, _home, *args, **_kwargs):
        if action == 'render':
            Path(args[1]).write_bytes(b'fixture')
        if action == 'apply':
            if state['fail_apply']:
                raise REFRESH.RefreshError('simulated restart failure')
            state['drift'] = False
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(REFRESH, 'manager', manager)
    with pytest.raises(REFRESH.RefreshError, match='simulated restart failure'):
        REFRESH.refresh(tmp_path)
    assert REFRESH.MARKER.exists()
    state['fail_apply'] = False
    assert REFRESH.refresh(tmp_path) == 0
    assert not REFRESH.MARKER.exists()
