import importlib.util
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('runtime', ROOT / 'scripts/install-private-exit-runtime.py')
RUNTIME = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RUNTIME)


def test_runtime_stages_releases_and_can_switch_back(tmp_path, monkeypatch):
    repo = tmp_path / 'repo'
    for relative in (RUNTIME.CONFIG, RUNTIME.GUARD, Path('scripts/example.sh')):
        path = repo / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('first')
    monkeypatch.setattr(RUNTIME, 'ROOT', repo)
    versions = tmp_path / 'versions'
    versions.mkdir()
    assert RUNTIME.switch(versions, rollback=False)
    first = (versions / 'current').resolve()
    assert not RUNTIME.switch(versions, rollback=False)
    (repo / 'scripts/example.sh').write_text('second')
    assert RUNTIME.switch(versions, rollback=False)
    assert (versions / 'current/scripts/example.sh').read_text() == 'second'
    assert (versions / 'current/secrets').resolve() == repo / 'secrets'
    assert RUNTIME.switch(versions, rollback=True)
    assert (versions / 'current').resolve() == first
    assert (versions / 'current/scripts/example.sh').read_text() == 'first'
