"""Shared non-secret settings for repository, installed user and root scripts."""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
INSTALLED = HERE / 'private_exit.json'
REPOSITORY = HERE.parent / 'inventory/group_vars/all/private_exit.json'
EXAMPLE = REPOSITORY.with_suffix('.json.example')


def load_config(*, required=True):
    source = INSTALLED if INSTALLED.is_file() else REPOSITORY
    if not source.is_file():
        if required or not EXAMPLE.is_file():
            raise SystemExit(f'Copy {EXAMPLE} to {REPOSITORY} and fill in your VPS settings.')
        source = EXAMPLE
    return json.loads(source.read_text())['private_exit']


if __name__ == '__main__':
    import sys

    config = load_config()
    for key in sys.argv[1:]:
        print(config[key])
else:
    CONFIG = load_config(required=False)
