import os
from pathlib import Path
import subprocess


ROOT = Path(__file__).resolve().parents[1]


def test_https_listener_is_required_even_when_caddy_and_reality_listen(tmp_path):
    vendor = tmp_path / 'x-ui'
    vendor.mkdir()
    version = vendor / 'x-ui'
    version.write_text('#!/bin/sh\necho 3.11.0\n')
    version.chmod(0o755)
    for name in ('systemctl', 'flock', 'dpkg'):
        fake = tmp_path / name
        fake.write_text('#!/bin/sh\nexit 0\n')
        fake.chmod(0o755)
    ss = tmp_path / 'ss'
    ss.write_text("""#!/bin/sh
case "$3" in
  'sport = :2053') echo 'LISTEN 0 4096 127.0.0.1:2053 0.0.0.0:* users:(("x-ui",pid=1))' ;;
  'sport = :443')
    echo 'LISTEN 0 4096 127.0.0.1:443 0.0.0.0:* users:(("xray-linux-amd64",pid=2))'
    echo 'LISTEN 0 4096 203.0.113.1:443 0.0.0.0:* users:(("caddy",pid=3))' ;;
esac
""")
    ss.chmod(0o755)
    source = (ROOT / 'files/private-exit/update.sh').read_text()
    script = tmp_path / 'update.sh'
    script.write_text(source.replace('/usr/local/x-ui', str(vendor))
                      .replace('/var/backups/private-exit', str(tmp_path / 'backup')))
    env = dict(os.environ, PATH=f'{tmp_path}:{os.environ["PATH"]}')
    assert subprocess.run(['sh', script, 'v3.11.0', '2053', '10080', 'unused'], env=env).returncode == 1
    assert subprocess.run(['sh', script, 'v3.11.0', '2053', '0', 'unused'], env=env).returncode == 0
