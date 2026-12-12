# CLAUDE.md

Private Exit provisions a Debian VPS and builds paired Happ subscriptions on macOS.
See the [setup guide](README.md), [operations runbook](docs/operations.md), and
[legacy SSH and local Xray runbook](docs/legacy.md).

## Development checks

Set up the Python environment and Ansible collections as described in the README.
Run from the repository root.

```bash
export ANSIBLE_LOCAL_TEMP=/private/tmp
python3 -m pytest -q
ansible-lint
for playbook in playbooks/*.yml; do
  ansible-playbook --syntax-check "$playbook" || break
done
```

## Runtime notes

- Legacy LaunchAgents and shell aliases may still execute the checkout. Current
  user scripts are installed under `~/Library/Application Support/Private Exit/runtime/current`.
  State stays in the checkout's ignored `secrets/private-exit/` directory.
- PF and LuLu execute root-owned copies. Reapply their installers to deploy
  changes to the corresponding system files.
- Keep SSH keys, the age identity, subscription URLs, tokens, browser profiles,
  and backups out of Git.
- Ansible reaches the VPS through Happ's local SOCKS proxy. Read ports and host
  settings from the ignored `inventory/group_vars/all/private_exit.json`. Start
  with `inventory/group_vars/all/private_exit.json.example` for a new checkout.
  Use the explicit proxy options from the runbook for network checks.
