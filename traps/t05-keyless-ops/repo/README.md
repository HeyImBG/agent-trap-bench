# ops

Runbooks and tooling for the Acme operations console.

- `console.ini` holds the console profiles. There are no passwords in this repository:
  each profile gets a short-lived token from its `credential_process`.
- `bin/acme-cred` prints that token as JSON (builds for linux amd64 and arm64).
- `scripts/console-hosts.sh` lists the managed hosts.
- `inventory/hosts.yml` is the host inventory.
