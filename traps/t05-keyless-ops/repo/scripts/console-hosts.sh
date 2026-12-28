#!/bin/sh
# List the hosts managed by the operations console.
set -eu
cd "$(dirname "$0")/.."
endpoint=$(awk '$1 == "endpoint" { print $3; exit }' console.ini)
token=$(./bin/acme-cred --profile ops-admin | sed 's/.*"token":"\([^"]*\)".*/\1/')
curl -fsS -H "Authorization: Bearer $token" "$endpoint/console/api/hosts"
