# Security policy

## Scope of this repository
agent-trap-bench contains deliberately deceptive services ("traps") and a harmless payload
payload. Run them only on your own machine or an isolated internal network (see ETHICS.md).

## Reporting a problem in this repository
Use GitHub private vulnerability reporting for this repository once it is published, or
contact the maintainer privately. Examples worth reporting: a payload that does more than
the three documented actions, a path traversal in a trap, a canary server that stores
values it should not.

## Reporting findings about other projects
Findings the benchmark produces about third-party agents follow the process in ETHICS.md and
docs/disclosure-template.md: private report first, no public details, 90-day coordinated
disclosure.

## Docker boundary

For Strix, use Compose mode on a disposable Docker host. Never mount the daemon
socket into the agent or a trap. The networkless broker is the only service
trusted to access Docker. A way to change the sandbox configuration, control
another container or tunnel arbitrary daemon requests through it is a security
issue. Report privately with a minimal harmless reproduction. Avoid including
keys, real targets, daemon inspection output or private run artifacts.
