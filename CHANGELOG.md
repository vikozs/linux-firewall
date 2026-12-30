# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/), and this project adheres to
semantic versioning.

## [1.0.1] - 2026-12-30

### Security
- Zone, service and port names are quoted in the apply script.
- Remote output is split on newlines only, so unusual characters in it cannot be
  mistaken for a section header.
- Hosts are matched by their full `user@host:port` label, and a host that is in
  the plan but not in the `-H` list is skipped and reported as `not_in_hosts`.

### Fixed
- apply refuses the reload when it would close SSH access that is open only in
  the runtime config. `--force` turns this guard off, like the existing one.
- The SSH port guard also covers port ranges.
- Changes are computed from both the runtime and the permanent config, so a rule
  that exists in only one of them is no longer missed.
- The policy matches hosts written as `user@host:port`.
- `--ssh-port` is validated and, when given to apply, overrides the plan.
- A lost connection is reported as `error`, with the rules that were confirmed.
- A timed-out run keeps the output received so far. With password sudo, the
  staged script goes to `/dev/shm` when possible, so a full `/tmp` no longer
  prevents a connection.

## [1.0.0] - 2026-07-31

Initial release.

### Added
- `discover` mode: read the effective firewalld ruleset (services and ports on
  the default zone), diff it against a declarative policy, and write a plan
  (JSON) and an Excel report.
- `apply` mode: reconcile firewalld from a plan with per-host confirmation,
  re-validating against the live ruleset first, writing permanent changes then
  reloading and verifying.
- Declarative policy in JSON (YAML too, if PyYAML is installed), with groups,
  per-host entries, and optional defaults.
- SSH lockout guard: a change that would remove the ssh service or the control
  SSH port is blocked unless `--force`.
- Unmanaged hosts (no policy entry and no defaults) are reported but never have
  rules removed.
- Runtime-vs-permanent drift detection.
- nftables fallback: on a host without firewalld, or with `--backend nftables`,
  discover dumps the nftables ruleset for visibility; it is not diffed or
  reconciled.
- `report` mode: re-render an existing plan to Excel with no SSH.
- Shared `ssh_exec.py` transport and `xlsx_safe.py` Excel safety layer from the
  linux-audit family. Test suite and GitHub Actions CI on Python 3.9-3.12.
