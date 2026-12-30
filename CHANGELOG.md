# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/), and this project adheres to
semantic versioning.

## [1.1.0] - 2026-12-30

### Security
- The lockout guard also protects the port that the SSH session itself came in
  through, not only the one from `--ssh-port`.
- A host or user name that starts with `-` is refused.

### Added
- The policy is checked before the first connection: unknown keys and groups,
  values that are not lists, and invalid names or ports are errors.
- After the reload the rules are compared with the policy. A difference is
  reported as `verify_failed`, with what is missing and what is still open.
- Exit code 3 when a host could not be reached, read or reconciled, and 2 with a
  short message for a missing or invalid file.
- Results are written after every host, also when apply is interrupted.
- The report has a sheet with the nftables rules. A ruleset that was cut is marked.
- IPv6 addresses with a port in the host list: `[2001:db8::1]:2222`.

### Changed
- apply only makes changes that are in the plan. New ones are listed under
  `not_in_plan`, and a host where the reload would carry them out is left alone as
  `plan_outdated`.
- An empty `defaults` in the policy no longer makes every host managed.
- The prompt and the report name a host as in the host list. The name it reports
  is shown next to it.
- Plan, results and report are readable by the owner only.

### Fixed
- A failed `firewall-cmd` or `nft` query is reported, not taken for an empty rule
  set, and so is output that was cut off.
- `--force` skipped hosts where every change was blocked by the guard.
- Active zones with both interfaces and sources were listed wrongly.
- A port inside an allowed range is not proposed again on every run.
- The summary of apply includes hosts that failed.
- Control characters from a host stopped the report, and reached the terminal.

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
