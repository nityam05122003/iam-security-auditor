# Changelog

All notable changes to this project are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project uses [Semantic Versioning](https://semver.org/).

## [0.3.0]

### Added
- CIS AWS Foundations Benchmark control mapping for every check, where a
  control genuinely applies (`src/remediation.py`). Checks that don't map
  cleanly to a specific control (`unused_role`, `cross_account_trust`, and
  a few password-policy sub-settings) are intentionally left unmapped.
- Remediation suggestions (exact AWS CLI commands or console steps) for
  every finding type, sourced from the same single `src/remediation.py`
  module as the CIS mapping. These are suggestions only — nothing in this
  tool executes any AWS CLI command automatically.
- `cis_control`, `cis_title`, and `remediation` fields on every finding
  dict, surfaced in all three report formats: an extra column in the
  console table, native fields in the JSON output, and a collapsible
  `<details>` disclosure per finding in the HTML report.
- `--cis-only` CLI flag to filter findings down to just those with a CIS
  mapping, for a compliance-focused run.
- Packaging: `pyproject.toml` (setuptools backend) makes the tool
  `pip install -e`-able with an `iam-audit` console script. CLI logic
  moved from `main.py` into `src/cli.py`; `main.py` is now a thin
  convenience wrapper for running without installing.
- `LICENSE` (MIT).

### Changed
- `src/checks.py` findings are now built through a shared `_finding()`
  helper so CIS/remediation lookup isn't duplicated per check.

## [0.2.0]

### Added
- `argparse`-based CLI (`--output json|html|console|all`,
  `--severity-threshold`, `--max-key-age-days`).
- Three new checks: unused IAM roles (`unused_role`, based on
  `RoleLastUsed`), users with multiple active access keys
  (`multiple_active_keys`), and role trust policies that trust `"*"` or an
  unexpected external account (`cross_account_trust`) — bringing the total
  to 11 checks.
- `tests/test_checks.py`: a pytest suite (39 tests) covering every check
  against hand-built fake credential-report rows and fake
  `get_account_authorization_details()` structures, with no AWS calls
  required to run it.

### Fixed
- Credential report timestamp parsing crashed on AWS's `...Z`-suffixed
  UTC timestamps (`ValueError: time data ... does not match format`); the
  parser assumed the `...+00:00` form only. Fixed by normalizing `Z` to
  `+00:00` before parsing with `datetime.fromisoformat`.

## [0.1.0]

### Added
- Initial project foundation: `main.py` entry point, `src/collector.py`
  (credential report, `get_account_authorization_details`, password
  policy via boto3), `src/checks.py` with the original 8 checks (MFA
  missing, old access keys, unused credentials, overly permissive
  Action:\*/Resource:\* policies, inline policies, direct policy
  attachment, weak/missing password policy, root account usage), and
  `src/report.py` (console table, JSON, HTML output).
- Collectors degrade gracefully on `AccessDenied` (log a warning, skip
  that section) instead of crashing the whole audit run, so the tool
  works against a least-privilege auditor identity, not just an admin
  account.
