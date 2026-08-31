# IAM Security Auditor

Audits an AWS account's IAM configuration for common, high-impact security misconfigurations, maps findings to CIS AWS Foundations Benchmark controls, and suggests exact remediation commands.

<!--
Badges placeholder — add these once CI is set up / this is public:
[![Build Status](https://github.com/<user>/iam-security-auditor/actions/workflows/tests.yml/badge.svg)](...)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](pyproject.toml)
-->

<!--
Screenshot/GIF placeholder — after generating iam_audit_report.html
(`iam-audit --output html`), drop a screenshot here, e.g.:
![HTML report screenshot](docs/html-report-screenshot.png)
-->

## Features

**Credential hygiene**
- MFA missing on console users with a password
- Access keys not rotated in 90+ days (configurable)
- Credentials (passwords or access keys) unused for 90+ days
- Users with 2+ active access keys at once

**Policy hygiene**
- Policies granting `Action:*` on `Resource:*` (full admin)
- Inline policies (should be managed policies instead)
- Policies attached directly to a user instead of via a group
- Role trust policies that allow `"*"` or an unrecognized external account

**Account-level**
- Missing or weak account password policy (length, complexity, expiration, reuse prevention)
- Root account usage: MFA missing, active access keys, or recent login activity
- Unused IAM roles (never assumed, or not assumed in 90+ days)

Every finding also carries, where one genuinely applies, a mapped **CIS AWS Foundations Benchmark** control ID and a specific **remediation suggestion** (exact AWS CLI command or console steps) — see [CIS mapping & remediation](#cis-mapping--remediation) below.

## Installation

Requires Python 3.10+ and an AWS CLI profile with IAM read access (`aws configure` — this tool never makes any write/mutating IAM calls).

```bash
git clone <this-repo>
cd iam-security-auditor
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

This installs the `iam-audit` console command (via `pyproject.toml`'s entry point). To run without installing, `python main.py` works identically — see [Architecture](#architecture).

**Required IAM permissions** for the credentials the auditor runs as (all read-only):

```
iam:GenerateCredentialReport
iam:GetCredentialReport
iam:GetAccountAuthorizationDetails
iam:GetAccountPasswordPolicy
sts:GetCallerIdentity
```

If any of these are missing, the affected section is skipped with a warning rather than crashing the whole run — the tool is designed to work with a least-privilege auditor role, not just an admin account.

## Usage

```bash
# Full audit, human-readable table to the console (default)
iam-audit

# Only show HIGH and CRITICAL findings
iam-audit --severity-threshold HIGH

# Write both JSON and HTML reports (in addition to the console table)
iam-audit --output all

# Flag access keys older than 60 days instead of the default 90
iam-audit --max-key-age-days 60

# Compliance-focused run: only findings with a CIS control mapping
iam-audit --cis-only --output html
```

| Flag | Values | Default | Purpose |
|---|---|---|---|
| `--output` | `console` \| `json` \| `html` \| `all` | `console` | Report format(s) to produce |
| `--severity-threshold` | `LOW` \| `MEDIUM` \| `HIGH` \| `CRITICAL` | `LOW` | Hide findings below this severity |
| `--max-key-age-days` | integer | `90` | Access-key age threshold for the old-access-key check |
| `--cis-only` | flag | off | Only show findings that map to a CIS AWS Foundations Benchmark control |
| `--json-path` | file path | `iam_audit_report.json` | Where to write the JSON report |
| `--html-path` | file path | `iam_audit_report.html` | Where to write the HTML report |

## Sample output

A redacted run against a personal AWS account (real account ID/username replaced):

```
============================================================
IAM Security Auditor
============================================================
[*] Fetching account identity...
    Account: 111122223333
[*] Generating/fetching credential report...
    2 credential report rows
[*] Fetching account authorization details (users, groups, roles, policies)...
    1 users, 0 groups, 4 roles, 6 customer-managed policies
[*] Fetching account password policy...
    No custom password policy set

[*] Running checks...
[*] 5 finding(s) at or above severity LOW.

SEVERITY  CIS       CHECK                     RESOURCE                     DESCRIPTION
---------------------------------------------------------------------------------------------------
CRITICAL  1.16      overly_permissive_policy  alice (managed policy: Adm…  Policy 'AdministratorAccess' attached to 'alice' grants Action:* on Resource:* — full administrative access.
                                                                          → Remediation: Detach the offending policy: `aws iam detach-user-policy --user-name <user> --policy-arn <policy-arn>`, then create and attach a least-privilege policy instead.
CRITICAL  1.8, 1.9  password_policy           account                      No custom password policy is set — AWS's default has no minimum length or complexity requirements.
                                                                          → Remediation: `aws iam update-account-password-policy --minimum-password-length 14 --require-symbols --require-numbers --require-uppercase-characters --require-lowercase-characters --max-password-age 90 --password-reuse-prevention 24`.
HIGH      1.10      mfa_missing               alice                        User 'alice' has console password access but no MFA device enabled.
HIGH      1.7       root_account_usage        root                         Root account password was used 5 days ago — root should not be used for routine access.
LOW       1.15      direct_policy_attachment  alice                        User 'alice' has policies attached directly (AdministratorAccess) instead of via a group.

5 finding(s).
```

The HTML report (`--output html`) renders the same findings as a styled, color-coded table with a collapsible "Remediation" disclosure per row, suitable for sharing with a non-technical stakeholder; the JSON report is meant for feeding into other tooling (a CI pipeline gate, a dashboard, etc.) — every field shown above (`cis_control`, `cis_title`, `remediation`) is present natively in the JSON.

## Architecture

```
main.py            Thin convenience wrapper - `python main.py` without installing.
pyproject.toml     Packaging (setuptools). Installs the `iam-audit` console script.
src/cli.py         CLI implementation: parses args, orchestrates collect -> check -> report.
                    Both main.py and the installed `iam-audit` command call into this.
src/collector.py   All boto3/AWS calls. Returns plain dicts/lists, degrades
                    gracefully (skips + warns) on AccessDenied instead of crashing.
src/checks.py      Pure functions: raw data in, list of finding dicts out.
                    No AWS calls here — this is what makes checks unit-testable.
src/remediation.py Single source of truth for CIS control mapping + remediation
                    text per finding type. src/checks.py looks values up from here.
src/report.py      Formats findings as a console table, JSON, or HTML. No
                    analysis logic — formatting only.
tests/test_checks.py   pytest suite using hand-built fake credential-report
                        rows and fake get_account_authorization_details()
                        structures — verifies check logic with zero AWS calls.
```

Each finding is a plain dict:

```python
{
    "check": "mfa_missing", "severity": "HIGH", "resource": "alice",
    "description": "User 'alice' has console password access but no MFA device enabled.",
    "cis_control": "1.10",
    "cis_title": "Ensure multi-factor authentication (MFA) is enabled for all users that have a console password",
    "remediation": "Enable MFA for this user: AWS Console -> IAM -> Users -> ...",
}
```

## CIS mapping & remediation

Every check maps to a real, well-documented attack pattern against AWS accounts. Where a specific CIS AWS Foundations Benchmark control genuinely applies, it's tagged; checks that don't map cleanly (e.g. unused roles, cross-account trust policies — neither is a distinct numbered CIS control) are intentionally left unmapped rather than forced onto an unrelated one.

| Check | CIS control | Why it matters |
|---|---|---|
| `mfa_missing` | 1.10 | A leaked/guessed password alone is enough to log in without MFA |
| `old_access_key` | 1.14 | The longer a key lives, the longer a leaked copy stays valid |
| `unused_credential` | 1.12 | Orphaned credentials are attack surface with no legitimate traffic |
| `overly_permissive_policy` | 1.16 | Full admin — if leaked, no privilege escalation is even needed |
| `inline_policy` | 1.15 | Inline policies can't be centrally reviewed or reused, so they drift unnoticed |
| `direct_policy_attachment` | 1.15 | Permissions for "equivalent" users silently diverge over time |
| `password_policy` (min length) | 1.8 | Weak length requirements make credential stuffing/brute force easier |
| `password_policy` (reuse) | 1.9 | Without reuse prevention, "rotation" can cycle right back to a compromised password |
| `password_policy` (complexity) | 1.8 | Bundled under the same AWS Config rule as minimum length |
| `password_policy` (max age) | *unmapped* | Not a distinct numbered control in CIS v1.4's Level 1 list |
| `root_account_usage` (no MFA) | 1.5 | Root can never be restricted by IAM policy — MFA is its only extra layer |
| `root_account_usage` (access key) | 1.4 | Root should never have long-lived credentials at all |
| `root_account_usage` (recent login) | 1.7 | Root should be locked away, not used for routine work |
| `unused_role` | *unmapped* | Not a distinct CIS AWS Foundations control |
| `multiple_active_keys` | 1.13 | Doubles the number of long-lived secrets that can leak, for no benefit |
| `cross_account_trust` | *unmapped* | Not a distinct CIS AWS Foundations control (closest is 1.20, IAM Access Analyzer) |

CIS control numbers/titles are sourced from AWS's own [Operational Best Practices for CIS AWS Foundations Benchmark v1.4 Level 1](https://docs.aws.amazon.com/config/latest/developerguide/operational-best-practices-for-cis_aws_benchmark_level_1.html) mapping.

**Every remediation suggestion is exactly that — a suggestion.** This tool is strictly read-only: `src/collector.py` only ever calls `Get*`/`List*`/`Generate*Report` IAM APIs, and nothing in this codebase executes an AWS CLI command automatically. Review and adapt each suggested command to your own situation before running it.

## Testing

```bash
pip install -e ".[dev]"
pytest -v
```

39 tests cover every check against hand-built fake IAM data — e.g. `check_mfa_missing` is tested against a user with/without a password, with/without MFA, and confirms the root account is excluded (root is covered separately by `check_root_account_usage`). None of the tests touch AWS; they exist to pin down the *logic*, independent of any specific account's state.

## Known limitations

- **No cross-region / multi-account support**: IAM is a global service, so this only ever needs one region, but it audits one account (one set of credentials) at a time — no AWS Organizations aggregation.
- **Policy analysis is statement-level, not simulated**: `overly_permissive_policy` matches literal `Action:*`/`Resource:*` in a single statement. It won't catch privilege escalation built up across *multiple* narrower statements (that's what `iam:SimulatePrincipalPolicy` or a tool like PMapper is for).
- **CIS mapping covers Section 1 (IAM) only**: the full CIS AWS Foundations Benchmark also covers logging, monitoring, and networking (S3, CloudTrail, VPC, security groups) — out of scope for an IAM-focused tool.
- **No remediation, read-only by design**: the tool never modifies IAM state — it reports findings and suggestions for a human to act on.

## What this project demonstrates

- Reading and reasoning about AWS IAM's actual data model (credential reports, authorization details, trust policies) rather than just calling an API and printing the response.
- Structuring collection/analysis/reporting so business logic is unit-testable independent of live infrastructure.
- Designing for least-privilege operation: the tool itself degrades gracefully instead of requiring admin access to run.
- Mapping tool output to an industry compliance framework (CIS AWS Foundations Benchmark) rather than inventing ad hoc severity labels.
- Packaging a script as an installable CLI tool (`pyproject.toml`, console-script entry point) instead of a single throwaway file.
