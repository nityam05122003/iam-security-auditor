"""
Maps each check's finding type ("rule_key") to (a) the CIS AWS Foundations
Benchmark control it satisfies, where one genuinely applies, and (b) a
specific, human-actionable remediation suggestion. This is the single
source of truth for both fields - src/checks.py looks values up from here
rather than duplicating CIS numbers/remediation text inline per check.

CIS control numbers/titles below are taken from AWS's own control mapping,
"Operational Best Practices for CIS AWS Foundations Benchmark v1.4 Level 1":
https://docs.aws.amazon.com/config/latest/developerguide/operational-best-practices-for-cis_aws_benchmark_level_1.html
Where a check doesn't correspond to a specific numbered CIS control (e.g.
unused roles, cross-account trust policies - neither is a distinct CIS AWS
Foundations control), cis_control is left as None rather than forced onto
an unrelated control.

IMPORTANT: every "suggestion" string here is a SUGGESTION for a human to
read, adapt, and run manually after review. This module (and this entire
tool) never executes any AWS CLI command itself - src/collector.py only
ever calls read-only Get*/List*/Generate*Report IAM APIs. Treat the
commands below as a documented starting point, not a script.
"""
from typing import NamedTuple


class Remediation(NamedTuple):
    cis_control: str | None   # e.g. "1.10" - None if no clean CIS mapping exists
    cis_title: str | None     # the CIS control's official title, for display
    suggestion: str           # human-readable remediation guidance (SUGGESTION ONLY)


_NO_CIS_MAPPING = Remediation(
    None, None,
    "No CIS AWS Foundations Benchmark control maps cleanly to this check; "
    "see the finding description for the specific issue.",
)

REMEDIATIONS: dict[str, Remediation] = {
    "mfa_missing": Remediation(
        "1.10",
        "Ensure multi-factor authentication (MFA) is enabled for all users that have a console password",
        "Enable MFA for this user: AWS Console -> IAM -> Users -> <user> -> "
        "Security credentials tab -> Assign MFA device. "
        "Via CLI (device must be created first): "
        "`aws iam create-virtual-mfa-device --virtual-mfa-device-name <device-name> "
        "--outfile /tmp/qrcode.png --bootstrap-method QRCodePNG`, then have the user "
        "scan it and run `aws iam enable-mfa-device --user-name <user> "
        "--serial-number <device-arn> --authentication-code1 <code1> --authentication-code2 <code2>`.",
    ),
    "old_access_key": Remediation(
        "1.14",
        "Ensure access keys are rotated every 90 days or less",
        "Rotate the key without downtime: "
        "1) `aws iam create-access-key --user-name <user>` (get the new key/secret), "
        "2) update the application/script with the new credentials, "
        "3) `aws iam update-access-key --user-name <user> --access-key-id <old-key-id> --status Inactive` "
        "and confirm nothing breaks, "
        "4) once confirmed, `aws iam delete-access-key --user-name <user> --access-key-id <old-key-id>`.",
    ),
    "unused_credential": Remediation(
        "1.12",
        "Ensure credentials unused for 45 days or greater are disabled",
        "For an unused password: `aws iam delete-login-profile --user-name <user>` "
        "(removes console access; the user can be re-invited later if needed). "
        "For an unused access key: `aws iam update-access-key --user-name <user> "
        "--access-key-id <key-id> --status Inactive`, then delete it once confirmed unused: "
        "`aws iam delete-access-key --user-name <user> --access-key-id <key-id>`.",
    ),
    "overly_permissive_policy": Remediation(
        "1.16",
        "Ensure IAM policies that allow full \"*:*\" administrative privileges are not attached",
        "Replace the policy with one scoped to only the actions/resources actually needed. "
        "Detach the offending policy: `aws iam detach-user-policy --user-name <user> "
        "--policy-arn <policy-arn>` (or `detach-role-policy`/`detach-group-policy`), "
        "then create and attach a least-privilege policy: "
        "`aws iam create-policy --policy-name <name> --policy-document file://scoped-policy.json` "
        "followed by `aws iam attach-user-policy --user-name <user> --policy-arn <new-policy-arn>`.",
    ),
    "inline_policy": Remediation(
        "1.15",
        "Ensure IAM users, roles, and groups receive permissions only through managed policies attached via groups",
        "Convert the inline policy to a managed policy so it can be reviewed/reused/versioned: "
        "`aws iam create-policy --policy-name <name> --policy-document file://policy.json`, "
        "attach it (`aws iam attach-user-policy` / `attach-role-policy` / `attach-group-policy`), "
        "then remove the inline copy: `aws iam delete-user-policy --user-name <user> "
        "--policy-name <inline-policy-name>` (or `delete-role-policy`/`delete-group-policy`).",
    ),
    "direct_policy_attachment": Remediation(
        "1.15",
        "Ensure IAM users, roles, and groups receive permissions only through managed policies attached via groups",
        "Move the permission to a group instead of the user directly: "
        "`aws iam create-group --group-name <group>` (if it doesn't exist), "
        "`aws iam attach-group-policy --group-name <group> --policy-arn <policy-arn>`, "
        "`aws iam add-user-to-group --user-name <user> --group-name <group>`, "
        "then remove the direct attachment: `aws iam detach-user-policy --user-name <user> "
        "--policy-arn <policy-arn>`.",
    ),
    "root_mfa_missing": Remediation(
        "1.5",
        "Ensure MFA is enabled for the 'root' user",
        "Root MFA cannot be enabled via the CLI/API for security reasons - it must be done "
        "interactively. Sign in to the AWS Console AS ROOT -> top-right account menu -> "
        "Security credentials -> Multi-factor authentication (MFA) -> Assign MFA device. "
        "A hardware or virtual MFA device dedicated to root (not shared with any IAM user) is recommended.",
    ),
    "root_access_key_active": Remediation(
        "1.4",
        "Ensure no 'root' user access key exists",
        "Root should never have access keys at all. Sign in to the AWS Console AS ROOT -> "
        "top-right account menu -> Security credentials -> Access keys -> deactivate, then delete, "
        "the key immediately. Any workload currently using a root access key should be migrated "
        "to an IAM role or a scoped IAM user first.",
    ),
    "root_recent_usage": Remediation(
        "1.7",
        "Eliminate use of the 'root' user for administrative and daily tasks",
        "Stop using root for routine work: create (or use an existing) IAM user/role with only the "
        "permissions actually needed for the task, and reserve root strictly for the handful of "
        "tasks that require it (e.g. closing the account, changing the support plan). Consider also "
        "setting up a CloudWatch alarm on root usage (CIS control 4.3) so future root activity is "
        "flagged automatically instead of found in a manual audit.",
    ),
    "password_missing": Remediation(
        "1.8, 1.9",
        "Ensure IAM password policy requires minimum length of 14+ and prevents password reuse",
        "Set a full account password policy in one command: "
        "`aws iam update-account-password-policy --minimum-password-length 14 "
        "--require-symbols --require-numbers --require-uppercase-characters "
        "--require-lowercase-characters --max-password-age 90 --password-reuse-prevention 24`.",
    ),
    "password_min_length": Remediation(
        "1.8",
        "Ensure IAM password policy requires minimum length of 14 or greater",
        "`aws iam update-account-password-policy --minimum-password-length 14` "
        "(add any other existing flags from `aws iam get-account-password-policy` "
        "so they aren't reset to defaults).",
    ),
    "password_reuse": Remediation(
        "1.9",
        "Ensure IAM password policy prevents password reuse",
        "`aws iam update-account-password-policy --password-reuse-prevention 24` "
        "(add any other existing flags from `aws iam get-account-password-policy` "
        "so they aren't reset to defaults).",
    ),
    "password_complexity": Remediation(
        "1.8",
        "Ensure IAM password policy requires minimum length of 14 or greater (complexity requirements bundled under the same AWS Config rule)",
        "`aws iam update-account-password-policy --require-symbols --require-numbers "
        "--require-uppercase-characters --require-lowercase-characters` "
        "(add any other existing flags from `aws iam get-account-password-policy` "
        "so they aren't reset to defaults).",
    ),
    "password_max_age": _NO_CIS_MAPPING._replace(
        suggestion=(
            "`aws iam update-account-password-policy --max-password-age 90` "
            "(add any other existing flags from `aws iam get-account-password-policy` "
            "so they aren't reset to defaults)."
        ),
    ),
    "unused_role": _NO_CIS_MAPPING._replace(
        suggestion=(
            "Confirm nothing depends on the role, then remove it: "
            "`aws iam list-attached-role-policies --role-name <role>` and "
            "`aws iam list-role-policies --role-name <role>` to see what's attached, "
            "detach/delete those, then `aws iam delete-role --role-name <role>`. "
            "If it's meant to be used rarely (e.g. a break-glass role), leave it but "
            "document why it's exempt rather than deleting it."
        ),
    ),
    "multiple_active_keys": Remediation(
        "1.13",
        "Ensure there is only one active access key available for any single user",
        "Confirm which key is actually in use (check `access_key_N_last_used_date` in the "
        "credential report), then deactivate the other: `aws iam update-access-key "
        "--user-name <user> --access-key-id <unused-key-id> --status Inactive`, and delete it "
        "once confirmed safe: `aws iam delete-access-key --user-name <user> --access-key-id <unused-key-id>`.",
    ),
    "cross_account_trust": _NO_CIS_MAPPING._replace(
        suggestion=(
            "Review the role's trust policy: `aws iam get-role --role-name <role> "
            "--query RoleDetail.AssumeRolePolicyDocument`. If the external account/`\"*\"` "
            "principal isn't a deliberate, documented integration (e.g. a vendor), tighten it with "
            "`aws iam update-assume-role-policy --role-name <role> --policy-document file://trust-policy.json` "
            "restricted to the specific principals that should be able to assume it, ideally with an "
            "`sts:ExternalId` condition for any legitimate third-party access."
        ),
    ),
}


def get_remediation(rule_key: str) -> Remediation:
    return REMEDIATIONS.get(rule_key, _NO_CIS_MAPPING)
