"""
Unit tests for src/checks.py using fake credential-report rows and fake
get_account_authorization_details() structures — no AWS calls, no real
account needed. Each check is a pure function (data in, findings out), which
is exactly what makes this possible: we hand-build the minimal input shape
that triggers (or doesn't trigger) each rule and assert on the output.
"""
import argparse
import datetime

from src import checks

NOW = datetime.datetime.now(datetime.timezone.utc)


def iso(dt: datetime.datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S+00:00")


def days_ago(n: int) -> str:
    return iso(NOW - datetime.timedelta(days=n))


def base_user_row(**overrides) -> dict:
    """A credential report row for a normal user with MFA on, one fresh
    access key, and recent activity — a 'clean' baseline that individual
    tests override fields on to trigger exactly one check at a time."""
    row = {
        "user": "alice",
        "arn": "arn:aws:iam::123456789012:user/alice",
        "user_creation_time": days_ago(200),
        "password_enabled": "true",
        "password_last_used": days_ago(1),
        "password_last_changed": days_ago(10),
        "mfa_active": "true",
        "access_key_1_active": "true",
        "access_key_1_last_rotated": days_ago(10),
        "access_key_1_last_used_date": days_ago(1),
        "access_key_2_active": "false",
        "access_key_2_last_rotated": "N/A",
        "access_key_2_last_used_date": "N/A",
    }
    row.update(overrides)
    return row


# ---------------------------------------------------------------------------
# mfa_missing
# ---------------------------------------------------------------------------
class TestMfaMissing:
    def test_flags_password_user_without_mfa(self):
        rows = [base_user_row(mfa_active="false")]
        findings = checks.check_mfa_missing(rows)
        assert len(findings) == 1
        assert findings[0]["check"] == "mfa_missing"
        assert findings[0]["severity"] == "HIGH"
        assert findings[0]["resource"] == "alice"

    def test_does_not_flag_user_with_mfa(self):
        rows = [base_user_row(mfa_active="true")]
        assert checks.check_mfa_missing(rows) == []

    def test_does_not_flag_user_without_console_password(self):
        rows = [base_user_row(password_enabled="false", mfa_active="false")]
        assert checks.check_mfa_missing(rows) == []

    def test_skips_root_row(self):
        rows = [base_user_row(user="<root_account>", mfa_active="false")]
        assert checks.check_mfa_missing(rows) == []


# ---------------------------------------------------------------------------
# old_access_keys
# ---------------------------------------------------------------------------
class TestOldAccessKeys:
    def test_flags_key_older_than_threshold(self):
        rows = [base_user_row(access_key_1_last_rotated=days_ago(120))]
        findings = checks.check_old_access_keys(rows, max_key_age_days=90)
        assert len(findings) == 1
        assert "access key 1" in findings[0]["resource"]

    def test_does_not_flag_key_within_threshold(self):
        rows = [base_user_row(access_key_1_last_rotated=days_ago(30))]
        assert checks.check_old_access_keys(rows, max_key_age_days=90) == []

    def test_respects_custom_threshold(self):
        rows = [base_user_row(access_key_1_last_rotated=days_ago(45))]
        assert checks.check_old_access_keys(rows, max_key_age_days=90) == []
        assert len(checks.check_old_access_keys(rows, max_key_age_days=30)) == 1

    def test_ignores_inactive_key(self):
        rows = [base_user_row(access_key_1_active="false", access_key_1_last_rotated=days_ago(500))]
        assert checks.check_old_access_keys(rows) == []


# ---------------------------------------------------------------------------
# unused_credentials
# ---------------------------------------------------------------------------
class TestUnusedCredentials:
    def test_flags_never_used_password(self):
        rows = [base_user_row(password_last_used="no_information")]
        findings = checks.check_unused_credentials(rows)
        assert any(f["resource"] == "alice (password)" for f in findings)

    def test_flags_stale_access_key(self):
        rows = [base_user_row(access_key_1_last_used_date=days_ago(200))]
        findings = checks.check_unused_credentials(rows, unused_threshold_days=90)
        assert any("access key 1" in f["resource"] for f in findings)

    def test_does_not_flag_recently_used_credentials(self):
        rows = [base_user_row()]
        assert checks.check_unused_credentials(rows, unused_threshold_days=90) == []


# ---------------------------------------------------------------------------
# overly_permissive_policies
# ---------------------------------------------------------------------------
def make_auth_details(users=None, groups=None, roles=None, policies=None) -> dict:
    return {
        "UserDetailList": users or [],
        "GroupDetailList": groups or [],
        "RoleDetailList": roles or [],
        "Policies": policies or [],
    }


class TestOverlyPermissivePolicies:
    def test_flags_admin_managed_policy(self):
        auth_details = make_auth_details(
            users=[{
                "UserName": "alice",
                "AttachedManagedPolicies": [{"PolicyName": "AdminPolicy", "PolicyArn": "arn:aws:iam::123:policy/AdminPolicy"}],
                "PolicyList": [],
            }],
            policies=[{
                "Arn": "arn:aws:iam::123:policy/AdminPolicy",
                "PolicyVersionList": [{
                    "IsDefaultVersion": True,
                    "Document": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]},
                }],
            }],
        )
        findings = checks.check_overly_permissive_policies(auth_details)
        assert len(findings) == 1
        assert findings[0]["severity"] == "CRITICAL"

    def test_flags_admin_inline_policy(self):
        auth_details = make_auth_details(
            users=[{
                "UserName": "bob",
                "AttachedManagedPolicies": [],
                "PolicyList": [{
                    "PolicyName": "InlineAdmin",
                    "PolicyDocument": {"Statement": [{"Effect": "Allow", "Action": ["*"], "Resource": ["*"]}]},
                }],
            }],
        )
        findings = checks.check_overly_permissive_policies(auth_details)
        assert len(findings) == 1

    def test_does_not_flag_scoped_policy(self):
        auth_details = make_auth_details(
            users=[{
                "UserName": "carol",
                "AttachedManagedPolicies": [],
                "PolicyList": [{
                    "PolicyName": "S3ReadOnly",
                    "PolicyDocument": {"Statement": [{
                        "Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::my-bucket/*",
                    }]},
                }],
            }],
        )
        assert checks.check_overly_permissive_policies(auth_details) == []

    def test_ignores_deny_statements(self):
        auth_details = make_auth_details(
            users=[{
                "UserName": "dave",
                "AttachedManagedPolicies": [],
                "PolicyList": [{
                    "PolicyName": "DenyAll",
                    "PolicyDocument": {"Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]},
                }],
            }],
        )
        assert checks.check_overly_permissive_policies(auth_details) == []


# ---------------------------------------------------------------------------
# inline_policies / direct_policy_attachment
# ---------------------------------------------------------------------------
class TestInlinePolicies:
    def test_flags_any_inline_policy(self):
        auth_details = make_auth_details(
            roles=[{"RoleName": "MyRole", "PolicyList": [{"PolicyName": "InlineOne", "PolicyDocument": {}}]}],
        )
        findings = checks.check_inline_policies(auth_details)
        assert len(findings) == 1
        assert findings[0]["severity"] == "LOW"

    def test_no_findings_when_no_inline_policies(self):
        auth_details = make_auth_details(roles=[{"RoleName": "MyRole", "PolicyList": []}])
        assert checks.check_inline_policies(auth_details) == []


class TestDirectPolicyAttachment:
    def test_flags_user_with_direct_attachment(self):
        auth_details = make_auth_details(
            users=[{"UserName": "erin", "AttachedManagedPolicies": [{"PolicyName": "ReadOnlyAccess"}]}],
        )
        findings = checks.check_direct_policy_attachment(auth_details)
        assert len(findings) == 1
        assert findings[0]["resource"] == "erin"

    def test_no_findings_when_no_direct_attachments(self):
        auth_details = make_auth_details(users=[{"UserName": "frank", "AttachedManagedPolicies": []}])
        assert checks.check_direct_policy_attachment(auth_details) == []


# ---------------------------------------------------------------------------
# password_policy
# ---------------------------------------------------------------------------
class TestPasswordPolicy:
    def test_flags_missing_policy_as_critical(self):
        findings = checks.check_password_policy(None)
        assert len(findings) == 1
        assert findings[0]["severity"] == "CRITICAL"

    def test_flags_weak_settings_individually(self):
        weak_policy = {
            "MinimumPasswordLength": 6,
            "RequireSymbols": False,
            "RequireNumbers": False,
            "RequireUppercaseCharacters": False,
            "RequireLowercaseCharacters": False,
            "MaxPasswordAge": 0,
            "PasswordReusePrevention": 0,
        }
        findings = checks.check_password_policy(weak_policy)
        checks_found = {f["description"] for f in findings}
        assert len(findings) >= 6
        assert any("Minimum password length" in d for d in checks_found)

    def test_strong_policy_yields_no_findings(self):
        strong_policy = {
            "MinimumPasswordLength": 16,
            "RequireSymbols": True,
            "RequireNumbers": True,
            "RequireUppercaseCharacters": True,
            "RequireLowercaseCharacters": True,
            "MaxPasswordAge": 90,
            "PasswordReusePrevention": 24,
        }
        assert checks.check_password_policy(strong_policy) == []


# ---------------------------------------------------------------------------
# root_account_usage
# ---------------------------------------------------------------------------
class TestRootAccountUsage:
    def test_flags_root_without_mfa(self):
        rows = [{"user": "<root_account>", "mfa_active": "false", "password_last_used": "no_information",
                 "access_key_1_active": "false", "access_key_2_active": "false"}]
        findings = checks.check_root_account_usage(rows)
        assert any(f["description"] == "Root account does not have MFA enabled." for f in findings)

    def test_flags_recent_root_login(self):
        rows = [{"user": "<root_account>", "mfa_active": "true", "password_last_used": days_ago(2),
                 "access_key_1_active": "false", "access_key_2_active": "false"}]
        findings = checks.check_root_account_usage(rows)
        assert any(f["check"] == "root_account_usage" and "used" in f["description"] for f in findings)

    def test_flags_active_root_access_key(self):
        rows = [{"user": "<root_account>", "mfa_active": "true", "password_last_used": "no_information",
                 "access_key_1_active": "true", "access_key_2_active": "false"}]
        findings = checks.check_root_account_usage(rows)
        assert any("access key" in f["description"] for f in findings)

    def test_clean_root_yields_no_findings(self):
        rows = [{"user": "<root_account>", "mfa_active": "true", "password_last_used": days_ago(400),
                 "access_key_1_active": "false", "access_key_2_active": "false"}]
        assert checks.check_root_account_usage(rows) == []

    def test_no_root_row_yields_no_findings(self):
        assert checks.check_root_account_usage([base_user_row()]) == []


# ---------------------------------------------------------------------------
# unused_roles
# ---------------------------------------------------------------------------
class TestUnusedRoles:
    def test_flags_role_never_used(self):
        auth_details = make_auth_details(
            roles=[{"RoleName": "OldRole", "Path": "/", "RoleLastUsed": {}}],
        )
        findings = checks.check_unused_roles(auth_details)
        assert len(findings) == 1
        assert "never been assumed" in findings[0]["description"]

    def test_flags_stale_role(self):
        auth_details = make_auth_details(
            roles=[{"RoleName": "StaleRole", "Path": "/", "RoleLastUsed": {"LastUsedDate": days_ago(200)}}],
        )
        findings = checks.check_unused_roles(auth_details, unused_threshold_days=90)
        assert len(findings) == 1

    def test_does_not_flag_recently_used_role(self):
        auth_details = make_auth_details(
            roles=[{"RoleName": "ActiveRole", "Path": "/", "RoleLastUsed": {"LastUsedDate": days_ago(2)}}],
        )
        assert checks.check_unused_roles(auth_details, unused_threshold_days=90) == []

    def test_ignores_service_linked_roles(self):
        auth_details = make_auth_details(
            roles=[{"RoleName": "AWSServiceRoleForFoo", "Path": "/aws-service-role/foo.amazonaws.com/", "RoleLastUsed": {}}],
        )
        assert checks.check_unused_roles(auth_details) == []


# ---------------------------------------------------------------------------
# multiple_active_keys
# ---------------------------------------------------------------------------
class TestMultipleActiveKeys:
    def test_flags_user_with_two_active_keys(self):
        rows = [base_user_row(access_key_1_active="true", access_key_2_active="true")]
        findings = checks.check_multiple_active_keys(rows)
        assert len(findings) == 1
        assert findings[0]["resource"] == "alice"

    def test_does_not_flag_single_active_key(self):
        rows = [base_user_row(access_key_1_active="true", access_key_2_active="false")]
        assert checks.check_multiple_active_keys(rows) == []

    def test_skips_root(self):
        rows = [{"user": "<root_account>", "access_key_1_active": "true", "access_key_2_active": "true"}]
        assert checks.check_multiple_active_keys(rows) == []


# ---------------------------------------------------------------------------
# cross_account_trust
# ---------------------------------------------------------------------------
class TestCrossAccountTrust:
    def test_flags_wildcard_principal(self):
        auth_details = make_auth_details(
            roles=[{
                "RoleName": "OpenRole",
                "AssumeRolePolicyDocument": {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}]},
            }],
        )
        findings = checks.check_cross_account_trust(auth_details, own_account_id="123456789012")
        assert len(findings) == 1
        assert findings[0]["severity"] == "CRITICAL"

    def test_flags_external_account(self):
        auth_details = make_auth_details(
            roles=[{
                "RoleName": "VendorRole",
                "AssumeRolePolicyDocument": {"Statement": [{
                    "Effect": "Allow",
                    "Principal": {"AWS": "arn:aws:iam::999999999999:root"},
                    "Action": "sts:AssumeRole",
                }]},
            }],
        )
        findings = checks.check_cross_account_trust(auth_details, own_account_id="123456789012")
        assert len(findings) == 1
        assert findings[0]["severity"] == "HIGH"

    def test_does_not_flag_own_account(self):
        auth_details = make_auth_details(
            roles=[{
                "RoleName": "InternalRole",
                "AssumeRolePolicyDocument": {"Statement": [{
                    "Effect": "Allow",
                    "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
                    "Action": "sts:AssumeRole",
                }]},
            }],
        )
        assert checks.check_cross_account_trust(auth_details, own_account_id="123456789012") == []

    def test_does_not_flag_service_principal(self):
        auth_details = make_auth_details(
            roles=[{
                "RoleName": "ServiceRole",
                "AssumeRolePolicyDocument": {"Statement": [{
                    "Effect": "Allow",
                    "Principal": {"Service": "ec2.amazonaws.com"},
                    "Action": "sts:AssumeRole",
                }]},
            }],
        )
        assert checks.check_cross_account_trust(auth_details, own_account_id="123456789012") == []


# ---------------------------------------------------------------------------
# run_all_checks / severity ordering
# ---------------------------------------------------------------------------
class TestRunAllChecks:
    def test_sorts_findings_by_severity_descending(self):
        data = {
            "credential_report": [base_user_row(mfa_active="false")],
            "auth_details": make_auth_details(),
            "password_policy": None,
            "account_id": "123456789012",
        }
        args = argparse.Namespace(max_key_age_days=90)
        findings = checks.run_all_checks(data, args)
        severities = [checks.SEVERITY_ORDER[f["severity"]] for f in findings]
        assert severities == sorted(severities, reverse=True)
