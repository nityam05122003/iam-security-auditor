"""
Security checks: small, pure functions that take raw IAM data (as collected
by src/collector.py) and return a list of "finding" dicts:

    {"check": str, "severity": str, "resource": str, "description": str,
     "cis_control": str | None, "cis_title": str | None, "remediation": str}

Severity is one of CRITICAL, HIGH, MEDIUM, LOW (see SEVERITY_ORDER below).
cis_control/cis_title/remediation come from src/remediation.py, keyed by a
"rule_key" - usually the same as "check", but split more finely where one
check function can produce genuinely different violations that map to
different CIS controls (see check_root_account_usage, check_password_policy).

Each function only reads its input and returns findings — no AWS calls, no
side effects. That's what makes them unit-testable with fake data (see
tests/test_checks.py) instead of needing a real AWS account to verify logic.
"""
import datetime

from .remediation import get_remediation

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}

# Rows in the credential report use these sentinel strings instead of a
# timestamp when something has never happened (e.g. a key that's never been
# used since creation, or a password that was never set).
_NEVER_VALUES = {"N/A", "not_supported", "no_information"}


def _finding(check: str, severity: str, resource: str, description: str, rule_key: str | None = None) -> dict:
    """Builds a finding dict, attaching CIS mapping + remediation from
    src/remediation.py (the single source of truth for both) so they're
    never duplicated inline per check."""
    remediation = get_remediation(rule_key or check)
    return {
        "check": check,
        "severity": severity,
        "resource": resource,
        "description": description,
        "cis_control": remediation.cis_control,
        "cis_title": remediation.cis_title,
        "remediation": remediation.suggestion,
    }


def _parse_report_time(value: str) -> datetime.datetime | None:
    if not value or value in _NEVER_VALUES:
        return None
    # AWS credential report timestamps are ISO 8601 but inconsistent about
    # the UTC suffix ("...Z" vs "...+00:00") depending on API/SDK version -
    # normalize before parsing.
    return datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))


def _days_since(dt: datetime.datetime | None, now: datetime.datetime) -> float | None:
    if dt is None:
        return None
    return (now - dt).total_seconds() / 86400


def _is_true(value: str) -> bool:
    return str(value).strip().lower() == "true"


# ---------------------------------------------------------------------------
# 1. MFA missing
# ---------------------------------------------------------------------------
def check_mfa_missing(credential_report: list[dict]) -> list[dict]:
    """A password without MFA is a single factor guarding console access —
    if that password leaks (phishing, reuse from a breached site, etc.)
    there's nothing else standing between an attacker and the account.
    MFA turns a leaked password into a much harder two-factor compromise.
    """
    findings = []
    for row in credential_report:
        user = row.get("user")
        if user == "<root_account>":
            continue  # root is covered separately by check_root_account_usage
        if _is_true(row.get("password_enabled")) and not _is_true(row.get("mfa_active")):
            findings.append(_finding(
                "mfa_missing", "HIGH", user,
                f"User '{user}' has console password access but no MFA device enabled.",
            ))
    return findings


# ---------------------------------------------------------------------------
# 2. Old access keys
# ---------------------------------------------------------------------------
def check_old_access_keys(credential_report: list[dict], max_key_age_days: int = 90) -> list[dict]:
    """The longer an access key lives, the longer it's been sitting in
    scripts, CI config, laptops, and shell history where it can leak. Keys
    that are never rotated also mean a key stolen once stays valid forever.
    Rotating keys regularly bounds how long a leaked key stays useful.
    """
    findings = []
    now = datetime.datetime.now(datetime.timezone.utc)
    for row in credential_report:
        user = row.get("user")
        for key_num in (1, 2):
            active = row.get(f"access_key_{key_num}_active")
            rotated = row.get(f"access_key_{key_num}_last_rotated")
            if not _is_true(active):
                continue
            age_days = _days_since(_parse_report_time(rotated), now)
            if age_days is not None and age_days > max_key_age_days:
                findings.append(_finding(
                    "old_access_key", "MEDIUM", f"{user} (access key {key_num})",
                    f"Access key {key_num} for user '{user}' is "
                    f"{int(age_days)} days old (threshold: {max_key_age_days}).",
                ))
    return findings


# ---------------------------------------------------------------------------
# 3. Unused credentials
# ---------------------------------------------------------------------------
def check_unused_credentials(credential_report: list[dict], unused_threshold_days: int = 90) -> list[dict]:
    """Every enabled credential (password or access key) is an entry point.
    One that hasn't been used in months is very unlikely to be legitimately
    needed and is pure attack surface with no offsetting benefit — the
    classic "orphaned but never disabled" account left over after someone
    changes roles or leaves, or a key created for a one-off script.
    """
    findings = []
    now = datetime.datetime.now(datetime.timezone.utc)

    for row in credential_report:
        user = row.get("user")
        if user == "<root_account>":
            continue

        if _is_true(row.get("password_enabled")):
            last_used = _parse_report_time(row.get("password_last_used"))
            age = _days_since(last_used, now)
            if last_used is None or (age is not None and age > unused_threshold_days):
                findings.append(_finding(
                    "unused_credential", "LOW", f"{user} (password)",
                    f"Password for user '{user}' has "
                    + ("never been used." if last_used is None
                       else f"not been used in {int(age)} days."),
                ))

        for key_num in (1, 2):
            if not _is_true(row.get(f"access_key_{key_num}_active")):
                continue
            last_used = _parse_report_time(row.get(f"access_key_{key_num}_last_used_date"))
            age = _days_since(last_used, now)
            if last_used is None or (age is not None and age > unused_threshold_days):
                findings.append(_finding(
                    "unused_credential", "LOW", f"{user} (access key {key_num})",
                    f"Access key {key_num} for user '{user}' has "
                    + ("never been used." if last_used is None
                       else f"not been used in {int(age)} days."),
                ))
    return findings


# ---------------------------------------------------------------------------
# Policy document helpers (shared by checks 4-6, 9, 11)
# ---------------------------------------------------------------------------
def _iter_statements(policy_document: dict):
    statements = policy_document.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    for statement in statements:
        yield statement


def _as_list(value) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _iter_attached_policy_documents(auth_details: dict):
    """Yields (entity_arn, policy_source, policy_document) for every
    *customer-managed* policy attached to a user/group/role, using the
    default-versioned document already embedded in auth_details['Policies']
    — no extra get_policy_version calls needed."""
    policy_docs_by_arn = {}
    for policy in auth_details.get("Policies", []):
        for version in policy.get("PolicyVersionList", []):
            if version.get("IsDefaultVersion"):
                policy_docs_by_arn[policy["Arn"]] = version.get("Document", {})
                break

    for entity_key, id_key in (
        ("UserDetailList", "UserName"),
        ("GroupDetailList", "GroupName"),
        ("RoleDetailList", "RoleName"),
    ):
        for entity in auth_details.get(entity_key, []):
            for attached in entity.get("AttachedManagedPolicies", []):
                arn = attached.get("PolicyArn", "")
                doc = policy_docs_by_arn.get(arn)
                if doc is not None:
                    yield entity[id_key], attached.get("PolicyName", arn), doc


def _iter_inline_policy_documents(auth_details: dict):
    """Yields (entity_arn, policy_name, policy_document) for every inline
    policy on every user/group/role."""
    for entity_key, id_key in (
        ("UserDetailList", "UserName"),
        ("GroupDetailList", "GroupName"),
        ("RoleDetailList", "RoleName"),
    ):
        for entity in auth_details.get(entity_key, []):
            for inline in entity.get("PolicyList", []):
                yield entity[id_key], inline.get("PolicyName"), inline.get("PolicyDocument", {})


# ---------------------------------------------------------------------------
# 4. Overly permissive policies
# ---------------------------------------------------------------------------
def check_overly_permissive_policies(auth_details: dict) -> list[dict]:
    """Action:* + Resource:* on an Allow statement grants every permission
    on every resource — full admin, no exceptions. This is the single
    highest-impact misconfiguration IAM can have: if that identity's
    credentials leak, the attacker doesn't need to escalate privileges at
    all, they already have all of them. Least-privilege exists specifically
    to prevent this blast radius.
    """
    findings = []

    def _scan(entity, policy_name, doc, source):
        for statement in _iter_statements(doc):
            if statement.get("Effect") != "Allow":
                continue
            actions = _as_list(statement.get("Action"))
            resources = _as_list(statement.get("Resource"))
            if "*" in actions and "*" in resources:
                findings.append(_finding(
                    "overly_permissive_policy", "CRITICAL", f"{entity} ({source}: {policy_name})",
                    f"Policy '{policy_name}' attached to '{entity}' grants "
                    f"Action:* on Resource:* — full administrative access.",
                ))

    for entity, policy_name, doc in _iter_attached_policy_documents(auth_details):
        _scan(entity, policy_name, doc, "managed policy")
    for entity, policy_name, doc in _iter_inline_policy_documents(auth_details):
        _scan(entity, policy_name, doc, "inline policy")

    return findings


# ---------------------------------------------------------------------------
# 5. Inline policies
# ---------------------------------------------------------------------------
def check_inline_policies(auth_details: dict) -> list[dict]:
    """Inline policies live only on the one identity they're attached to —
    they can't be reused, versioned, or centrally reviewed the way a
    customer-managed policy can. In practice this means inline policies
    tend to drift: nobody notices when they grant too much because there's
    no single place to review them across the account.
    """
    findings = []
    for entity_key, id_key in (
        ("UserDetailList", "UserName"),
        ("GroupDetailList", "GroupName"),
        ("RoleDetailList", "RoleName"),
    ):
        for entity in auth_details.get(entity_key, []):
            for inline in entity.get("PolicyList", []):
                findings.append(_finding(
                    "inline_policy", "LOW", f"{entity[id_key]} ({inline.get('PolicyName')})",
                    f"'{entity[id_key]}' has inline policy "
                    f"'{inline.get('PolicyName')}' instead of a reusable managed policy.",
                ))
    return findings


# ---------------------------------------------------------------------------
# 6. Direct policy attachment (bypassing groups)
# ---------------------------------------------------------------------------
def check_direct_policy_attachment(auth_details: dict) -> list[dict]:
    """AWS's own best practice is to attach policies to groups and put users
    in groups, not attach policies to users directly. With direct
    attachment, permissions for the same "role" (e.g. all developers) can
    silently diverge per-user over time, and offboarding a user means
    remembering to check their individual attachments instead of just
    removing them from a group.
    """
    findings = []
    for user in auth_details.get("UserDetailList", []):
        attached = user.get("AttachedManagedPolicies", [])
        if attached:
            policy_names = ", ".join(p.get("PolicyName", "?") for p in attached)
            findings.append(_finding(
                "direct_policy_attachment", "LOW", user["UserName"],
                f"User '{user['UserName']}' has policies attached directly "
                f"({policy_names}) instead of via a group.",
            ))
    return findings


# ---------------------------------------------------------------------------
# 7. Weak/missing password policy
# ---------------------------------------------------------------------------
def check_password_policy(password_policy: dict | None) -> list[dict]:
    """A weak password policy makes every password-based account weaker at
    once — it's one setting that affects the whole account's exposure to
    credential stuffing and brute force. AWS's own default (when no custom
    policy is set) has no minimum length and no expiration, which is why a
    missing policy is flagged as critical, not just "weak."
    """
    if password_policy is None:
        return [_finding(
            "password_policy", "CRITICAL", "account",
            "No custom password policy is set — AWS's default has no minimum length or complexity requirements.",
            rule_key="password_missing",
        )]

    findings = []
    min_length = password_policy.get("MinimumPasswordLength", 0)
    if min_length < 14:
        findings.append(_finding(
            "password_policy", "MEDIUM", "account",
            f"Minimum password length is {min_length} (recommended: 14+).",
            rule_key="password_min_length",
        ))

    for field, label in (
        ("RequireSymbols", "symbols"),
        ("RequireNumbers", "numbers"),
        ("RequireUppercaseCharacters", "uppercase characters"),
        ("RequireLowercaseCharacters", "lowercase characters"),
    ):
        if not password_policy.get(field, False):
            findings.append(_finding(
                "password_policy", "LOW", "account",
                f"Password policy does not require {label}.",
                rule_key="password_complexity",
            ))

    if not password_policy.get("MaxPasswordAge"):
        findings.append(_finding(
            "password_policy", "MEDIUM", "account",
            "Password policy does not enforce password expiration.",
            rule_key="password_max_age",
        ))

    if not password_policy.get("PasswordReusePrevention"):
        findings.append(_finding(
            "password_policy", "LOW", "account",
            "Password policy does not prevent password reuse.",
            rule_key="password_reuse",
        ))

    return findings


# ---------------------------------------------------------------------------
# 8. Root account usage
# ---------------------------------------------------------------------------
def check_root_account_usage(credential_report: list[dict]) -> list[dict]:
    """The root user can never be restricted by IAM policy — it can always
    delete the account, close it, or change billing. AWS's own guidance is
    that root should be used only for a handful of tasks that require it
    and locked away otherwise. Recent root activity, root access keys, or
    root without MFA are all signs the root user is being used for routine
    work it should never be doing.
    """
    findings = []
    root_rows = [r for r in credential_report if r.get("user") == "<root_account>"]
    if not root_rows:
        return findings
    root = root_rows[0]
    now = datetime.datetime.now(datetime.timezone.utc)

    if not _is_true(root.get("mfa_active")):
        findings.append(_finding(
            "root_account_usage", "CRITICAL", "root",
            "Root account does not have MFA enabled.",
            rule_key="root_mfa_missing",
        ))

    last_used = _parse_report_time(root.get("password_last_used"))
    if last_used is not None:
        age = _days_since(last_used, now)
        if age is not None and age < 30:
            findings.append(_finding(
                "root_account_usage", "HIGH", "root",
                f"Root account password was used {int(age)} days ago — root should not be used for routine access.",
                rule_key="root_recent_usage",
            ))

    for key_num in (1, 2):
        if _is_true(root.get(f"access_key_{key_num}_active")):
            findings.append(_finding(
                "root_account_usage", "CRITICAL", "root",
                f"Root account has an active access key (key {key_num}) — root should never have access keys.",
                rule_key="root_access_key_active",
            ))

    return findings


# ---------------------------------------------------------------------------
# 9. Unused IAM roles
# ---------------------------------------------------------------------------
def check_unused_roles(auth_details: dict, unused_threshold_days: int = 90) -> list[dict]:
    """An IAM role is a set of permissions anyone/anything that can assume
    it gets to use. A role nobody has assumed in months is exactly the same
    risk as an unused user credential: pure attack surface (e.g. via a
    misconfigured trust policy) with no legitimate traffic depending on it.
    Service-linked roles are excluded since AWS manages their lifecycle,
    not the account owner's.
    """
    findings = []
    now = datetime.datetime.now(datetime.timezone.utc)

    for role in auth_details.get("RoleDetailList", []):
        role_name = role["RoleName"]
        if role.get("Path", "").startswith("/aws-service-role/"):
            continue

        last_used_info = role.get("RoleLastUsed", {})
        last_used_date = last_used_info.get("LastUsedDate")

        if last_used_date is None:
            findings.append(_finding(
                "unused_role", "MEDIUM", role_name,
                f"Role '{role_name}' has never been assumed.",
            ))
            continue

        if isinstance(last_used_date, str):
            last_used_date = _parse_report_time(last_used_date)
        age = _days_since(last_used_date, now) if last_used_date else None
        if age is not None and age > unused_threshold_days:
            findings.append(_finding(
                "unused_role", "MEDIUM", role_name,
                f"Role '{role_name}' was last used {int(age)} days ago (threshold: {unused_threshold_days}).",
            ))

    return findings


# ---------------------------------------------------------------------------
# 10. Multiple active access keys
# ---------------------------------------------------------------------------
def check_multiple_active_keys(credential_report: list[dict]) -> list[dict]:
    """AWS allows up to two access keys per user specifically to support
    zero-downtime rotation (create the new one, migrate, deactivate the
    old). Two keys active at once outside of a short rotation window just
    doubles the number of long-lived secrets that can leak, for no
    operational benefit.
    """
    findings = []
    for row in credential_report:
        user = row.get("user")
        if user == "<root_account>":
            continue
        active_count = sum(
            1 for key_num in (1, 2) if _is_true(row.get(f"access_key_{key_num}_active"))
        )
        if active_count >= 2:
            findings.append(_finding(
                "multiple_active_keys", "LOW", user,
                f"User '{user}' has {active_count} active access keys — should typically have only one.",
            ))
    return findings


# ---------------------------------------------------------------------------
# 11. Cross-account trust policies
# ---------------------------------------------------------------------------
def check_cross_account_trust(auth_details: dict, own_account_id: str | None = None) -> list[dict]:
    """A role's trust policy decides who is allowed to assume it. Trusting
    "*" means literally any AWS account (including an attacker's) can
    assume the role if they simply know its ARN — no compromise of your own
    account needed. Trusting a specific external account is sometimes
    legitimate (e.g. a vendor's cross-account access), but it's exactly the
    kind of thing that should be a deliberate, reviewed decision rather than
    something left over from a tutorial or a copy-pasted policy.
    """
    findings = []
    for role in auth_details.get("RoleDetailList", []):
        role_name = role["RoleName"]
        trust_doc = role.get("AssumeRolePolicyDocument", {})

        for statement in _iter_statements(trust_doc):
            if statement.get("Effect") != "Allow":
                continue
            principal = statement.get("Principal", {})
            aws_principals = _as_list(principal.get("AWS")) if isinstance(principal, dict) else []

            for p in aws_principals:
                if p == "*":
                    findings.append(_finding(
                        "cross_account_trust", "CRITICAL", role_name,
                        f"Role '{role_name}' trust policy allows ANY AWS account (Principal: \"*\") to assume it.",
                    ))
                elif own_account_id and own_account_id not in p:
                    findings.append(_finding(
                        "cross_account_trust", "HIGH", role_name,
                        f"Role '{role_name}' trust policy allows an external principal ('{p}') to assume it.",
                    ))
    return findings


# ---------------------------------------------------------------------------
# Registry — main.py iterates this instead of hardcoding each check.
# ---------------------------------------------------------------------------
ALL_CHECKS = [
    ("mfa_missing", lambda data, args: check_mfa_missing(data["credential_report"])),
    ("old_access_keys", lambda data, args: check_old_access_keys(data["credential_report"], args.max_key_age_days)),
    ("unused_credentials", lambda data, args: check_unused_credentials(data["credential_report"])),
    ("overly_permissive_policies", lambda data, args: check_overly_permissive_policies(data["auth_details"])),
    ("inline_policies", lambda data, args: check_inline_policies(data["auth_details"])),
    ("direct_policy_attachment", lambda data, args: check_direct_policy_attachment(data["auth_details"])),
    ("password_policy", lambda data, args: check_password_policy(data["password_policy"])),
    ("root_account_usage", lambda data, args: check_root_account_usage(data["credential_report"])),
    ("unused_roles", lambda data, args: check_unused_roles(data["auth_details"])),
    ("multiple_active_keys", lambda data, args: check_multiple_active_keys(data["credential_report"])),
    ("cross_account_trust", lambda data, args: check_cross_account_trust(data["auth_details"], data.get("account_id"))),
]


def run_all_checks(data: dict, args) -> list[dict]:
    findings = []
    for _name, check_fn in ALL_CHECKS:
        findings.extend(check_fn(data, args))
    findings.sort(key=lambda f: SEVERITY_ORDER.get(f["severity"], 0), reverse=True)
    return findings
