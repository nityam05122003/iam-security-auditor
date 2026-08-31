"""
Pulls raw IAM data from AWS via boto3. This module does no security analysis
of its own — it just fetches data and hands back plain Python structures
(dicts/lists) for src/checks.py to evaluate. Keeping collection and analysis
separate means checks.py can be unit-tested with fake data, no AWS calls
needed (see tests/test_checks.py).

Every collector function is defensive about AccessDenied: an auditor tool is
often run with a least-privilege IAM user that may not have every permission
it asks for. Rather than crashing the whole run, a denied call is logged as a
warning and the affected section comes back empty/None so the rest of the
audit still completes.
"""
import csv
import io
import time

import boto3
from botocore.exceptions import ClientError


def _is_access_denied(client_error: ClientError) -> bool:
    code = client_error.response.get("Error", {}).get("Code", "")
    return code in ("AccessDenied", "AccessDeniedException")


def get_account_id(iam_client=None, sts_client=None) -> str:
    sts_client = sts_client or boto3.client("sts")
    return sts_client.get_caller_identity()["Account"]


def get_credential_report(iam_client) -> list[dict]:
    """Generates (if needed) and downloads the IAM credential report — a
    single CSV snapshot of every user's password/access-key state. This is
    the cheapest way to get key ages, MFA status, and last-used timestamps
    for every user in one call, instead of querying each user individually.

    AWS generates the report asynchronously: the first call after a while
    returns STARTED, so we poll get_credential_report until it's ready.
    """
    try:
        iam_client.generate_credential_report()
    except ClientError as e:
        if _is_access_denied(e):
            print(f"  [!] AccessDenied on iam:GenerateCredentialReport — skipping credential report checks.")
            return []
        raise

    for _ in range(10):
        try:
            response = iam_client.get_credential_report()
            break
        except ClientError as e:
            if e.response.get("Error", {}).get("Code") == "ReportNotPresent" or \
               "not ready" in str(e).lower() or \
               e.response.get("Error", {}).get("Code") == "ReportInProgress":
                time.sleep(1)
                continue
            if _is_access_denied(e):
                print(f"  [!] AccessDenied on iam:GetCredentialReport — skipping credential report checks.")
                return []
            raise
    else:
        print("  [!] Timed out waiting for credential report to generate — skipping.")
        return []

    csv_body = response["Content"].decode("utf-8")
    reader = csv.DictReader(io.StringIO(csv_body))
    return list(reader)


def get_account_authorization_details(iam_client) -> dict:
    """Returns the combined, paginated result of
    get_account_authorization_details: every user, group, role, and
    customer-managed policy in the account, each with its attached and
    inline policies already included. This one (paginated) call replaces
    what would otherwise be dozens of individual list_*/get_* calls.
    """
    users, groups, roles, policies = [], [], [], []
    try:
        paginator = iam_client.get_paginator("get_account_authorization_details")
        for page in paginator.paginate():
            users.extend(page.get("UserDetailList", []))
            groups.extend(page.get("GroupDetailList", []))
            roles.extend(page.get("RoleDetailList", []))
            policies.extend(page.get("Policies", []))
    except ClientError as e:
        if _is_access_denied(e):
            print("  [!] AccessDenied on iam:GetAccountAuthorizationDetails — skipping policy/role checks.")
            return {"UserDetailList": [], "GroupDetailList": [], "RoleDetailList": [], "Policies": []}
        raise

    return {
        "UserDetailList": users,
        "GroupDetailList": groups,
        "RoleDetailList": roles,
        "Policies": policies,
    }


def get_password_policy(iam_client) -> dict | None:
    """Returns the account password policy, or None if no custom policy has
    ever been set (AWS's own default in that case has no minimum length,
    no complexity requirements, and never expires — itself a finding)."""
    try:
        response = iam_client.get_account_password_policy()
        return response["PasswordPolicy"]
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code")
        if code == "NoSuchEntity":
            return None
        if _is_access_denied(e):
            print("  [!] AccessDenied on iam:GetAccountPasswordPolicy — skipping password policy check.")
            return None
        raise


def collect_all() -> dict:
    """Runs every collector and returns one bundle for main.py to hand to
    the checks. A single boto3 IAM client is reused across calls."""
    iam_client = boto3.client("iam")
    sts_client = boto3.client("sts")

    print("[*] Fetching account identity...")
    account_id = get_account_id(sts_client=sts_client)
    print(f"    Account: {account_id}")

    print("[*] Generating/fetching credential report...")
    credential_report = get_credential_report(iam_client)
    print(f"    {len(credential_report)} credential report rows")

    print("[*] Fetching account authorization details (users, groups, roles, policies)...")
    auth_details = get_account_authorization_details(iam_client)
    print(
        f"    {len(auth_details['UserDetailList'])} users, "
        f"{len(auth_details['GroupDetailList'])} groups, "
        f"{len(auth_details['RoleDetailList'])} roles, "
        f"{len(auth_details['Policies'])} customer-managed policies"
    )

    print("[*] Fetching account password policy...")
    password_policy = get_password_policy(iam_client)
    print(f"    {'Custom policy found' if password_policy else 'No custom password policy set'}")

    return {
        "account_id": account_id,
        "credential_report": credential_report,
        "auth_details": auth_details,
        "password_policy": password_policy,
    }
