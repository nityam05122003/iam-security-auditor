"""
Formats a list of finding dicts (see src/checks.py) as a console table, JSON
file, or HTML report. Pure formatting only — no analysis logic lives here.
"""
import datetime
import html
import json

SEVERITY_COLORS = {
    "CRITICAL": "#7f1d1d",
    "HIGH": "#c2410c",
    "MEDIUM": "#a16207",
    "LOW": "#3f6212",
}


def print_console(findings: list[dict]) -> None:
    if not findings:
        print("\nNo findings at or above the selected severity threshold.")
        return

    col_severity = max(len("SEVERITY"), max(len(f["severity"]) for f in findings))
    col_check = max(len("CHECK"), max(len(f["check"]) for f in findings))
    col_resource = max(len("RESOURCE"), min(40, max(len(str(f["resource"])) for f in findings)))
    col_cis = max(len("CIS"), max(len(f["cis_control"] or "-") for f in findings))

    header = f"{'SEVERITY':<{col_severity}}  {'CIS':<{col_cis}}  {'CHECK':<{col_check}}  {'RESOURCE':<{col_resource}}  DESCRIPTION"
    print("\n" + header)
    print("-" * len(header))
    for f in findings:
        resource = str(f["resource"])
        if len(resource) > col_resource:
            resource = resource[: col_resource - 1] + "…"
        cis = f["cis_control"] or "-"
        print(f"{f['severity']:<{col_severity}}  {cis:<{col_cis}}  {f['check']:<{col_check}}  {resource:<{col_resource}}  {f['description']}")
        print(f"{'':<{col_severity}}  {'':<{col_cis}}  {'':<{col_check}}  {'':<{col_resource}}  → Remediation: {f['remediation']}")

    print(f"\n{len(findings)} finding(s).")


def to_json(findings: list[dict], account_id: str | None = None) -> str:
    payload = {
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "account_id": account_id,
        "finding_count": len(findings),
        "findings": findings,
    }
    return json.dumps(payload, indent=2)


def to_html(findings: list[dict], account_id: str | None = None) -> str:
    generated_at = datetime.datetime.now(datetime.timezone.utc).isoformat()

    def _cis_cell(f: dict) -> str:
        if not f.get("cis_control"):
            return '<span class="cis-none">—</span>'
        title = html.escape(f.get("cis_title") or "", quote=True)
        control = html.escape(f["cis_control"])
        return f'<span class="cis-badge" title="{title}">CIS {control}</span>'

    rows = "\n".join(
        f"""
        <tr>
          <td><span class="badge" style="background:{SEVERITY_COLORS.get(f['severity'], '#555')}">{html.escape(f['severity'])}</span></td>
          <td>{html.escape(f['check'])}</td>
          <td>{html.escape(str(f['resource']))}</td>
          <td>{html.escape(f['description'])}</td>
          <td>{_cis_cell(f)}</td>
          <td>
            <details>
              <summary>Remediation</summary>
              <div class="remediation-text">{html.escape(f['remediation'])}</div>
            </details>
          </td>
        </tr>"""
        for f in findings
    )

    if not rows:
        rows = '<tr><td colspan="6" style="text-align:center;color:#666;">No findings at or above the selected severity threshold.</td></tr>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>IAM Security Audit Report</title>
<style>
  body {{ font-family: -apple-system, Segoe UI, Arial, sans-serif; margin: 2rem; color: #1a1a1a; background: #fafafa; }}
  h1 {{ margin-bottom: 0.25rem; }}
  .meta {{ color: #555; margin-bottom: 1.5rem; }}
  table {{ border-collapse: collapse; width: 100%; background: white; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }}
  th, td {{ text-align: left; padding: 0.6rem 0.8rem; border-bottom: 1px solid #eee; vertical-align: top; }}
  th {{ background: #f0f0f0; }}
  .badge {{ color: white; padding: 0.15rem 0.6rem; border-radius: 4px; font-size: 0.8rem; font-weight: 600; white-space: nowrap; }}
  .cis-badge {{ background: #e0e7ff; color: #3730a3; padding: 0.15rem 0.5rem; border-radius: 4px; font-size: 0.8rem; font-weight: 600; white-space: nowrap; cursor: help; }}
  .cis-none {{ color: #999; }}
  details {{ cursor: pointer; }}
  details summary {{ color: #1d4ed8; font-size: 0.85rem; font-weight: 600; }}
  details[open] summary {{ margin-bottom: 0.4rem; }}
  .remediation-text {{ font-size: 0.85rem; color: #333; background: #f7f7f7; padding: 0.5rem; border-radius: 4px; max-width: 32rem; }}
</style>
</head>
<body>
  <h1>IAM Security Audit Report</h1>
  <div class="meta">Account: {account_id or 'unknown'} &middot; Generated: {generated_at} &middot; {len(findings)} finding(s)</div>
  <div class="meta">Remediation suggestions are for manual review only — this tool never executes any AWS CLI command itself.</div>
  <table>
    <thead>
      <tr><th>Severity</th><th>Check</th><th>Resource</th><th>Description</th><th>CIS Control</th><th>Remediation</th></tr>
    </thead>
    <tbody>{rows}
    </tbody>
  </table>
</body>
</html>
"""


def write_json(findings: list[dict], path: str, account_id: str | None = None) -> None:
    with open(path, "w") as f:
        f.write(to_json(findings, account_id))
    print(f"[*] JSON report written to {path}")


def write_html(findings: list[dict], path: str, account_id: str | None = None) -> None:
    with open(path, "w") as f:
        f.write(to_html(findings, account_id))
    print(f"[*] HTML report written to {path}")
