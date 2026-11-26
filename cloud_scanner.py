import argparse
import csv
import json
import sys
from datetime import datetime, timezone

import boto3
from botocore.exceptions import ClientError

SEVERITY_RANK = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


class CloudGuardAuditor:
    def __init__(self):
        self.s3_client = boto3.client("s3")
        self.ec2_client = boto3.client("ec2")
        self.iam_client = boto3.client("iam")
        self.rds_client = boto3.client("rds")
        self.cloudtrail_client = boto3.client("cloudtrail")
        self.lambda_client = boto3.client("lambda")
        self.apigw_client = boto3.client("apigateway")

        self.report = {
            "S3_Vulnerabilities": [],
            "SecurityGroup_Vulnerabilities": [],
            "IAM_Vulnerabilities": [],
            "RDS_Vulnerabilities": [],
            "CloudTrail_Vulnerabilities": [],
            "EBS_Vulnerabilities": [],
            "Lambda_Vulnerabilities": [],
            "APIGateway_Vulnerabilities": [],
        }

    def _add_finding(self, category: str, resource: str, issue: str, severity: str = "MEDIUM"):
        self.report[category].append({
            "Resource": resource,
            "Issue": issue,
            "Severity": severity.upper(),
        })

    def scan_s3_buckets(self):
        print("Scanning S3 Buckets...")
        try:
            buckets = self.s3_client.list_buckets().get("Buckets", [])
            for bucket in buckets:
                bucket_name = bucket["Name"]
                try:
                    pab = self.s3_client.get_public_access_block(Bucket=bucket_name)
                    config = pab["PublicAccessBlockConfiguration"]
                    if not all([
                        config.get("BlockPublicAcls"),
                        config.get("IgnorePublicAcls"),
                        config.get("BlockPublicPolicy"),
                        config.get("RestrictPublicBuckets"),
                    ]):
                        self._add_finding(
                            "S3_Vulnerabilities",
                            bucket_name,
                            "Public access not fully blocked.",
                            severity="HIGH",
                        )
                except ClientError as e:
                    if e.response["Error"]["Code"] == "NoSuchPublicAccessBlockConfiguration":
                        self._add_finding(
                            "S3_Vulnerabilities",
                            bucket_name,
                            "No Public Access Block config found.",
                            severity="HIGH",
                        )
                try:
                    self.s3_client.get_bucket_encryption(Bucket=bucket_name)
                except ClientError as e:
                    if e.response["Error"]["Code"] == "ServerSideEncryptionConfigurationNotFoundError":
                        self._add_finding(
                            "S3_Vulnerabilities",
                            bucket_name,
                            "Default encryption is not enabled.",
                            severity="MEDIUM",
                        )
        except Exception as e:
            print(f"Error scanning S3: {e}")

    def scan_security_groups(self):
        print("Scanning Security Groups...")
        try:
            sgs = self.ec2_client.describe_security_groups().get("SecurityGroups", [])
            for sg in sgs:
                for perm in sg.get("IpPermissions", []):
                    for ip_range in perm.get("IpRanges", []):
                        if ip_range.get("CidrIp") == "0.0.0.0/0":
                            port = perm.get("FromPort", "All")
                            severity = "CRITICAL" if port in (22, 3389, "All") else "HIGH"
                            self._add_finding(
                                "SecurityGroup_Vulnerabilities",
                                f"{sg['GroupName']} ({sg['GroupId']})",
                                f"Open to 0.0.0.0/0 on port {port}.",
                                severity=severity,
                            )
        except Exception as e:
            print(f"Error scanning Security Groups: {e}")

    def scan_iam_roles(self):
        print("Scanning IAM Roles...")
        try:
            roles = self.iam_client.list_roles().get("Roles", [])
            for role in roles:
                role_name = role["RoleName"]
                attached = self.iam_client.list_attached_role_policies(
                    RoleName=role_name
                ).get("AttachedPolicies", [])
                for policy in attached:
                    if policy["PolicyName"] == "AdministratorAccess":
                        self._add_finding(
                            "IAM_Vulnerabilities",
                            role_name,
                            "Attached to AdministratorAccess.",
                            severity="CRITICAL",
                        )

                inline_policies = self.iam_client.list_role_policies(
                    RoleName=role_name
                ).get("PolicyNames", [])
                for policy_name in inline_policies:
                    policy_doc = self.iam_client.get_role_policy(
                        RoleName=role_name, PolicyName=policy_name
                    ).get("PolicyDocument", {})
                    statements = policy_doc.get("Statement", [])
                    if isinstance(statements, dict):
                        statements = [statements]
                    for stmt in statements:
                        if stmt.get("Effect") == "Allow":
                            action = stmt.get("Action", [])
                            resource = stmt.get("Resource", [])
                            if (action == "*" or "*" in action) and (resource == "*" or "*" in resource):
                                self._add_finding(
                                    "IAM_Vulnerabilities",
                                    role_name,
                                    f"Inline policy '{policy_name}' allows unrestricted access (*/*).",
                                    severity="CRITICAL",
                                )
        except Exception as e:
            print(f"Error scanning IAM Roles: {e}")

    def scan_rds_instances(self):
        print("Scanning RDS Instances...")
        try:
            instances = self.rds_client.describe_db_instances().get("DBInstances", [])
            for db in instances:
                if db.get("PubliclyAccessible"):
                    self._add_finding(
                        "RDS_Vulnerabilities",
                        db["DBInstanceIdentifier"],
                        "Database is publicly accessible.",
                        severity="CRITICAL",
                    )
        except Exception as e:
            print(f"Error scanning RDS: {e}")

    def scan_cloudtrail(self):
        print("Scanning CloudTrail...")
        try:
            trails = self.cloudtrail_client.describe_trails().get("trailList", [])
            if not trails:
                self._add_finding(
                    "CloudTrail_Vulnerabilities",
                    "Account",
                    "No CloudTrails configured.",
                    severity="HIGH",
                )
            for trail in trails:
                status = self.cloudtrail_client.get_trail_status(Name=trail["TrailARN"])
                if not status.get("IsLogging"):
                    self._add_finding(
                        "CloudTrail_Vulnerabilities",
                        trail["Name"],
                        "Trail exists but logging is currently disabled.",
                        severity="HIGH",
                    )
        except Exception as e:
            print(f"Error scanning CloudTrail: {e}")

    def scan_iam_users(self):
        print("Scanning IAM Users...")
        try:
            users = self.iam_client.list_users().get("Users", [])
            for user in users:
                user_name = user["UserName"]
                mfa = self.iam_client.list_mfa_devices(UserName=user_name).get("MFADevices", [])
                if not mfa:
                    self._add_finding(
                        "IAM_Vulnerabilities",
                        user_name,
                        "No MFA enabled for user.",
                        severity="HIGH",
                    )
                keys = self.iam_client.list_access_keys(UserName=user_name).get("AccessKeyMetadata", [])
                for key in keys:
                    if key["Status"] == "Active":
                        age = (datetime.now(timezone.utc) - key["CreateDate"]).days
                        if age > 90:
                            self._add_finding(
                                "IAM_Vulnerabilities",
                                f"{user_name} ({key['AccessKeyId']})",
                                "Active access key is older than 90 days.",
                                severity="MEDIUM",
                            )
        except Exception as e:
            print(f"Error scanning IAM Users: {e}")

    def scan_ebs_volumes(self):
        print("Scanning EBS Volumes...")
        try:
            volumes = self.ec2_client.describe_volumes().get("Volumes", [])
            for vol in volumes:
                if not vol.get("Encrypted"):
                    self._add_finding(
                        "EBS_Vulnerabilities",
                        vol["VolumeId"],
                        "EBS volume is not encrypted.",
                        severity="MEDIUM",
                    )
        except Exception as e:
            print(f"Error scanning EBS Volumes: {e}")

    def scan_lambda_functions(self):
        print("Scanning Lambda Functions...")
        try:
            funcs = self.lambda_client.list_functions().get("Functions", [])
            for func in funcs:
                func_name = func["FunctionName"]
                if "Environment" in func and "Variables" in func["Environment"]:
                    if "KMSKeyArn" not in func:
                        self._add_finding(
                            "Lambda_Vulnerabilities",
                            func_name,
                            "Environment variables lacking KMS encryption.",
                            severity="MEDIUM",
                        )
                try:
                    policy_str = self.lambda_client.get_policy(FunctionName=func_name).get("Policy", "{}")
                    for stmt in json.loads(policy_str).get("Statement", []):
                        if stmt.get("Effect") == "Allow" and stmt.get("Principal") == "*":
                            self._add_finding(
                                "Lambda_Vulnerabilities",
                                func_name,
                                "Resource-based policy allows public access.",
                                severity="HIGH",
                            )
                except ClientError as e:
                    if e.response["Error"]["Code"] != "ResourceNotFoundException":
                        pass
        except Exception as e:
            print(f"Error scanning Lambda Functions: {e}")

    def scan_api_gateways(self):
        print("Scanning API Gateways...")
        try:
            apis = self.apigw_client.get_rest_apis().get("items", [])
            for api in apis:
                api_id = api["id"]
                stages = self.apigw_client.get_stages(restApiId=api_id).get("item", [])
                for stage in stages:
                    if not stage.get("webAclArn"):
                        self._add_finding(
                            "APIGateway_Vulnerabilities",
                            f"{api['name']} (Stage: {stage.get('stageName', 'default')})",
                            "API stage lacks WAF protection.",
                            severity="MEDIUM",
                        )
                resources = self.apigw_client.get_resources(restApiId=api_id).get("items", [])
                for res in resources:
                    for method_name in res.get("resourceMethods", {}):
                        if method_name != "OPTIONS":
                            method_info = self.apigw_client.get_method(
                                restApiId=api_id, resourceId=res["id"], httpMethod=method_name
                            )
                            if method_info.get("authorizationType") == "NONE":
                                self._add_finding(
                                    "APIGateway_Vulnerabilities",
                                    f"{api['name']} ({res.get('path', '/')} : {method_name})",
                                    "API method lacks authorization configuration.",
                                    severity="HIGH",
                                )
        except Exception as e:
            print(f"Error scanning API Gateways: {e}")

    def get_all_findings(self) -> list[dict]:
        findings = []
        for vulnerabilities in self.report.values():
            findings.extend(vulnerabilities)
        return findings

    def generate_reports(self):
        print("\nGenerating Reports...")
        with open("report.json", "w", encoding="utf-8") as f:
            json.dump(self.report, f, indent=4)

        with open("report.csv", "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["Category", "Severity", "Resource", "Issue"])
            for category, vulnerabilities in self.report.items():
                for vuln in vulnerabilities:
                    writer.writerow([
                        category,
                        vuln.get("Severity", "MEDIUM"),
                        vuln["Resource"],
                        vuln["Issue"],
                    ])

        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        rows_html = []
        total_findings = 0

        for category, vulnerabilities in self.report.items():
            for vuln in vulnerabilities:
                total_findings += 1
                sev = str(vuln.get("Severity", "MEDIUM")).upper()
                counts[sev] = counts.get(sev, 0) + 1

                sev_esc = sev.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                cat_esc = str(category).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                res_esc = str(vuln.get("Resource", "")).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                issue_esc = str(vuln.get("Issue", "")).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

                rows_html.append(
                    f'<tr data-severity="{sev_esc}">'
                    f'<td><span class="badge sev-{sev_esc.lower()}">{sev_esc}</span></td>'
                    f'<td class="cat">{cat_esc}</td>'
                    f'<td><code>{res_esc}</code></td>'
                    f'<td>{issue_esc}</td>'
                    f'</tr>'
                )

        body_rows = "\n".join(rows_html) or (
            '<tr><td colspan="4" class="empty">No security findings detected.</td></tr>'
        )
        generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

        html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>CloudGuard IAM Auditor — Security Report</title>
  <style>
    :root {{
      --bg: #0f172a;
      --card: #1e293b;
      --card-alt: #162033;
      --text: #f8fafc;
      --muted: #94a3b8;
      --border: #334155;
      --crit: #ef4444;
      --high: #f97316;
      --med: #eab308;
      --low: #38bdf8;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 28px;
      font-family: "Segoe UI", system-ui, -apple-system, sans-serif;
      background: var(--bg);
      color: var(--text);
    }}
    .wrap {{ max-width: 1140px; margin: 0 auto; }}
    .header {{
      display: flex;
      justify-content: space-between;
      align-items: baseline;
      flex-wrap: wrap;
      gap: 8px;
      margin-bottom: 20px;
    }}
    h1 {{ margin: 0; font-size: 24px; letter-spacing: -0.2px; }}
    .sub {{ color: var(--muted); font-size: 13px; }}
    .grid {{
      display: grid;
      grid-template-columns: repeat(5, minmax(120px, 1fr));
      gap: 12px;
      margin-bottom: 18px;
    }}
    @media (max-width: 760px) {{
      .grid {{ grid-template-columns: repeat(2, 1fr); }}
    }}
    .stat {{
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 14px 16px;
    }}
    .stat .label {{
      font-size: 11px;
      color: var(--muted);
      text-transform: uppercase;
      letter-spacing: 0.6px;
    }}
    .stat .num {{
      font-size: 26px;
      font-weight: 700;
      margin-top: 4px;
    }}
    .controls {{
      display: flex;
      gap: 10px;
      margin-bottom: 16px;
      flex-wrap: wrap;
    }}
    input, select {{
      background: var(--card);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 9px 12px;
      font-size: 14px;
      outline: none;
    }}
    input:focus, select:focus {{ border-color: #60a5fa; }}
    input {{ flex: 1; min-width: 240px; }}
    .table-wrap {{
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 10px;
      overflow-x: auto;
    }}
    table {{ width: 100%; border-collapse: collapse; }}
    th, td {{
      padding: 12px 14px;
      text-align: left;
      border-bottom: 1px solid var(--border);
      font-size: 14px;
      vertical-align: middle;
    }}
    tr:last-child td {{ border-bottom: none; }}
    th {{
      background: var(--card-alt);
      color: var(--muted);
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.6px;
    }}
    tr:hover td {{ background: rgba(255, 255, 255, 0.02); }}
    code {{
      background: rgba(15, 23, 42, 0.75);
      padding: 2px 6px;
      border-radius: 5px;
      font-size: 13px;
    }}
    .badge {{
      display: inline-block;
      padding: 3px 9px;
      border-radius: 999px;
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.4px;
    }}
    .sev-critical {{ background: rgba(239, 68, 68, 0.2); color: #fca5a5; border: 1px solid var(--crit); }}
    .sev-high {{ background: rgba(249, 115, 22, 0.2); color: #fdba74; border: 1px solid var(--high); }}
    .sev-medium {{ background: rgba(234, 179, 8, 0.2); color: #fde047; border: 1px solid var(--med); }}
    .sev-low {{ background: rgba(56, 189, 248, 0.2); color: #7dd3fc; border: 1px solid var(--low); }}
    .empty {{ text-align: center; color: var(--muted); padding: 28px; }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="header">
      <h1>CloudGuard IAM Auditor — AWS Security Report</h1>
      <div class="sub">Generated: {generated_at}</div>
    </div>

    <div class="grid">
      <div class="stat"><div class="label">Total Findings</div><div class="num">{total_findings}</div></div>
      <div class="stat"><div class="label">Critical</div><div class="num" style="color:var(--crit)">{counts["CRITICAL"]}</div></div>
      <div class="stat"><div class="label">High</div><div class="num" style="color:var(--high)">{counts["HIGH"]}</div></div>
      <div class="stat"><div class="label">Medium</div><div class="num" style="color:var(--med)">{counts["MEDIUM"]}</div></div>
      <div class="stat"><div class="label">Low</div><div class="num" style="color:var(--low)">{counts["LOW"]}</div></div>
    </div>

    <div class="controls">
      <input id="searchInput" type="text" placeholder="Filter by category, resource, or issue..." />
      <select id="sevFilter">
        <option value="ALL">All Severities</option>
        <option value="CRITICAL">CRITICAL</option>
        <option value="HIGH">HIGH</option>
        <option value="MEDIUM">MEDIUM</option>
        <option value="LOW">LOW</option>
      </select>
    </div>

    <div class="table-wrap">
      <table id="findingsTable">
        <thead>
          <tr>
            <th>Severity</th>
            <th>Category</th>
            <th>Resource</th>
            <th>Issue</th>
          </tr>
        </thead>
        <tbody>
          {body_rows}
        </tbody>
      </table>
    </div>
  </div>

  <script>
    const searchEl = document.getElementById("searchInput");
    const sevEl = document.getElementById("sevFilter");
    const rows = Array.from(document.querySelectorAll("#findingsTable tbody tr[data-severity]"));

    function filterRows() {{
      const query = searchEl.value.trim().toLowerCase();
      const selectedSev = sevEl.value;
      rows.forEach((row) => {{
        const matchesSev = selectedSev === "ALL" || row.dataset.severity === selectedSev;
        const matchesText = !query || row.textContent.toLowerCase().includes(query);
        row.style.display = matchesSev && matchesText ? "" : "none";
      }});
    }}

    searchEl.addEventListener("input", filterRows);
    sevEl.addEventListener("change", filterRows);
  </script>
</body>
</html>"""

        with open("report.html", "w", encoding="utf-8") as f:
            f.write(html_content)

        print("Reports saved: report.json, report.csv, report.html")


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="CloudGuard IAM Auditor")
    parser.add_argument(
        "--fail-on",
        choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        default=None,
        help="Exit with status 1 if any finding is at or above this severity.",
    )
    return parser.parse_args(argv)


def should_fail(findings: list[dict], fail_on: str | None) -> bool:
    if not fail_on:
        return False
    threshold = SEVERITY_RANK[fail_on.upper()]
    return any(
        SEVERITY_RANK.get(str(item.get("Severity", "")).upper(), 0) >= threshold
        for item in findings
    )


def main(argv=None) -> int:
    args = parse_args(argv)
    auditor = CloudGuardAuditor()
    auditor.scan_s3_buckets()
    auditor.scan_security_groups()
    auditor.scan_iam_roles()
    auditor.scan_iam_users()
    auditor.scan_ebs_volumes()
    auditor.scan_lambda_functions()
    auditor.scan_api_gateways()
    auditor.scan_rds_instances()
    auditor.scan_cloudtrail()
    auditor.generate_reports()

    if should_fail(auditor.get_all_findings(), args.fail_on):
        print(
            f"Failing build: findings met or exceeded severity '{args.fail_on}'.",
            file=sys.stderr,
        )
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())