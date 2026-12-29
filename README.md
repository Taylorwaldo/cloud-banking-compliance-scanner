# Cloud Banking Compliance Scanner

[![Tests](https://github.com/Taylorwaldo/cloud-banking-compliance-scanner/actions/workflows/tests.yml/badge.svg)](https://github.com/Taylorwaldo/cloud-banking-compliance-scanner/actions/workflows/tests.yml)
[![Secret Scan](https://github.com/Taylorwaldo/cloud-banking-compliance-scanner/actions/workflows/secret-scan.yml/badge.svg)](https://github.com/Taylorwaldo/cloud-banking-compliance-scanner/actions/workflows/secret-scan.yml)

Scans an AWS account for security misconfigurations, ranks what an attacker
would exploit first, and maps every finding to the frameworks banks are
examined against: **NIST CSF 2.0, PCI DSS 4.0, FFIEC and SOC 2** (used as the
closest available proxy for SOX IT general controls).

**[View the demo report](https://taylorwaldo.github.io/cloud-banking-compliance-scanner/)**
(built from fictional sample data, no real account information)

[![Demo executive report: compliance score, credential exposure rating, remediation plan and NIST CSF 2.0 function view](docs/images/demo-report.png)](https://taylorwaldo.github.io/cloud-banking-compliance-scanner/)

---

## The problem

Most cloud breaches do not start with an exotic exploit. They start with basic
misconfigurations: an access key that was never rotated, an admin policy
attached to a user, a database password sitting in a Lambda environment
variable, logging that was never turned on. Attackers now use automated and
AI-assisted tooling to find and use these gaps within minutes of getting any
foothold.

Banks also have to show examiners and auditors that their controls work.
A raw scanner output with hundreds of findings does not answer the questions
they ask: *What is our risk? What do we fix first? Which requirement does this
gap affect?*

## What this project does

1. **Scans** an AWS account with [Prowler](https://github.com/prowler-cloud/prowler)
   using a read-only role.
2. **Scores** the results: a compliance score and grade, plus a separate
   **credential exposure rating** for stale keys, admin access attached to
   users, and plain-text secrets.
3. **Ranks** failed controls by severity and number of affected resources, and
   turns them into a remediation plan ordered by urgency.
4. **Maps** each failed control to NIST CSF 2.0 (function, category,
   subcategory), PCI DSS 4.0, FFIEC CAT and SOC 2.
5. **Reports** in three formats: an HTML executive report, Markdown and JSON.
   Reports never include resource ARNs or account IDs.

## Architecture

```mermaid
flowchart LR
    subgraph AWS["AWS account"]
        RES["IAM, S3, CloudTrail, Lambda,<br/>EC2, RDS, KMS, Config..."]
    end

    subgraph Auth["Authentication"]
        OIDC["GitHub OIDC or SSO<br/>temporary credentials"]
        ROLE["Read-only IAM role<br/>SecurityAudit + ViewOnlyAccess"]
    end

    subgraph Scan["Scan"]
        RUN["run_scanner.sh<br/>ffiec | pci-dss | sox | exposure"]
        PROWLER["Prowler"]
        OCSF[("OCSF JSON findings")]
    end

    subgraph Engine["Python risk engine"]
        PARSE["Parse and validate<br/>(fails closed on bad input)"]
        SCORE["Compliance score + grade<br/>Credential exposure rating"]
        MAP["Framework mapping<br/>NIST CSF 2.0, PCI DSS 4.0,<br/>FFIEC, SOC 2"]
    end

    subgraph Out["Reports"]
        HTML["HTML executive report"]
        MD["Markdown + JSON summary"]
    end

    OIDC --> ROLE --> PROWLER
    RUN --> PROWLER
    PROWLER -->|read-only API calls| RES
    PROWLER --> OCSF --> PARSE --> SCORE --> HTML
    PARSE --> MAP --> HTML
    SCORE --> MD
    MAP --> MD
```

| Component | Purpose |
|---|---|
| `scripts/banking_compliance_scanner.sh` | Runs Prowler for the chosen framework, then builds the summary |
| `scripts/generate_summary.py` | Parses OCSF output, scores it, ranks findings, writes Markdown and JSON |
| `scripts/exposure_checks.py` | The credential and secret exposure checks and their remediation guidance |
| `scripts/framework_mapping.py` | Looks up each check's framework requirements |
| `scripts/build_framework_map.py` | Generates `configs/framework_map.json` from Prowler and NIST's CSF 2.0 catalog |
| `scripts/generate_html_report.py` | Renders the self-contained HTML executive report |
| `infra/github-oidc-role.yaml` | CloudFormation for the read-only scan role and GitHub OIDC trust |

## Quick start

### Try it without an AWS account

```bash
git clone https://github.com/Taylorwaldo/cloud-banking-compliance-scanner.git
cd cloud-banking-compliance-scanner
pip install -r requirements-dev.txt
```

Run the unit tests:

```bash
python3 -m pytest
```

Build the HTML report from the sample scan, then open `site/index.html`:

```bash
python3 scripts/generate_html_report.py --input samples/sample_scan.ocsf.json --output site/index.html --sample
```

### Scan a real AWS account

Use temporary credentials for an identity with only the `SecurityAudit` and
`ViewOnlyAccess` policies (see [SECURITY.md](SECURITY.md)).

```bash
./setup.sh
```

```bash
aws sso login --profile <your-profile>
```

```bash
AWS_PROFILE=<your-profile> ./run_scanner.sh ffiec
```

Other options: `pci-dss`, `sox`, `cis`, `exposure`, `quick-test`, `all-banking`.
Reports are written to `reports/`. Build the HTML report from a real scan with
`python3 scripts/generate_html_report.py --input reports/<scan>.ocsf.json --output reports/report.html`.

## Security design

This tool reads security configuration, so it is built to need as little
trust as possible.

- **Read-only access.** The scan role has only the AWS managed `SecurityAudit`
  and `ViewOnlyAccess` policies. It cannot change or delete anything.
- **No stored keys.** GitHub Actions authenticates with OIDC and gets
  temporary credentials that expire within an hour. The role trusts only this
  repository's `main` branch.
- **No sensitive data in reports, git or CI artifacts.** Raw scan output is
  git-ignored. Reports omit ARNs and account IDs. CI uploads only the summary.
- **Secret scanning.** Every push and pull request runs gitleaks across the
  full git history.
- **Fails closed.** Empty or unreadable scan output is an error, never a
  passing score.
- **Safe reports.** Scan content is HTML-escaped and only http(s) links are
  rendered, so a malicious resource name cannot inject script into the report.

Full details and the one-time AWS setup: [SECURITY.md](SECURITY.md).

## Frameworks covered

| Framework | Source of the mapping | Notes |
|---|---|---|
| NIST CSF 2.0 | Prowler's NIST data, translated with NIST's official CSF 2.0 catalog | Prowler's file still uses withdrawn CSF 1.1 IDs; they are converted to current 2.0 subcategories using NIST's own crosswalk |
| PCI DSS 4.0 | Prowler `pci_4.0_aws` | Shown as real requirement numbers (e.g. 8.4.2) |
| FFIEC CAT | Prowler `ffiec_aws` | Cybersecurity Assessment Tool statement IDs |
| SOC 2 | Prowler `soc2_aws` | Prowler has no SOX framework; SOC 2 criteria are the closest proxy for SOX IT general controls |
| CIS AWS Foundations | Prowler `cis_2.0_aws` | Available as a scan option |

Mappings show which requirements a check provides evidence for. They are not a
full assessment of any framework: policy and process controls still need
manual review.

## How scoring works

- **Compliance score:** passed resource results divided by passed plus failed,
  times 100. Manual checks are excluded. Grades: A+ at 95, A at 90, B at 80,
  C at 70, F below 70.
- **Credential exposure rating:** the worst severity among failed exposure
  checks, or "Not assessed" if the scan did not include them. Weighted points
  (critical 10, high 7, medium 4, low 1 per affected resource) support trend
  tracking.
- **Remediation plan:** exposure fixes first, then other gaps, ordered by
  priority and timeline.

## Testing

84 unit tests cover OCSF parsing, scoring, grade boundaries, exposure rating,
framework mapping data quality (for example, no withdrawn CSF 1.1 IDs) and
HTML output safety. They run on every push and pull request on Python 3.10
and 3.12.

## Project background

I first ran this against my own AWS sandbox in 2025. Prowler's FFIEC scan
found 28 failed checks, mostly CloudTrail logging, CloudWatch monitoring and
IAM (including root MFA). That account has since been closed, so the demo uses
fictional sample data built from real Prowler check definitions.

While improving the project I found and fixed a bug in my own report
generator: it misread Prowler's output format and reported an unreadable scan
as 100% compliant. The fix, and the tests that now prevent it, are why the
engine fails closed.

## Roadmap

- Summarize all frameworks in one combined `all-banking` report
- Trend view comparing scans over time
- Map findings to MITRE ATT&CK techniques alongside the compliance frameworks
- Multi-account scanning through AWS Organizations

## License

MIT. See [LICENSE](LICENSE).
