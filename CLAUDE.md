# CLAUDE.md

Guidance for Claude Code when working in this repository.

## Project context

This is the owner's flagship portfolio project for entry-level GRC and cloud
security roles at Charlotte banks. It scans an AWS account with Prowler, then
uses Python to score the results and map them to banking frameworks
(PCI-DSS, SOX, FFIEC) in executive-ready reports.

Hiring managers and interviewers will read this code. Every part of it must be
something the owner can explain and defend in an interview.

## How it works

1. `run_scanner.sh <framework>` activates the venv and calls
   `scripts/banking_compliance_scanner.sh`.
2. `banking_compliance_scanner.sh` checks prerequisites (Prowler, AWS CLI,
   working credentials), then runs `prowler aws --compliance <framework>`
   through the `run_prowler` wrapper. Prowler exit code 3 means "scan
   finished, some checks failed" and is treated as a normal result.
3. Prowler writes `reports/<fw>_<timestamp>.ocsf.json` (one pretty-printed
   JSON array of findings), an HTML report and compliance CSVs.
4. `scripts/generate_summary.py` parses the OCSF file, scores it and writes
   `reports/executive_summary_<timestamp>.json` and `.md`.

Key facts about Prowler's OCSF output:
- The check result is `status_code`, a string: `"PASS"`, `"FAIL"` or `"MANUAL"`.
- `status_id` and `status` are the OCSF finding lifecycle (New, Suppressed),
  not the check result. Never score on them.
- Severity is `severity_id` (1 informational to 5 critical) and `severity`.

Framework mapping: `scripts/framework_mapping.py` looks up each failed check
(`metadata.event_code`) in `configs/framework_map.json` to get its NIST CSF
2.0 function, category and subcategory, PCI DSS 4.0 requirements, SOC 2
criteria and FFIEC statements. The map is generated, not hand-edited:
`scripts/build_framework_map.py` builds it from Prowler's framework files and
translates Prowler's NIST IDs (many are withdrawn CSF 1.1 IDs) through NIST's
official CSF 2.0 OSCAL catalog. Regenerate it after upgrading Prowler.
SOC 2 is labeled "SOX ITGC proxy" because Prowler has no SOX framework.
The summary never includes resource ARNs.

Exposure checks: `scripts/exposure_checks.py` is the single list of the
credential and secret exposure checks (stale or unused credentials, admin
attached directly to users, plain-text secrets). `./run_scanner.sh exposure`
runs them; the summary scores them as an Exposure Risk rating (worst failed
severity, or "Not assessed" if they were not scanned) plus weighted points,
and puts their remediation first in the recommendations.

HTML report: `scripts/generate_html_report.py` renders a self-contained HTML
executive report using the same engine as `generate_summary.py`. All scan
values are HTML-escaped, only http(s) links are rendered, and ARNs are never
included. The Pages workflow builds it from `samples/sample_scan.ocsf.json`
(fictional account 123456789012) and publishes it to GitHub Pages.

Scoring: score = PASS / (PASS + FAIL) x 100, higher is better. MANUAL is
excluded. With no PASS or FAIL results the script fails closed (exits 1)
instead of reporting a score. Never return a default "perfect" score.

## Commands

```bash
./setup.sh                                  # create venv, install Prowler
./run_scanner.sh list                       # list frameworks
./run_scanner.sh ffiec                      # run a scan (needs AWS access)
./run_scanner.sh exposure                   # credential and secret exposure checks
python3 scripts/generate_html_report.py --input samples/sample_scan.ocsf.json --output site/index.html --sample
python3 scripts/generate_summary.py --reports-dir reports --timestamp <ts>
pip install -r requirements-dev.txt && python3 -m pytest   # unit tests (no AWS needed)
bash -n scripts/banking_compliance_scanner.sh   # syntax check
python3 scripts/build_framework_map.py --nist-catalog NIST_CSF_v2.0_catalog.json  # rebuild map
```

The owner's original AWS account is closed. Development and testing must work
without AWS: use sample OCSF data with fake identifiers.

## Coding preferences

- Clear, well-commented Python. Explain why, not just what, especially for
  security and scoring decisions.
- Small, readable functions. Prefer the standard library.
- Fail loudly: non-zero exit codes and messages on stderr when input is
  missing or unreadable. Never fail silently or default to a passing result.
- Keep the Bash scripts `set -e` safe and quote variables.

## Security rules (non-negotiable)

- Never commit credentials: no access keys, secrets, tokens, `.env` files or
  `~/.aws` contents.
- Never commit real AWS account IDs, IAM user IDs, ARNs, hostnames or local
  paths from real scans. Sample data uses account `123456789012` and generic
  names.
- CI must use OIDC with a read-only IAM role (AWS managed `SecurityAudit` and
  `ViewOnlyAccess`), not long-lived access keys.
- Raw scan output (`*.ocsf.json`, Prowler HTML, CSVs) stays out of git and
  out of public CI artifacts.

## Framework accuracy

GRC interviewers will check these, so keep them correct:
- SOX (Sarbanes-Oxley, IT general controls) and SOC 2 (AICPA Trust Services
  Criteria) are different. The `sox` option currently runs Prowler's
  `soc2_aws`; label it honestly.
- PCI DSS 3.2.1 was retired in March 2024. Current is 4.0.1 (`pci_4.0_aws`).
- Do not make claims the code cannot back up (time savings, "real-time",
  fines prevented).

## Working agreement

- Explain every change so the owner can discuss it in an interview: what
  changed, why, and how it was verified.
- Verify changes (`python3 -m pytest`, `bash -n`, run the scripts against
  `samples/sample_scan.ocsf.json`) and report results honestly. Add or update
  tests in `tests/` for any change to parsing, scoring or mapping logic.
- Do not add features beyond what was asked; note other issues separately.

## Known issues (as of 2026-12-29)

- `all-banking` writes three OCSF files but only the first is summarized.
- Category keyword matching misfiles some findings; severity weights are
  defined but unused.
- `generate_html_dashboard.py` and `generate_before_after.py` use hardcoded
  numbers, not scan data; `generate_html_report.py` supersedes the dashboard.
- `configs/banking_checks.txt` is unused and lists check names that no longer
  exist in Prowler.
- History was rewritten on 2026-12-29 to remove the closed account ID,
  IAM user ID and local paths. GitHub may still serve old commits by SHA.
- `setup.sh` and the README still tell users to run `aws configure`.
- `reports/executive_summary_20251002_130435.md` was produced by the old
  parser bug (100% / A+ on unreadable data).
- Some checks have no NIST CSF mapping in Prowler's data (for example
  `cloudtrail_multi_region_enabled`); the report shows "Not mapped" rather
  than inventing one. Prowler's `GV.PO-5` has no CSF 2.0 equivalent.
