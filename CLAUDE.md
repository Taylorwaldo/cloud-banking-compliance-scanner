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

Scoring: score = PASS / (PASS + FAIL) x 100, higher is better. MANUAL is
excluded. With no PASS or FAIL results the script fails closed (exits 1)
instead of reporting a score. Never return a default "perfect" score.

## Commands

```bash
./setup.sh                                  # create venv, install Prowler
./run_scanner.sh list                       # list frameworks
./run_scanner.sh ffiec                      # run a scan (needs AWS access)
python3 scripts/generate_summary.py --reports-dir reports --timestamp <ts>
bash -n scripts/banking_compliance_scanner.sh   # syntax check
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
- Verify changes (run the script against sample data, `bash -n`, tests once
  they exist) and report results honestly.
- Do not add features beyond what was asked; note other issues separately.

## Known issues (as of 2026-12-29)

- `all-banking` writes three OCSF files but only the first is summarized.
- Category keyword matching misfiles some findings; severity weights are
  defined but unused.
- `generate_html_dashboard.py` and `generate_before_after.py` use hardcoded
  numbers, not scan data.
- `configs/banking_checks.txt` is unused and lists check names that no longer
  exist in Prowler.
- The real (closed) account ID and IAM user ID remain in git history (commit
  7be3355, `before_scan.txt`). No secrets are in history (gitleaks clean).
- `setup.sh` and the README still tell users to run `aws configure`.
- `reports/executive_summary_20251002_130435.md` was produced by the old
  parser bug (100% / A+ on unreadable data).
- No unit tests yet.
