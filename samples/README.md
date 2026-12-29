# Sample data

`sample_scan.ocsf.json` is a fictional Prowler scan used for the demo report,
local development and tests. It lets the project run end to end without an
AWS account.

- Format: Prowler's OCSF JSON output (one JSON array of findings).
- Account: `123456789012` (the AWS documentation placeholder) named
  `example-bank-sandbox`. Resource names are invented (`example-bank-reports`,
  `vol-0example0001`).
- Checks: 25 real Prowler check IDs. Titles, severities, risk statements and
  remediation text were copied from Prowler 5.55 check metadata so the report
  reads like a real scan.
- Results: 43 resource results (22 pass, 21 fail), chosen to show a mix of
  severities, credential exposures and framework mappings.

Build the demo report from it:

```bash
python3 scripts/generate_html_report.py \
  --input samples/sample_scan.ocsf.json --output site/index.html --sample
```

Never replace this file with output from a real account.
