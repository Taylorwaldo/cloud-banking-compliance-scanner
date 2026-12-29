# Contributing

Thanks for your interest in contributing to this AWS compliance scanner.

## Ways to Contribute

**No coding required:**
- Document real-world compliance failures and their costs
- Explain why specific security checks matter
- Test remediation steps and verify they work
- Create compliance mapping guides (which check = which regulation)
- Write threat models showing what attackers exploit

**For developers:**
- Add new compliance frameworks
- Improve error handling
- Enhance automation

## Getting Started

```bash
# Fork and clone
git clone https://github.com/Taylorwaldo/cloud-banking-compliance-scanner.git
cd cloud-banking-compliance-scanner

# Setup and run the tests (no AWS account needed)
./setup.sh
pip install -r requirements-dev.txt
python3 -m pytest

# Build the demo report from sample data
python3 scripts/generate_html_report.py --input samples/sample_scan.ocsf.json --output site/index.html --sample

# Scanning a real account: use temporary read-only credentials (see SECURITY.md)
./run_scanner.sh quick-test
```

## Workflow

1. Create branch: `git checkout -b feature/your-feature`
2. Make changes
3. Commit: `git commit -m "docs: your change"`
4. Push and open Pull Request

## Current Needs

- Compliance case studies and cost analysis
- Cross-platform testing (Windows/Mac/Linux)
- Threat modeling documentation
- Remediation verification

## Project Status

Core functionality is complete and covered by unit tests. Changes to parsing,
scoring or framework mapping should include tests in `tests/`.

## Questions?

Open an issue or tag @Taylorwaldo

## License

Contributions are licensed under MIT License.
