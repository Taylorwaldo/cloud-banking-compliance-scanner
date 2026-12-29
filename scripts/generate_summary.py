#!/usr/bin/env python3
"""
Banking Compliance Summary Generator
Processes Prowler OCSF outputs and creates an executive summary with a
compliance score, banking risk categories, and per-check mappings to
NIST CSF 2.0, PCI DSS 4.0, SOC 2 and FFIEC.
"""

import json
import os
import sys
from datetime import datetime
from pathlib import Path
import argparse

from exposure_checks import EXPOSURE_CHECKS, EXPOSURE_GROUPS, exposure_group
from framework_mapping import (
    CSF_FUNCTIONS, FRAMEWORK_LABELS, get_check_id, load_framework_map, map_check,
)

# Severity order for sorting findings (most severe first)
SEVERITY_RANK = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'informational': 4, 'unknown': 5}

class ComplianceSummaryGenerator:
    def __init__(self, reports_dir, timestamp, framework_map=None):
        self.reports_dir = Path(reports_dir)
        self.timestamp = timestamp
        # Check -> framework lookup (NIST CSF 2.0, PCI DSS 4.0, SOC 2, FFIEC)
        self.framework_map = framework_map if framework_map is not None else load_framework_map()
        self.severity_weights = {
            'critical': 10,
            'high': 7,
            'medium': 4,
            'low': 1,
            'informational': 0
        }
        
    def parse_prowler_ocsf_json(self, json_file):
        """Parse a Prowler OCSF JSON file into a list of finding dicts.

        Prowler (v4 and later) writes ONE pretty-printed JSON array:
            [
                { ...finding... },
                { ...finding... }
            ]
        The old version of this function read the file line by line, which
        broke every multi-line finding into fragments and silently produced
        a "perfect" score. Now we parse the whole document at once.

        If Prowler is interrupted mid-write the file can end with a trailing
        comma and no closing bracket, so we repair that one known case.
        Newline-delimited JSON (one finding per line) is still accepted as a
        fallback.

        Raises ValueError if the file cannot be read as findings at all.
        """
        print(f"Parsing {json_file}...")
        text = Path(json_file).read_text(encoding='utf-8').strip()
        if not text:
            raise ValueError(f"{json_file} is empty")

        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            data = None
            # Repair a truncated Prowler array: "[{...},{...}," -> "[{...},{...}]"
            if text.startswith('['):
                try:
                    data = json.loads(text.rstrip(',') + ']')
                except json.JSONDecodeError:
                    data = None
            # Fallback: newline-delimited JSON, one finding per line
            if data is None:
                data = []
                for line_num, line in enumerate(text.splitlines(), 1):
                    if line.strip():
                        try:
                            data.append(json.loads(line))
                        except json.JSONDecodeError as e:
                            raise ValueError(
                                f"{json_file} is not a JSON array or NDJSON "
                                f"(line {line_num}: {e})"
                            ) from e

        if isinstance(data, dict):
            data = [data]
        if not isinstance(data, list):
            raise ValueError(f"{json_file} does not contain a list of findings")

        # Keep only real finding objects; anything else is not a finding
        findings = [item for item in data if isinstance(item, dict)]
        print(f"Successfully parsed {len(findings)} findings")
        return findings

    @staticmethod
    def get_status(finding):
        """Return the check result: 'PASS', 'FAIL', 'MANUAL', or None.

        In Prowler's OCSF output the check result lives in `status_code` as a
        string ("PASS" / "FAIL" / "MANUAL"). The integer fields `status_id`
        and `status` describe the OCSF finding lifecycle (New, Suppressed...),
        NOT whether the check passed, so we must not use them for scoring.
        """
        status = finding.get('status_code')
        if isinstance(status, str):
            return status.strip().upper() or None
        return None

    def calculate_risk_score(self, findings):
        """Return the compliance score: % of scored checks that passed (0-100).

        Higher is better (100 = every scored check passed). MANUAL results
        are excluded because Prowler cannot evaluate them automatically.

        Fails closed: if there are no PASS or FAIL results we raise instead
        of returning a score. The old code returned 100 here, so an
        unreadable or empty scan was reported as "A+ (Exceeds Banking
        Standards)". A compliance tool must never report a perfect score
        because it could not read the data.
        """
        passed = sum(1 for f in findings if self.get_status(f) == 'PASS')
        failed = sum(1 for f in findings if self.get_status(f) == 'FAIL')

        total = passed + failed
        if total == 0:
            raise ValueError(
                "No PASS or FAIL results found; refusing to calculate a score. "
                "Check that the input is a Prowler OCSF JSON file."
            )

        return round((passed / total) * 100, 2)
    
    def categorize_banking_findings(self, findings):
        """Categorize findings by banking domain"""
        categories = {
            'Credential Exposure': [],
            'Data Protection': [],
            'Access Control': [],
            'Encryption': [],
            'Audit & Logging': [],
            'Network Security': [],
            'Incident Response': []
        }
        
        # Keyword mapping for banking categories
        keyword_map = {
            'Data Protection': ['s3', 'backup', 'snapshot', 'retention', 'database', 'rds', 'ebs', 'storage'],
            'Access Control': ['iam', 'mfa', 'password', 'access', 'role', 'user', 'group', 'policy', 'permission'],
            'Encryption': ['encrypt', 'kms', 'tls', 'ssl', 'certificate', 'crypto', 'key'],
            'Audit & Logging': ['cloudtrail', 'log', 'audit', 'monitor', 'config', 'cloudwatch', 'trail'],
            'Network Security': ['vpc', 'security', 'nacl', 'firewall', 'network', 'subnet', 'gateway', 'route'],
            'Incident Response': ['guardduty', 'alarm', 'sns', 'incident', 'detective', 'alert']
        }
        
        for finding in findings:
            if not isinstance(finding, dict):
                continue
                
            # Only failed checks are categorized
            if self.get_status(finding) != 'FAIL':
                continue
            
            # Extract text fields for categorization
            search_text = ""
            
            # Get check metadata
            metadata = finding.get('metadata', {})
            if metadata:
                product = metadata.get('product', {})
                if product:
                    feature = product.get('feature', {})
                    if feature:
                        search_text += feature.get('name', '').lower() + " "
            
            # Get finding info
            finding_info = finding.get('finding_info', {})
            if finding_info:
                search_text += finding_info.get('title', '').lower() + " "
                search_text += finding_info.get('desc', '').lower() + " "
            
            # Get resource info
            resources = finding.get('resources', [])
            if resources and len(resources) > 0:
                resource = resources[0]
                search_text += resource.get('type', '').lower() + " "
                search_text += resource.get('uid', '').lower() + " "
            
            # Get message
            message = finding.get('message', '')
            search_text += message.lower()
            
            # Exposure checks are matched by exact check ID, not keywords, so
            # they always land in their own category
            if exposure_group(get_check_id(finding)):
                categories['Credential Exposure'].append(finding)
                continue

            # Categorize based on keywords
            categorized = False
            for category, keywords in keyword_map.items():
                if any(keyword in search_text for keyword in keywords):
                    categories[category].append(finding)
                    categorized = True
                    break
            
            # Default category if not matched
            if not categorized:
                # Try to determine based on service
                if 'cloudtrail' in search_text:
                    categories['Audit & Logging'].append(finding)
                elif 'iam' in search_text:
                    categories['Access Control'].append(finding)
                elif 'config' in search_text:
                    categories['Audit & Logging'].append(finding)
                else:
                    categories['Network Security'].append(finding)
        
        return categories
    
    def get_severity_from_ocsf(self, finding):
        """Extract severity from OCSF format"""
        # Check multiple possible locations for severity
        
        # First try severity_id
        severity_id = finding.get('severity_id', 0)
        if severity_id:
            severity_map = {
                0: 'unknown',
                1: 'informational',
                2: 'low',
                3: 'medium',
                4: 'high',
                5: 'critical',
                6: 'critical'  # Fatal
            }
            return severity_map.get(severity_id, 'unknown')
        
        # Then try severity field
        severity = finding.get('severity', '')
        if severity:
            return severity.lower()
        
        # Check finding_info
        finding_info = finding.get('finding_info', {})
        if finding_info:
            severity = finding_info.get('severity', '')
            if severity:
                return severity.lower()
        
        return 'medium'  # Default
    
    def generate_executive_summary(self, findings):
        """Create executive summary for banking leadership"""
        if not findings:
            print("No findings to process")
            return None
            
        risk_score = self.calculate_risk_score(findings)
        categories = self.categorize_banking_findings(findings)
        
        # Count findings by severity
        critical_count = 0
        high_count = 0
        medium_count = 0
        low_count = 0
        failed_count = 0
        
        for finding in findings:
            if not isinstance(finding, dict):
                continue
                
            if self.get_status(finding) == 'FAIL':
                failed_count += 1
                severity = self.get_severity_from_ocsf(finding)
                
                if severity == 'critical':
                    critical_count += 1
                elif severity == 'high':
                    high_count += 1
                elif severity == 'medium':
                    medium_count += 1
                elif severity == 'low':
                    low_count += 1
        
        summary = {
            'scan_date': datetime.now().isoformat(),
            'overall_risk_score': risk_score,
            'compliance_grade': self.get_compliance_grade(risk_score),
            'total_checks': len(findings),
            'passed_checks': sum(1 for f in findings if self.get_status(f) == 'PASS'),
            'failed_checks': failed_count,
            'manual_checks': sum(1 for f in findings if self.get_status(f) == 'MANUAL'),
            'critical_findings': critical_count,
            'high_findings': high_count,
            'medium_findings': medium_count,
            'low_findings': low_count,
            'categories': {}
        }
        
        for category, items in categories.items():
            summary['categories'][category] = {
                'count': len(items),
                'priority': 'HIGH' if len(items) > 5 else 'MEDIUM' if len(items) > 2 else 'LOW'
            }
        
        # Add banking-specific recommendations
        summary['recommendations'] = self.get_banking_recommendations(categories, risk_score)

        # Credential and secret exposure: scored separately and its
        # remediation steps go to the top of the recommendations
        summary['exposure_risk'] = self.score_exposure(findings)
        # Most urgent first; sorted() is stable, so ties keep exposure items first
        priority_rank = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
        summary['recommendations'] = sorted(
            self.get_exposure_recommendations(summary['exposure_risk']) + summary['recommendations'],
            key=lambda rec: priority_rank.get(rec['priority'], 4),
        )

        # Framework mappings: every failed check with its NIST CSF 2.0,
        # PCI DSS 4.0, SOC 2 and FFIEC references, plus a CSF function rollup
        summary['failed_check_details'] = self.build_failed_check_details(findings)
        summary['nist_csf_summary'] = self.summarize_by_csf_function(summary['failed_check_details'])

        return summary

    def build_failed_check_details(self, findings):
        """Group failed findings by Prowler check and attach framework mappings.

        Prowler reports one finding per resource, so one misconfigured check
        can appear many times. Grouping by check gives one row per control
        gap, with the number of affected resources.

        Resource identifiers (ARNs) are deliberately left out: this summary is
        meant to be shareable, and ARNs reveal account IDs and resource names.
        """
        grouped = {}
        for finding in findings:
            if self.get_status(finding) != 'FAIL':
                continue
            check_id = get_check_id(finding) or 'unknown_check'
            row = grouped.get(check_id)
            if row is None:
                remediation = finding.get('remediation') or {}
                row = {
                    'check_id': check_id,
                    'title': (finding.get('finding_info') or {}).get('title', check_id),
                    'severity': self.get_severity_from_ocsf(finding),
                    'resources_failed': 0,
                    'mappings': map_check(check_id, self.framework_map),
                    # Prowler's own risk statement and fix guidance for the check
                    'risk': finding.get('risk_details', ''),
                    'remediation': remediation.get('desc', ''),
                    'references': list(remediation.get('references') or []),
                }
                grouped[check_id] = row
            row['resources_failed'] += 1

        # Most severe first, then the checks affecting the most resources
        return sorted(
            grouped.values(),
            key=lambda r: (SEVERITY_RANK.get(r['severity'], 5), -r['resources_failed'], r['check_id']),
        )

    @staticmethod
    def summarize_by_csf_function(details):
        """Count failed checks per NIST CSF 2.0 function (all six, in NIST order).

        A check that supports two functions is counted under both, so the
        function counts can add up to more than the number of failed checks.
        """
        rollup = {fn: {'failed_checks': 0, 'resources_failed': 0} for fn in CSF_FUNCTIONS}
        unmapped = 0
        for row in details:
            functions = row['mappings']['csf_functions']
            if not functions:
                unmapped += 1
            for fn in functions:
                if fn in rollup:
                    rollup[fn]['failed_checks'] += 1
                    rollup[fn]['resources_failed'] += row['resources_failed']
        return {'functions': rollup, 'unmapped_failed_checks': unmapped}

    def get_compliance_grade(self, score):
        """Convert score to banking compliance grade"""
        if score >= 95:
            return 'A+ (Exceeds Banking Standards)'
        elif score >= 90:
            return 'A (Meets Banking Standards)'
        elif score >= 80:
            return 'B (Acceptable with Improvements Needed)'
        elif score >= 70:
            return 'C (Significant Gaps - Regulatory Risk)'
        else:
            return 'F (Critical - Immediate Action Required)'
    
    def score_exposure(self, findings):
        """Score the credential and secret exposure checks.

        - rating: the worst Prowler severity among failed exposure findings
          (Critical / High / Medium / Low), "None" if every exposure check
          passed, or "Not assessed" if the scan did not include them. A
          report must not imply "no exposure" when it never looked.
        - points: sum of severity weights over failed findings (critical 10,
          high 7, medium 4, low 1). One finding per affected resource, so
          more exposed resources means more points. Useful for trends.
        """
        assessed = 0
        points = 0
        worst = None
        checks = {}

        for finding in findings:
            check_id = get_check_id(finding)
            group = exposure_group(check_id)
            status = self.get_status(finding)
            if not group or status not in ('PASS', 'FAIL'):
                continue
            assessed += 1
            if status != 'FAIL':
                continue

            severity = self.get_severity_from_ocsf(finding)
            points += self.severity_weights.get(severity, 0)
            if worst is None or SEVERITY_RANK.get(severity, 5) < SEVERITY_RANK.get(worst, 5):
                worst = severity

            row = checks.setdefault(check_id, {
                'check_id': check_id,
                'group': group,
                'title': (finding.get('finding_info') or {}).get('title', check_id),
                'severity': severity,
                'resources_failed': 0,
            })
            row['resources_failed'] += 1

        if assessed == 0:
            rating = 'Not assessed'
        elif worst is None:
            rating = 'None'
        else:
            rating = worst.title()

        failed = sorted(checks.values(),
                        key=lambda r: (SEVERITY_RANK.get(r['severity'], 5), -r['resources_failed']))
        return {
            'rating': rating,
            'points': points,
            'results_assessed': assessed,
            'failed_checks': failed,
        }

    @staticmethod
    def get_exposure_recommendations(exposure):
        """One recommendation per exposure group that has failures."""
        recommendations = []
        for group_key, group in EXPOSURE_GROUPS.items():
            rows = [r for r in exposure['failed_checks'] if r['group'] == group_key]
            if not rows:
                continue
            critical = any(r['severity'] == 'critical' for r in rows)
            if critical:
                priority = 'CRITICAL'
            elif group_key == 'direct_admin' and all(r['severity'] == 'low' for r in rows):
                # Only non-admin policies attached to users: a hygiene issue
                priority = 'MEDIUM'
            else:
                # Stale keys and plain-text secrets are directly usable by an
                # attacker even when Prowler rates them medium
                priority = 'HIGH'
            recommendations.append({
                'priority': priority,
                'action': f"{group['label']}: {group['action']}",
                'timeline': group['timeline_critical'] if critical else group['timeline'],
            })
        return recommendations

    def get_banking_recommendations(self, categories, risk_score):
        """Generate banking-specific recommendations"""
        recommendations = []
        
        if risk_score < 70:
            recommendations.append({
                'priority': 'CRITICAL',
                'action': 'Schedule emergency security review with CISO',
                'timeline': 'Within 24 hours'
            })
        
        if len(categories['Data Protection']) > 3:
            recommendations.append({
                'priority': 'HIGH',
                'action': 'Review data classification and encryption policies',
                'timeline': 'Within 1 week'
            })
        
        if len(categories['Access Control']) > 5:
            recommendations.append({
                'priority': 'HIGH',
                'action': 'Implement privileged access management (PAM) solution',
                'timeline': 'Within 30 days'
            })
        
        if len(categories['Audit & Logging']) > 10:
            recommendations.append({
                'priority': 'CRITICAL',
                'action': 'Enable CloudTrail and AWS Config immediately',
                'timeline': 'Within 48 hours'
            })
        
        if len(categories['Encryption']) > 0:
            recommendations.append({
                'priority': 'MEDIUM',
                'action': 'Enable encryption for all data at rest and in transit',
                'timeline': 'Within 60 days'
            })
        
        return recommendations
    
    @staticmethod
    def write_exposure_section(f, exposure):
        """Write the credential and secret exposure section near the top of the report."""
        if not exposure:
            return
        f.write("## Credential and Secret Exposure\n")
        f.write(f"**Exposure Risk:** {exposure['rating']} "
                f"(weighted points: {exposure['points']})\n\n")
        if exposure['rating'] == 'Not assessed':
            f.write("This scan did not include the exposure checks. Run "
                    "`./run_scanner.sh exposure` to assess stale credentials, "
                    "directly attached admin access and plain-text secrets.\n\n")
            return
        if not exposure['failed_checks']:
            f.write("All exposure checks passed.\n\n")
            return
        f.write("| Exposure | Check | Severity | Resources |\n|---|---|---|---|\n")
        for row in exposure['failed_checks']:
            label = EXPOSURE_GROUPS[row['group']]['label']
            title = row['title'].replace('|', '/')
            f.write(f"| {label} | {title} (`{row['check_id']}`) | "
                    f"{row['severity'].title()} | {row['resources_failed']} |\n")
        f.write("\n")

    @staticmethod
    def _format_ids(ids, limit=4):
        """Show up to `limit` IDs in a table cell; the JSON keeps the full list."""
        if not ids:
            return 'Not mapped'
        shown = ', '.join(ids[:limit])
        extra = len(ids) - limit
        return f"{shown} (+{extra} more)" if extra > 0 else shown

    def write_framework_sections(self, f, summary):
        """Write the NIST CSF 2.0 rollup and the per-check framework mapping table."""
        details = summary.get('failed_check_details', [])
        csf = summary.get('nist_csf_summary', {})

        f.write("\n## NIST CSF 2.0 Function Summary\n")
        f.write("Failed checks grouped by NIST CSF 2.0 function. A check that supports "
                "more than one function is counted under each.\n\n")
        f.write("| CSF Function | Failed Checks | Affected Resources |\n")
        f.write("|---|---|---|\n")
        for fn, counts in csf.get('functions', {}).items():
            f.write(f"| {fn} | {counts['failed_checks']} | {counts['resources_failed']} |\n")
        if csf.get('unmapped_failed_checks'):
            f.write(f"\n{csf['unmapped_failed_checks']} failed check(s) have no NIST CSF "
                    "mapping in Prowler's framework data.\n")

        f.write("\n## Failed Checks and Framework Mappings\n")
        if not details:
            f.write("No failed checks.\n")
            return
        f.write("| Severity | Check | Resources | CSF Function | CSF Category | CSF Subcategory "
                f"| {FRAMEWORK_LABELS['pci_dss_4']} | {FRAMEWORK_LABELS['soc2']} "
                f"| {FRAMEWORK_LABELS['ffiec']} |\n")
        f.write("|---|---|---|---|---|---|---|---|---|\n")
        for row in details:
            m = row['mappings']
            cells = [
                row['severity'].title(),
                f"{row['title']} (`{row['check_id']}`)",
                str(row['resources_failed']),
                self._format_ids(m['csf_functions'], limit=3),
                self._format_ids(m['csf_categories'], limit=2),
                self._format_ids([n['id'] for n in m['nist_csf']]),
                self._format_ids(m['pci_dss_4']),
                self._format_ids(m['soc2']),
                self._format_ids(m['ffiec']),
            ]
            # A "|" inside a title would break the Markdown table
            f.write("| " + " | ".join(c.replace('|', '/') for c in cells) + " |\n")

        f.write("\n**Mapping sources:** PCI DSS 4.0, SOC 2 and FFIEC mappings come from "
                "Prowler's framework definitions. NIST CSF 2.0 mappings come from Prowler's "
                "NIST data, translated to current CSF 2.0 IDs with NIST's official CSF 2.0 "
                "catalog (Prowler's file still uses some withdrawn CSF 1.1 IDs). Prowler has "
                "no SOX framework, so SOC 2 criteria are shown as the closest proxy for SOX "
                "IT general controls. Mappings show which requirements a check provides "
                "evidence for; they are not a full assessment of any framework.\n")

    def save_summary(self, summary):
        """Save summary in multiple formats"""
        if not summary:
            print("No summary to save")
            return
            
        output_base = self.reports_dir / f"executive_summary_{self.timestamp}"
        
        # Save JSON
        with open(f"{output_base}.json", 'w') as f:
            json.dump(summary, f, indent=2)
        
        # Save markdown for easy reading
        with open(f"{output_base}.md", 'w') as f:
            f.write(f"# Banking Compliance Executive Summary\n\n")
            f.write(f"**Date:** {summary['scan_date']}\n\n")
            f.write(f"## Overall Compliance Score: {summary['overall_risk_score']}%\n")
            f.write(f"**Grade:** {summary['compliance_grade']}\n\n")
            
            f.write(f"## Key Metrics\n")
            f.write(f"- Total Checks Run: {summary['total_checks']}\n")
            f.write(f"- Passed Checks: {summary['passed_checks']}\n")
            f.write(f"- Failed Checks: {summary['failed_checks']}\n")
            f.write(f"- Manual Review Needed (not scored): {summary['manual_checks']}\n")
            f.write(f"- Critical Issues: {summary['critical_findings']}\n")
            f.write(f"- High Priority Issues: {summary['high_findings']}\n")
            f.write(f"- Medium Priority Issues: {summary['medium_findings']}\n")
            f.write(f"- Low Priority Issues: {summary['low_findings']}\n\n")

            self.write_exposure_section(f, summary.get('exposure_risk'))
            
            f.write(f"## Category Breakdown\n")
            for cat, data in summary['categories'].items():
                if data['count'] > 0:
                    f.write(f"- **{cat}:** {data['count']} issues ({data['priority']} priority)\n")
            
            if summary['recommendations']:
                f.write(f"\n## Priority Recommendations\n")
                for rec in summary['recommendations']:
                    f.write(f"\n### {rec['priority']} Priority\n")
                    f.write(f"- **Action:** {rec['action']}\n")
                    f.write(f"- **Timeline:** {rec['timeline']}\n")

            self.write_framework_sections(f, summary)

            f.write(f"\n## Compliance Status\n")
            f.write(f"This environment currently has a **{summary['overall_risk_score']}% compliance score**, ")
            f.write(f"which indicates **{summary['compliance_grade']}**.\n\n")
            
            if summary['overall_risk_score'] < 50:
                f.write("⚠️ **URGENT**: This environment requires immediate attention to meet banking compliance standards.\n")
            elif summary['overall_risk_score'] < 80:
                f.write("⚠️ **WARNING**: Significant compliance gaps exist that could result in regulatory findings.\n")
            else:
                f.write("✅ **GOOD**: Environment meets basic compliance requirements with room for improvement.\n")
        
        print(f"\n✅ Executive summary saved:")
        print(f"  - JSON: {output_base}.json")
        print(f"  - Markdown: {output_base}.md")

def main():
    parser = argparse.ArgumentParser(description='Generate banking compliance summary')
    parser.add_argument('--reports-dir', required=True, help='Directory containing Prowler reports')
    parser.add_argument('--timestamp', required=True, help='Timestamp for this scan')
    
    args = parser.parse_args()
    
    # Find the latest OCSF JSON report
    reports_dir = Path(args.reports_dir)
    json_files = sorted(reports_dir.glob(f"*{args.timestamp}*.ocsf.json"))
    
    if not json_files:
        print(f"No OCSF JSON reports found for timestamp: {args.timestamp}", file=sys.stderr)
        print(f"Looking in: {reports_dir}", file=sys.stderr)
        return 1

    # NOTE: only the first matching file is summarized. The all-banking scan
    # writes three files; summarizing all of them is a separate fix.
    json_file = json_files[0]
    print(f"Processing: {json_file}")
    try:
        # Loading the framework map can fail too (missing or corrupt file)
        generator = ComplianceSummaryGenerator(args.reports_dir, args.timestamp)
        findings = generator.parse_prowler_ocsf_json(json_file)
        summary = generator.generate_executive_summary(findings)
    except (OSError, ValueError) as e:
        # Fail loudly with a non-zero exit code so the calling script and CI
        # know no trustworthy summary was produced.
        print(f"ERROR: {e}", file=sys.stderr)
        return 1

    if summary is None:
        print(f"ERROR: no findings in {json_file}", file=sys.stderr)
        return 1

    generator.save_summary(summary)
    return 0

if __name__ == "__main__":
    sys.exit(main())
