"""Shared test setup.

The scripts live in scripts/ and import each other by module name, so that
folder is put on sys.path. Tests build findings in Prowler's OCSF shape with
`make_finding` and never need AWS or Prowler.
"""

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'scripts'))

from generate_summary import ComplianceSummaryGenerator  # noqa: E402

SAMPLE_SCAN = ROOT / 'samples' / 'sample_scan.ocsf.json'

SEVERITY_IDS = {'informational': 1, 'low': 2, 'medium': 3, 'high': 4, 'critical': 5}

# A tiny, hand-written framework map so scoring tests do not depend on the
# generated configs/framework_map.json
FAKE_MAP = {
    'nist_csf': {
        'PR.AA-01': {'function': 'Protect (PR)',
                     'category': 'Identity Management, Authentication, and Access Control (PR.AA)',
                     'description': 'Identities and credentials are managed'},
        'GV.OC-03': {'function': 'Govern (GV)', 'category': 'Organizational Context (GV.OC)',
                     'description': 'Legal and regulatory requirements are understood'},
        'DE.CM-01': {'function': 'Detect (DE)', 'category': 'Continuous Monitoring (DE.CM)',
                     'description': 'Networks are monitored'},
    },
    'checks': {
        'iam_root_mfa_enabled': {'nist_csf': ['PR.AA-01', 'GV.OC-03'], 'pci_dss_4': ['8.4.2'],
                                 'soc2': [], 'ffiec': ['D3.PC.Am.B.6']},
        'vpc_flow_logs_enabled': {'nist_csf': ['DE.CM-01'], 'pci_dss_4': ['10.2.1'],
                                  'soc2': ['CC7.2'], 'ffiec': []},
    },
}


def make_finding(check_id='iam_root_mfa_enabled', status='FAIL', severity='high',
                 resource='res-1', **extra):
    """Build one finding shaped like Prowler's OCSF output."""
    finding = {
        'metadata': {'event_code': check_id},
        'status_code': status,
        'severity_id': SEVERITY_IDS.get(severity, 99),
        'severity': severity.title(),
        'finding_info': {'title': f'{check_id} title', 'uid': f'{check_id}-{resource}'},
        'resources': [{'uid': f'arn:aws:iam::123456789012:thing/{resource}', 'name': resource}],
        'remediation': {'desc': 'Fix it.', 'references': ['https://example.com/fix']},
        'risk_details': 'Bad things.',
    }
    finding.update(extra)
    return finding


@pytest.fixture
def generator(tmp_path):
    """Summary generator wired to the small fake framework map."""
    return ComplianceSummaryGenerator(tmp_path, 'test', framework_map=FAKE_MAP)


@pytest.fixture
def real_generator(tmp_path):
    """Summary generator using the committed configs/framework_map.json."""
    return ComplianceSummaryGenerator(tmp_path, 'test')
