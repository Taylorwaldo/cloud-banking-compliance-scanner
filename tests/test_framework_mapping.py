"""Tests for framework mapping: the lookup module, the generated map and the map builder."""

import json
import re
import subprocess
import sys

import pytest

from conftest import FAKE_MAP, ROOT
from build_framework_map import (
    natural_key, normalize_csf_id, requirement_id, resolve_csf,
)
from exposure_checks import EXPOSURE_CHECKS, EXPOSURE_GROUPS
from framework_mapping import CSF_FUNCTIONS, get_check_id, load_framework_map, map_check

CSF_2_ID = re.compile(r'^(GV|ID|PR|DE|RS|RC)\.[A-Z]{2}-\d{2}$')

# CSF 1.1 categories that CSF 2.0 withdrew. None may appear in the map.
WITHDRAWN_CSF_1_1 = ('PR.AC', 'PR.IP', 'PR.PT', 'PR.MA', 'DE.DP', 'ID.BE', 'ID.GV',
                     'ID.SC', 'RS.RP', 'RS.CO', 'RS.IM', 'RC.IM', 'RC.CO')


@pytest.fixture(scope='module')
def real_map():
    return load_framework_map()


# ---------------------------------------------------------------------------
# Lookup module
# ---------------------------------------------------------------------------

def test_get_check_id_reads_event_code():
    assert get_check_id({'metadata': {'event_code': 'iam_root_mfa_enabled'}}) == 'iam_root_mfa_enabled'
    assert get_check_id({}) == ''
    assert get_check_id({'metadata': None}) == ''


def test_map_check_returns_all_frameworks():
    m = map_check('iam_root_mfa_enabled', FAKE_MAP)
    assert [n['id'] for n in m['nist_csf']] == ['PR.AA-01', 'GV.OC-03']
    assert m['pci_dss_4'] == ['8.4.2']
    assert m['soc2'] == []
    assert m['ffiec'] == ['D3.PC.Am.B.6']


def test_map_check_orders_functions_and_categories_like_nist():
    m = map_check('iam_root_mfa_enabled', FAKE_MAP)
    # Govern comes before Protect in CSF 2.0, regardless of input order
    assert m['csf_functions'] == ['Govern (GV)', 'Protect (PR)']
    assert m['csf_categories'][0] == 'Organizational Context (GV.OC)'


def test_unknown_check_maps_to_empty_lists():
    m = map_check('does_not_exist', FAKE_MAP)
    assert all(m[key] == [] for key in
               ('nist_csf', 'csf_functions', 'csf_categories', 'pci_dss_4', 'soc2', 'ffiec'))


def test_load_framework_map_rejects_wrong_file(tmp_path):
    bad = tmp_path / 'map.json'
    bad.write_text(json.dumps({'something': 'else'}))
    with pytest.raises(ValueError):
        load_framework_map(bad)


# ---------------------------------------------------------------------------
# The committed, generated map (data quality checks)
# ---------------------------------------------------------------------------

def test_every_csf_id_is_current_csf_2_format(real_map):
    for csf_id in real_map['nist_csf']:
        assert CSF_2_ID.match(csf_id), csf_id


def test_no_withdrawn_csf_1_1_ids_remain(real_map):
    used = set(real_map['nist_csf'])
    for entry in real_map['checks'].values():
        used.update(entry['nist_csf'])
    leftovers = sorted(i for i in used if i.startswith(WITHDRAWN_CSF_1_1))
    assert leftovers == []


def test_every_mapped_csf_id_has_function_and_category(real_map):
    index = real_map['nist_csf']
    for check_id, entry in real_map['checks'].items():
        for csf_id in entry['nist_csf']:
            assert csf_id in index, f"{check_id} -> {csf_id} missing from index"
            assert index[csf_id]['function'] in CSF_FUNCTIONS
            assert index[csf_id]['category'].endswith(f"({csf_id.split('-')[0]})")


def test_known_mappings(real_map):
    root_mfa = map_check('iam_root_mfa_enabled', real_map)
    assert 'PR.AA-01' in [n['id'] for n in root_mfa['nist_csf']]
    assert '8.4.2' in root_mfa['pci_dss_4']
    secrets = map_check('awslambda_function_no_secrets_in_variables', real_map)
    assert 'PR.DS-01' in [n['id'] for n in secrets['nist_csf']]


def test_pci_ids_are_real_requirement_numbers(real_map):
    # Prowler's made-up sub-IDs (e.g. "1.2.5.1" for requirement 1.2.5) must not leak in
    vpc = real_map['checks'].get('ec2_securitygroup_allow_ingress_from_internet_to_all_ports', {})
    for pci_id in vpc.get('pci_dss_4', []):
        assert re.match(r'^(A\d+\.)?\d+(\.\d+)*$', pci_id), pci_id


def test_id_lists_are_naturally_sorted(real_map):
    for entry in real_map['checks'].values():
        for ids in entry.values():
            assert ids == sorted(ids, key=natural_key)


# ---------------------------------------------------------------------------
# Map builder helpers
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('name, expected', [
    ('GV.RM-1', 'GV.RM-01'), ('PR.AA-05', 'PR.AA-05'), ('DE.CM-9', 'DE.CM-09'),
    ('not an id', None), ('GV.RM', None),
])
def test_normalize_csf_id(name, expected):
    assert normalize_csf_id(name) == expected


def test_natural_key_orders_numbers_numerically():
    assert sorted(['8.3.10', '8.3.5', '8.3.9'], key=natural_key) == ['8.3.5', '8.3.9', '8.3.10']
    assert sorted(['B.15', 'B.3'], key=natural_key) == ['B.3', 'B.15']


def test_requirement_id_extracts_real_framework_ids():
    pci = {'Id': '1.2.5.1', 'Attributes': [{'Section': '1.2.5: Network security controls...'}]}
    assert requirement_id('pci_dss_4', pci) == '1.2.5'
    soc2 = {'Id': 'cc_6_1', 'Name': 'CC6.1 The entity implements logical access...'}
    assert requirement_id('soc2', soc2) == 'CC6.1'
    ffiec = {'Id': 'd3-pc-am-b-6', 'Name': 'D3.PC.Am.B.6'}
    assert requirement_id('ffiec', ffiec) == 'D3.PC.Am.B.6'


# A miniature NIST catalog: one active subcategory, one withdrawn 1.1 item
# that moved to it, and one withdrawn item that points only at a category.
MINI_CATALOG_ELEMENTS = {
    'PR.AA-05': {'status': 'active', 'links': [], 'text': 'Access permissions are managed',
                 'function': 'Protect (PR)', 'category': 'Identity Management (PR.AA)'},
    'PR.AC-04': {'status': 'withdrawn', 'links': ['PR.AA-05'], 'text': 'Access permissions are managed (1.1)',
                 'function': '', 'category': ''},
    'ID.GV-03': {'status': 'withdrawn', 'links': ['PR.AA-05'], 'text': 'Legal requirements are understood',
                 'function': '', 'category': ''},
    'PR.IP-07': {'status': 'withdrawn', 'links': ['ID.IM'], 'text': 'Protection processes are improved',
                 'function': '', 'category': ''},
}


def mini_by_text():
    import build_framework_map as b
    return {b._normalize_text(v['text']): k for k, v in MINI_CATALOG_ELEMENTS.items()}


def test_resolve_csf_follows_withdrawn_links():
    req = {'Name': 'PR.AC-4', 'Description': 'something Prowler wrote'}
    assert resolve_csf(req, MINI_CATALOG_ELEMENTS, mini_by_text()) == ['PR.AA-05']


def test_resolve_csf_text_match_beats_wrong_id():
    # Prowler filed a 1.1 ID.GV-3 statement under the made-up ID "GV.PO-3"
    req = {'Name': 'GV.PO-3', 'Description': 'Legal requirements are understood'}
    assert resolve_csf(req, MINI_CATALOG_ELEMENTS, mini_by_text()) == ['PR.AA-05']


def test_resolve_csf_skips_category_only_links_and_unknown_ids():
    assert resolve_csf({'Name': 'PR.IP-7', 'Description': ''}, MINI_CATALOG_ELEMENTS, mini_by_text()) == []
    assert resolve_csf({'Name': 'GV.PO-5', 'Description': 'unknown'}, MINI_CATALOG_ELEMENTS, mini_by_text()) == []


# ---------------------------------------------------------------------------
# Exposure check list
# ---------------------------------------------------------------------------

def test_every_exposure_check_has_a_valid_group():
    assert set(EXPOSURE_CHECKS.values()) <= set(EXPOSURE_GROUPS)
    assert set(EXPOSURE_GROUPS) == set(EXPOSURE_CHECKS.values())


def test_exposure_list_command_matches_module():
    out = subprocess.run([sys.executable, str(ROOT / 'scripts' / 'exposure_checks.py'), '--list'],
                         capture_output=True, text=True, check=True).stdout.split()
    assert out == list(EXPOSURE_CHECKS)
