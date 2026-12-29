"""Tests for parsing Prowler OCSF output and the risk scoring engine."""

import json

import pytest

from conftest import SAMPLE_SCAN, make_finding


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------

def write(tmp_path, text, name='scan.ocsf.json'):
    path = tmp_path / name
    path.write_text(text)
    return path


def test_parses_prowler_pretty_printed_array(generator, tmp_path):
    findings = [make_finding(status='PASS'), make_finding(status='FAIL')]
    path = write(tmp_path, json.dumps(findings, indent=4))
    assert len(generator.parse_prowler_ocsf_json(path)) == 2


def test_repairs_truncated_array(generator, tmp_path):
    # Prowler interrupted mid-write: trailing comma, no closing bracket
    body = ','.join(json.dumps(make_finding(), indent=4) for _ in range(3))
    path = write(tmp_path, '[' + body + ',')
    assert len(generator.parse_prowler_ocsf_json(path)) == 3


def test_accepts_newline_delimited_json(generator, tmp_path):
    path = write(tmp_path, '\n'.join(json.dumps(make_finding()) for _ in range(2)))
    assert len(generator.parse_prowler_ocsf_json(path)) == 2


def test_single_object_is_treated_as_one_finding(generator, tmp_path):
    path = write(tmp_path, json.dumps(make_finding()))
    assert len(generator.parse_prowler_ocsf_json(path)) == 1


def test_non_dict_items_are_ignored(generator, tmp_path):
    path = write(tmp_path, json.dumps([make_finding(), 'stray', 42, None]))
    assert len(generator.parse_prowler_ocsf_json(path)) == 1


@pytest.mark.parametrize('text', ['', '   \n', 'not json at all\n{oops'])
def test_unreadable_input_raises(generator, tmp_path, text):
    with pytest.raises(ValueError):
        generator.parse_prowler_ocsf_json(write(tmp_path, text))


def test_missing_file_raises(generator, tmp_path):
    with pytest.raises(OSError):
        generator.parse_prowler_ocsf_json(tmp_path / 'nope.json')


# ---------------------------------------------------------------------------
# Status and severity
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('value, expected', [
    ('PASS', 'PASS'), ('FAIL', 'FAIL'), ('MANUAL', 'MANUAL'),
    ('fail', 'FAIL'), (' Pass ', 'PASS'),
    (1, None), (2, None),          # the old, wrong integer interpretation
    ('', None), (None, None),
])
def test_get_status_reads_status_code_string(generator, value, expected):
    assert generator.get_status({'status_code': value}) == expected


def test_get_status_ignores_ocsf_lifecycle_fields(generator):
    # status_id / status describe the finding lifecycle, not pass/fail
    assert generator.get_status({'status_id': 1, 'status': 'New'}) is None


@pytest.mark.parametrize('severity_id, expected', [
    (1, 'informational'), (2, 'low'), (3, 'medium'), (4, 'high'), (5, 'critical'), (6, 'critical'),
])
def test_severity_from_severity_id(generator, severity_id, expected):
    assert generator.get_severity_from_ocsf({'severity_id': severity_id}) == expected


def test_severity_falls_back_to_text_then_medium(generator):
    assert generator.get_severity_from_ocsf({'severity': 'High'}) == 'high'
    assert generator.get_severity_from_ocsf({}) == 'medium'


# ---------------------------------------------------------------------------
# Compliance score and grade
# ---------------------------------------------------------------------------

def test_score_is_pass_rate(generator):
    findings = [make_finding(status='PASS'), make_finding(status='PASS'),
                make_finding(status='FAIL'), make_finding(status='FAIL')]
    assert generator.calculate_risk_score(findings) == 50.0


def test_score_rounds_to_two_decimals(generator):
    findings = [make_finding(status='PASS')] + [make_finding(status='FAIL')] * 2
    assert generator.calculate_risk_score(findings) == 33.33


def test_manual_results_are_not_scored(generator):
    findings = [make_finding(status='PASS'), make_finding(status='MANUAL'),
                make_finding(status='MANUAL')]
    assert generator.calculate_risk_score(findings) == 100.0


@pytest.mark.parametrize('findings', [
    [],
    [make_finding(status='MANUAL')],
    [{'status_code': 1}, {'status_code': 2}],   # old integer format must not score
])
def test_score_fails_closed_without_pass_or_fail(generator, findings):
    # The original bug: no readable results was reported as 100% / A+
    with pytest.raises(ValueError):
        generator.calculate_risk_score(findings)


@pytest.mark.parametrize('score, letter', [
    (100, 'A+'), (95, 'A+'), (94.99, 'A'), (90, 'A'), (89.99, 'B'), (80, 'B'),
    (79.99, 'C'), (70, 'C'), (69.99, 'F'), (0, 'F'),
])
def test_grade_boundaries(generator, score, letter):
    assert generator.get_compliance_grade(score).split(' ')[0] == letter


# ---------------------------------------------------------------------------
# Credential and secret exposure
# ---------------------------------------------------------------------------

def test_exposure_not_assessed_when_checks_absent(generator):
    result = generator.score_exposure([make_finding('vpc_flow_logs_enabled', 'FAIL')])
    assert result['rating'] == 'Not assessed'
    assert result['points'] == 0


def test_exposure_none_when_all_exposure_checks_pass(generator):
    findings = [make_finding('iam_rotate_access_key_90_days', 'PASS', 'medium'),
                make_finding('awslambda_function_no_secrets_in_variables', 'PASS', 'critical')]
    assert generator.score_exposure(findings)['rating'] == 'None'


def test_exposure_rating_is_worst_failed_severity(generator):
    findings = [make_finding('iam_rotate_access_key_90_days', 'FAIL', 'medium'),
                make_finding('iam_policy_attached_only_to_group_or_roles', 'FAIL', 'low')]
    assert generator.score_exposure(findings)['rating'] == 'Medium'

    findings.append(make_finding('awslambda_function_no_secrets_in_variables', 'FAIL', 'critical'))
    assert generator.score_exposure(findings)['rating'] == 'Critical'


def test_exposure_points_weight_each_failed_resource(generator):
    findings = [
        make_finding('awslambda_function_no_secrets_in_variables', 'FAIL', 'critical', 'fn-1'),  # 10
        make_finding('iam_rotate_access_key_90_days', 'FAIL', 'medium', 'user-a'),                # 4
        make_finding('iam_rotate_access_key_90_days', 'FAIL', 'medium', 'user-b'),                # 4
        make_finding('iam_policy_attached_only_to_group_or_roles', 'FAIL', 'low', 'user-a'),     # 1
        make_finding('iam_user_administrator_access_policy', 'PASS', 'critical'),                 # 0
        make_finding('vpc_flow_logs_enabled', 'FAIL', 'high'),                                    # not exposure
    ]
    result = generator.score_exposure(findings)
    assert result['points'] == 19
    assert result['results_assessed'] == 5
    rotate = next(r for r in result['failed_checks'] if r['check_id'] == 'iam_rotate_access_key_90_days')
    assert rotate['resources_failed'] == 2


@pytest.mark.parametrize('check_id, severity, expected', [
    ('awslambda_function_no_secrets_in_variables', 'critical', 'CRITICAL'),
    ('iam_rotate_access_key_90_days', 'medium', 'HIGH'),               # usable by an attacker
    ('iam_policy_attached_only_to_group_or_roles', 'low', 'MEDIUM'),   # hygiene only
    ('iam_user_administrator_access_policy', 'critical', 'CRITICAL'),
])
def test_exposure_recommendation_priority(generator, check_id, severity, expected):
    exposure = generator.score_exposure([make_finding(check_id, 'FAIL', severity)])
    recs = generator.get_exposure_recommendations(exposure)
    assert [r['priority'] for r in recs] == [expected]


def test_recommendations_are_sorted_most_urgent_first(generator):
    findings = [make_finding('iam_rotate_access_key_90_days', 'FAIL', 'medium'),
                make_finding('awslambda_function_no_secrets_in_variables', 'FAIL', 'critical'),
                make_finding('vpc_flow_logs_enabled', 'PASS', 'medium')]
    priorities = [r['priority'] for r in generator.generate_executive_summary(findings)['recommendations']]
    order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
    assert priorities == sorted(priorities, key=order.get)
    assert priorities[0] == 'CRITICAL'


# ---------------------------------------------------------------------------
# Failed check details and the executive summary
# ---------------------------------------------------------------------------

def test_failed_findings_are_grouped_by_check_and_risk_ranked(generator):
    findings = [
        make_finding('vpc_flow_logs_enabled', 'FAIL', 'medium', 'vpc-1'),
        make_finding('vpc_flow_logs_enabled', 'FAIL', 'medium', 'vpc-2'),
        make_finding('iam_root_mfa_enabled', 'FAIL', 'critical', 'root'),
        make_finding('iam_root_mfa_enabled', 'PASS', 'critical', 'other'),
    ]
    details = generator.build_failed_check_details(findings)
    assert [d['check_id'] for d in details] == ['iam_root_mfa_enabled', 'vpc_flow_logs_enabled']
    assert [d['resources_failed'] for d in details] == [1, 2]
    assert details[0]['remediation'] == 'Fix it.'


def test_summary_never_contains_resource_arns(generator):
    findings = [make_finding(status='FAIL'), make_finding(status='PASS')]
    summary = generator.generate_executive_summary(findings)
    assert 'arn:aws' not in json.dumps(summary)


def test_csf_rollup_counts_each_function_and_unmapped(generator):
    findings = [make_finding('iam_root_mfa_enabled', 'FAIL'),     # Protect + Govern
                make_finding('vpc_flow_logs_enabled', 'FAIL'),    # Detect
                make_finding('not_in_map_check', 'FAIL')]         # unmapped
    rollup = generator.summarize_by_csf_function(generator.build_failed_check_details(findings))
    functions = rollup['functions']
    assert list(functions) == ['Govern (GV)', 'Identify (ID)', 'Protect (PR)',
                               'Detect (DE)', 'Respond (RS)', 'Recover (RC)']
    assert functions['Protect (PR)']['failed_checks'] == 1
    assert functions['Govern (GV)']['failed_checks'] == 1
    assert functions['Detect (DE)']['failed_checks'] == 1
    assert functions['Identify (ID)']['failed_checks'] == 0
    assert rollup['unmapped_failed_checks'] == 1


def test_sample_scan_end_to_end(real_generator):
    """The committed sample scan produces the numbers shown in the demo report."""
    findings = real_generator.parse_prowler_ocsf_json(SAMPLE_SCAN)
    summary = real_generator.generate_executive_summary(findings)
    assert summary['passed_checks'] == 22
    assert summary['failed_checks'] == 21
    assert summary['overall_risk_score'] == 51.16
    assert summary['compliance_grade'].startswith('F')
    assert summary['exposure_risk']['rating'] == 'Critical'
    assert summary['exposure_risk']['points'] == 34
    assert len(summary['failed_check_details']) == 17
    assert summary['failed_check_details'][0]['severity'] == 'critical'
