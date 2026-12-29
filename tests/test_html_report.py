"""Tests for the HTML report: output safety and a full build from the sample scan."""

import json
import subprocess
import sys

from conftest import ROOT, SAMPLE_SCAN, make_finding
from generate_html_report import esc, render_light_markdown, safe_url


def test_esc_escapes_markup_and_quotes():
    assert esc('<script>"x"</script>') == '&lt;script&gt;&quot;x&quot;&lt;/script&gt;'


def test_safe_url_allows_only_http_and_https():
    assert safe_url('https://example.com') == 'https://example.com'
    assert safe_url('http://example.com') == 'http://example.com'
    assert safe_url('javascript:alert(1)') == ''
    assert safe_url('data:text/html,hi') == ''
    assert safe_url(None) == ''


def test_light_markdown_escapes_before_formatting():
    html = render_light_markdown('Use **MFA** and `iam:*`\n- <b>step</b>')
    assert '<strong>MFA</strong>' in html
    assert '<code>iam:*</code>' in html
    assert '<li>&lt;b&gt;step&lt;/b&gt;</li>' in html
    assert '<b>' not in html


def run_report(tmp_path, input_path, *extra):
    out = tmp_path / 'index.html'
    result = subprocess.run(
        [sys.executable, str(ROOT / 'scripts' / 'generate_html_report.py'),
         '--input', str(input_path), '--output', str(out), *extra],
        capture_output=True, text=True)
    return result, out


def test_report_from_sample_scan(tmp_path):
    result, out = run_report(tmp_path, SAMPLE_SCAN, '--sample')
    assert result.returncode == 0, result.stderr
    page = out.read_text()
    assert 'Demo report.' in page
    assert '123456789012' in page                # the fictional account is named
    assert '51.16' in page
    assert 'arn:aws' not in page


def test_demo_links_to_code_and_has_link_preview_tags(tmp_path):
    # Visitors from a resume or LinkedIn need a way to the code, and the
    # shared link needs a title, description and absolute image URL.
    from generate_html_report import DEMO_URL, REPO_URL, SOCIAL_IMAGE
    result, out = run_report(tmp_path, SAMPLE_SCAN, '--sample')
    assert result.returncode == 0, result.stderr
    page = out.read_text()
    assert f'href="{REPO_URL}"' in page.split('<header')[0]   # link is above the report header
    for tag in ('og:title', 'og:description', 'og:url'):
        assert f'property="{tag}"' in page
    assert f'property="og:image" content="{DEMO_URL}{SOCIAL_IMAGE}"' in page
    assert (ROOT / 'docs' / 'images' / SOCIAL_IMAGE).is_file()


def test_real_report_has_no_demo_banner_or_preview_tags(tmp_path):
    # A report from a real scan is a private file: it must not claim to be a
    # demo or advertise the public demo URL.
    result, out = run_report(tmp_path, SAMPLE_SCAN)
    assert result.returncode == 0, result.stderr
    page = out.read_text()
    assert 'Demo report.' not in page
    assert 'og:' not in page


def test_malicious_scan_content_is_neutralized(tmp_path):
    evil = make_finding(
        finding_info={'title': '<script>alert(1)</script>'},
        risk_details='<img src=x onerror=alert(2)>',
        remediation={'desc': '- <svg onload=alert(3)>', 'references': ['javascript:alert(4)']},
    )
    scan = tmp_path / 'evil.json'
    scan.write_text(json.dumps([evil, make_finding(status='PASS')]))
    result, out = run_report(tmp_path, scan)
    assert result.returncode == 0, result.stderr
    page = out.read_text()
    assert page.count('<script') == 1            # only the report's own script
    assert '<img' not in page and '<svg' not in page
    assert 'javascript:' not in page


def test_report_fails_on_unreadable_scan(tmp_path):
    scan = tmp_path / 'empty.json'
    scan.write_text('')
    result, _ = run_report(tmp_path, scan)
    assert result.returncode == 1
