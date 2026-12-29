#!/usr/bin/env python3
"""
Generate a self-contained HTML executive report from a Prowler OCSF scan.

The report reuses the same engine as generate_summary.py (parsing, scoring,
exposure rating, framework mappings), so the HTML and the Markdown/JSON
summaries always agree. It is one static file with inline CSS and a few lines
of JavaScript, suitable for GitHub Pages.

    python3 scripts/generate_html_report.py \\
        --input samples/sample_scan.ocsf.json --output site/index.html --sample

Security notes:
- Every value from the scan is HTML-escaped before it is placed in the page.
- Only http(s) links are rendered.
- Resource ARNs and account IDs are never written to the report.
"""

import argparse
import html
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

from exposure_checks import EXPOSURE_GROUPS
from framework_mapping import FRAMEWORK_LABELS
from generate_summary import ComplianceSummaryGenerator

REPO_URL = 'https://github.com/Taylorwaldo/cloud-banking-compliance-scanner'

# Where the Pages workflow publishes the sample report. Link previews
# (LinkedIn, Slack) need absolute URLs, so the demo's Open Graph tags use
# this address and the social image the workflow copies next to index.html.
DEMO_URL = 'https://taylorwaldo.github.io/cloud-banking-compliance-scanner/'
SOCIAL_IMAGE = 'social-preview.png'

SEVERITY_LABELS = {
    'critical': 'Critical', 'high': 'High', 'medium': 'Medium',
    'low': 'Low', 'informational': 'Info', 'unknown': 'Unknown',
}

# ---------------------------------------------------------------------------
# Small, safe text helpers
# ---------------------------------------------------------------------------

def esc(value):
    """HTML-escape any value (quotes included, so it is safe in attributes)."""
    return html.escape(str(value), quote=True)


def safe_url(url):
    """Return the URL only if it is http(s); anything else (javascript:, data:) is dropped."""
    return url if isinstance(url, str) and re.match(r'^https?://', url) else ''


def render_light_markdown(text):
    """Render the small Markdown subset Prowler uses in remediation text.

    The text is escaped FIRST, then **bold**, `code` and "- " bullet lines are
    converted, so no HTML from the scan data can reach the page.
    """
    if not text:
        return ''
    out, bullets, para = [], [], []

    def inline(line):
        line = esc(line)
        line = re.sub(r'\*\*(.+?)\*\*', r'<strong>\1</strong>', line)
        line = re.sub(r'`(.+?)`', r'<code>\1</code>', line)
        return line

    def flush():
        if para:
            out.append(f"<p>{' '.join(para)}</p>")
            para.clear()
        if bullets:
            out.append('<ul>' + ''.join(f'<li>{b}</li>' for b in bullets) + '</ul>')
            bullets.clear()

    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith(('- ', '* ')):
            if para:
                out.append(f"<p>{' '.join(para)}</p>")
                para.clear()
            bullets.append(inline(line[2:]))
        elif not line:
            flush()
        else:
            if bullets:
                flush()
            para.append(inline(line))
    flush()
    return ''.join(out)


def severity_chip(severity):
    sev = severity if severity in SEVERITY_LABELS else 'unknown'
    return f'<span class="chip sev-{sev}">{SEVERITY_LABELS[sev]}</span>'


def priority_chip(priority):
    key = {'CRITICAL': 'critical', 'HIGH': 'high', 'MEDIUM': 'medium', 'LOW': 'low'}.get(priority, 'unknown')
    return f'<span class="chip sev-{key}">{esc(priority.title())}</span>'


def exposure_chip(rating):
    key = {'Critical': 'critical', 'High': 'high', 'Medium': 'medium', 'Low': 'low',
           'None': 'good', 'Not assessed': 'unknown'}.get(rating, 'unknown')
    return f'<span class="chip sev-{key}">{esc(rating)}</span>'


def id_list(ids, empty='Not mapped'):
    if not ids:
        return f'<span class="muted">{empty}</span>'
    return ' '.join(f'<code class="ref">{esc(i)}</code>' for i in ids)


# ---------------------------------------------------------------------------
# Page sections
# ---------------------------------------------------------------------------

def render_kpis(s):
    exposure = s['exposure_risk']
    critical_high = s['critical_findings'] + s['high_findings']
    grade_letter = s['compliance_grade'].split(' ', 1)[0]
    grade_text = s['compliance_grade'].split(' ', 1)[1].strip('()') if ' ' in s['compliance_grade'] else ''
    return f'''
<section class="kpis" aria-label="Key metrics">
  <div class="kpi">
    <div class="kpi-label">Compliance score</div>
    <div class="kpi-value">{esc(s['overall_risk_score'])}<span class="unit">%</span></div>
    <div class="kpi-sub">Grade <strong>{esc(grade_letter)}</strong> &middot; {esc(grade_text)}</div>
  </div>
  <div class="kpi">
    <div class="kpi-label">Credential exposure</div>
    <div class="kpi-value kpi-chip">{exposure_chip(exposure['rating'])}</div>
    <div class="kpi-sub">{esc(exposure['points'])} weighted risk points</div>
  </div>
  <div class="kpi">
    <div class="kpi-label">Failed checks</div>
    <div class="kpi-value">{len(s['failed_check_details'])}</div>
    <div class="kpi-sub">{esc(s['failed_checks'])} failed of {esc(s['passed_checks'] + s['failed_checks'])} resource results</div>
  </div>
  <div class="kpi">
    <div class="kpi-label">Critical + high findings</div>
    <div class="kpi-value">{critical_high}</div>
    <div class="kpi-sub">{esc(s['critical_findings'])} critical &middot; {esc(s['high_findings'])} high</div>
  </div>
</section>'''


def render_recommendations(s):
    items = ''.join(
        f'<li><div class="rec-head">{priority_chip(r["priority"])}'
        f'<span class="rec-time">{esc(r["timeline"])}</span></div>'
        f'<div class="rec-action">{esc(r["action"])}</div></li>'
        for r in s['recommendations']
    )
    if not items:
        items = '<li class="muted">No recommendations: no failed checks.</li>'
    return f'''
<section class="card">
  <h2>Remediation plan</h2>
  <p class="lead">Ordered by urgency. Credential and secret exposures come first because they are
  directly usable by an attacker.</p>
  <ol class="recs">{items}</ol>
</section>'''


def render_exposure(s):
    exposure = s['exposure_risk']
    if exposure['rating'] == 'Not assessed':
        body = ('<p class="muted">This scan did not include the exposure checks. '
                'Run <code>./run_scanner.sh exposure</code> to assess them.</p>')
    elif not exposure['failed_checks']:
        body = '<p>All credential and secret exposure checks passed.</p>'
    else:
        rows = ''.join(
            f'<tr><td>{esc(EXPOSURE_GROUPS[r["group"]]["label"])}</td>'
            f'<td>{esc(r["title"])}<div class="check-id">{esc(r["check_id"])}</div></td>'
            f'<td>{severity_chip(r["severity"])}</td><td class="num">{esc(r["resources_failed"])}</td></tr>'
            for r in exposure['failed_checks']
        )
        body = f'''<div class="table-wrap"><table>
  <thead><tr><th>Exposure</th><th>Check</th><th>Severity</th><th class="num">Resources</th></tr></thead>
  <tbody>{rows}</tbody></table></div>'''
    return f'''
<section class="card">
  <h2>Credential and secret exposure</h2>
  <p class="lead">Stale or unused credentials, admin access attached directly to users, and secrets
  stored in plain text: the gaps automated attack tools find first.</p>
  {body}
</section>'''


def render_csf_chart(s):
    functions = s['nist_csf_summary']['functions']
    unmapped = s['nist_csf_summary']['unmapped_failed_checks']
    peak = max([v['failed_checks'] for v in functions.values()] + [1])
    bars, rows = [], []
    for name, v in functions.items():
        count = v['failed_checks']
        width = (count / peak) * 100 if count else 0
        tip = f"{name}: {count} failed check(s), {v['resources_failed']} affected resource(s)"
        bars.append(f'''
    <div class="bar-row" tabindex="0" data-tip="{esc(tip)}">
      <div class="bar-label">{esc(name)}</div>
      <div class="bar-track"><div class="bar" style="width:{width:.1f}%"></div></div>
      <div class="bar-value">{count}</div>
    </div>''')
        rows.append(f'<tr><td>{esc(name)}</td><td class="num">{count}</td>'
                    f'<td class="num">{esc(v["resources_failed"])}</td></tr>')
    note = (f'<p class="muted small">{unmapped} failed check(s) have no NIST CSF mapping in '
            f"Prowler's framework data and are not counted above.</p>") if unmapped else ''
    return f'''
<section class="card">
  <h2>NIST CSF 2.0 function view</h2>
  <p class="lead">Failed checks by CSF 2.0 function. A check that supports more than one function
  is counted under each.</p>
  <div class="bars" role="img" aria-label="Failed checks per NIST CSF 2.0 function">{''.join(bars)}
  </div>
  {note}
  <details class="table-view"><summary>View as table</summary>
    <div class="table-wrap"><table>
      <thead><tr><th>CSF function</th><th class="num">Failed checks</th><th class="num">Affected resources</th></tr></thead>
      <tbody>{''.join(rows)}</tbody></table></div>
  </details>
</section>'''


def render_findings(s):
    cards = []
    for rank, r in enumerate(s['failed_check_details'], 1):
        m = r['mappings']
        csf_ids = [n['id'] for n in m['nist_csf']]
        refs = ''.join(
            f'<a href="{esc(u)}" rel="noopener noreferrer" target="_blank">Prowler check reference</a>'
            for u in (safe_url(x) for x in r.get('references', [])) if u
        )
        cards.append(f'''
  <details class="finding">
    <summary>
      <span class="rank">{rank}</span>
      {severity_chip(r['severity'])}
      <span class="f-title">{esc(r['title'])}<span class="check-id">{esc(r['check_id'])}</span></span>
      <span class="f-meta">{esc(r['resources_failed'])} resource{'s' if r['resources_failed'] != 1 else ''}</span>
    </summary>
    <div class="f-body">
      <div class="f-grid">
        <div>
          <h3>Why it matters</h3>
          {render_light_markdown(r.get('risk')) or '<p class="muted">No risk statement provided.</p>'}
          <h3>Remediation</h3>
          {render_light_markdown(r.get('remediation')) or '<p class="muted">No remediation text provided.</p>'}
          {refs}
        </div>
        <dl class="mappings">
          <dt>NIST CSF 2.0 function</dt><dd>{esc(', '.join(m['csf_functions'])) if m['csf_functions'] else '<span class="muted">Not mapped</span>'}</dd>
          <dt>NIST CSF 2.0 category</dt><dd>{esc('; '.join(m['csf_categories'])) if m['csf_categories'] else '<span class="muted">Not mapped</span>'}</dd>
          <dt>NIST CSF 2.0 subcategory</dt><dd>{id_list(csf_ids)}</dd>
          <dt>{esc(FRAMEWORK_LABELS['pci_dss_4'])}</dt><dd>{id_list(m['pci_dss_4'])}</dd>
          <dt>{esc(FRAMEWORK_LABELS['soc2'])}</dt><dd>{id_list(m['soc2'])}</dd>
          <dt>{esc(FRAMEWORK_LABELS['ffiec'])}</dt><dd>{id_list(m['ffiec'])}</dd>
        </dl>
      </div>
    </div>
  </details>''')
    if not cards:
        cards.append('<p>No failed checks.</p>')
    return f'''
<section class="card">
  <div class="section-head">
    <h2>Risk-ranked findings</h2>
    <button type="button" class="link-btn" id="toggle-all">Expand all</button>
  </div>
  <p class="lead">One row per failed control, most severe first, then by number of affected resources.
  Each title states the control requirement that was not met. Open a finding for its risk,
  remediation steps and framework mappings.</p>
  <div class="findings">{''.join(cards)}
  </div>
</section>'''


def render_methodology():
    return f'''
<section class="card methodology">
  <h2>Methodology</h2>
  <ul>
    <li><strong>Scanner:</strong> <a href="https://github.com/prowler-cloud/prowler" rel="noopener noreferrer" target="_blank">Prowler</a>
      runs read-only checks against the AWS account; this report is built from its OCSF JSON output.</li>
    <li><strong>Compliance score:</strong> passed resource results divided by passed plus failed, times 100.
      Manual checks are excluded. A scan with no pass or fail results is rejected rather than scored.</li>
    <li><strong>Credential exposure:</strong> rated by the worst severity among failed exposure checks;
      points weight each failed resource by severity (critical 10, high 7, medium 4, low 1).</li>
    <li><strong>Framework mappings:</strong> PCI DSS 4.0, SOC 2 and FFIEC come from Prowler's framework
      definitions. NIST CSF 2.0 comes from Prowler's NIST data translated to current CSF 2.0 IDs with NIST's
      official CSF 2.0 catalog. Prowler has no SOX framework, so SOC 2 criteria are shown as the closest
      proxy for SOX IT general controls.</li>
    <li><strong>Limits:</strong> mappings show which requirements a check supports with evidence; they are not
      a full assessment of any framework, and policy or process controls need manual review.</li>
  </ul>
</section>'''


# ---------------------------------------------------------------------------
# Styles and script
# ---------------------------------------------------------------------------

CSS = '''
:root{
  --page:#f6f7f9; --surface:#ffffff; --ink:#191919; --ink-2:#5c6370; --line:#e3e6ea; --line-2:#c9ced6;
  --accent:#0b3d6e; --bar:#257de0; --track:#eef1f5;
  --critical:#dc3c3d; --serious:#f18a59; --warning:#fbb315; --good:#0aac23; --neutral:#8a919c;
  --code-bg:#f1f3f6;
}
@media (prefers-color-scheme: dark){
  :root{
    --page:#0b0b0b; --surface:#191919; --ink:#efefef; --ink-2:#a3a9b3; --line:#2c2f33; --line-2:#474b52;
    --accent:#8cc3ff; --bar:#338ced; --track:#26292d; --neutral:#7d838c; --code-bg:#24272b;
  }
}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--page);color:var(--ink);font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
a{color:var(--accent)}
code{font:0.86em ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:var(--code-bg);padding:1px 5px;border-radius:4px}
.wrap{max-width:1120px;margin:0 auto;padding:28px 20px 56px}
.banner{background:var(--surface);border:1px solid var(--line);border-left:4px solid var(--warning);border-radius:8px;padding:10px 14px;margin-bottom:20px;font-size:14px}
.banner p{margin:0}.banner p+p{margin-top:6px}.banner .code-link{font-weight:600;white-space:nowrap}
header.top{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:flex-end;gap:12px;margin-bottom:22px}
header.top h1{margin:0;font-size:26px;letter-spacing:-0.01em}
header.top .sub{color:var(--ink-2);margin-top:4px}
.meta{color:var(--ink-2);font-size:13px;text-align:right}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:14px;margin-bottom:18px}
.kpi{background:var(--surface);border:1px solid var(--line);border-radius:10px;padding:16px 18px}
.kpi-label{color:var(--ink-2);font-size:13px;font-weight:600;text-transform:uppercase;letter-spacing:.04em}
.kpi-value{font-size:38px;font-weight:700;line-height:1.15;margin:6px 0 4px;font-variant-numeric:tabular-nums}
.kpi-value .unit{font-size:20px;color:var(--ink-2);margin-left:2px}
.kpi-chip{font-size:20px;padding:8px 0 6px}
.kpi-chip .chip{font-size:16px;padding:4px 12px}
.kpi-sub{color:var(--ink-2);font-size:13px}
.card{background:var(--surface);border:1px solid var(--line);border-radius:10px;padding:20px 22px;margin-bottom:18px}
.card h2{margin:0 0 4px;font-size:19px}
.lead{color:var(--ink-2);margin:0 0 14px}
.grid-2{display:grid;grid-template-columns:1fr 1fr;gap:18px}
.grid-2 > .card{margin-bottom:0}
@media (max-width:860px){.grid-2{grid-template-columns:1fr}}
.section-head{display:flex;justify-content:space-between;align-items:center;gap:12px}
.chip{display:inline-flex;align-items:center;gap:6px;font-size:12px;font-weight:700;padding:2px 9px;border-radius:999px;white-space:nowrap;border:1px solid transparent}
.chip::before{content:"";width:7px;height:7px;border-radius:50%;background:currentColor}
.sev-critical{background:color-mix(in srgb,var(--critical) 14%,transparent);color:var(--critical);border-color:color-mix(in srgb,var(--critical) 40%,transparent)}
.sev-high{background:color-mix(in srgb,var(--serious) 16%,transparent);color:#b0502a;border-color:color-mix(in srgb,var(--serious) 45%,transparent)}
.sev-medium{background:color-mix(in srgb,var(--warning) 20%,transparent);color:#8a5a00;border-color:color-mix(in srgb,var(--warning) 55%,transparent)}
.sev-low,.sev-informational,.sev-unknown{background:color-mix(in srgb,var(--neutral) 14%,transparent);color:var(--ink-2);border-color:color-mix(in srgb,var(--neutral) 40%,transparent)}
.sev-good{background:color-mix(in srgb,var(--good) 14%,transparent);color:#06701a;border-color:color-mix(in srgb,var(--good) 40%,transparent)}
@media (prefers-color-scheme: dark){
  .sev-high{color:var(--serious)} .sev-medium{color:var(--warning)} .sev-good{color:#53c556}
}
.recs{list-style:none;margin:0;padding:0;counter-reset:rec}
.recs li{padding:12px 0;border-top:1px solid var(--line)}
.recs li:first-child{border-top:0;padding-top:2px}
.rec-head{display:flex;align-items:center;gap:10px;margin-bottom:4px}
.rec-time{color:var(--ink-2);font-size:13px}
.table-wrap{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{text-align:left;padding:9px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--ink-2);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.04em}
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}
.check-id{display:block;overflow-wrap:anywhere;color:var(--ink-2);font:12px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;margin-top:2px}
.bars{display:flex;flex-direction:column;gap:10px;margin:6px 0 10px}
.bar-row{display:grid;grid-template-columns:130px 1fr 34px;align-items:center;gap:12px;padding:2px 4px;border-radius:6px;outline:none}
.bar-row:hover,.bar-row:focus-visible{background:var(--track)}
.bar-label{font-size:14px}
.bar-track{height:14px;border-radius:4px;position:relative}
.bar-track::before{content:"";position:absolute;left:0;top:0;bottom:0;border-left:1px solid var(--line-2)}
.bar{height:100%;background:var(--bar);border-radius:0 4px 4px 0;min-width:0}
.bar-value{font-weight:700;font-variant-numeric:tabular-nums;text-align:right}
.tooltip{position:fixed;z-index:10;pointer-events:none;background:var(--ink);color:var(--surface);font-size:13px;padding:6px 9px;border-radius:6px;max-width:280px;opacity:0;transition:opacity .08s}
.table-view summary{cursor:pointer;color:var(--accent);font-size:14px}
.table-view[open] summary{margin-bottom:8px}
.findings{display:flex;flex-direction:column;gap:8px}
.finding{border:1px solid var(--line);border-radius:8px;background:var(--surface)}
.finding summary{list-style:none;cursor:pointer;display:grid;grid-template-columns:28px 84px minmax(0,1fr) auto;align-items:center;gap:12px;padding:12px 14px}
.finding summary .chip{justify-self:start}
.finding summary::-webkit-details-marker{display:none}
.finding summary:hover{background:var(--track);border-radius:8px}
.finding[open] summary{border-bottom:1px solid var(--line);border-radius:8px 8px 0 0}
.rank{color:var(--ink-2);font-weight:700;font-variant-numeric:tabular-nums;text-align:right}
.f-title{font-weight:600}
.f-meta{color:var(--ink-2);font-size:13px;white-space:nowrap}
.f-body{padding:6px 16px 16px}
.f-body h3{font-size:13px;text-transform:uppercase;letter-spacing:.04em;color:var(--ink-2);margin:14px 0 4px}
.f-body p{margin:0 0 8px}
.f-body ul{margin:0 0 8px;padding-left:20px}
.f-grid{display:grid;grid-template-columns:1.25fr 1fr;gap:22px}
@media (max-width:860px){.f-grid{grid-template-columns:1fr}.finding summary{grid-template-columns:84px minmax(0,1fr)}.finding .rank{display:none}.f-meta{grid-column:2}}
@media (max-width:600px){.meta{text-align:left}.kpi-value{font-size:32px}.card{padding:16px}}
.mappings{margin:14px 0 0;display:grid;grid-template-columns:auto 1fr;gap:6px 14px;font-size:14px;align-content:start}
.mappings dt{color:var(--ink-2);font-size:13px}
.mappings dd{margin:0}
code.ref{display:inline-block;margin:0 4px 4px 0}
.f-title,.mappings dd,.f-body{min-width:0;overflow-wrap:anywhere}
.muted{color:var(--ink-2)}
.small{font-size:13px}
.link-btn{background:none;border:1px solid var(--line-2);color:var(--ink);border-radius:6px;padding:5px 10px;font:inherit;font-size:13px;cursor:pointer}
.link-btn:hover{background:var(--track)}
.methodology ul{margin:6px 0 0;padding-left:20px}
.methodology li{margin-bottom:6px}
footer{color:var(--ink-2);font-size:13px;text-align:center;margin-top:26px}
@media print{
  body{background:#fff}.banner,.kpi,.card{break-inside:avoid}
  .finding{break-inside:avoid}.finding .f-body{display:block!important}
  #toggle-all,.table-view summary{display:none}.tooltip{display:none}
}
'''

JS = '''
(function(){
  // Hover / focus tooltip for the CSF bars
  var tip=document.createElement('div');tip.className='tooltip';tip.setAttribute('role','tooltip');document.body.appendChild(tip);
  function show(e){var t=e.currentTarget.getAttribute('data-tip');if(!t)return;tip.textContent=t;tip.style.opacity=1;move(e);}
  function move(e){var r=e.currentTarget.getBoundingClientRect();var x=e.clientX||r.left+r.width/2;var y=e.clientY||r.top;
    tip.style.left=Math.min(x+14,window.innerWidth-tip.offsetWidth-8)+'px';tip.style.top=(y-tip.offsetHeight-10)+'px';}
  function hide(){tip.style.opacity=0;}
  document.querySelectorAll('.bar-row').forEach(function(el){
    el.addEventListener('mouseenter',show);el.addEventListener('mousemove',move);el.addEventListener('mouseleave',hide);
    el.addEventListener('focus',show);el.addEventListener('blur',hide);});
  // Expand / collapse all findings
  var btn=document.getElementById('toggle-all');
  if(btn){btn.addEventListener('click',function(){var items=document.querySelectorAll('.finding');
    var open=btn.textContent==='Expand all';items.forEach(function(d){d.open=open;});
    btn.textContent=open?'Collapse all':'Expand all';});}
})();
'''


def render_page(s, sample, source_name):
    generated = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')
    # Sample mode is the public demo. Visitors often arrive from a resume or
    # LinkedIn link with no context, so the banner says what the page is,
    # links to the code, and explains that the low score is by design.
    banner = (
        '<div class="banner">'
        '<p><strong>Demo report.</strong> Sample output from an open-source scanner I built that '
        'turns Prowler AWS scan results into an executive compliance report. '
        f'<a class="code-link" href="{REPO_URL}">View the code on GitHub</a></p>'
        '<p>The scan is fictional (account 123456789012) and contains no real account data. '
        'The sample account is set up with common misconfigurations to show how findings are '
        'prioritized, so the low score is expected.</p>'
        '</div>') if sample else ''
    # Open Graph tags give the demo a title, description and image when the
    # link is shared. Real scan reports are private files, so they get none.
    social = f'''<meta property="og:type" content="website">
<meta property="og:title" content="Cloud Banking Compliance Scanner: demo report">
<meta property="og:description" content="AWS security findings scored and mapped to NIST CSF 2.0, PCI DSS 4.0, FFIEC and SOC 2 in an executive report. Built from fictional sample data.">
<meta property="og:url" content="{DEMO_URL}">
<meta property="og:image" content="{DEMO_URL}{SOCIAL_IMAGE}">
<meta name="twitter:card" content="summary_large_image">
''' if sample else ''
    return f'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<meta name="robots" content="noindex">
{social}<title>Cloud Banking Compliance Report</title>
<style>{CSS}</style>
</head>
<body>
<main class="wrap">
  {banner}
  <header class="top">
    <div>
      <h1>Cloud Banking Compliance Report</h1>
      <div class="sub">AWS security posture mapped to NIST CSF 2.0, PCI DSS 4.0, SOC 2 and FFIEC</div>
    </div>
    <div class="meta">Generated {esc(generated)}<br>Source: {esc(source_name)}</div>
  </header>
  {render_kpis(s)}
  <div class="grid-2">
    {render_recommendations(s)}
    {render_csf_chart(s)}
  </div>
  <div style="height:18px"></div>
  {render_exposure(s)}
  {render_findings(s)}
  {render_methodology()}
  <footer>Built with <a href="{REPO_URL}">cloud-banking-compliance-scanner</a> and Prowler.</footer>
</main>
<script>{JS}</script>
</body>
</html>
'''


def main():
    parser = argparse.ArgumentParser(description='Generate an HTML executive report from a Prowler OCSF scan')
    parser.add_argument('--input', required=True, help='Prowler OCSF JSON file')
    parser.add_argument('--output', required=True, help='Where to write the HTML report')
    parser.add_argument('--sample', action='store_true', help='Mark the report as sample data')
    args = parser.parse_args()

    try:
        generator = ComplianceSummaryGenerator(Path(args.output).parent, timestamp='html')
        findings = generator.parse_prowler_ocsf_json(args.input)
        summary = generator.generate_executive_summary(findings)
        if summary is None:
            raise ValueError(f"no findings in {args.input}")
    except (OSError, ValueError) as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(render_page(summary, args.sample, Path(args.input).name), encoding='utf-8')
    print(f"Wrote {output}")
    return 0


if __name__ == '__main__':
    sys.exit(main())
