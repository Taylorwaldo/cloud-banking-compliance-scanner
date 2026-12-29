#!/usr/bin/env python3
"""
Build configs/framework_map.json from Prowler's own framework definitions.

Prowler ships a JSON file per compliance framework that lists which Prowler
checks support each requirement. This script inverts those files into one
lookup table keyed by check ID:

    "iam_root_mfa_enabled": {
        "nist_csf":  ["PR.AA-01", ...],
        "pci_dss_4": ["8.4.2", ...],
        "soc2":      ["CC6.1", ...],
        "ffiec":     ["D3.PC.Im.B.7", ...]
    }

NIST CSF 2.0 IDs are translated through NIST's official CSF 2.0 catalog
(OSCAL), because Prowler's "nist_csf_2.0_aws" file still uses many CSF 1.1
IDs that CSF 2.0 withdrew (PR.AC, PR.IP, PR.PT, DE.DP, ID.BE, RS.RP) and
mislabels a few. For each Prowler NIST requirement we:
  1. Match its description against NIST's official statement text (this
     catches mislabeled IDs, e.g. a 1.1 ID.GV-3 statement filed as GV.PO-03).
  2. Otherwise look it up by ID.
  3. If NIST marks it withdrawn, follow NIST's own "moved_to" and
     "incorporated_into" links to the current CSF 2.0 subcategories.
Anything that still cannot be resolved is left unmapped and listed in the
output under _source.unresolved_nist_ids.

The generated file is committed so reports are reproducible and the summary
script works without Prowler installed (for tests and the demo report).
Re-run this after upgrading Prowler:

    curl -sSfLO https://raw.githubusercontent.com/usnistgov/oscal-content/main/nist.gov/CSF/v2.0/json/NIST_CSF_v2.0_catalog.json
    python3 scripts/build_framework_map.py --nist-catalog NIST_CSF_v2.0_catalog.json
    (add --compliance-dir <path>/prowler/compliance/aws if Prowler is not installed)
"""

import argparse
import json
import re
import sys
from pathlib import Path

# Prowler framework file -> key used in our map
FRAMEWORK_FILES = {
    'nist_csf': 'nist_csf_2.0_aws.json',
    'pci_dss_4': 'pci_4.0_aws.json',
    'soc2': 'soc2_aws.json',
    'ffiec': 'ffiec_aws.json',
}

NIST_CATALOG_URL = ('https://raw.githubusercontent.com/usnistgov/oscal-content/main/'
                    'nist.gov/CSF/v2.0/json/NIST_CSF_v2.0_catalog.json')

DEFAULT_OUTPUT = Path(__file__).resolve().parent.parent / 'configs' / 'framework_map.json'


def natural_key(req_id):
    """Sort key so "8.3.5" comes before "8.3.10" and "B.3" before "B.15"."""
    return [int(part) if part.isdigit() else part for part in re.split(r'(\d+)', req_id)]


def normalize_csf_id(name):
    """Return the official NIST CSF 2.0 subcategory ID.

    Prowler writes "GV.RM-1"; the official CSF 2.0 format is zero-padded,
    "GV.RM-01". Returns None if the name does not look like a CSF ID.
    """
    match = re.fullmatch(r'([A-Z]{2})\.([A-Z]{2})-(\d+)', name.strip())
    if not match:
        return None
    function, category, number = match.groups()
    return f"{function}.{category}-{int(number):02d}"


def _normalize_text(text):
    """Lowercase letters only, so punctuation and spacing differences don't matter."""
    return re.sub(r'[^a-z]', '', text.lower())


def load_nist_catalog(path):
    """Read NIST's CSF 2.0 OSCAL catalog into a flat lookup.

    Returns (elements, by_text):
      elements: label -> {status, links, text, function, category}
                for functions, categories and subcategories, including the
                withdrawn CSF 1.1 elements NIST kept for traceability
      by_text:  normalized statement text -> label
    """
    catalog = json.loads(Path(path).read_text(encoding='utf-8'))['catalog']
    elements = {}

    def walk(node, function='', category=''):
        for item in node.get('groups', []) + node.get('controls', []):
            props = {p['name']: p['value'] for p in item.get('props', [])}
            label = props.get('label', item['id'])
            item_class = item.get('class', '')
            # Group labels look like "GOVERN (GV)" or "Organizational Context (GV.OC)"
            if item_class == 'function':
                function = f"{item['title'].title()} ({item['id']})"
            elif item_class == 'category':
                category = label   # already "Organizational Context (GV.OC)"
            statement = next((p.get('prose', '') for p in item.get('parts', [])
                              if p['name'] == 'statement'), '')
            elements[label] = {
                'status': props.get('status', 'active'),
                'links': [l['href'] for l in item.get('links', [])
                          if l.get('rel') in ('moved_to', 'incorporated_into')],
                'text': statement,
                'function': function,
                'category': category,
            }
            walk(item, function, category)

    walk(catalog)
    by_text = {_normalize_text(v['text']): k for k, v in elements.items() if v['text']}
    return elements, by_text


def resolve_csf(prowler_req, elements, by_text):
    """Translate one Prowler NIST requirement into current CSF 2.0 subcategory IDs."""
    start = by_text.get(_normalize_text(prowler_req.get('Description', '')))
    if not start:
        start = normalize_csf_id(prowler_req.get('Name', ''))
    if not start or start not in elements:
        return []

    resolved, queue, seen = [], [start], set()
    while queue:
        label = queue.pop(0)
        if label in seen or label not in elements:
            continue
        seen.add(label)
        element = elements[label]
        if element['status'] == 'withdrawn':
            queue.extend(element['links'])       # follow NIST's own crosswalk
        elif '-' in label:                         # active subcategory, e.g. PR.AA-01
            resolved.append(label)
        # Links that point to a whole category (e.g. "GV.RR") are skipped:
        # we only map to specific subcategories.
    return sorted(set(resolved))


def requirement_id(framework, req):
    """Return the human-facing requirement ID for one Prowler requirement."""
    attrs = (req.get('Attributes') or [{}])[0]

    if framework == 'nist_csf':
        return normalize_csf_id(req.get('Name', ''))

    if framework == 'pci_dss_4':
        # Prowler splits each PCI requirement into one entry per check and
        # gives them made-up IDs like "1.2.5.1". The real requirement number
        # is the prefix of the Section text: "1.2.5: Network security ...".
        section = attrs.get('Section', '')
        return section.split(':', 1)[0].strip() or req.get('Id')

    if framework == 'soc2':
        # Name looks like "CC6.1 The entity implements ..."; keep "CC6.1".
        return (req.get('Name') or req.get('Id', '')).split(' ', 1)[0]

    if framework == 'ffiec':
        # Name is the FFIEC CAT statement ID, e.g. "D1.G.IT.B.1".
        return req.get('Name') or req.get('Id')

    return req.get('Id')


def find_prowler_compliance_dir():
    """Locate the compliance/aws folder of an installed Prowler package."""
    try:
        from importlib.resources import files
        return Path(str(files('prowler.compliance') / 'aws'))
    except (ImportError, ModuleNotFoundError):
        return None


def prowler_version():
    try:
        from importlib.metadata import version
        return version('prowler')
    except Exception:
        return 'unknown'


def build_map(compliance_dir, version, nist_catalog):
    checks = {}
    csf_index = {}
    unresolved = set()
    elements, by_text = load_nist_catalog(nist_catalog)

    for key, filename in FRAMEWORK_FILES.items():
        path = Path(compliance_dir) / filename
        data = json.loads(path.read_text(encoding='utf-8'))

        for req in data.get('Requirements', []):
            if not req.get('Checks'):
                continue

            if key == 'nist_csf':
                req_ids = resolve_csf(req, elements, by_text)
                if not req_ids:
                    unresolved.add(req.get('Name') or req.get('Id'))
                for csf_id in req_ids:
                    # Official NIST names, not Prowler's
                    element = elements[csf_id]
                    csf_index[csf_id] = {
                        'function': element['function'],   # e.g. "Protect (PR)"
                        'category': element['category'],   # e.g. "Data Security (PR.DS)"
                        'description': element['text'],
                    }
            else:
                req_id = requirement_id(key, req)
                req_ids = [req_id] if req_id else []

            for check_id in req['Checks']:
                entry = checks.setdefault(check_id, {k: [] for k in FRAMEWORK_FILES})
                for req_id in req_ids:
                    if req_id not in entry[key]:
                        entry[key].append(req_id)

    # Sort everything so the generated file has stable, reviewable diffs
    for entry in checks.values():
        for key in entry:
            entry[key].sort(key=natural_key)

    return {
        '_source': {
            'generated_by': 'scripts/build_framework_map.py',
            'prowler_version': version,
            'frameworks': FRAMEWORK_FILES,
            'nist_catalog': NIST_CATALOG_URL,
            'unresolved_nist_ids': sorted(unresolved),
        },
        'nist_csf': dict(sorted(csf_index.items())),
        'checks': dict(sorted(checks.items())),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('--compliance-dir', help="Prowler's compliance/aws folder")
    parser.add_argument('--prowler-version', help='Version label to record')
    parser.add_argument('--nist-catalog', required=True,
                        help=f"NIST CSF 2.0 OSCAL catalog JSON (download: {NIST_CATALOG_URL})")
    parser.add_argument('--output', default=str(DEFAULT_OUTPUT))
    args = parser.parse_args()

    compliance_dir = args.compliance_dir or find_prowler_compliance_dir()
    if not compliance_dir or not Path(compliance_dir).is_dir():
        print("ERROR: Prowler compliance folder not found. Install Prowler or "
              "pass --compliance-dir.", file=sys.stderr)
        return 1

    mapping = build_map(compliance_dir, args.prowler_version or prowler_version(),
                        args.nist_catalog)
    Path(args.output).write_text(json.dumps(mapping, indent=2) + '\n', encoding='utf-8')
    print(f"Wrote {args.output}: {len(mapping['checks'])} checks, "
          f"{len(mapping['nist_csf'])} NIST CSF 2.0 subcategories")
    if mapping['_source']['unresolved_nist_ids']:
        print("Prowler NIST IDs with no CSF 2.0 equivalent (left unmapped): "
              + ', '.join(mapping['_source']['unresolved_nist_ids']))
    return 0


if __name__ == '__main__':
    sys.exit(main())
