"""Shared definitions. No data access at import; DEV is the only selection input."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import json
from math import comb, sqrt
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
E = ROOT / 'evaluation'
MC = ROOT / 'model-compare'
sys.path.insert(0, str(MC))
import evaluation as p1
import run as harness

CONFIG = MC / 'config.p5-replay.run1.json'
V3 = MC / 'p5-replay-run1-converter-v3.frozen.json'
POLICY = E / 'configs/selection.json'
DEV = E / 'results/development'
FINAL = E / 'results/benchmark'
MANIFEST = E / 'freeze_manifest.json'
METRICS = ('fix_success', 'valid_output', 'functional_test_pass', 'attack_blocked', 'scanner_cleared')
EXTRA = ('raw_format_valid', 'git_apply', 'scanner_execution')
MODES = {'functional_test_pass': 'functional', 'attack_blocked': 'attack', 'scanner_cleared': 'scanner'}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def utc():
    return datetime.now(timezone.utc).isoformat()


def git(*args):
    return subprocess.check_output(['git', *args], cwd=ROOT)


def read(p):
    return json.loads(p.read_text(encoding='utf8'))


def write(p, data, mode='w'):
    with p.open(mode, encoding='utf8') as stream:
        json.dump(data, stream, indent=2, sort_keys=True, allow_nan=False)
        stream.write('\n')


def digest(p):
    with p.open('rb') as stream:
        import hashlib
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def policy():
    require(digest(POLICY) == POLICY.with_suffix('.sha256').read_text().split()[0], 'selection policy drift')
    return read(POLICY)


def findings(payload, cwe):
    require(isinstance(payload, dict) and isinstance(payload.get('findings'), list)
            and not payload.get('errors') and 'infrastructure_error' not in payload, 'incomplete scanner evidence')
    return {f['rule_id'] for f in payload['findings'] if f['cwe'] == cwe}


def outcome_states(record):
    """Applicable means a specified test exists, not that a patch reached it."""
    states = {}
    for key in METRICS + EXTRA:
        value = record.get(key)
        if key == 'scanner_execution':
            value = True if isinstance(record.get('scanner_evidence', {}).get('findings'), list) else None
        observed = key in MODES and MODES[key]+'_evidence' in record and type(value) is bool
        if record.get('execution_status') == 'infrastructure_error' and not observed and (value is not True or key == 'fix_success'):
            states[key] = 'timeout' if 'timeout' in record['failure_reasons'] else 'unavailable'
        elif key in record.get('unsupported_checks', []):
            states[key] = 'unsupported'
        elif key == 'git_apply' and record.get('raw_format_valid') is not True:
            states[key] = 'skipped'
        elif key in MODES and key != 'scanner_cleared' and value is False and 'timeout' in record['failure_reasons'] and MODES[key] + '_evidence' not in record:
            states[key] = 'timeout'
        else:
            states[key] = {True: 'passed', False: 'failed', None: 'skipped'}[value]
    return states


def rate(n, d):
    return {'numerator': n, 'denominator': d, 'percent': 100*n/d if d else None}


def wilson(n, d):
    if not d:
        return None
    z = 1.959963984540054
    p, a = n/d, z*z/d
    b = z*sqrt(p*(1-p)/d + a/(4*d))
    return [100*max(0, (p+a/2-b)/(1+a)), 100*min(1, (p+a/2+b)/(1+a))]


def group(rows):
    result = {}
    for key in METRICS + EXTRA:
        counts = Counter(row['states'][key] for row in rows)
        n, d = counts['passed'], len(rows)
        result[key] = {'all': rate(n, d), 'applicable': rate(n, d-counts['unsupported']),
                       'states': {s: counts[s] for s in ('passed','failed','skipped','timeout','unavailable','unsupported')},
                       'wilson95_percent': wilson(n, d)}
    return result


def summary(rows):
    classes = sorted({r['class'] for r in rows})
    groups = {c: group([r for r in rows if r['class'] == c]) for c in classes}
    return {'overall': group(rows), 'classes': groups,
            'macro_percent': {k: sum(g[k]['all']['percent'] for g in groups.values()) / len(groups)
                              if groups else None for k in METRICS}}


def paired(left, right):
    def index(rows):
        idx = {r['case_id']:r for r in rows}
        require(len(idx) == len(rows), 'duplicate paired case')
        return idx
    a, b = index(left), index(right)
    require(a.keys() == b.keys() and all(a[k]['class'] == b[k]['class'] for k in a), 'unpaired cases')
    bins = {k:[] for k in ('both','left_only','right_only','neither')}
    for k in sorted(a):
        x, y = (m[k]['states']['fix_success'] for m in (a,b))
        require({x,y} <= {'passed','failed'}, 'missing fix evidence')
        bucket = ('neither','right_only','left_only','both')[2*int(x=='passed')+int(y=='passed')]
        bins[bucket].append(k)
    l, r = len(bins['left_only']), len(bins['right_only'])
    p = min(1, 2*sum(comb(l+r,i) for i in range(min(l,r)+1))/2**(l+r)) if l+r else None
    return {**bins, 'exact_mcnemar_p':p}


def decide(rows, spec, expected):
    tags = spec['candidates']
    require(bool(expected) and len(rows) == len(expected)*len(tags), 'incomplete DEV matrix')
    by = {t:[r for r in rows if r['tag']==t] for t in tags}
    for rs in by.values():
        require({r['case_id']:r['class'] for r in rs} == expected and len(rs)==len(expected), 'incomplete DEV pairs')
        require(all(r['split']=='dev' and r['format']=='strict' and r['status']!='infrastructure_error' for r in rs), 'ineligible evidence')
    scores = {t:tuple(sum(r['states'][m]=='passed' for r in rs) for m in spec['priority']) for t,rs in by.items()}
    base = tags[0]
    eligible = [t for t in tags if scores[t][0] and (t==base or scores[t][0]>scores[base][0])]
    require(eligible, 'no candidate with verified remediation')
    return max(eligible, key=scores.get)
