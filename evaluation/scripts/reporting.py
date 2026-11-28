"""Render only measured values; the final report has an explicit pending state."""
from collections import Counter
from html import escape
from protocol import E, METRICS, utc

REPORTS = E/'reports'
LABELS = dict(zip(METRICS, ('Fix','Valid patch','Functional','Attack blocked','Scanner cleared')))


def frac(v):
    return f"{v['numerator']}/{v['denominator']} ({v['percent']:.3f}%)" if v['percent'] is not None else 'N/A (0/0)'


def table(headers, rows):
    return '\n'.join('| '+' | '.join(map(str,row))+' |' for row in [headers,['---']*len(headers),*rows])


def plot(by, tags):
    """Small multiples: common 0–100 scale, equal case weights within a panel."""
    classes = list(by[tags[0]]['classes'])
    groups = ['Overall']+classes
    colors = ['#234e78','#12836e','#a95a17']
    lines = ['<svg xmlns="http://www.w3.org/2000/svg" width="840" height="930" viewBox="0 0 840 930">',
             '<title>Strict DEV success rates by class, metric and model</title>',
             '<rect width="100%" height="100%" fill="white"/>','<g font-family="sans-serif" fill="#182535">']
    for j,t in enumerate(tags):
        lines.append(f'<text x="{20+270*j}" y="25" fill="{colors[j]}">{escape(t)}</text>')
    for i,c in enumerate(groups):
        y = 65+172*i
        lines.append(f'<text x="20" y="{y}" font-weight="bold">{escape(c)}</text>')
        for j,k in enumerate(METRICS):
            x = 20+j*165
            lines.append(f'<text x="{x}" y="{y+22}" font-size="14">{LABELS[k]}</text>')
            for z,t in enumerate(tags):
                g = by[t]['overall'] if i==0 else by[t]['classes'][c]
                v = g[k]['all']
                lines.append(f'<rect x="{x}" y="{y+34+30*z}" width="{v["percent"]:.2f}" height="12" fill="{colors[z]}"/>')
                lines.append(f'<text x="{x+103}" y="{y+45+30*z}" font-size="12">{v["numerator"]}/{v["denominator"]}</text>')
    (REPORTS/'development_rates.svg').write_text('\n'.join(lines+['</g></svg>']))


def development(rows, stats):
    by, win = stats['by_model'],stats['selected']
    tags = list(dict.fromkeys(r['tag'] for r in rows))
    base = tags[0]
    g = by[win]['overall']
    classes = list(by[base]['classes'])
    tbl = []
    deltas = []
    for c in ['Overall',*classes]:
        ref = by[base]['overall'] if c=='Overall' else by[base]['classes'][c]
        for t in tags:
            data = by[t]['overall'] if c=='Overall' else by[t]['classes'][c]
            f = data['fix_success']['all']
            tbl.append([c,t,*[frac(data[k]['all']) for k in METRICS],f['denominator']-f['numerator']])
            if t!=base:
                deltas.append([c,t,*[f"{data[k]['all']['percent']-ref[k]['all']['percent']:+.3f}" for k in METRICS]])
    reasons = []
    for c in classes:
        for t in tags:
            ct = Counter(e for r in rows if r['class']==c and r['tag']==t for e in r['reasons'])
            reasons.append([c,t,'; '.join(f'{v} × {k}' for k,v in ct.items()) or 'None recorded'])
    principle = ('P1 Fix requires a valid, applicable target patch and passing functional and attack checks. '
                 'Scanner Rate counts clearance of every *original* matched CWE/rule, not a globally clean scan; '
                 'it is independent of Fix. Valid output includes successful application per P1; raw format and Git application are also recorded separately.')
    invalid = [r['case_id'] for r in rows if r['tag']==base and r['class']=='command_injection' and r['states']['raw_format_valid']=='failed']
    regressions = [r['case_id'] for r in rows if r['tag']==win and r['states']['functional_test_pass']=='failed']
    text = [
        '# Development comparison — strict P5',
        f'**Decision:** {win} leads on strict DEV Fix Rate: {frac(g["fix_success"]["all"])}. This is a re-analysis of executed, archived checks, not fresh GPU inference or a new Docker run.',
        '## Data and method', 'The declared DEV metadata give '+', '.join(f'{c} ({by[base]["classes"][c]["fix_success"]["all"]["denominator"]})' for c in classes)+'. Templates and samples are not cases.',
        'Same Qwen2.5-Coder-7B-Instruct NF4 base, no adapter vs PEFT rank 16 and 32. One greedy generation per case, seed 42, context 8192, max 2048 new tokens. No retries. The audit checks raw answers and common prompt/token identities, rebuilds prompts, converts strict functions and applies diffs in temporary Git directories. It then scores the archived baseline and post-patch container evidence. No candidate code executes on the host.',
        principle, 'Tests exist for every assigned case; **applicable and all-case denominators coincide**. Skips after invalid format stay in both. No unsupported checks or infrastructure errors in this strict archive. A skipped check is not an observed regression.',
        '## Micro and per-class results',table(['Class','Tag',*LABELS.values(),'Not fixed'],tbl),
        '## Difference vs prompted (percentage points)',table(['Class','Tag',*LABELS.values()],deltas),
        '## Macro average (unweighted mean of class percentages)',table(['Tag',*LABELS.values()],[[t,*[f"{by[t]['macro_percent'][k]:.3f}%" for k in METRICS]] for t in tags]),
        '![DEV rates by class](development_rates.svg)',
        '## Check coverage',table(['Tag','Raw format accepted','Patch applied','Post-patch scanner completed','Scanner errors','Scanner skipped','Executed functional failures'],[
            [t,*[frac(by[t]['overall'][k]['all']) for k in ('raw_format_valid','git_apply','scanner_execution')],
             by[t]['overall']['scanner_execution']['states']['unavailable'],by[t]['overall']['scanner_execution']['states']['skipped'],by[t]['overall']['functional_test_pass']['states']['failed']] for t in tags]),
        '## Paired outcomes and uncertainty','Each pair uses identical case IDs. Exact two-sided McNemar conditions on discordant cases; it is descriptive here, with no multiple-comparison correction. Wilson 95% intervals for every metric are in comparison.json. Patterned DEV cases are not a random production sample.',
        table(['Left vs right','Both','Left only','Right only','Neither','Exact p'],[[key,*[len(v[k]) for k in ('both','left_only','right_only','neither')],v['exact_mcnemar_p']] for key,v in stats['paired'].items()]),
        table(['Tag','Fix Wilson 95%'],[[t,'–'.join(f'{n:.2f}%' for n in by[t]['overall']['fix_success']['wilson95_percent'])] for t in tags]),
        'Individual case IDs in all four paired groups are in [comparison.json](../results/development/comparison.json).',
        '## Observed failure reasons (multiple per case)',table(['Class','Tag','Count and reason'],reasons),
        f"The prompted model had {len(invalid)} strict format rejections on command-injection cases: {', '.join(invalid) or 'none'}. The selected model failed executed functional checks on {', '.join(regressions) or 'no cases'}. Scanner clearance may fail even when behavior passes. These outcomes identify where the difference occurs, not why training produced it.",
        '## Limits and reproduction','Only eight observations per class. One case moves the class rate 12.5 pp. The previously published lenient sensitivity study reverses the ranking; it is not pooled here. Inference latency, actual GPU placement and truncation were not recorded per case. The recorded base revision is not a verified training revision. See [original study](../../docs/p5_finetuned_evaluation.md).',
        f'Source: `model-compare/results/dev/{stats["source_run"]}/records.jsonl` (SHA-256 `{stats["records_sha256"]}`). Case rows link to preserved prompts, raw outputs and diffs; baseline/test/scanner logs are embedded in those original records. Run `python3 evaluation/scripts/evaluate_dev.py`. Selection policy is in `evaluation/configs/selection.json`. Published results predate this audit; the policy is not a retrospective claim of blinding.']
    (REPORTS/'development_comparison.md').write_text('\n\n'.join(text)+'\n')
    winners = []
    for c in classes:
        fixes = {t:by[t]['classes'][c]['fix_success']['all']['numerator'] for t in tags}
        winners.append([c,', '.join(t for t,n in fixes.items() if n==max(fixes.values()))])
    date = utc()[:10]
    rationale = 'Highest all-case strict Fix Rate on the complete paired development matrix; no benchmark outcome was used.'
    rec = [ '# Model recommendation',f'**Select {win}** for the single final evaluation, not for unattended production deployment.',table(['Class','Best strict fix count (ties retained)'],winners),
            f"Compared with the prompted model: valid patches {frac(g['valid_output']['all'])} vs {frac(by[base]['overall']['valid_output']['all'])}; functional passes {frac(g['functional_test_pass']['all'])} vs {frac(by[base]['overall']['functional_test_pass']['all'])}. More accepted patches and more verified remediations do not imply fewer observed functional regressions. No comparable per-case inference latency was archived.",
            'The rank-32 candidate is reported, not discarded. P5 strict is primary; a lenient converter, retrying deployment service or different serving precision is a different system. No pre-approved production acceptance threshold was found.',
            '## Final decision','\n'.join(['```',f'Selected Model: {win}',f'Selection Date: {date} UTC','Development Dataset: corpus/dev/ (strict P5)',
              *[f'Development {label} Rate: {frac(g[k]["all"])}' for k,label in [('fix_success','Fix'),('attack_blocked','Attack Blocked'),('functional_test_pass','Functional Pass'),('scanner_cleared','Scanner Clearance')]],
              'Decision Rationale: '+rationale,'Known Limitations: small paired DEV sample; strict-format sensitivity; legacy inference provenance.',
              'Production Recommendation: human-reviewed pilot only after independent final validation; keep per-patch validation and rejection.','```'])]
    (REPORTS/'model_recommendation.md').write_text('\n\n'.join(rec)+'\n')
    plot(by,tags)
    return rationale


def pending(stats):
    t=stats['selected']
    (REPORTS/'final_evaluation.md').write_text(f'''# Final evaluation — pending authorization and runtime readiness

**Benchmark: SEALED / NOT EXECUTED.** No case counts, fingerprint, benchmark scores, per-class results, security or functional conclusions are available. No benchmark result files have been created.

DEV selected **{t}**, with {frac(stats['by_model'][t]['overall']['fix_success']['all'])} strict DEV fixes. This is not an estimate of final performance. See [development comparison](development_comparison.md) and [selection rationale](model_recommendation.md).

The decision freeze binds the selected adapter, prompts, reference data, evaluator, configuration and DEV evidence by SHA-256. Verify the manifest before readiness checks. Physical weights and the image must be available on a qualified host; the runtime attestation must be sealed there *before* unsealing. No fallback to Ollama, another adapter, or a rebuilt image. The explicit authorized command checks both freezes, preloads just the selected model, reserves one run, and journals all assigned cases using the same strict P1 procedure. An interrupted/failed run is retained; no automatic recovery.

Reproducibility commands and custody limitations: [evaluation guide](../README.md). DEV is small and format-sensitive; the legacy training revision, exact dtype and per-case inference latency were not established. Do not deploy unreviewed repairs or tune any component using final results.
''')
