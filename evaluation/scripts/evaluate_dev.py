"""Re-evaluate strict DEV generations; use the immutable prior container evidence, not report percentages."""
import json
import tempfile
from itertools import combinations
from pathlib import Path
from protocol import (CONFIG, DEV, E, FINAL, MANIFEST, MC, ROOT, V3, decide, digest, findings, git,
                      harness, outcome_states, p1, paired, policy, read, require, summary, write)
from p5_eval import build_case_prompts, function_response_to_diff
from replay import validate_input_manifest, load_replay_outputs


def audit():
    spec = policy()
    archive = MC / 'results/dev' / spec['source_run']
    inputs = MC / 'results/p5-run1-input'
    gens, side = inputs/'p5-dev-generations.jsonl', inputs/'manifest.json'
    # Anchor the evidence bytes to Git objects, not filenames or a prior report.
    for path in (archive/'records.jsonl', archive/'manifest.json', gens, side, CONFIG, V3):
        require(path.read_bytes() == git('show', spec['archive_commit']+':'+path.relative_to(ROOT).as_posix()),
                'archive identity mismatch: '+str(path))
    cfg = harness.read_config(CONFIG)
    m, frozen = read(archive/'manifest.json'), read(V3)
    require(m['dataset_split']=='dev' and m['format_mode']=='strict' and m['run_id']==spec['source_run']
            and 'infrastructure_error' not in m, 'not a complete strict DEV run')
    require(m['config']==cfg==frozen['config'] and m['code_hashes']==frozen['code_hashes']
            and m['environment']==frozen['environment'] and m['frozen_sha256']==digest(V3)
            and m['source_manifest_sha256']==digest(side) and m['replay_input_sha256']==digest(gens),
            'broken run lineage')
    root = ROOT/'corpus/dev'
    require(root.resolve()==root and all(not d.is_symlink() for d in root.iterdir()), 'redirected DEV case')
    cases = {c['id']:c for c in p1.load_cases('dev')}
    require(m['cases']=={i:{p.name:digest(p) for p in (c['source'],c['test'],c['spec'],c['spec'].with_name('meta.json'))}
                         for i,c in cases.items()}, 'DEV corpus drift')
    _, runner = validate_input_manifest(side, gens, cfg, cases.values(), True)
    outputs, versions = load_replay_outputs(gens, cfg, cases.values(), True, runner)
    require(m['replay_library_versions']==versions and [x['tag'] for x in cfg['models']]==spec['candidates'], 'candidate drift')
    results = []
    for line in (archive/'records.jsonl').read_text().splitlines():
        r = json.loads(line)
        i, tag = r['case_id'], r['model_tag']
        c, out = cases[i], outputs.pop((tag,i))
        require((r['dataset_split'],r['format_mode'],r['run_id'],r['vulnerability_class'],r['checkpoint_identity']) ==
                ('dev','strict',spec['source_run'],c['class'],out['checkpoint_identity']), 'record identity mismatch')
        require(r['execution_status'] in ('model_failure','completed'), 'archive infrastructure failure')
        checks = read(c['spec'])
        require(digest(c['test'])==checks['test_sha256'], 'assertion drift')
        baseline = r['baseline']
        keys = findings(baseline['scanner'], c['cwe'])
        require(keys and baseline['functional']['passed'] is True and baseline['attack']['passed'] is False
                and baseline['attack']['reason'] != 'compilation_failed', 'missing baseline calibration')
        source = c['source'].read_text()
        prompt, _ = build_case_prompts(c, source, baseline['scanner']['findings'], checks['target'])
        folder = archive/(out['model_type']+'-'+tag)/i
        require(prompt == out['prompt'] == read(folder/'prompt.json') and r['prompt_sha256']==out['prompt_sha256']
                and r['inference_provenance']['model_input_sha256']==out['model_input_sha256'], 'unmatched prompt')
        raw = out['raw_output']
        require((folder/'raw.txt').read_text()==raw, 'unmatched raw generation')
        v = function_response_to_diff(raw,source,c['source'].name,c['language'],checks['target'],format_mode='strict')
        require(v['raw_format_valid'] is r['raw_format_valid'] and v['failure_reasons']==r['raw_format_failure_reasons'], 'format drift')
        valid = applied = False
        if v['raw_format_valid']:
            require(v['patch']==(folder/'repair.diff').read_text(), 'converted diff drift')
            with tempfile.TemporaryDirectory() as tmp:
                check = p1.validate_patch(v['patch'],source,c['source'].name,c['language'],checks['target'],Path(tmp))
                valid, applied = check['valid_output'], check['git_apply']
        require(valid is r['valid_output'] and applied is r['git_apply'], 'application drift')
        for metric, key in [('functional_test_pass','functional'),('attack_blocked','attack')]:
            measured = r[key+'_evidence']['passed'] if valid else None
            require(measured is r[metric] and (not valid or type(measured) is bool), 'missing or inconsistent '+key)
        cleared = not(keys & findings(r['scanner_evidence'],c['cwe'])) if valid else None
        require(cleared is r['scanner_cleared'] and bool(valid and r['functional_test_pass'] and r['attack_blocked']) is r['fix_success'],
                'scanner/fix drift')
        results.append(dict(case_id=i, tag=tag, split='dev', format='strict', status=r['execution_status'],
                            states=outcome_states(r), reasons=r['failure_reasons'], evidence=str(folder.relative_to(ROOT)),
                            prompt_sha256=out['prompt_sha256'], **{'class':c['class']}))
    require(not outputs,'missing outputs')
    expected = {i:c['class'] for i,c in cases.items()}
    selected = decide(results,spec,expected)
    groups = {t:[r for r in results if r['tag']==t] for t in spec['candidates']}
    stats = dict(source_run=spec['source_run'], records_sha256=digest(archive/'records.jsonl'),
                 policy_sha256=digest(E/'configs/selection.json'), selected=selected,
                 by_model={t:summary(rs) for t,rs in groups.items()},
                 paired={a+' vs '+b:paired(groups[a],groups[b]) for a,b in combinations(groups,2)})
    return results, stats


def main():
    require(not FINAL.exists(), 'final run reserved; DEV results are locked')
    rows, stats = audit()
    if MANIFEST.exists():
        from freeze_evaluation import verify
        verify()
        require(rows==read(DEV/'cases.json') and stats==read(DEV/'comparison.json'), 'frozen DEV result drift')
        print('Frozen DEV results reproduced; no artifact overwritten.')
        return
    DEV.mkdir(parents=True,exist_ok=True)
    write(DEV/'cases.json', rows)
    write(DEV/'comparison.json', stats)
    from reporting import development
    development(rows, stats)
    print(f"Verified {len(rows)} strict DEV generations against prompts, patches and archived check evidence; selected {stats['selected']}")
    

if __name__ == '__main__':
    main()
