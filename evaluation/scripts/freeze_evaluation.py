"""Freeze the DEV decision and protocol. A separate measured runtime attestation is mandatory."""
import argparse
import hashlib
import json
import platform
from protocol import CONFIG, DEV, E, FINAL, MANIFEST, MC, POLICY, ROOT, V3, digest, git, policy, read, require, utc, write
from evaluate_dev import audit
from reporting import pending


def hash_tree(data):
    return hashlib.sha256(json.dumps(data,sort_keys=True,separators=(',',':')).encode()).hexdigest()


def file_map(paths):
    result = {}
    for p in paths:
        require(p.absolute()==p.resolve() and p.is_file(), 'missing or redirected artifact: '+str(p))
        result[p.relative_to(ROOT).as_posix()] = digest(p)
    return result


def input_assets():
    # Selection reads metadata across train, then reads the chosen exemplar's contents.
    # Pin candidate file presence as well as content to catch changes in deterministic selection.
    root = ROOT/'corpus/train'
    require(root.resolve()==root, 'redirected train tree')
    paths = []
    for d in root.iterdir():
        require(not d.is_symlink(),'redirected exemplar')
        if d.is_dir():
            paths += [p for p in d.iterdir() if p.name in ('meta.json','repair.c','repair.py','vulnerable.c','vulnerable.py','test.txt')]
    return hash_tree(file_map(paths))


def bindings():
    spec = policy()
    run = MC/'results/dev'/spec['source_run']
    paths = [CONFIG,V3,POLICY,POLICY.with_suffix('.sha256'),ROOT/'requirements.txt',DEV/'comparison.json',DEV/'cases.json',
             run/'manifest.json',run/'records.jsonl',MC/'results/p5-run1-input/manifest.json',
             MC/'results/p5-run1-input/p5-dev-generations.jsonl',E/'reports/model_recommendation.md']
    require(digest(V3)=='2ffa9206cd68603aba14c231dc3ae8017d9af0810d54e22bf7454d2bf19a1510', 'historical freeze drift')
    paths += [ROOT/k for k in read(V3)['code_hashes']]
    paths += list((E/'scripts').glob('*.py'))
    devroot=ROOT/'corpus/dev'
    require(devroot.resolve()==devroot and all(not d.is_symlink() for d in devroot.iterdir()), 'redirected DEV input')
    from protocol import p1
    cases=p1.load_cases('dev')
    devpaths=[p for c in cases for p in (c['source'],c['test'],c['spec'],c['spec'].with_name('meta.json'))]
    return {'files_sha256':file_map(paths),'prompt_example_inventory_sha256':input_assets(),
            'development_inventory_sha256':hash_tree(file_map(devpaths))}


def build():
    rows, stats = audit()
    require(stats==read(DEV/'comparison.json') and rows==read(DEV/'cases.json'), 'recompute strict DEV results first')
    cfg = read(CONFIG)
    selected = next(m for m in cfg['models'] if m['tag']==stats['selected'])
    return dict(protocol_version=policy()['protocol'],frozen_at=utc(),git_commit=git('rev-parse','HEAD').decode().strip(),
                selected_model=selected,decision_rationale='Strict primary DEV fix count, then selection.json priority.',
                base=cfg['replay_metadata'],generation_parameters=cfg['generation_parameters'],
                final_config={**cfg,'models':[selected],'inference_backend':'selected_hf_offline','legacy_manifest':False},
                reference_environment=read(V3)['environment'],inference_environment=read(MC/'results/p5-run1-input/manifest.json')['library_versions'],
                freeze_python=platform.python_version(),scoring='Strict p5-v1 / P1; all assigned denominators; scanner clearance independent of fix',development_run=stats['source_run'],
                prompt_sha256=digest(ROOT/'patcher/prompts.py'),evaluation_configuration_sha256=digest(CONFIG),
                final_runtime_policy='Require pre-unseal runtime_lock.json. Offline verified HF revision; auto placement on two Tesla T4s; float16 model dtype explicitly specified for final (legacy dtype not recorded).',
                bindings=bindings())


def seal(path,data):
    side=path.with_suffix('.sha256')
    require(not path.exists() and not side.exists(),'refusing to overwrite a freeze')
    write(path,data,'x')
    with side.open('x') as f:
        f.write(digest(path)+'  '+path.name+'\n')


def checked(path):
    require(not path.is_symlink() and not path.with_suffix('.sha256').is_symlink(),'redirected manifest')
    require(digest(path)==path.with_suffix('.sha256').read_text().split()[0], 'manifest hash mismatch')
    return read(path)


def verify(path=MANIFEST):
    require(path.absolute()==MANIFEST and path.resolve()==MANIFEST, 'use the canonical decision freeze')
    doc=checked(path)
    require(doc['protocol_version']==policy()['protocol'] and doc['bindings']==bindings(), 'frozen artifact drift')
    cfg=read(CONFIG)
    tag=read(DEV/'comparison.json')['selected']
    selected=next(m for m in cfg['models'] if m['tag']==tag)
    require(doc['selected_model']==selected and doc['final_config']=={**cfg,'models':[selected],'inference_backend':'selected_hf_offline','legacy_manifest':False},
            'selected model/config drift')
    return doc


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=['freeze','verify','attest-runtime'])
    args=parser.parse_args()
    if args.action=='freeze':
        require(not FINAL.exists(), 'final already reserved')
        doc=build()
        seal(MANIFEST,doc)
        verify()
        pending(read(DEV/'comparison.json'))
    elif args.action=='attest-runtime':
        require(not FINAL.exists(),'final already reserved')
        from evaluate_benchmark import Runtime, environment
        doc=verify()
        with Runtime(doc['selected_model']) as runtime:
            seal(E/'runtime_lock.json',environment(doc,runtime))
    else:
        verify()
    print(args.action, 'OK', digest(MANIFEST))


if __name__=='__main__':
    main()
