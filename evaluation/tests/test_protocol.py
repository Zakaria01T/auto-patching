"""Synthetic-only tests: no fixture needs a real benchmark, model, or Docker."""
import copy
import json
from pathlib import Path
import sys
import pytest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import protocol as p
import reporting
import freeze_evaluation as freeze
import evaluate_benchmark as final
import evaluate_dev as dev


def row(tag='base',i='a',cls='alpha',passed=True):
    return {'case_id':i,'class':cls,'tag':tag,'status':'completed','split':'dev','format':'strict','reasons':[],
            'states':{k:'passed' if passed else 'failed' for k in p.METRICS+p.EXTRA}}


def test_counts_and_zero():
    assert p.group([])['fix_success']['applicable']==p.rate(0,0)
    assert p.wilson(0,0) is None
    rows=[row(),row(i='b'),row(i='c',cls='beta',passed=False)]
    rows[-1]['states']['attack_blocked']='unsupported'
    s=p.summary(rows)
    assert s['overall']['attack_blocked']['all']==p.rate(2,3)
    assert s['overall']['attack_blocked']['applicable']==p.rate(2,2)
    assert s['macro_percent']['fix_success']==50
    assert s['classes']['beta']['fix_success']['states']['failed']==1


def test_missing_timeout_and_scanner_error():
    r=dict(execution_status='model_failure',failure_reasons=['timeout'],functional_test_pass=False,raw_format_valid=False)
    assert p.outcome_states(r)['functional_test_pass']=='timeout'
    assert p.outcome_states(r)['attack_blocked']=='skipped'
    assert p.outcome_states(r)['git_apply']=='skipped'
    r.update(execution_status='infrastructure_error',failure_reasons=['infrastructure_error'])
    assert p.outcome_states(r)['scanner_cleared']=='unavailable'
    for payload in (None,{}, {'findings':[], 'errors':['scan aborted']}, {'infrastructure_error':'bad'}):
        with pytest.raises(ValueError):
            p.findings(payload,'cwe')


def test_pairs_and_selection():
    a=[row(),row(i='b',passed=False)]
    b=[row('adapter'),row('adapter',i='b')]
    spec={'candidates':['base','adapter'],'priority':p.METRICS}
    expected={'a':'alpha','b':'alpha'}
    assert p.paired(a,b)['right_only']==['b']
    assert p.paired(a,b)['exact_mcnemar_p']==1
    assert p.decide(a+b,spec,expected)=='adapter'
    b[1]=row('adapter',i='b',passed=False)
    assert p.decide(a+b,spec,expected)=='base'
    with pytest.raises(ValueError):
        p.paired(a,b[:1])
    for change in ({'split':'benchmark'},{'format':'lenient'},{'status':'infrastructure_error'},{'case_id':'a'}):
        with pytest.raises(ValueError):
            p.decide(a+b[:1]+[{**b[1],**change}],spec,expected)
    with pytest.raises(ValueError):
        p.decide([row(passed=False),row('adapter',passed=False)],spec,{'a':'alpha'})


def test_seal_and_drift(tmp_path):
    f=tmp_path/'freeze.json'
    freeze.seal(f,{'digest':'abc'})
    assert freeze.checked(f)=={'digest':'abc'}
    with pytest.raises(ValueError):
        freeze.seal(f,{})
    f.write_text('{}')
    with pytest.raises(ValueError,match='hash'):
        freeze.checked(f)


def test_manifest_build_verify(tmp_path,monkeypatch):
    tag='adapter'
    model={'tag':tag,'type':'fine-tuned'}
    config=tmp_path/'config'
    devdir=tmp_path/'dev';devdir.mkdir()
    prov=tmp_path/'results/p5-run1-input';prov.mkdir(parents=True)
    (tmp_path/'patcher').mkdir()
    (tmp_path/'patcher/prompts.py').write_text('prompt')
    (prov/'manifest.json').write_text('{"library_versions":{}}')
    p.write(config,{'models':[model],'generation_parameters':{},'replay_metadata':{}})
    stats={'selected':tag,'source_run':'fixture'};rows=[row(tag)]
    p.write(devdir/'comparison.json',stats);p.write(devdir/'cases.json',rows)
    v3=tmp_path/'v3';p.write(v3,{'environment':{}})
    paths={'CONFIG':config,'DEV':devdir,'MC':tmp_path,'ROOT':tmp_path,'V3':v3,'MANIFEST':tmp_path/'manifest.json'}
    for k,v in paths.items():
        monkeypatch.setattr(freeze,k,v)
    monkeypatch.setattr(freeze,'git',lambda *args:b'abc')
    monkeypatch.setattr(freeze,'policy',lambda:{'protocol':'synthetic'})
    monkeypatch.setattr(freeze,'audit',lambda:(rows,stats))
    monkeypatch.setattr(freeze,'bindings',lambda:{'hash':p.digest(config)})
    freeze.seal(paths['MANIFEST'],freeze.build())
    assert freeze.verify(paths['MANIFEST'])['final_config']['models']==[model]
    config.write_text('{}')
    with pytest.raises(ValueError,match='drift'):
        freeze.verify(paths['MANIFEST'])


def test_gate_precedes_dataset(tmp_path,monkeypatch):
    monkeypatch.setattr(final,'FINAL',tmp_path/'out')
    monkeypatch.setattr(final.p1,'load_cases',lambda *a,**k:pytest.fail('unexpected case access'))
    with pytest.raises(ValueError,match='explicit'):
        final.run_final(tmp_path,False)
    monkeypatch.setattr(final,'verify',lambda path:{})
    monkeypatch.setattr(final,'checked',lambda path:(_ for _ in ()).throw(ValueError('missing runtime')))
    with pytest.raises(ValueError,match='runtime'):
        final.run_final(tmp_path,True)
    final.FINAL.mkdir()
    with pytest.raises(ValueError,match='already reserved'):
        final.run_final(tmp_path,True)


def test_reports_use_counts(tmp_path,monkeypatch):
    monkeypatch.setattr(reporting,'REPORTS',tmp_path)
    rows=[row(passed=False),row('adapter')]
    s={'selected':'adapter','source_run':'synthetic','records_sha256':'abc',
       'by_model':{r['tag']:p.summary([r]) for r in rows},'paired':{'base vs adapter':p.paired(rows[:1],rows[1:])}}
    reporting.development(rows,s)
    reporting.pending(s)
    assert '1/1 (100.000%)' in (tmp_path/'model_recommendation.md').read_text()
    assert '0/1 (0.000%)' in (tmp_path/'development_comparison.md').read_text()
    assert 'NOT EXECUTED' in (tmp_path/'final_evaluation.md').read_text()


def test_final_artifacts_synthetic(tmp_path,monkeypatch):
    monkeypatch.setattr(final,'FINAL',tmp_path)
    monkeypatch.setattr(final,'REPORTS',tmp_path)
    monkeypatch.setattr(final,'digest',lambda path:'sha')
    monkeypatch.setattr(final,'git',lambda *args:b'sha')
    r=dict(case_id='a',vulnerability_class='example',execution_status='completed',model_tag='model',
           states=row()['states'],failure_reasons=[])
    final.write_final([r],{'a':{}},{'selected_model':{'tag':'model'},'final_config':{}})
    data=p.read(tmp_path/'benchmark_summary.json')
    assert data['metrics']['overall']['fix_success']['all']==p.rate(1,1)
    assert data['status']=='EXECUTED'
    assert '1/1 (100.000%)' in (tmp_path/'final_evaluation.md').read_text()


def test_authorized_synthetic_one_shot(tmp_path,monkeypatch):
    root=tmp_path
    base=root/'benchmark'
    folder=base/'fixture_a'
    folder.mkdir(parents=True)
    paths={k:folder/n for k,n in [('source','source.py'),('test','test.txt'),('spec','evaluation.json')]}
    for path in [*paths.values(),folder/'meta.json']:
        path.write_text('fixture')
    selected={'tag':'fixture','type':'prompted','checkpoint':'fixture-digest'}
    doc={'selected_model':selected,'final_config':{'inference_timeout':1}}
    out=root/'results';out.mkdir()
    monkeypatch.setattr(final,'ROOT',root)
    monkeypatch.setattr(final,'FINAL',out/'benchmark')
    monkeypatch.setattr(final,'REPORTS',root)
    monkeypatch.setattr(final,'digest',lambda path:'sha')
    monkeypatch.setattr(final,'git',lambda *args:b'sha')
    monkeypatch.setattr(final,'verify',lambda path:doc)
    lock={'decision_manifest_sha256':'sha'}
    monkeypatch.setattr(final,'checked',lambda path:lock)
    order=[]
    class Runtime:
        def __init__(self,m): assert m==selected
        def __enter__(self):
            self.proc=self
            return self
        def __exit__(self,*exc): pass
        def is_alive(self): return True
        def provider(self,timeout): return None
    monkeypatch.setattr(final,'Runtime',Runtime)
    def environment(*a): order.append('preflight');return lock
    monkeypatch.setattr(final,'environment',environment)
    def cases(split,authorize_final):
        assert split=='benchmark' and authorize_final and final.FINAL.is_dir()
        order.append('load')
        return [{'id':'fixture_a','class':'example',**paths}]
    monkeypatch.setattr(final.p1,'load_cases',cases)
    def evaluate(cfg,m,case,*args,**kwargs):
        assert m==selected
        return {'case_id':case['id'],'model_tag':m['tag'],'vulnerability_class':case['class'],'execution_status':'model_failure',
                'fix_success':False,'valid_output':False,'failure_reasons':['invalid_response_format']}
    monkeypatch.setattr(final.harness,'evaluate',evaluate)
    final.run_final(root/'manifest',True)
    assert order==['preflight','load']
    assert p.read(final.FINAL/'benchmark_summary.json')['metrics']['overall']['fix_success']['all']==p.rate(0,1)
    with pytest.raises(ValueError,match='already reserved'):
        final.run_final(root/'manifest',True)
