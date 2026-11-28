"""Explicit one-shot final. Authorization, both locks and live readiness precede dataset access."""
import argparse
import csv
import json
import multiprocessing
from pathlib import Path
import traceback
from protocol import (E, FINAL, MANIFEST, METRICS, ROOT, digest, git, harness, outcome_states, p1, require, summary, utc, write)
from freeze_evaluation import checked, hash_tree, verify
from reporting import LABELS, REPORTS, frac, table


def worker(pipe,selected):
    try:
        from selected_hf import load_selected
        respond, env = load_selected(selected)
        pipe.send(('ok',env))
        while True:
            prompt=pipe.recv()
            if prompt is None:
                return
            pipe.send(('ok',respond(selected,None,prompt)))
    except EOFError:
        pass
    except Exception as e:
        pipe.send(('error',f'{type(e).__name__}: {e}'))
    finally:
        pipe.close()


class Runtime:
    def __init__(self,selected):
        self.selected=selected

    def __enter__(self):
        ctx=multiprocessing.get_context('spawn')
        self.conn, child=ctx.Pipe()
        self.proc=ctx.Process(target=worker,args=(child,self.selected))
        self.proc.start()
        child.close()
        try:
            self.env=self.receive(600)
        except BaseException:
            self.close()
            raise
        return self

    def receive(self,seconds):
        if not self.conn.poll(seconds):
            self.close()
            raise TimeoutError('HF worker deadline exceeded')
        status, value=self.conn.recv()
        require(status=='ok', 'HF worker failed: '+str(value)[:500] if status!='ok' else '')
        return value

    def close(self):
        if self.proc.is_alive():
            self.proc.kill()
        self.proc.join()
        self.conn.close()

    def __exit__(self,*exc):
        self.close()

    def provider(self,timeout):
        def generate(selected,case,prompt):
            require(selected==self.selected and self.proc.is_alive(),'selected HF worker unavailable')
            self.conn.send(prompt)
            return self.receive(timeout)
        return generate


def environment(doc,runtime):
    actual=harness.preflight(doc['final_config'],include_models=False)
    require(actual==doc['reference_environment'], 'Docker tools/image drift')
    return dict(decision_manifest_sha256=digest(MANIFEST),selected_model=doc['selected_model'],hf=runtime.env,sandbox=actual)


def run_final(manifest,authorized):
    require(authorized,'explicit --confirm-sealed-evaluation required')
    require(not FINAL.exists(),'final attempt already reserved; no automatic reruns')
    doc=verify(manifest)
    lock=checked(E/'runtime_lock.json')
    require(lock['decision_manifest_sha256']==digest(MANIFEST),'runtime attestation not for this decision')
    cfg,model=doc['final_config'],doc['selected_model']
    with Runtime(model) as rt:
        require(environment(doc,rt)==lock,'live runtime differs from freeze')
        FINAL.mkdir(exist_ok=False)  # atomic, permanent reservation before first dataset access
        log=FINAL/'execution_log.txt'
        def event(status,**fields):
            with log.open('a') as f:
                f.write(json.dumps(dict(time=utc(),status=status,**fields))+'\n')
        event('AUTHORIZED',tag=model['tag'],freeze=digest(MANIFEST))
        try:
            base=ROOT/'benchmark'
            require(base.resolve()==base and all(not p.is_symlink() for p in base.iterdir()), 'redirected dataset')
            for folder in base.iterdir():
                if folder.is_dir():
                    require(all(not p.is_symlink() for p in folder.iterdir()), 'redirected case artifact')
            cases=p1.load_cases('benchmark',authorize_final=True)
            # No unnamed, ignored, hidden or unassigned case folders.
            require({p.name for p in base.iterdir() if p.is_dir()}=={c['id'] for c in cases},'unassigned benchmark directory')
            data={c['id']:{p.name:digest(p) for p in (c['source'],c['test'],c['spec'],c['spec'].with_name('meta.json'))} for c in cases}
            write(FINAL/'dataset.json',data,'x')
            event('STARTED',cases=len(cases),fingerprint=hash_tree(data))
            folder=FINAL/model['tag']
            folder.mkdir()
            rows=[]
            for c in cases:
                if rt.proc.is_alive():
                    r=harness.evaluate(cfg,model,c,folder,FINAL.name,'benchmark',response_provider=rt.provider(cfg['inference_timeout']),format_mode='strict')
                else:
                    r=p1.finalize(dict(case_id=c['id'],vulnerability_class=c['class'],model_tag=model['tag'],dataset_split='benchmark',
                        execution_status='infrastructure_error',failure_reasons=['inference_worker_unavailable'],error='worker stopped; no retry'))
                if not rt.proc.is_alive():
                    r['execution_status']='infrastructure_error'
                r['states']=outcome_states(r)
                rows.append(r)
                event('CASE',case_id=c['id'],execution_status=r['execution_status'])
                with (FINAL/'journal.jsonl').open('a') as f:
                    f.write(json.dumps(r)+'\n')
            for c in cases:
                require(all(digest(c['spec'].parent/n)==h for n,h in data[c['id']].items()),'input changed during evaluation')
            write_final(rows,data,doc)
            require(not any(r['execution_status']=='infrastructure_error' for r in rows),'incomplete infrastructure: scores withheld')
            event('EXECUTED')
        except BaseException as exc:
            event('FAILED',error=str(exc),traceback=traceback.format_exc())
            (REPORTS/'final_evaluation.md').write_text('# Final evaluation — FAILED\n\nThe authorized attempt was reserved. No publishable final score. See the retained execution log, dataset manifest (if loaded) and case journal. No retry is authorized.\n')
            raise


def write_final(rows,data,doc):
    require(set(data)=={r['case_id'] for r in rows} and len(rows)==len(data),'incomplete assignment')
    groups=summary([{'class':r['vulnerability_class'],'states':r['states']} for r in rows])
    complete=all(r['execution_status']!='infrastructure_error' for r in rows)
    if not complete:
        for g in [groups['overall'],*groups['classes'].values()]:
            for k in g.values():
                k['all']['percent']=k['applicable']['percent']=k['wilson95_percent']=None
        groups['macro_percent']={k:None for k in METRICS}
    meta=dict(status='EXECUTED' if complete else 'FAILED',dataset='benchmark',dataset_sha256=hash_tree(data),
              case_count=len(rows),timestamp=utc(),freeze_sha256=digest(MANIFEST),git_commit=git('rev-parse','HEAD').decode().strip(),
              selected_model=doc['selected_model'],frozen_config=doc['final_config'],
              runtime_lock_sha256=digest(E/'runtime_lock.json'),metrics=groups,
              timeouts=sum('timeout' in r['failure_reasons'] for r in rows),
              infrastructure_errors=sum(r['execution_status']=='infrastructure_error' for r in rows))
    write(FINAL/'benchmark_results.json',rows,'x')
    write(FINAL/'benchmark_summary.json',meta,'x')
    with (FINAL/'benchmark_results.csv').open('x',newline='') as f:
        out=csv.writer(f)
        out.writerow(['case_id','class','model','status',*METRICS,'latency_seconds','failure_reasons'])
        for r in rows:
            out.writerow([r['case_id'],r['vulnerability_class'],r['model_tag'],r['execution_status'],*[r['states'][k] for k in METRICS],
                          r.get('inference_provenance',{}).get('latency_seconds'),json.dumps(r['failure_reasons'])])
    if complete:
        tbl=table(['Class',*LABELS.values()],[[c,*[frac(g[k]['all']) for k in METRICS]] for c,g in [('Overall',groups['overall']),*groups['classes'].items()]])
        (REPORTS/'final_evaluation.md').write_text(f"# Sealed final evaluation — EXECUTED\n\n{doc['selected_model']['tag']} was selected on DEV only ([comparison](development_comparison.md), [rationale](model_recommendation.md)). Both hash locks and the live model/image were verified before access. One generation per assigned case; no filtering or model comparison.\n\n{tbl}\n\nFunctional and security columns count measured fixture passes, not universal correctness. Scanner clearance tracks original rule identities. See benchmark_summary.json for intervals, check states and timeouts; case records retain baseline and patched evidence.\n\nDataset SHA-256: {meta['dataset_sha256']}. Frozen procedure and reproduction instructions: [guide](../README.md). Small case suites, legacy runtime assumptions and narrow tests limit generalization. This run closes the evaluation; do not rerun for tuning.\n")


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--freeze-manifest',type=Path,required=True)
    parser.add_argument('--confirm-sealed-evaluation',action='store_true',required=True)
    args=parser.parse_args()
    run_final(args.freeze_manifest.absolute(),args.confirm_sealed_evaluation)
