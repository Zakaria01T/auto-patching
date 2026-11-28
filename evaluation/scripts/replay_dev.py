"""Optional fresh Docker checks on archived DEV generations, never a new selection trial."""
from protocol import CONFIG, DEV, FINAL, MANIFEST, MC, V3, digest, harness, read, require, write
from freeze_evaluation import verify
from replay import run_replay


def main():
    require(not FINAL.exists(),'final already reserved')
    doc=verify()
    out=DEV/'independent_replay'
    out.mkdir(exist_ok=True)
    # A *new*, explicitly labelled replay lock. Do not change the historical freeze.
    # Both evaluator versions have explicit hashes; container versions must be identical.
    original=read(V3)
    bridge=dict(config=original['config'],code_hashes=harness.code_hashes(),environment=doc['reference_environment'],
                decision_manifest_sha256=digest(MANIFEST),parent_v3_sha256=digest(V3))
    lock=out/'dev_replay_lock.json'
    if not lock.exists():
        write(lock,bridge,'x')
    require(read(lock)==bridge,'DEV replay lock drift')
    src=MC/'results/p5-run1-input'
    directory=run_replay(CONFIG,src/'p5-dev-generations.jsonl',out,lock,src/'manifest.json',True,'strict')
    # The original provenance fields include variable runtimes and addresses.
    measured=read(directory/'summary.json')
    archive=MC/'results/dev'/doc['development_run']
    require(measured==read(archive/'summary.json'),'independent DEV summary differs; preserve run, do not reselect')
    print('Fresh isolated DEV checks match archived summary; selection unchanged.')


if __name__=='__main__':
    main()
