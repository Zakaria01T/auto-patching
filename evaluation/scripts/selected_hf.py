"""Offline, selected-only NF4 generation. No dataset traversal or remote model code."""
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import platform
import time

from protocol import CONFIG, MC, digest, read, require

# Outside the checkout. Supply a real Git/LFS checkout at the specified revision.
STORE = Path.home()/'.local/share/autopatch-p5'


def load_selected(selected):
    import subprocess
    os.environ.update(HF_HUB_OFFLINE='1', TRANSFORMERS_OFFLINE='1')
    cfg = read(CONFIG)
    meta = cfg['replay_metadata']
    prov = read(MC/'results/p5-run1-input/manifest.json')
    versions = {k:importlib.metadata.version(k) for k in prov['library_versions']}
    require(versions == prov['library_versions'], 'HF inference version drift')
    base = STORE/'base'
    require(base.resolve()==base and base.is_dir(), 'missing physical base checkout')
    rev = meta['base_revision']
    def vcs(*args):
        return subprocess.check_output(['git', '-C', str(base), *args])
    require(vcs('rev-parse','HEAD').decode().strip()==rev, 'base revision mismatch')
    # Verify every local model file (including LFS bytes) against its immutable Git tree.
    # Reject extra loader inputs, symlinks, Python code, and pickle weight formats.
    tracked = dict()
    for ent in vcs('ls-tree','-rz',rev).split(b'\0'):
        if ent:
            head, name = ent.split(b'\t',1)
            mode, kind, oid = head.decode().split()
            tracked[name.decode()] = (mode,oid)
    files = {}
    for path in sorted(base.iterdir()):
        if path.name=='.git':
            continue
        require(path.is_file() and not path.is_symlink() and path.name in tracked, 'unexpected base artifact: '+path.name)
        require(path.suffix not in ('.py','.bin','.pt','.pth','.pkl'), 'unsafe checkpoint artifact')
        mode, oid = tracked[path.name]
        require(mode in ('100644','100755'), 'unsafe git mode')
        ref = vcs('cat-file','blob',oid)
        if ref.startswith(b'version https://git-lfs.github.com/spec/v1\n'):
            expected = next(s[11:] for s in ref.decode().splitlines() if s.startswith('oid sha256:'))
        else:
            expected = hashlib.sha256(ref).hexdigest()
        files[path.name] = digest(path)
        require(files[path.name]==expected, 'base artifact drift: '+path.name)
    require(all(n in files for n in tracked if n.endswith(('.json','.safetensors','.txt','.jinja','.model'))), 'missing tracked base assets')
    require(files['tokenizer.json']==meta['tokenizer_sha256'], 'tokenizer drift')
    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig, set_seed
    from peft import PeftModel
    from p5_kaggle_inference import _encode_messages, _generation_finish_reason
    require(torch.cuda.is_available(), 'CUDA unavailable')
    devices = [torch.cuda.get_device_name(i) for i in range(torch.cuda.device_count())]
    require(devices==[g['name'] for g in prov['gpu']], 'GPU configuration differs from run1')
    tok = AutoTokenizer.from_pretrained(str(base), local_files_only=True, trust_remote_code=False)
    template = tok.get_chat_template()
    require(hashlib.sha256(template.encode()).hexdigest()==meta['chat_template_sha256'], 'chat template drift')
    set_seed(cfg['generation_parameters']['seed'])
    model = AutoModelForCausalLM.from_pretrained(str(base), local_files_only=True, trust_remote_code=False,
        use_safetensors=True, dtype=torch.float16, device_map='auto',
        quantization_config=BitsAndBytesConfig(load_in_4bit=True,bnb_4bit_quant_type='nf4',
            bnb_4bit_compute_dtype=torch.float16,bnb_4bit_use_double_quant=True))
    adapter = {}
    if selected['type']=='fine-tuned':
        folder = STORE/selected['tag']
        require(folder.resolve()==folder and folder.is_dir(), 'adapter not provisioned')
        require({p.name for p in folder.iterdir()}=={'adapter_config.json','adapter_model.safetensors'}, 'unexpected adapter files')
        for p in folder.iterdir():
            require(p.is_file() and not p.is_symlink(), 'invalid adapter artifact')
            adapter[p.name]=digest(p)
        require(adapter['adapter_model.safetensors']==selected['adapter_sha256'], 'adapter weights drift')
        ac = read(folder/'adapter_config.json')
        rank = 16 if selected['tag'].endswith('qlora') else 32
        require(ac['r']==rank and ac['lora_alpha']==rank*2 and ac['lora_dropout']==0.05
                and set(ac['target_modules'])=={'down_proj','gate_proj','k_proj','o_proj','q_proj','up_proj','v_proj'}
                and not ac.get('auto_mapping'), 'adapter config differs from training recipe')
        model = PeftModel.from_pretrained(model,str(folder),is_trainable=False,local_files_only=True)
        require(bool(model.peft_config), 'adapter not active')
    model.eval()
    params = cfg['generation_parameters']
    def respond(m, case, prompt):
        require(m == selected, 'only the frozen model may generate')
        start = time.monotonic()
        ids = _encode_messages(tok,[{'role':r,'content':prompt[r]} for r in ('system','user')])
        n = ids.shape[-1]
        require(n+params['num_predict']<=params['num_ctx'], 'context limit exceeded')
        ids = ids.to(model.get_input_embeddings().weight.device)
        with torch.inference_mode():
            seq = model.generate(input_ids=ids,do_sample=False,max_new_tokens=params['num_predict'],pad_token_id=tok.eos_token_id)
        new = seq[0,n:]
        count, reason = _generation_finish_reason(new,model.generation_config.eos_token_id,params['num_predict'])
        return tok.decode(new,skip_special_tokens=True), dict(latency_seconds=time.monotonic()-start,
            generated_tokens=count,finish_reason=reason,input_tokens=n,tag=selected['tag'])
    return respond, dict(base_revision=rev,base_files=files,adapter_files=adapter,library_versions=versions,
                         python=platform.python_version(),gpu=devices,dtype='float16',device_map={str(k):str(v) for k,v in model.hf_device_map.items()})
