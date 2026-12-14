"""Revalidate completed 10 GiB artifact and inspect dlsym references.
Read-only diagnostics; no workload replay or security acceptance.
"""
import argparse,json,hashlib,pathlib,re,subprocess,tempfile
from full_scale import validate_report,MIB
from evidence import require,equal
from dev_physical_full_scale import qualify,SHA,IMAGE,SERVER,SCAN,ARCHIVE
from dev_runtime_linkage_review import extract
from runtime_prune_plan import inventory
def digest(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def read(p):return json.loads(p.read_bytes())
def metrics(root):
    root=root/'full-scale'
    p=root/'dataset-stress-results.json';x=read(p)
    y=read(root/'full-scale-acceptance.json')
    for k,v in {'candidate_sha':SHA,'image_id':IMAGE,'dataset_mib':10240,'complete':True,'release_authorized':False,'evidence_scope':'DEV_PHYSICAL_IMAGE_ONLY','dev_memory_high_bytes':1920*MIB,'audited_scan_sha256':SCAN}.items():equal(y[k],v,k)
    equal(y['dataset_sha256'],digest(p),'raw dataset digest')
    equal(x['image_id'],IMAGE,'dataset image')
    equal(x['image_revision'],SHA,'dataset revision')
    equal(y['dataset_evidence'],validate_report(x,SHA,0,'v2',dataset_mib=10240),'validated dataset')
    samples=[x[k] for k in ('initial','before_restart','restart_initial','after_restart')]+[v['memory'] for v in x['write_checkpoints']+x['read_checkpoints']]
    for v in samples:equal(v['dev_memory_high_bytes'],1920*MIB,'reclaim profile')
    return {'candidate_sha':SHA,'image_id':IMAGE,'dataset_mib':10240,'memory_samples':len(samples),'max_peak_bytes':max(v['peak_bytes'] for v in samples),'max_current_bytes':max(v['current_bytes'] for v in samples),'max_event_high':max(v['events'].get('high',0) for v in samples),'max_oom_kill':max(v['events']['oom_kill'] for v in samples),'write_seconds':x['write_seconds'],'verify_seconds':x['verify_seconds'],'write_mib_per_sec':10240/x['write_seconds'],'verify_mib_per_sec':10240/x['verify_seconds'],'write_latency':x['write_latency'],'read_latency':x['read_latency'],'disk_after_write':x['disk_after_write'],'disk_after_restart':x['disk_after_restart'],'verified_records':x['verified_records'],'dataset_sha256':digest(p),'release_authorized':False}
def loader(root,out):
    summary,archive=qualify(root,SHA)
    rows=inventory(archive,summary,image_id=IMAGE)
    name='usr/local/bin/rustcache'
    equal(rows[name]['sha256'],SERVER,'retained binary')
    raw=extract(archive,rows,{name})[name]
    require(hashlib.sha256(raw).hexdigest()==SERVER,'binary digest')
    with tempfile.TemporaryDirectory(prefix='rc-loader-review-') as t:
        p=pathlib.Path(t)/'rustcache';p.write_bytes(raw)
        rel=subprocess.check_output(['readelf','-Wr',str(p)],text=True,timeout=60)
        asm=subprocess.check_output(['objdump','-d','-C',str(p)],text=True,timeout=120)
        require(len(asm)<100*1024*1024,'disassembly exceeds review budget')
    reloc=[l for l in rel.splitlines() if re.search(r'\bdlsym(?:@|\b)',l)]
    require(bool(reloc),'dlsym relocation not found')
    addresses={int(l.split()[0],16) for l in reloc}
    functions=set();hits=[];current='unknown'
    for l in asm.splitlines():
        m=re.match(r'^([0-9a-f]+) <(.+)>:$',l)
        if m:current=m.group(2);continue
        if not re.match(r'^\s*[0-9a-f]+:',l):continue
        # Direct annotation or a comment referring to the relocation slot.
        comment=re.search(r'#\s*([0-9a-f]+)\b',l)
        if re.search(r'\bdlsym(?:@|\b)',l) or (comment and int(comment.group(1),16) in addresses):
            functions.add(current);hits.append({'function':current,'instruction':l.strip()})
    require(len(hits)<=512,'unexpected reference count')
    (out/'dlsym-relocations.txt').write_text('\n'.join(reloc)+'\n')
    (out/'dlsym-reference-observations.json').write_text(json.dumps(hits,indent=2)+'\n')
    return {'candidate_sha':SHA,'image_id':IMAGE,'server_sha256':SERVER,'relocation_count':len(reloc),'annotated_reference_count':len(hits),'observed_functions':sorted(functions),'security_approval':'PENDING','release_authorized':False,'scope':'Direct relocation references only; indirect calls, register data flow and runtime resolution not proven.'}
def main():
    p=argparse.ArgumentParser()
    for n in ('dataset','runtime','output'):p.add_argument('--'+n,type=pathlib.Path,required=True)
    a=p.parse_args();a.output.mkdir(mode=0o700)
    m=metrics(a.dataset);(a.output/'dataset-metrics.json').write_text(json.dumps(m,indent=2,allow_nan=False)+'\n');print(json.dumps(m,indent=2),flush=True)
    r=loader(a.runtime,a.output);(a.output/'loader-review.json').write_text(json.dumps(r,indent=2)+'\n');print(json.dumps(r,indent=2),flush=True)
if __name__=='__main__':main()
