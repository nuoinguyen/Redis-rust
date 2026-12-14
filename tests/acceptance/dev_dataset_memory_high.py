"""Run exact candidate dataset harness with explicit early cgroup reclaim.
Only local disposable GitHub-hosted runner; never modify a host-wide limit.
"""
import argparse,json,os,pathlib,re,subprocess,sys
MIB=1024*1024
HIGH=1920*MIB
LIMIT=2048*MIB
SHA="b6cb0db9db7bf1622a94dfa1a2cd92a033d0b23c"
IMAGE="sha256:d3b7d029ac5b5197e14b3cf174fb37261d7273718afdacf8ac1476cf05287cde"
def require(ok,msg):
    if not ok:raise RuntimeError(msg)
def main():
    p=argparse.ArgumentParser()
    p.add_argument('--image',required=True)
    p.add_argument('--require-image-revision',action='store_true')
    p.add_argument('--storage-format',required=True)
    p.add_argument('--dataset-mib',type=int,required=True)
    p.add_argument('--memory-mib',type=int,required=True)
    p.add_argument('--clients',type=int,required=True)
    p.add_argument('--payload-pattern',required=True)
    p.add_argument('--page-cache-mib',type=int,required=True)
    p.add_argument('--hot-cache-mib',type=int,required=True)
    p.add_argument('--max-peak-overshoot-mib',type=int,required=True)
    p.add_argument('--output',type=pathlib.Path,required=True)
    a=p.parse_args()
    require((a.image,a.require_image_revision,a.storage_format,a.dataset_mib,a.memory_mib,a.clients,a.payload_pattern,a.page_cache_mib,a.hot_cache_mib,a.max_peak_overshoot_mib)==(IMAGE,True,'v2',10240,2048,4,'shake256',64,128,0),'unexpected Dev profile')
    require(os.environ.get('RUNNER_ENVIRONMENT')=='github-hosted' and os.environ.get('RUNNER_OS')=='Linux' and os.environ.get('GITHUB_ACTIONS')=='true','disposable hosted runner required')
    require(not os.environ.get('DOCKER_HOST') and not os.environ.get('DOCKER_CONTEXT'),'local Docker only')
    require(subprocess.check_output(['docker','context','show'],text=True).strip()=='default','default context required')
    context=json.loads(subprocess.check_output(['docker','context','inspect','default'],text=True))[0]
    require(context['Endpoints']['docker']['Host']=='unix:///var/run/docker.sock','local socket required')
    require(subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip()==SHA and os.environ.get('GITHUB_SHA')==SHA,'candidate source')
    sys.path.insert(0,str(pathlib.Path.cwd()/'tests'))
    from performance import dataset_stress as workload
    original_docker=workload.docker
    original_accounting=workload.accounting
    owned=set()
    def cgroup(cid):
        require(cid in owned and re.fullmatch('[0-9a-f]{64}',cid) is not None,'unowned container')
        state=workload.inspect(cid)
        require(state['Id']==cid and state['Image']==IMAGE and state['State']['Running'],'container identity')
        require(state['HostConfig']['Memory']==LIMIT and state['HostConfig']['MemorySwap']==LIMIT,'container limits')
        pid=state['State']['Pid'];require(type(pid) is int and pid>0,'container pid')
        rows=pathlib.Path(f'/proc/{pid}/cgroup').read_text().splitlines()
        matches=[r[3:] for r in rows if r.startswith('0::')]
        require(len(matches)==1,'unified cgroup path')
        rel=matches[0]
        require(rel in (f'/system.slice/docker-{cid}.scope',f'/docker/{cid}'),'unexpected container cgroup')
        root=pathlib.Path('/sys/fs/cgroup')
        cg=(root/rel.lstrip('/')).resolve(strict=True)
        require(cg.is_relative_to(root) and int((cg/'memory.max').read_text())==LIMIT and int((cg/'memory.swap.max').read_text())==0,'cgroup identity or limits')
        return cg
    def docker(*args):
        out=original_docker(*args)
        if args[0]=='create':
            require(re.fullmatch('[0-9a-f]{64}',out) is not None,'container ID')
            owned.add(out)
        elif args[0]=='start':
            cid=args[1];cg=cgroup(cid)
            target=cg/'memory.high'
            require(target.resolve(strict=True)==target,'unexpected memory.high path')
            subprocess.run(['sudo','-n','tee',str(target)],input=str(HIGH)+'\n',text=True,stdout=subprocess.DEVNULL,check=True,timeout=15)
            require(int(target.read_text())==HIGH,'memory.high readback')
            print(json.dumps({'dev_memory_high_bytes':HIGH,'memory_max_bytes':LIMIT,'container':cid,'phase':'start'}),flush=True)
        return out
    def accounting(cid,native=False):
        row=original_accounting(cid,native)
        cg=cgroup(cid)
        row['dev_memory_high_bytes']=int((cg/'memory.high').read_text())
        require(row['dev_memory_high_bytes']==HIGH,'memory.high changed')
        print(json.dumps({'dev_checkpoint':row}),flush=True)
        return row
    workload.docker=docker;workload.accounting=accounting
    workload.run(a)
if __name__=='__main__':main()
