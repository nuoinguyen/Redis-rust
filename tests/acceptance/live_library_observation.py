#!/usr/bin/env python3
"""Read-only live ELF mapping observations on a disposable exact audited image.
Samples are not exhaustive loader tracing, VEX or release approval.
"""
import argparse,hashlib,json,os,pathlib,re,stat,sys,tarfile,time,types,unittest
SHA='35d710d4a53c34646289c64409b2dcb59369ce89'
RUN=48580141055
IMAGE='sha256:2786d9c42a7d5624c69aa10ff7c50c257d8e608ce020028c3081ab3ee498e28f'
MAX=64*1024*1024
MAP=re.compile(r'^([0-9a-f]+)-([0-9a-f]+) ([r-][w-][x-][ps]) ([0-9a-f]+) ([0-9a-f]+):([0-9a-f]+) ([0-9]+)(?:\s+(.*))?$')
def require(ok,msg):
    if not ok:raise ValueError(msg)
def digest(f):return hashlib.file_digest(f,'sha256').hexdigest()
def bounded(path,limit=1024*1024):
    with path.open('rb') as f:raw=f.read(limit+1)
    require(len(raw)<=limit,'proc input exceeds limit')
    return raw.decode('utf-8')
def parse_maps(raw):
    rows=set();anonymous=0
    for line in raw.splitlines():
        m=MAP.fullmatch(line)
        require(m is not None,'invalid maps line')
        start,end,perm,offset,major,minor,inode,path=m.groups()
        require(int(end,16)>int(start,16),'invalid address range')
        if 'x' not in perm:continue
        if path and path.startswith('/'):
            require(not path.endswith(' (deleted)'),'deleted executable mapping')
            p=pathlib.PurePosixPath(path)
            require('..' not in p.parts and '\x00' not in path and '\\' not in path,'unexpected executable path')
            rows.add((str(p),int(major,16),int(minor,16),int(inode)))
        else:anonymous+=1
    require(bool(rows),'missing file-backed executable mappings')
    return sorted(rows),anonymous
def archive_elf(archive,summary):
    """Hash final regular-file ELF objects; no archive extraction or execution."""
    rows={}
    with tarfile.open(archive,'r:gz') as outer:
        manifests=json.load(outer.extractfile('manifest.json'))
        require(len(manifests)==1,'unexpected manifests')
        m=manifests[0];cfgraw=outer.extractfile(m['Config']).read()
        require('sha256:'+hashlib.sha256(cfgraw).hexdigest()==IMAGE,'config digest mismatch')
        cfg=json.loads(cfgraw)
        layers=cfg['rootfs']['diff_ids']
        require(layers==summary['archive_identity']['diff_ids'] and len(layers)==len(m['Layers']),'layer mismatch')
        for name,expected in zip(m['Layers'],layers):
            with outer.extractfile(name) as f:require('sha256:'+digest(f)==expected,'layer hash mismatch')
            deleted=[];opaque=[];adds={};seen=set()
            with tarfile.open(fileobj=outer.extractfile(name),mode='r|*') as layer:
                for entry in layer:
                    p=pathlib.PurePosixPath(entry.name)
                    require(not p.is_absolute() and '..' not in p.parts,'unsafe layer path')
                    path=str(p)
                    if path=='.':continue
                    require(path not in seen,'duplicate layer path');seen.add(path)
                    if p.name=='.wh..wh..opq':opaque.append(str(p.parent));continue
                    if p.name.startswith('.wh.'):deleted.append(str(p.parent/p.name[4:]));continue
                    if entry.isdir():continue
                    require(entry.isfile() or entry.issym(),'unsupported layer object')
                    adds[path]=None
                    if entry.isfile():
                        require(0<=entry.size<=MAX,'oversized archive member')
                        with layer.extractfile(entry) as f:
                            head=f.read(4)
                            if head==b'\x7fELF':
                                h=hashlib.sha256(head)
                                for block in iter(lambda:f.read(1024*1024),b''):h.update(block)
                                adds[path]=h.hexdigest()
            for path in list(rows):
                if any(path==p or path.startswith(p+'/') for p in deleted) or any(p=='.' or path.startswith(p+'/') for p in opaque):
                    del rows[path]
            for path,value in adds.items():
                for child in list(rows):
                    if child==path or child.startswith(path+'/'):del rows[child]
                if value is not None:rows[path]=value
    require('usr/local/bin/rustcache' in rows,'missing executable')
    return rows
def sample(cid,image,expected,inspect):
    def identity():
        data=inspect(cid)
        require(data['Id']==cid and data['Image']==image and data['State']['Running'] is True,'container identity mismatch')
        pid=data['State']['Pid']
        require(type(pid) is int and pid>0,'invalid PID')
        root=pathlib.Path('/proc')/str(pid)
        raw=bounded(root/'stat',65536)
        start=int(raw.rsplit(')',1)[1].split()[19])
        groups=bounded(root/'cgroup',65536)
        require(re.search(r'(?<![0-9a-f])'+cid+r'(?![0-9a-f])',groups) is not None,'cgroup identity mismatch')
        with (root/'exe').open('rb') as f:
            st=os.fstat(f.fileno())
            require(stat.S_ISREG(st.st_mode) and 0<st.st_size<=MAX,'invalid running binary')
            require(digest(f)==expected['usr/local/bin/rustcache'],'running binary mismatch')
        return pid,start,st.st_dev,st.st_ino
    before=identity();root=pathlib.Path('/proc')/str(before[0])
    raw=bounded(root/'maps',4*1024*1024)
    parsed,anonymous=parse_maps(raw);rows=[]
    for path,major,minor,inode in parsed:
        key=path.lstrip('/')
        require(key in expected,'executable mapping not in archive ELF inventory: '+path)
        with (root/'root'/key).open('rb') as f:
            st=os.fstat(f.fileno())
            require(stat.S_ISREG(st.st_mode) and 0<st.st_size<=MAX,'invalid mapped file')
            require((os.major(st.st_dev),os.minor(st.st_dev),st.st_ino)==(major,minor,inode),'mapped inode mismatch')
            value=digest(f)
        require(value==expected[key],'mapped content differs from archive')
        rows.append({'path':path,'sha256':value})
    require(before==identity(),'process changed during observation')
    after_maps=bounded(root/'maps',4*1024*1024)
    require(parse_maps(after_maps)==(parsed,anonymous),'executable mapping set changed')
    require(before==identity(),'process changed after mapping recheck')
    return {'pid':before[0],'start_ticks':before[1],'monotonic_seconds':time.monotonic(),
            'executable_mappings':rows,'anonymous_executable_count':anonymous}
def bind_phases(samples,data):
    # Exactly one accounting call per initial, periodic, pre-kill and
    # recovered checkpoint in the frozen runner. Fail on contract drift.
    periodic=data['periodic_memory']
    require(len(periodic)>=2,'missing periodic workload observations')
    labels=['initial']+[f'workload-{i+1}' for i in range(len(periodic))]+['before-kill','after-restart']
    require(len(samples)==len(labels),'unexpected observation count')
    identity=lambda x:(x['pid'],x['start_ticks'])
    require(all(identity(x)==identity(samples[0]) for x in samples[:-1]),'process changed before recovery')
    require(identity(samples[-1])!=identity(samples[0]),'missing restarted process')
    require(all(a['monotonic_seconds']<b['monotonic_seconds'] for a,b in zip(samples,samples[1:])),'non-monotonic observation time')
    return [dict(row,phase=label) for row,label in zip(samples,labels)]

def run(args):
    sys.path[:0]=[str(args.candidate/'tests'),str(args.candidate/'tests/acceptance')]
    import audited_soak
    import image_audit
    from v2_release_gate import mixed
    from performance import mixed_stress as runner
    summary,archive=audited_soak.qualify(SHA,RUN,args.audit)
    require(summary['image_id']==IMAGE,'unexpected audited image')
    expected=archive_elf(archive,summary)
    image_audit.command(['docker','load','-i',str(archive)],timeout=300)
    image=json.loads(image_audit.command(['docker','image','inspect',IMAGE]))[0]
    require(image['Id']==IMAGE and image['RootFS']['Layers']==summary['archive_identity']['diff_ids'] and image['Config']['Labels']['org.opencontainers.image.revision']==SHA,'loaded image mismatch')
    from runtime_advisory_review import review
    samples=[];original=runner.accounting
    def observed(cid,native=False):
        result=original(cid,native=native)
        samples.append(sample(cid,IMAGE,expected,runner.inspect))
        return result
    report={'candidate_sha':SHA,'audit_run_id':RUN,'image_id':IMAGE,'scan_sha256':summary['scan_sha256'],
            'archive_sha256':summary['image_archive_sha256'],'observation_source_sha':os.environ.get('OBSERVER_SHA'),
            'complete':False,'security_status':summary['status'],'release_authorized':False,
            'scope':'file-backed executable mappings sampled during disposable mixed workload; not exhaustive trace or VEX'}
    args.output.mkdir(mode=0o700)
    raw=args.output/'mixed.json'
    try:
        runner.accounting=observed
        os.environ['GITHUB_SHA']=SHA
        runner.run(types.SimpleNamespace(storage_format='v2',image=IMAGE,seconds=65,require_image_revision=True,output=raw))
        data=json.loads(raw.read_bytes())
        mixed(data,65)
        require(data['image_id']==IMAGE and data['image_revision']==SHA,'mixed report identity mismatch')
        samples[:]=bind_phases(samples,data)
        report.update(complete=True,operations=data['operations'],verified_records=data['verified_records'],
                      mixed_sha256=hashlib.sha256(raw.read_bytes()).hexdigest(),
                      observed_paths=sorted({r['path'] for s in samples for r in s['executable_mappings']}),samples=samples)
        try:
            correlation=review((args.audit/'scan.json').read_bytes(),summary,expected,report,raw.read_bytes())
            payload=(json.dumps(correlation,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()
            with (args.output/'advisory-review.json').open('xb') as out:out.write(payload)
            report['advisory_review_sha256']=hashlib.sha256(payload).hexdigest()
        except Exception:
            report['complete']=False
            raise
    except Exception as exc:
        report['error']=str(exc)
        raise
    finally:
        runner.accounting=original
        report['samples']=samples
        with (args.output/'runtime-observation.json').open('x') as f:json.dump(report,f,indent=2,allow_nan=False)
class Tests(unittest.TestCase):
    def test_phase_binding(self):
        def row(pid,t):return {'pid':pid,'start_ticks':pid*10,'monotonic_seconds':t}
        samples=[row(1,1),row(1,2),row(1,3),row(1,4),row(2,5)]
        data={'periodic_memory':[{},{}]}
        self.assertEqual([x['phase'] for x in bind_phases(samples,data)],
                         ['initial','workload-1','workload-2','before-kill','after-restart'])
        for bad in (samples[:-1],samples[:-1]+[row(1,5)],
                    [samples[0],row(2,2),*samples[2:]],
                    samples[:3]+[row(1,2),samples[-1]]):
            with self.assertRaises(ValueError):bind_phases(bad,data)
        with self.assertRaises(ValueError):bind_phases(samples,{'periodic_memory':[{}]})
    def test_advisory_review(self):
        from runtime_advisory_review import review
        pkg={'ID':'foo@1','Name':'foo','InstalledFiles':['/usr/lib/foo.so']}
        vul={'PkgID':'foo@1','PkgName':'foo','InstalledVersion':'1','VulnerabilityID':'CVE-test','Severity':'LOW'}
        raw={'Metadata':{'ImageID':IMAGE},'Results':[{'Class':'os-pkgs','Packages':[pkg],'Vulnerabilities':[vul]}]}
        scan=json.dumps(raw).encode()
        summary={'candidate_sha':SHA,'image_id':IMAGE,'image_archive_sha256':'b'*64,'scan_sha256':hashlib.sha256(scan).hexdigest(),
                 'findings':1,'os_packages':1,'status':'REVIEW_REQUIRED'}
        elf={'usr/local/bin/rustcache':'a'*64,'usr/lib/foo.so':'c'*64}
        data={'complete':True,'sha':SHA,'image_id':IMAGE,'image_revision':SHA,'operations':9,'verified_records':77,'periodic_memory':[{},{}]}
        mixed=json.dumps(data).encode()
        paths=['/usr/lib/foo.so','/usr/local/bin/rustcache']
        obs={'complete':True,'release_authorized':False,'candidate_sha':SHA,'image_id':IMAGE,'archive_sha256':'b'*64,
             'scan_sha256':summary['scan_sha256'],'mixed_sha256':hashlib.sha256(mixed).hexdigest(),'observation_source_sha':'d'*40,
             'operations':9,'verified_records':77,'observed_paths':paths,
             'samples':[{'phase':p,'executable_mappings':[{'path':x,'sha256':elf[x[1:]]} for x in paths]}
                        for p in ['initial','workload-1','workload-2','before-kill','after-restart']]}
        result=review(scan,summary,elf,obs,mixed)
        self.assertEqual(result['counts'],{'PACKAGE_FILE_OBSERVED':1})
        self.assertEqual(result['findings'][0]['review'],'PENDING')
        self.assertFalse(result['release_authorized'])
        with self.assertRaises(ValueError):review(scan,summary,elf,obs,mixed+b' ')
        with self.assertRaises(ValueError):review(scan,summary,dict(elf,**{'usr/lib/foo.so':'e'*64}),obs,mixed)
        obs['observed_paths']=['/usr/local/bin/rustcache']
        with self.assertRaises(ValueError):review(scan,summary,elf,obs,mixed)
    def test_maps(self):
        row='1000-2000 r-xp 00000000 08:01 123 /usr/lib/libc.so.6'
        self.assertEqual(parse_maps(row)[0],[('/usr/lib/libc.so.6',8,1,123)])
        for invalid in ('bad',row+' (deleted)',row.replace('/usr/lib','/../usr/lib'),row.replace('1000-2000','2000-1000')):
            with self.assertRaises(ValueError):parse_maps(invalid)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--candidate',type=pathlib.Path);p.add_argument('--audit',type=pathlib.Path);p.add_argument('--output',type=pathlib.Path)
    p.add_argument('--self-test',action='store_true');a=p.parse_args()
    if a.self_test:unittest.main(argv=[sys.argv[0]])
    else:run(a)
