"""Exact TTL derived-image qualification; never masquerade as an original recipe.
Only this pinned Dev image and its existing completed evidence are accepted.
"""
import argparse,hashlib,json,os,pathlib,subprocess,uuid
from evidence import require,equal
from full_scale import FLOOR
import image_audit as audit
from v2_release_gate import hardened,dataset,mixed
from audited_soak import bind_report
SHA="b6cb0db9db7bf1622a94dfa1a2cd92a033d0b23c"
IMAGE="sha256:d3b7d029ac5b5197e14b3cf174fb37261d7273718afdacf8ac1476cf05287cde"
ARCHIVE="2ba12a88bd00d678256489e52b2b3d529dc9e3d8ab3859a05feb4cc510254416"
SCAN="15c4a31e065bae2d085afa2b95ae3744550673c077f03db1f3161a11bbd7a933"
SERVER="1e5af7b5b8b04f2bfc89ab8cad9897e5492a7684cf8f84b03130326a01817a90"
RUN=49091574101
def sha256(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def read(p):return json.loads(p.read_bytes())
def command(args,timeout=120):
    return subprocess.check_output(args,text=True,timeout=timeout).strip()
def qualify(root,sha):
    equal(sha,SHA,'exact supported source')
    root=root.resolve(strict=True)
    r=read(root/'dev-runtime-integration.json')
    for k,v in {'candidate_sha':SHA,'image_id':IMAGE,'server_sha256':SERVER,'complete':True,'release_authorized':False,'security_approval':'PENDING','remaining_findings':25,'new_findings':0,'soak_operations':3502125,'verified_records':77}.items():equal(r[k],v,k)
    require('error' not in r,'producer error')
    a=root/'physical-image.tar.gz';d=r['retained_archive']
    equal(d['name'],a.name,'archive name')
    equal(a.stat().st_size,d['bytes'],'archive size')
    equal(sha256(a),ARCHIVE,'pinned compressed archive')
    equal(d['sha256'],ARCHIVE,'reported compressed archive')
    equal(audit.archive_payload_digest(a),r['archive_sha256'],'uncompressed archive')
    equal(d['uncompressed_sha256'],r['archive_sha256'],'retained archive digest')
    pair=root/'paired-rescan.json';p=read(pair)
    equal(sha256(pair),r['paired_rescan_sha256'],'paired report digest')
    equal(p['complete'],True,'paired scan complete')
    equal(p['derived_image_id'],IMAGE,'paired image')
    equal(p['input_sha256']['derived'],r['archive_sha256'],'paired archive')
    raw=root/'derived-rescan.json';x=read(raw)
    equal(sha256(raw),SCAN,'pinned raw scan')
    equal(p['derived']['scan_sha256'],SCAN,'paired scan digest')
    layers=x['Metadata']['DiffIDs']
    info=audit.validate_scan(x,IMAGE,{'config_id':IMAGE,'diff_ids':layers})
    equal(info['findings'],25,'finding count')
    for k,v in info.items():equal(p['derived'][k],v,'scan '+k)
    for name,check in [('hardened.json',hardened),('dataset.json',dataset),('mixed.json',lambda v:mixed(v,65))]:
        path=root/name;equal(sha256(path),r['regressions'][name],name+' digest')
        v=read(path);equal(v['sha'],SHA,name+' SHA');equal(v['image_id'],IMAGE,name+' image');equal(v['complete'],True,name+' complete');check(v)
    raw_soak=root/'soak.raw.json'
    summary={'image_id':IMAGE,'image_archive_sha256':r['archive_sha256'],'scan_sha256':SCAN,'archive_identity':{'config_id':IMAGE,'diff_ids':layers}}
    equal(sha256(raw_soak),r['soak_raw_sha256'],'soak raw digest')
    bound=bind_report(read(raw_soak),summary,SHA,RUN,sha256(raw_soak))
    equal(bound,read(root/'soak-bound.json'),'same-image soak')
    equal(bound['operations'],r['soak_operations'],'soak operations')
    equal(bound['verified_records'],r['verified_records'],'soak verified records')
    return summary,a
def load_image(summary,archive):
    subprocess.run(['docker','load','-i',str(archive)],check=True,timeout=600)
    image=json.loads(command(['docker','image','inspect',IMAGE]))[0]
    equal(image['Id'],IMAGE,'loaded image')
    equal(image['RootFS']['Layers'],summary['archive_identity']['diff_ids'],'loaded layers')
    equal(image['Config']['Labels']['org.opencontainers.image.revision'],SHA,'loaded source')
    equal(image['Config']['User'],'10001','nonroot image')
    return image
def probe_volume(image):
    # The hardened V2 image deliberately has no shell or coreutils.
    # Initialize an empty disposable /data volume, then use the existing
    # fixed-scope statvfs probe in the exact same binary.
    name='rc-dev-preflight-'+uuid.uuid4().hex
    equal(command(['docker','volume','create',name]),name,'volume name')
    try:
        args=['docker','run','--rm','--network','none','--read-only','--cap-drop','ALL',
            '--security-opt','no-new-privileges','--memory','256m','--memory-swap','256m',
            '--pids-limit','64','--mount','type=volume,src='+name+',dst=/data',
            '-e','RUSTCACHE_STORAGE_FORMAT=v2','-e','RUSTCACHE_PAGE_CACHE_MB=8',
            image]
        command(args+['--init-v2'])
        output=command(args+['--runtime-probe','disk'])
        fields={}
        for line in output.splitlines():
            key,value=line.split('=',1)
            require(key not in fields and value.isascii() and value.isdecimal(),'invalid native disk probe field')
            fields[key]=int(value)
        equal(set(fields),{'file_length_bytes','allocated_file_bytes','filesystem_available_bytes'},'native disk probe fields')
        require(fields['file_length_bytes']>0,'missing initialized database')
        return fields['filesystem_available_bytes']
    finally:command(['docker','volume','rm',name])
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--artifact',required=True,type=pathlib.Path)
    p.add_argument('--output',required=True,type=pathlib.Path)
    p.add_argument('--dev-dataset-mib',type=int,choices=(10240,20480),default=20480)
    a=p.parse_args()
    floor=(a.dev_dataset_mib*5+256)*1024*1024
    summary,archive=qualify(a.artifact,SHA)
    host=json.loads(command(['docker','info','--format','{{json .}}']))
    equal(host['OSType'],'linux','Docker OS');equal(str(host['CgroupVersion']),'2','cgroup v2')
    image=load_image(summary,archive)
    available=probe_volume(image['Id'])
    report={'candidate_sha':SHA,'image_id':IMAGE,'archive_sha256':ARCHIVE,'scan_sha256':SCAN,
        'dataset_mib':a.dev_dataset_mib,'required_free_bytes':floor,'available_bytes':available,
        'dataset_preflight':'SPACE_READY' if available>=floor else 'BLOCKED_INSUFFICIENT_SPACE',
        'full_scale':'NOT_RUN','native_nvme':'NOT_RUN','security_approval':'PENDING','release_authorized':False,
        'scope':'exact Dev image qualification and disposable volume space probe; not dataset or hardware acceptance'}
    with a.output.open('x') as f:json.dump(report,f,indent=2,allow_nan=False);f.write('\n')
    print(json.dumps(report,indent=2),flush=True)
if __name__=='__main__':main()
