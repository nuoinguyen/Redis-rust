"""Run the frozen native NVMe matrix with externally supplied performance targets.

Native executable provenance is deliberately separate from the retained
physical image; no production data, no automatic release approval.
"""
import argparse,hashlib,json,math,os,pathlib,re,subprocess,sys,unittest,tempfile
from runtime_prune_full_scale import SHA,require,cmd,require_assertions,dataset_python,hashfile,load

ENGINES=('redis-aof-always','rustcache-disk','rustcache-hybrid','rustcache-v2-disk','rustcache-v2-hybrid')
PROFILES=(('hot80',.95),('uniform',.50))
PIPELINES=(1,16)
FIELDS=('engine','distribution','read_ratio','pipeline')
TARGET_FIELDS=('min_ops_per_sec','max_p99_ms','max_allocated_to_payload_ratio')

def validate_targets(raw,expected_digest):
    require(re.fullmatch('[0-9a-f]{64}',expected_digest or '') is not None,'approved policy digest required')
    require(hashlib.sha256(raw).hexdigest()==expected_digest,'approved policy digest mismatch')
    x=json.loads(raw)
    require(type(x['schema']) is int and x['schema']==1 and x['candidate_sha']==SHA,'policy identity mismatch')
    require(isinstance(x['policy_id'],str) and bool(x['policy_id'].strip()),'missing policy ID')
    require(isinstance(x['targets'],list),'invalid targets')
    expected={(e,d,r,p) for e in ENGINES for d,r in PROFILES for p in PIPELINES}
    found=set()
    for row in x['targets']:
        require(type(row['pipeline']) is int and type(row['read_ratio']) in (int,float),'invalid case dimension')
        key=tuple(row[k] for k in FIELDS)
        require(key in expected and key not in found,'unexpected or duplicate policy case')
        found.add(key)
        for k in TARGET_FIELDS:
            v=row[k]
            require(type(v) in (int,float) and math.isfinite(v) and v>0,'invalid target: '+k)
    require(found==expected,'incomplete policy matrix')
    return x

def run(a):
    require_assertions()
    require(sys.platform=='linux' and a.dedicated_disposable_host,'dedicated Linux host required')
    candidate=a.candidate.resolve(strict=True);root=a.data_root.resolve(strict=True)
    require(root.is_dir(),'data root must exist')
    require(cmd(['git','rev-parse','HEAD'],cwd=candidate)==SHA and
            not cmd(['git','status','--porcelain','--untracked-files=all'],cwd=candidate),'frozen checkout not clean')
    output=a.output.resolve()
    require(not output.is_relative_to(candidate) and not root.is_relative_to(candidate),'benchmark data and evidence must be outside candidate checkout')
    require(not output.is_relative_to(root) and not root.is_relative_to(output),'benchmark data and evidence directories must be separate')
    policy_path=a.policy.resolve(strict=True)
    raw_policy=policy_path.read_bytes()
    policy=validate_targets(raw_policy,a.policy_sha256)
    sys.path[:0]=[str(candidate/'tests'),str(candidate/'tests/acceptance')]
    from nvme_matrix import storage_identity, V2_ENGINES, PROFILES as frozen_profiles, PIPELINES as frozen_pipelines
    from release_gate import CLIENTS,KEYS,SIZE,OPS
    from v2_release_gate import hardware,policy as validate_performance
    require((ENGINES,PROFILES,PIPELINES)==(V2_ENGINES,frozen_profiles,frozen_pipelines),'frozen matrix contract drift')
    output.mkdir(mode=0o700)
    report={'candidate_sha':SHA,'status':'EXPERIMENT_ONLY','complete':False,'release_authorized':False,
            'native_nvme':'NOT_RUN','performance_targets':'NOT_RUN','policy_sha256':a.policy_sha256,
            'policy_id':policy['policy_id'],'scope':'native source build on direct PCIe NVMe; not exact container image, hard memory cap, or power-loss acceptance'}
    try:
        (output/'approved-policy.json').write_bytes(raw_policy)
        before=storage_identity(root)
        report['storage_before']=before
        require(not any(root.iterdir()),'dedicated data root must be empty before benchmark')
        dest=output/'matrix'
        env={k:v for k,v in os.environ.items() if not k.startswith(('RUSTCACHE_','PYTHON'))}
        # Keep compiler version and Redis identity in the frozen raw report.
        # Do not silently compare an audited container binary to a native build.
        env['GITHUB_SHA']=SHA
        report['native_nvme']='RUNNING'
        with (output/'matrix.log').open('x') as log:
            subprocess.run([*dataset_python(candidate/'tests/acceptance/nvme_matrix.py'),
                            '--repo',str(candidate),'--sha',SHA,'--experimental-v2',
                            '--data-root',str(root),'--output',str(dest),
                            '--clients',str(CLIENTS),'--keys',str(KEYS),'--value-bytes',str(SIZE),
                            '--operations',str(OPS)],cwd=candidate,env=env,stdout=log,stderr=subprocess.STDOUT,
                           check=True,timeout=14400)
        path=dest/'v2-nvme-matrix.json'
        data=load(path)
        rows=hardware(data,SHA)
        require(data['storage']==before==storage_identity(root),'benchmark storage changed')
        require(not any(root.iterdir()),'benchmark data root not cleaned')
        report.update(native_nvme='PASS',matrix_sha256=hashfile(path),native_binary_sha256=data['binary_sha256'],
                      redis_sha256=data['host']['redis_sha256'],base_cases=len(rows),tuning_cases=len(data['tuning_cases']),
                      storage_after=storage_identity(root))
        report['performance_targets']='RUNNING'
        validate_performance(policy,rows,SHA)
        report.update(performance_targets='PASS',complete=True)
    except BaseException as exc:
        for key in ('native_nvme','performance_targets'):
            if report[key]=='RUNNING':report[key]='FAIL'
        report['error']=str(exc)
        raise
    finally:
        # On failure do not delete unidentified files or processes.
        report['data_root_remaining_entries']=sorted(x.name for x in root.iterdir())
        if report['data_root_remaining_entries']:
            report.update(complete=False,native_nvme='FAIL')
        with (output/'native-acceptance.json').open('x') as f:json.dump(report,f,indent=2,allow_nan=False)

class Tests(unittest.TestCase):
    def fixture(self):
        # Synthetic values are ONLY for parser tests, not recommended targets.
        return {'schema':1,'candidate_sha':SHA,'policy_id':'synthetic-test',
                'targets':[dict(zip(FIELDS,(e,d,r,p)),min_ops_per_sec=1,
                                max_p99_ms=1,max_allocated_to_payload_ratio=1)
                           for e in ENGINES for d,r in PROFILES for p in PIPELINES]}
    def check(self,x):
        raw=json.dumps(x).encode()
        return validate_targets(raw,hashlib.sha256(raw).hexdigest())
    def test_policy(self):
        self.assertEqual(len(self.check(self.fixture())['targets']),20)
        for change in ('missing','duplicate','boolean','negative','wrong_sha','nan','wrong_pipeline'):
            x=self.fixture()
            if change=='missing':x['targets'].pop()
            elif change=='duplicate':x['targets'].append(x['targets'][0])
            elif change=='boolean':x['targets'][0]['min_ops_per_sec']=True
            elif change=='negative':x['targets'][0]['max_p99_ms']=-1
            elif change=='wrong_sha':x['candidate_sha']='0'*40
            elif change=='nan':x['targets'][0]['max_p99_ms']=float('nan')
            elif change=='wrong_pipeline':x['targets'][0]['pipeline']=True
            with self.assertRaises(ValueError):self.check(x)
        with self.assertRaises(ValueError):validate_targets(json.dumps(self.fixture()).encode(),'0'*64)
if __name__=='__main__':
    require_assertions()
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('candidate','data-root','output','policy'):p.add_argument('--'+name,type=pathlib.Path)
    p.add_argument('--policy-sha256')
    p.add_argument('--dedicated-disposable-host',action='store_true')
    p.add_argument('--self-test',action='store_true')
    a=p.parse_args()
    if a.self_test:unittest.main(argv=[sys.argv[0]])
    elif None in (a.candidate,a.data_root,a.output,a.policy,a.policy_sha256):p.error('candidate, data root, output, policy and approved policy SHA-256 required')
    else:run(a)
