"""One standard-runner smoke; not user hardware or official acceptance."""
import argparse,json,pathlib,shutil,subprocess,sys
from runtime_prune_full_scale import cmd,require,report_snapshot,require_assertions
from runtime_local_acceptance import GIB,profile,preflight
from runtime_local_session import publish
from runtime_local_session_review import review
from runtime_local_execution import daemon_identity,docker_resources

def run(a):
    require_assertions()
    a.output.mkdir(mode=0o700)
    summary=dict(scope='STANDARD_CI_SMOKE_ONLY',release_authorized=False,
        local_acceptance_authorized=False,status='NOT_RUN')
    try:
        identity=daemon_identity()
        # Standard Ubuntu GitHub-hosted runner uses a local daemon; resolve
        # DockerRootDir and measure its actual filesystem, not checkout disk.
        info=json.loads(cmd(['docker','info','--format','{{json .}}']))
        root=pathlib.Path(info['DockerRootDir']).resolve(strict=True)
        host=preflight(root,None,20*GIB,'L0')
        summary['preflight']=host
        if (host['docker']['NCPU']<4 or host['docker']['MemTotal']<4*GIB or
            host['host_path_free_bytes']<25*GIB or
            shutil.disk_usage(root).free<20*GIB+profile('L0')['required_free_bytes']):
            summary.update(status='SKIPPED_RESOURCE',reason='standard runner below local preflight floor')
            return
        require(daemon_identity()==identity and not docker_resources()['containers'],'runner daemon not isolated')
        # Historical physical scaled evidence used the explicit 4 MiB
        # tolerance; this diagnostic smoke does not change local CLI default.
        session=a.output/'session'
        code=subprocess.run([sys.executable,'-E','-B',str(pathlib.Path(__file__).with_name('runtime_local_session.py')),
            '--candidate',str(a.candidate),'--host-path',str(root),'--output',str(session),
            '--retained-evidence',str(a.retained),'--confirm-isolated-docker',
            '--max-level','L0','--seconds','65','--peak-tolerance-mib','4','--timeout-seconds','300'],
            check=False).returncode
        result,h=report_snapshot(session/'session.json')
        summary.update(session_sha256=h,session_status=result['status'],exit_code=code)
        replay=review(session)
        require(replay['session_sha256']==h,'session changed during smoke replay')
        publish(a.output/'session-review.json',replay)
        summary['session_replay_status']=replay['status']
        if code==2 and result['status']=='BLOCKED_RESOURCE':
            require(replay['status']=='RESOURCE_BLOCKED_PREFIX_VALIDATED','invalid blocked session replay')
            summary.update(status='SKIPPED_RESOURCE',reason='runtime capacity check blocked')
            return
        require(code==0 and result['status']=='REVIEW_REQUIRED' and
                replay['status']=='SESSION_CONTENT_VALIDATED','local session smoke failed')
        require(all(s['status']=='PASS_CONTENT' for s in result['stages'] if s['name']!='native'),
                'incomplete smoke stage coverage')
        summary['status']='PASS_EXECUTED_CI_SMOKE'
    except BaseException as exc:
        summary.update(status='FAIL',error=str(exc));raise
    finally:publish(a.output/'smoke.json',summary)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('candidate','retained','output'):p.add_argument('--'+k,type=pathlib.Path,required=True)
    run(p.parse_args())
