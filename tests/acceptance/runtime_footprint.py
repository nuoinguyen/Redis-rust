"""Read-only runtime footprint experiment on the retained audited V2 image.

APT simulations are dependency evidence, not a removal authorization or a
security scan. No production endpoint, package installation, or image rebuild.
"""
import argparse,json,os,pathlib,re,subprocess
import image_audit as audit
from v2_release_gate import image_security,require,equal

GROUPS={
    'util-linux':('bsdutils','libblkid1','liblastlog2-2','libmount1','libsmartcols1','libuuid1','login','mount','util-linux'),
    'sqlite':('libsqlite3-0',),
    'ncurses':('libtinfo6','ncurses-base','ncurses-bin'),
    'systemd-udev':('libsystemd0','libudev1'),
    'acl':('libacl1',),
    'perl':('perl-base',),
}
TOOLS=('cat','stat','df','sh','dpkg-query','apt-get')
def package_name(value):
    return value.split(':',1)[0]
def inventory(raw):
    rows={}
    for line in raw.splitlines():
        name,version,essential,protected,status=line.split('\t')
        if status!='installed':continue
        require(name not in rows,'duplicate installed package')
        rows[name]={'version':version,'essential':essential=='yes','protected':protected=='yes'}
    require(bool(rows),'empty package inventory')
    return rows
def simulation(text,code,installed,required):
    removed=sorted({line.split()[1] for line in text.splitlines()
                    if line.startswith(('Remv ','Purg '))})
    normalized={package_name(p) for p in removed}
    blocked=sorted(normalized & required)
    essential=sorted({package_name(p) for p,row in installed.items()
                      if (row['essential'] or row['protected']) and package_name(p) in normalized})
    additions=[line for line in text.splitlines() if line.startswith(('Inst ','Conf '))]
    # Any installation or configuration is outside the removal-only experiment.
    return {'exit_code':code,'would_remove':removed,'required_removed':blocked,
            'essential_or_protected_removed':essential,'additional_changes':additions,
            'status':'DEPENDENCY_REVIEW' if code==0 and removed and not blocked and not essential and not additions
                     else 'BLOCKED'}
def probe(image,args,timeout=90):
    return subprocess.run(['docker','run','--rm','--network','none','--read-only',
        '--cap-drop','ALL','--security-opt','no-new-privileges','--memory','256m',
        '--memory-swap','256m','--pids-limit','64','--user','0',
        '--entrypoint',args[0],image,*args[1:]],text=True,capture_output=True,timeout=timeout)
def checked(image,args):
    p=probe(image,args);p.check_returncode();return p.stdout
def owners(image,path):
    # Account for merged /usr layout and dpkg's original path spelling.
    require(path.startswith('/'),'absolute runtime path required')
    resolved=checked(image,['/bin/sh','-c','readlink -f -- "$1"','sh',path]).strip()
    require(resolved.startswith('/'),'unresolved runtime path')
    candidates={path,resolved}
    for p in tuple(candidates):
        if p.startswith('/usr/'):candidates.add(p[4:])
        elif p.startswith(('/bin/','/sbin/','/lib/','/lib64/')):candidates.add('/usr'+p)
    result=set()
    for p in sorted(candidates):
        q=probe(image,['/usr/bin/dpkg-query','-S',p])
        if q.returncode==0:
            for line in q.stdout.splitlines():
                if ': ' in line:
                    result.update(package_name(n.strip()) for n in line.split(': ',1)[0].split(','))
    return sorted(result)
def run(sha,root,output):
    require(re.fullmatch('[0-9a-f]{40}',sha) is not None,'candidate SHA')
    output.mkdir(mode=0o700)
    report={'candidate_sha':sha,'complete':False,'scope':'read-only package dependency experiment, not release evidence'}
    def save():
        tmp=output/'summary.tmp';tmp.write_text(json.dumps(report,indent=2,allow_nan=False)+'\n')
        tmp.replace(output/'summary.json')
    save()
    try:
        summary=image_security(root,sha);archive=audit.verify_retained_archive(root,summary)
        subprocess.run(['docker','load','-i',str(archive)],check=True,timeout=300)
        image=json.loads(audit.command(['docker','image','inspect',summary['image_id']]))[0]
        equal(image['Id'],summary['image_id'],'loaded image ID')
        equal(image['RootFS']['Layers'],summary['archive_identity']['diff_ids'],'loaded layers')
        equal(image['Config']['Labels']['org.opencontainers.image.revision'],sha,'candidate revision')
        report.update(image_id=image['Id'],scan_sha256=summary['scan_sha256'],
                      image_archive_sha256=summary['image_archive_sha256'])
        image_id=image['Id']
        raw=checked(image_id,['/usr/bin/dpkg-query','-W','-f=${binary:Package}\t${Version}\t${Essential}\t${Protected}\t${db:Status-Status}\n'])
        (output/'packages.tsv').write_text(raw)
        installed=inventory(raw);report['installed_packages']=installed
        raw=checked(image_id,['/usr/bin/ldd','/usr/local/bin/rustcache'])
        (output/'ldd.txt').write_text(raw)
        require('not found' not in raw,'unresolved runtime library')
        paths=sorted({token for line in raw.splitlines() for token in line.split() if token.startswith('/')})
        require(bool(paths),'no dynamic dependency paths found')
        dependencies={p:owners(image_id,p) for p in paths}
        tools={}
        for tool in TOOLS:
            path=checked(image_id,['/bin/sh','-c','command -v "$1"','sh',tool]).strip()
            tools[tool]={'path':path,'owners':owners(image_id,path)}
        report.update(dynamic_libraries=dependencies,maintenance_tools=tools)
        require(all(dependencies.values()) and all(t['owners'] for t in tools.values()),'unresolved package ownership')
        required={p for rows in dependencies.values() for p in rows}
        required.update(p for t in tools.values() for p in t['owners'])
        report['direct_required_packages']=sorted(required)
        installed_names={package_name(p) for p in installed}
        groups=dict(GROUPS,combined=tuple(sorted({p for group in GROUPS.values() for p in group})))
        report['simulations']={}
        for name,group in groups.items():
            candidates=sorted(installed_names.intersection(group))
            require(bool(candidates),'expected advisory group absent: '+name)
            result=probe(image_id,['/usr/bin/apt-get','-s','--no-download','purge',*candidates])
            (output/(name+'.log')).write_text(result.stdout+'\n'+result.stderr)
            row=simulation(result.stdout,result.returncode,installed,required)
            row['requested_packages']=candidates
            report['simulations'][name]=row;save()
        report['complete']=True
    except Exception as exc:
        report.update(complete=False,error=str(exc));raise
    finally:save()
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--sha',required=True)
    p.add_argument('--audit',type=pathlib.Path,required=True)
    p.add_argument('--output',type=pathlib.Path,required=True)
    a=p.parse_args();run(a.sha,a.audit,a.output)
