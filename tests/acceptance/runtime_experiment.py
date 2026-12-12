"""Compare the isolated runtime experiment with the frozen baseline observation.
Different scan database revisions are NOT proof of advisory remediation.
Never changes release_authorized or security gate status.
"""
import argparse,hashlib,json,pathlib,posixpath,re,tarfile
from v2_release_gate import image_security,require,equal
from image_audit import verify_retained_archive,pinned_nondebug_inputs
from runtime_sbom import build_sbom
from cargo_build_inventory import FILES as BUILD_FILES,build_inventory
BASELINE={'candidate_sha':'89752f59c3bf602fb11e54d528321cd54b531c2e',
          'image_id':'sha256:dfe052dfd00373bf196825932f3c6cbf02431d68bd82bcda3a340083366cbd80',
          'scan_sha256':'ae4b4d1e4f57e4899c31cfe539cb0d35e234b1091e6dc243799962844e539d08',
          'database_sha256':'59c9d4a8372b375037e49cbb8d12f8862ca1d539c07490352559d6eeb8c93d40',
          'os_packages':78,'findings':184,'high':46,'critical':0}
EXECUTABLE='usr/local/bin/rustcache'
DEBUG_TARGETS=('busybox/busybox','busybox/cat','busybox/stat','busybox/df')
SHELL_TARGETS=tuple(f'{directory}/{name}' for directory in ('bin','usr/bin','sbin','usr/sbin','busybox')
                    for name in ('sh','bash','dash','ash','ksh','zsh','busybox'))
TARGETS=tuple(sorted(set((EXECUTABLE,)+DEBUG_TARGETS+SHELL_TARGETS+BUILD_FILES)))
SHELL_FREE='distroless-cc-debian13-nonroot'
DEBUG='distroless-cc-debian13-debug-nonroot'
def layer_inventory(layer,previous):
    removed=set();added={}
    for entry in layer:
        path=pathlib.PurePosixPath(entry.name)
        require(not path.is_absolute() and '..' not in path.parts,'unsafe layer path')
        name=str(path);parent,base=posixpath.split(name)
        if base=='.wh..wh..opq':
            removed.update(t for t in TARGETS if not parent or t.startswith(parent+'/'))
        elif base.startswith('.wh.'):
            target=posixpath.join(parent,base[4:])
            removed.update(t for t in TARGETS if t==target or t.startswith(target+'/'))
        elif name in TARGETS:
            require(name not in added,'duplicate target in layer')
            if name in BUILD_FILES:
                require(entry.isfile() and 0<entry.size<=16*1024*1024,'invalid Cargo evidence file')
                with layer.extractfile(entry) as src:blob=src.read()
                added[name]={'raw':blob}
            elif name in ('busybox/busybox','usr/local/bin/rustcache'):
                require(entry.isfile() and 0<entry.size<=64*1024*1024,'invalid runtime binary')
                with layer.extractfile(entry) as src:blob=src.read()
                require(blob.startswith(b'\x7fELF'),'runtime binary is not ELF')
                row={'sha256':hashlib.sha256(blob).hexdigest(),'bytes':len(blob)}
                if name=='busybox/busybox':
                    versions=sorted({v.decode('ascii') for v in re.findall(rb'BusyBox v([0-9]+\.[0-9]+\.[0-9]+)',blob)})
                    require(len(versions)==1,'ambiguous BusyBox embedded version')
                    row['embedded_version']=versions[0]
                added[name]=row
            elif name in DEBUG_TARGETS:
                require(entry.issym() and entry.linkname=='/busybox/busybox','unexpected telemetry applet')
                added[name]={'symlink':entry.linkname}
            else:
                # Presence, including a symlink or hardlink, is sufficient
                # to reject a known shell path in the non-debug variant.
                added[name]={'present':True}
        elif any(t.startswith(name+'/') for t in (EXECUTABLE,)+DEBUG_TARGETS+BUILD_FILES):
            require(entry.isdir(),'unsupported runtime ancestor replacement')
    for name in removed:previous.pop(name,None)
    previous.update(added)

def components(archive,summary):
    rows={}
    with tarfile.open(archive,'r:gz') as outer:
        manifests=json.load(outer.extractfile('manifest.json'))
        require(len(manifests)==1,'expected single image')
        manifest=manifests[0]
        raw=outer.extractfile(manifest['Config']).read()
        equal('sha256:'+hashlib.sha256(raw).hexdigest(),summary['archive_identity']['config_id'],'archive config hash')
        config=json.loads(raw)
        equal(config['config']['Labels']['org.opencontainers.image.revision'],summary['candidate_sha'],'component revision')
        layers=config['rootfs']['diff_ids']
        equal(layers,summary['archive_identity']['diff_ids'],'component layers')
        equal(len(layers),len(manifest['Layers']),'component layer count')
        for name,expected in zip(manifest['Layers'],layers):
            with outer.extractfile(name) as src:
                equal('sha256:'+hashlib.file_digest(src,'sha256').hexdigest(),expected,'component layer hash')
            with tarfile.open(fileobj=outer.extractfile(name),mode='r|*') as layer:
                layer_inventory(layer,rows)
    shell_free=summary['runtime_base']==SHELL_FREE
    validate_components(rows,shell_free)
    build=None
    evidence={name:rows.pop(name)['raw'] for name in BUILD_FILES if name in rows}
    if shell_free:
        build=build_inventory(evidence,summary,rows[EXECUTABLE])
    return {'layer_digests_verified':len(layers),'components':rows,
            'cargo_build_inventory':build,
            'known_shell_paths_absent':not any(k in rows for k in DEBUG_TARGETS+SHELL_TARGETS),
            'non_dpkg_component_review':'PENDING','scope':'static known-path inventory, not exhaustive executable inventory or vulnerability scan'}

def validate_components(rows,shell_free):
    require(EXECUTABLE in rows,'missing RustCache executable')
    if shell_free:
        require(not any(k in rows for k in DEBUG_TARGETS+SHELL_TARGETS),'unexpected shell or BusyBox path')
    else:
        require(all(k in rows for k in DEBUG_TARGETS),'missing debug telemetry component')

def comparison(summary):
    require(summary['runtime_base'] in (DEBUG,SHELL_FREE),'runtime experiment')
    actual={'candidate_sha':summary['candidate_sha'],'image_id':summary['image_id'],
            'scan_sha256':summary['scan_sha256'],'database_sha256':summary['database_sha256'],
            'os_packages':summary['os_packages'],'findings':summary['findings'],
            'high':summary['findings_by_severity']['HIGH'],'critical':summary['findings_by_severity']['CRITICAL']}
    return {'baseline':BASELINE,'experiment':actual,
            'package_count_delta':actual['os_packages']-BASELINE['os_packages'],
            'finding_count_delta':actual['findings']-BASELINE['findings'],
            'same_database_digest':actual['database_sha256']==BASELINE['database_sha256'],
            'experiment_security_status':summary['status'],'release_authorized':False,
            'scope':'observational comparison only; scanner OS inventory may not cover BusyBox or other non-dpkg files'}
def generate(audit,sha):
    """Reconstruct deterministic reports from exact retained image evidence."""
    summary=image_security(audit,sha)
    archive=verify_retained_archive(audit,summary)
    report=comparison(summary)
    if summary['runtime_base']==SHELL_FREE:
        inputs=pinned_nondebug_inputs((audit/'Dockerfile.effective').read_text())
        equal(summary['pinned_base_images'],inputs,'pinned build inputs')
        report['pinned_base_images']=inputs
    report['runtime_inventory']=components(archive,summary)
    sbom=build_sbom((audit/'scan.json').read_bytes(),summary,report['runtime_inventory'])
    sbom_bytes=(json.dumps(sbom,indent=2,allow_nan=False,sort_keys=True)+'\n').encode()
    report['sbom']={'sha256':hashlib.sha256(sbom_bytes).hexdigest(),'components':len(sbom['components']),
                    'format':'CycloneDX 1.6','completeness':'incomplete'}
    return report,sbom_bytes

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--sha',required=True)
    for k in ('audit','output','sbom'):p.add_argument('--'+k,type=pathlib.Path,required=True)
    a=p.parse_args()
    report,sbom_bytes=generate(a.audit,a.sha)
    with a.sbom.open('xb') as out:out.write(sbom_bytes)
    with a.output.open('x') as out:json.dump(report,out,indent=2,allow_nan=False);out.write('\n')
if __name__=='__main__':main()
