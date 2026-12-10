"""Compare the isolated runtime experiment with the frozen baseline observation.
Different scan database revisions are NOT proof of advisory remediation.
Never changes release_authorized or security gate status.
"""
import argparse,hashlib,json,pathlib,posixpath,re,tarfile
from v2_release_gate import image_security,require,equal
from image_audit import verify_retained_archive
BASELINE={'candidate_sha':'89752f59c3bf602fb11e54d528321cd54b531c2e',
          'image_id':'sha256:dfe052dfd00373bf196825932f3c6cbf02431d68bd82bcda3a340083366cbd80',
          'scan_sha256':'ae4b4d1e4f57e4899c31cfe539cb0d35e234b1091e6dc243799962844e539d08',
          'database_sha256':'59c9d4a8372b375037e49cbb8d12f8862ca1d539c07490352559d6eeb8c93d40',
          'os_packages':78,'findings':184,'high':46,'critical':0}
TARGETS=('busybox/busybox','busybox/cat','busybox/stat','busybox/df','usr/local/bin/rustcache')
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
            if name in ('busybox/busybox','usr/local/bin/rustcache'):
                require(entry.isfile() and 0<entry.size<=64*1024*1024,'invalid runtime binary')
                with layer.extractfile(entry) as src:blob=src.read()
                require(blob.startswith(b'\x7fELF'),'runtime binary is not ELF')
                row={'sha256':hashlib.sha256(blob).hexdigest(),'bytes':len(blob)}
                if name=='busybox/busybox':
                    versions=sorted({v.decode('ascii') for v in re.findall(rb'BusyBox v([0-9]+\.[0-9]+\.[0-9]+)',blob)})
                    require(len(versions)==1,'ambiguous BusyBox embedded version')
                    row['embedded_version']=versions[0]
                added[name]=row
            else:
                require(entry.issym() and entry.linkname=='/busybox/busybox','unexpected telemetry applet')
                added[name]={'symlink':entry.linkname}
        elif any(t.startswith(name+'/') for t in TARGETS):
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
    equal(set(rows),set(TARGETS),'component coverage')
    return {'layer_digests_verified':len(layers),'components':rows,
            'non_dpkg_component_review':'PENDING','scope':'static binary hashes and embedded version; not a BusyBox vulnerability scan'}

def comparison(summary):
    equal(summary['runtime_base'],'distroless-cc-debian13-debug-nonroot','runtime experiment')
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
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--sha',required=True)
    for k in ('audit','output'):p.add_argument('--'+k,required=True,type=pathlib.Path)
    a=p.parse_args()
    summary=image_security(a.audit,a.sha)
    archive=verify_retained_archive(a.audit,summary)
    report=comparison(summary)
    report['runtime_inventory']=components(archive,summary)
    with a.output.open('x') as out:json.dump(report,out,indent=2,allow_nan=False);out.write('\n')
if __name__=='__main__':main()
