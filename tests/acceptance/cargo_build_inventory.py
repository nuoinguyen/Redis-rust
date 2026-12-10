"""Cargo build observations; not a post-link dependency census."""
import hashlib,json,re
from runtime_sbom import require,sha256
PREFIX='usr/share/rustcache/build-evidence/'
FILES=tuple(PREFIX+n for n in ('cargo-build.jsonl','cargo-metadata.json','sha256sums','rustc.txt'))

def build_inventory(raw,summary,executable):
    require(set(raw)==set(FILES),'incomplete Cargo build evidence')
    digests={name:hashlib.sha256(blob).hexdigest() for name,blob in raw.items()}
    sums={}
    for line in raw[PREFIX+'sha256sums'].decode('utf-8').splitlines():
        digest,path=line.split('  ',1)
        require(path not in sums,'duplicate builder checksum')
        sums[path]=sha256(digest)
    require(sums=={'Cargo.lock':sha256(summary['lock_sha256']),
                  'target/release/rustcache':sha256(executable['sha256'])},'builder lock or executable mismatch')
    meta=json.loads(raw[PREFIX+'cargo-metadata.json'])
    require(meta['version']==1,'Cargo metadata version')
    packages={}
    for pkg in meta['packages']:
        key=pkg['id']
        require(key not in packages,'duplicate Cargo package ID')
        packages[key]=pkg
    rows={};finished=False;server=None
    for line in raw[PREFIX+'cargo-build.jsonl'].splitlines():
        msg=json.loads(line);reason=msg['reason']
        require(not finished,'message after build-finished')
        if reason=='build-finished':
            require(msg['success'] is True,'Cargo build failed');finished=True
        elif reason=='compiler-artifact':
            pkg=packages[msg['package_id']]
            target=msg['target'];kind=target['kind'];features=msg['features']
            require(isinstance(kind,list) and bool(kind) and all(isinstance(k,str) for k in kind),'invalid target kinds')
            require(isinstance(features,list) and all(isinstance(f,str) for f in features),'invalid Cargo features')
            key=(pkg['id'],target['name'],tuple(sorted(kind)),tuple(sorted(features)))
            rows[key]={'package_id':pkg['id'],'name':pkg['name'],'version':pkg['version'],
                       'source':pkg.get('source'),'target':target['name'],'kind':sorted(kind),
                       'features':sorted(features)}
            if msg.get('executable')=='/src/target/release/rustcache':
                require(server is None and pkg['name']=='rustcache-server' and target['name']=='rustcache' and kind==['bin'] and
                        'experimental-v2' in features,'invalid server artifact')
                server=key
    require(finished and server is not None and len(rows)>1,'missing successful server build')
    compiler=raw[PREFIX+'rustc.txt'].decode('utf-8').strip()
    require(compiler.startswith('rustc ') and '\nhost: ' in compiler,'invalid compiler identity')
    return {'status':'BUILD_OBSERVED','binary_sha256':executable['sha256'],'lock_sha256':summary['lock_sha256'],
            'evidence_sha256':digests,'compiler':compiler,'artifact_count':len(rows),
            'unique_packages':len({key[0] for key in rows}),'artifacts':[rows[k] for k in sorted(rows)],
            'post_link_dependency_census':'NOT_VERIFIED','scope':'Cargo compiler-artifact messages, includes build scripts and proc macros; not proof of linked code'}
