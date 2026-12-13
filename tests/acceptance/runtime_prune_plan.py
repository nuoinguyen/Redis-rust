"""Review-only package removal plan for two optional GCC libraries.
Never removes files or edits package metadata; not a generic Debian solver.
"""
import argparse,collections,hashlib,json,pathlib,posixpath,re,sys,tarfile,unittest
from live_library_observation import SHA,RUN,IMAGE,MAX,require,digest
TARGETS=frozenset(('libgomp1','libstdc++6'))
STATUS='var/lib/dpkg/status.d/'
NAME=re.compile(r'^[a-z0-9][a-z0-9+.-]+$')
def path_key(name):
    p=pathlib.PurePosixPath(name)
    require(not p.is_absolute() and '..' not in p.parts and '\x00' not in name and '\\' not in name,'unsafe archive path')
    return str(p)
def fields(raw):
    out={};key=None
    for line in raw.decode().splitlines():
        if not line:continue
        if line.startswith((' ','\t')):
            require(key is not None,'invalid continuation')
            out[key]+=' '+line.strip()
        else:
            key,value=line.split(':',1)
            require(key not in out,'duplicate package field')
            out[key]=value.strip()
    return out
def terms(value):
    # Conservative: any reference to a removed package/provider, even in
    # alternatives, blocks removal. Do not claim to solve Debian versions.
    if not value:return set()
    value=re.sub(r'\([^()]*\)','',value)
    names=set()
    for term in re.split('[,|]',value):
        name=term.strip().split(':',1)[0]
        require(NAME.fullmatch(name) is not None,'unsupported dependency expression')
        names.add(name)
    return names
def inventory(archive,summary,*,image_id=IMAGE,compression='r:gz'):
    rows={}
    with tarfile.open(archive,compression) as outer:
        manifest=json.load(outer.extractfile('manifest.json'))
        require(len(manifest)==1,'image manifest count')
        m=manifest[0];cfgraw=outer.extractfile(m['Config']).read()
        require('sha256:'+hashlib.sha256(cfgraw).hexdigest()==image_id,'image config hash')
        ids=json.loads(cfgraw)['rootfs']['diff_ids']
        require(ids==summary['archive_identity']['diff_ids'] and len(ids)==len(m['Layers']),'image layers')
        for name,expected in zip(m['Layers'],ids):
            with outer.extractfile(name) as f:require('sha256:'+digest(f)==expected,'layer hash')
            added={};whiteouts=[];opaque=[]
            with tarfile.open(fileobj=outer.extractfile(name),mode='r|*') as layer:
                for entry in layer:
                    p=path_key(entry.name)
                    if p=='.':continue
                    leaf=posixpath.basename(p);parent=posixpath.dirname(p)
                    if leaf=='.wh..wh..opq':opaque.append(parent);continue
                    if leaf.startswith('.wh.'):whiteouts.append(posixpath.join(parent,leaf[4:]));continue
                    require(p not in added,'duplicate layer member')
                    row={'size':entry.size,'mode':entry.mode,'uid':entry.uid,'gid':entry.gid}
                    if entry.isdir():row['kind']='directory'
                    elif entry.issym():row.update(kind='symlink',target=entry.linkname)
                    elif entry.isfile():
                        require(0<=entry.size<=MAX,'oversized regular file')
                        with layer.extractfile(entry) as f:blob=f.read()
                        require(len(blob)==entry.size,'short member')
                        row.update(kind='file',sha256=hashlib.sha256(blob).hexdigest(),
                                   md5=hashlib.md5(blob,usedforsecurity=False).hexdigest())
                        if p.startswith(STATUS):row['metadata']=blob
                    else:raise ValueError('unsupported archive member')
                    added[p]=row
            for p in list(rows):
                if any(p==w or p.startswith(w+'/') for w in whiteouts) or any(not w or p.startswith(w+'/') for w in opaque):
                    del rows[p]
            for p,row in added.items():
                if row['kind']!='directory':
                    for child in list(rows):
                        if child.startswith(p+'/'):del rows[child]
                rows[p]=row
    return rows
def plan(scan,summary,rows,review):
    require(review['candidate_sha']==SHA and review['image_id']==IMAGE and review['scan_sha256']==summary['scan_sha256'],'review identity')
    require(review['release_authorized'] is False and review['security_status']==summary['status'],'review status')
    observed={path_key(x['path'].removeprefix('/')) for x in review['observations']}
    return plan_inventory(scan,summary,rows,observed,review['findings'],targets=TARGETS,parent_image=IMAGE,parent_run=RUN)

def plan_inventory(scan,summary,rows,observed,findings,*,targets,parent_image,parent_run):
    require(targets in (TARGETS,frozenset(('libssl3t64',))),'unreviewed removal scope')
    packages={};owners=collections.defaultdict(set)
    for result in scan['Results']:
        if result.get('Class')!='os-pkgs':continue
        for p in result['Packages']:
            name=p['Name'];require(NAME.fullmatch(name) is not None and name not in packages,'duplicate package')
            require(p['ID'].startswith(name+'@'),'package identity')
            files={path_key(x.removeprefix('/')) for x in p['InstalledFiles']}
            packages[name]=(p,files)
            for f in files:owners[f].add(name)
    require(len(packages)==summary['os_packages'] and targets<=packages.keys(),'package inventory mismatch')
    metadata={}
    for name,(p,_) in packages.items():
        meta=fields(rows[STATUS+name]['metadata'])
        require(meta['Package']==name and p['ID']==name+'@'+meta['Version'],'status identity mismatch')
        metadata[name]=meta
    removed_names=set(targets)
    for name in targets:
        m=metadata[name]
        require(m.get('Essential','no')=='no' and m.get('Protected','no')=='no','essential/protected removal')
        removed_names.update(terms(m.get('Provides','')))
    for name,m in metadata.items():
        if name not in targets:
            for field in ('Depends','Pre-Depends'):
                require(not terms(m.get(field,'')) & removed_names,'retained package references removal: '+name)
    chosen={}
    def add(path,package,kind):
        require(path not in chosen,'duplicate removal path')
        require(path not in observed,'observed runtime file')
        row=rows[path];require(row['kind']==kind,'removal object kind mismatch')
        for parent in pathlib.PurePosixPath(path).parents:
            if str(parent)!='.':require(rows.get(str(parent),{}).get('kind')=='directory','unsafe removal ancestor')
        require(not owners.get(path,set())-{package},'shared package file')
        chosen[path]={'path':path,'package':package,**{k:v for k,v in row.items() if k!='metadata'}}
    for name in sorted(targets):
        p,listed=packages[name]
        md5s={}
        for line in rows[STATUS+name+'.md5sums']['metadata'].decode().splitlines():
            checksum,path=line.split('  ',1);path=path_key(path)
            require(re.fullmatch('[0-9a-f]{32}',checksum) is not None and path not in md5s,'invalid package checksum')
            md5s[path]=checksum
        require(set(md5s)==listed and bool(listed),'scanner/checksum file list mismatch')
        for path,checksum in md5s.items():
            require(rows[path]['md5']==checksum,'package file checksum mismatch')
            add(path,name,'file')
        for suffix in ('','.md5sums'):add(STATUS+name+suffix,name,'file')
        # The package documentation symlink points into the retained
        # gcc-14-base package. Remove only the alias, not the shared docs.
        doc='usr/share/doc/'+name
        if name in TARGETS:
            require(rows[doc]['target']=='gcc-14-base','unexpected package doc link')
            add(doc,name,'symlink')
        elif doc in rows and rows[doc]['kind']=='symlink':
            require(rows[doc]['target']=='openssl','unexpected OpenSSL doc link')
            add(doc,name,'symlink')
    # Include direct aliases to the package payload; reject ambiguous
    # alias chains rather than leave a dangling retained symlink.
    for path,row in sorted(rows.items()):
        if row['kind']!='symlink' or path in chosen:continue
        target=row['target']
        resolved=posixpath.normpath(target.lstrip('/') if target.startswith('/') else posixpath.join(posixpath.dirname(path),target))
        if resolved in chosen:
            require(chosen[resolved]['kind']=='file','unexpected chained alias')
            add(path,chosen[resolved]['package'],'symlink')
    for path,row in rows.items():
        if row['kind']=='symlink' and path not in chosen:
            target=row['target'];resolved=posixpath.normpath(target.lstrip('/') if target.startswith('/') else posixpath.join(posixpath.dirname(path),target))
            require(resolved not in chosen,'retained alias references removal')
    require(all(p in metadata and p not in targets for p in ('libc6','libgcc-s1','gcc-14-base')),'essential runtime packages')
    findings=[x for x in findings if x['package_id'].split('@',1)[0] in targets]
    require(all(x['review']=='PENDING' and x['observation']=='NO_PACKAGE_FILE_OBSERVED' for x in findings),'advisory observation conflict')
    return {'candidate_sha':SHA,'image_id':parent_image,'audit_run_id':parent_run,'scan_sha256':summary['scan_sha256'],
            'status':'REVIEW_ONLY','release_authorized':False,'remove_packages':sorted(targets),
            'preserve_packages':sorted(packages.keys()-targets),'paths':[chosen[p] for p in sorted(chosen)],
            'regular_payload_bytes':sum(r['size'] for p,r in chosen.items() if r['kind']=='file' and not p.startswith(STATUS)),
            'potentially_removed_package_findings':len(findings),
            'scope':'exact archive file ownership and conservative reverse-dependency check; no removal, rescan or compatibility result'}
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('candidate','audit','review','output'):p.add_argument('--'+name,type=pathlib.Path,required=True)
    a=p.parse_args()
    sys.path[:0]=[str(a.candidate/'tests'),str(a.candidate/'tests/acceptance')]
    import audited_soak
    summary,archive=audited_soak.qualify(SHA,RUN,a.audit)
    require(summary['image_id']==IMAGE,'wrong audited image')
    raw=(a.audit/'scan.json').read_bytes()
    require(hashlib.sha256(raw).hexdigest()==summary['scan_sha256'],'scan hash')
    review_raw=(a.review/'advisory-review.json').read_bytes()
    observation=json.loads((a.review/'runtime-observation.json').read_bytes())
    require(observation['complete'] is True and hashlib.sha256(review_raw).hexdigest()==observation['advisory_review_sha256'],'advisory report binding')
    review=json.loads(review_raw)
    result=plan(json.loads(raw),summary,inventory(archive,summary),review)
    result['review_sha256']=hashlib.sha256(review_raw).hexdigest()
    with a.output.open('x') as f:json.dump(result,f,sort_keys=True,indent=2,allow_nan=False)
    print(json.dumps({k:result[k] for k in ('status','remove_packages','regular_payload_bytes','potentially_removed_package_findings')},indent=2))
if __name__=='__main__':main()
