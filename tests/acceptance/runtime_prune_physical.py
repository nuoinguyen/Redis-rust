"""Remove exact planned package members from source image layers.

Only a disposable, separately identified experiment. Preserve all unaffected
layers byte-for-byte; verify retained members in changed layers and final
filesystem. No upstream signature or release authority is inherited.
"""
import copy, gzip, hashlib, io, json, pathlib, tarfile, tempfile, unittest
from live_library_observation import IMAGE,require,digest,MAX
from runtime_prune_plan import inventory,path_key,TARGETS

def file_hash(path):
    with path.open('rb') as f:return digest(f)

def descriptor(entry,source):
    require(entry.isfile() or entry.isdir() or entry.issym(),'unsupported layer member type')
    require(not entry.sparse and not any(k.startswith('GNU.sparse') for k in entry.pax_headers),'sparse member unsupported')
    require(0<=entry.size<=MAX,'layer member too large')
    row={'name':entry.name,'type':entry.type.hex(),'size':entry.size,'mode':entry.mode,
         'uid':entry.uid,'gid':entry.gid,'uname':entry.uname,'gname':entry.gname,
         'mtime':entry.mtime,'linkname':entry.linkname,'pax':dict(entry.pax_headers)}
    if entry.isfile():
        with source.extractfile(entry) as f:row['sha256']=digest(f)
    return row

def describe(path):
    rows={}
    with tarfile.open(path,'r:') as t:
        require(not t.pax_headers,'unsupported global PAX headers')
        for entry in t:
            name=path_key(entry.name)
            require(name not in rows,'duplicate layer path')
            rows[name]=descriptor(entry,t)
        require(not t.pax_headers,'unsupported global PAX headers')
    return rows

def matches(row,planned):
    kind='file' if row['type'] in ('30','00') else 'symlink' if row['type']=='32' else 'other'
    require(kind==planned['kind'],'historical removal object differs')
    require(all(row[k]==planned[k] for k in ('uid','gid','mode','size')),'historical removal metadata differs')
    if kind=='file':require(row['sha256']==planned['sha256'],'historical removal payload differs')
    else:require(row['linkname']==planned['target'],'historical alias differs')

def filter_layer(original,destination,planned):
    before=describe(original);hits=set(before)&set(planned)
    for name in hits:matches(before[name],planned[name])
    if not hits:return before,hits,original
    with tarfile.open(original,'r:') as src,tarfile.open(destination,'x',format=tarfile.PAX_FORMAT) as out:
        for entry in src:
            if path_key(entry.name) in hits:continue
            with_file=entry.isfile()
            if with_file:
                with src.extractfile(entry) as f:out.addfile(copy.copy(entry),f)
            else:out.addfile(copy.copy(entry))
    after=describe(destination)
    require(after=={k:v for k,v in before.items() if k not in hits},'retained layer member changed')
    return after,hits,destination

def compressed_layer_size(path):
    class Counter:
        def __init__(self):self.size=0
        def write(self,data):self.size+=len(data);return len(data)
        def flush(self):pass
    counter=Counter()
    with path.open('rb') as src,gzip.GzipFile(filename='',mode='wb',fileobj=counter,mtime=0,compresslevel=3) as out:
        for block in iter(lambda:src.read(1024*1024),b''):out.write(block)
    return counter.size

def physical_derive(archive,summary,removal,destination,tag,original_rows,*,parent_image=IMAGE,targets=TARGETS,label='gcc-optional-physical'):
    from runtime_prune_experiment import canonical,member
    planned={r['path']:r for r in removal['paths']}
    require(len(planned)==len(removal['paths']) and bool(planned),'duplicate/empty removal plan')
    require(all(k==path_key(k) and r['package'] in targets and r['kind'] in ('file','symlink') for k,r in planned.items()),'invalid planned members')
    removed_hashes={r['sha256'] for r in planned.values() if r['kind']=='file'}
    hits=set();changes=[];parent_raw=parent_gzip=derived_raw=derived_gzip=0
    with tempfile.TemporaryDirectory(prefix='rc-physical-layers-') as tmp:
        root=pathlib.Path(tmp)
        with tarfile.open(archive,'r:gz') as source,tarfile.open(destination,'x',format=tarfile.PAX_FORMAT) as out:
            manifests=json.load(source.extractfile('manifest.json'))
            require(len(manifests)==1,'unexpected manifest')
            m=manifests[0];raw=source.extractfile(m['Config']).read()
            require('sha256:'+hashlib.sha256(raw).hexdigest()==parent_image,'wrong parent config')
            cfg=json.loads(raw);old_ids=cfg['rootfs']['diff_ids']
            require(old_ids==summary['archive_identity']['diff_ids'] and len(old_ids)==len(m['Layers']),'parent layers mismatch')
            names=[];ids=[]
            for index,(name,expected) in enumerate(zip(m['Layers'],old_ids)):
                obj=source.getmember(name);require(obj.isfile(),'nonregular parent layer')
                original=root/'original.tar';changed=root/'changed.tar'
                with source.extractfile(obj) as f,original.open('xb') as dst:
                    for block in iter(lambda:f.read(1024*1024),b''):dst.write(block)
                require('sha256:'+file_hash(original)==expected,'parent layer digest mismatch')
                retained,found,selected=filter_layer(original,changed,planned)
                # No copy of any removed regular payload may remain in
                # any layer, even under another filename.
                require(not any(r.get('sha256') in removed_hashes for r in retained.values()),'removed payload still present at retained path')
                hits.update(found)
                new_id='sha256:'+file_hash(selected)
                require(bool(found)==(new_id!=expected),'unexpected layer digest delta')
                old_size=original.stat().st_size;new_size=selected.stat().st_size
                old_zip=compressed_layer_size(original);new_zip=old_zip if not found else compressed_layer_size(selected)
                parent_raw+=old_size;derived_raw+=new_size;parent_gzip+=old_zip;derived_gzip+=new_zip
                if found:changes.append({'index':index,'parent_diff_id':expected,'derived_diff_id':new_id,
                                         'removed_paths':sorted(found),'parent_bytes':old_size,'derived_bytes':new_size})
                dest=f'layers/{index:03}.tar';item=tarfile.TarInfo(dest);item.size=new_size
                with selected.open('rb') as f:out.addfile(item,f)
                ids.append(new_id);names.append(dest)
                original.unlink();changed.unlink(missing_ok=True)
            require(hits==set(planned) and bool(changes),'incomplete physical removal')
            cfg['rootfs']['diff_ids']=ids
            cfg.setdefault('history',[]).append({'created_by':'RustCache experimental physical package filtering','empty_layer':True})
            labels=cfg['config'].setdefault('Labels',{})
            labels['org.rustcache.runtime.experiment']=label
            labels['org.rustcache.runtime.parent-image']=parent_image
            raw=canonical(cfg);iid='sha256:'+hashlib.sha256(raw).hexdigest()
            config=iid.split(':')[1]+'.json';member(out,config,raw)
            member(out,'manifest.json',canonical([{'Config':config,'RepoTags':[tag],'Layers':names}]))
    # Re-read all derived layers from the generated archive, not just the
    # per-layer staging files. Check the entire final filesystem inventory.
    actual=inventory(destination,{'archive_identity':{'diff_ids':ids}},image_id=iid,compression='r:')
    require(actual=={k:v for k,v in original_rows.items() if k not in planned},'derived final filesystem differs outside plan')
    require(derived_raw<parent_raw and derived_gzip<parent_gzip,'no measured payload reduction')
    return iid,ids,{'changed_layers':changes,'unchanged_layer_count':len(ids)-len(changes),
                    'removed_paths':len(hits),'retained_filesystem_entries':len(actual),
                    'parent_layer_bytes':parent_raw,'derived_layer_bytes':derived_raw,
                    'parent_gzip_level3_layer_bytes':parent_gzip,'derived_gzip_level3_layer_bytes':derived_gzip,
                    'scope':'sum of layer tar sizes and independently gzip level 3 compressed layers; not registry transfer or disk usage'}

class Tests(unittest.TestCase):
    def test_filter(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);src=root/'src.tar';dest=root/'dest.tar'
            with tarfile.open(src,'w',format=tarfile.PAX_FORMAT) as out:
                for name,blob in [('usr/lib/remove.so',b'remove'),('usr/lib/keep.so',b'keep')]:
                    entry=tarfile.TarInfo(name);entry.size=len(blob);entry.uid=7;entry.gid=8;entry.mode=0o755
                    entry.pax_headers={'SCHILY.xattr.user.test':'value'}
                    out.addfile(entry,io.BytesIO(blob))
            old=describe(src);p=old['usr/lib/remove.so']
            plan={'usr/lib/remove.so':{'kind':'file',**{k:p[k] for k in ('sha256','size','uid','gid','mode')}}}
            retained,hits,selected=filter_layer(src,dest,plan)
            self.assertEqual(hits,set(plan));self.assertEqual(selected,dest)
            self.assertEqual(retained,{'usr/lib/keep.so':old['usr/lib/keep.so']})
            with self.assertRaises(ValueError):filter_layer(src,root/'bad.tar',{'usr/lib/remove.so':dict(plan['usr/lib/remove.so'],sha256='0'*64)})
            self.assertEqual(filter_layer(src,root/'unused.tar',{})[2],src)
if __name__=='__main__':unittest.main()
