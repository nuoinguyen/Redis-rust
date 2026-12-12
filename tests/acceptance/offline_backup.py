"""Offline Linux backup and restore for an existing RustCache database.

Stop ALL writers first and keep them stopped throughout backup. Advisory flock
is an extra guard, not a replacement for exclusive operator control. Verify
copies with the trusted matching RustCache binary, never modify the source.
Backup files contain sensitive application data; use protected storage.
"""
import argparse, contextlib, fcntl, hashlib, json, os, pathlib, re, shutil, stat, subprocess, tempfile, time
CHUNK=1024*1024
def require(ok,msg):
    if not ok:raise ValueError(msg)
def unique_object(pairs):
    result={}
    for key,value in pairs:
        require(key not in result,'duplicate manifest field: '+key)
        result[key]=value
    return result
def digest_valid(value):
    return isinstance(value,str) and re.fullmatch('[0-9a-f]{64}',value) is not None
def validate_manifest(m,sha,storage_format):
    require(isinstance(m,dict),'invalid manifest object')
    require(type(m.get('schema')) is int and m['schema']==1 and m.get('complete') is True and m.get('candidate_sha')==sha,'invalid backup identity')
    require(m.get('storage_format','v1')==storage_format,'backup storage format mismatch')
    require(type(m.get('backup_bytes')) is int and m['backup_bytes']>0,'invalid backup length')
    for field in ('binary_sha256','backup_sha256'):
        require(digest_valid(m.get(field)),'invalid '+field)
    source=m.get('source_copy')
    require(isinstance(source,dict) and type(source.get('bytes')) is int and source['bytes']>0 and digest_valid(source.get('sha256')),'invalid source copy identity')
    values=m.get('integrity')
    require(isinstance(values,dict) and set(values)=={'entries','ttl_entries','logical_bytes'},'invalid integrity fields')
    require(all(type(v) is int and v>=0 for v in values.values()),'invalid integrity values')
    require(values['ttl_entries']<=values['entries'],'invalid integrity counts')
    require(type(m.get('page_cache_mib')) is int and 1<=m['page_cache_mib']<=512,'invalid recorded maintenance cache')
def sync_dir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
def identity(s):
    return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
@contextlib.contextmanager
def source_file(path,lock=False):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as src:
        require(stat.S_ISREG(os.fstat(src.fileno()).st_mode),'source must be regular file')
        if lock:
            try:fcntl.flock(src.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError as e:raise ValueError('source is locked; stop all database writers') from e
        yield src
def snapshot_blocks(src,size):
    # Read at most the original logical length. A non-cooperating writer
    # must not turn hashing/copying into an unbounded read of appended data.
    remaining=size
    while remaining:
        block=src.read(min(CHUNK,remaining))
        require(0<len(block)<=remaining,'file truncated during snapshot')
        remaining-=len(block)
        yield block
    require(not src.read(1),'file grew during snapshot')
def hash_file(path):
    h=hashlib.sha256()
    with source_file(path) as src:
        before=identity(os.fstat(src.fileno()))
        for block in snapshot_blocks(src,before[2]):h.update(block)
        require(identity(os.fstat(src.fileno()))==before,'file changed during hashing')
        require(identity(os.stat(path,follow_symlinks=False))==before,'file path changed during hashing')
    return h.hexdigest()
def copy_file(source,dest,lock=False):
    h=hashlib.sha256();count=0
    with source_file(source,lock) as src:
        before=identity(os.fstat(src.fileno()))
        require(before[2]>0,'empty database')
        # Use a sparse destination for all-zero chunks; retain logical bytes.
        fd=os.open(dest,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'wb') as out:
            for block in snapshot_blocks(src,before[2]):
                h.update(block);count+=len(block)
                if block.count(0)==len(block):out.seek(len(block),os.SEEK_CUR)
                else:out.write(block)
            out.truncate(count);out.flush();os.fsync(out.fileno())
        require(count==before[2] and identity(os.fstat(src.fileno()))==before,'source changed during copy')
        require(identity(os.stat(source,follow_symlinks=False))==before,'source path changed during copy')
    return {'bytes':count,'sha256':h.hexdigest()}
def validate_page(page):
    require(type(page) is int and 1<=page<=512,'maintenance cache must be 1..512 MiB')
def checker_fields(stdout):
    # Critical fields must occur exactly once (except legacy V1 format
    # marker). A later token must not overwrite conflicting evidence.
    fields={}
    critical={'integrity','storage_format_version','maintenance_page_cache_configured_bytes',
              'entries','ttl_entries','logical_bytes'}
    for token in stdout.split():
        if '=' not in token:continue
        key,value=token.split('=',1)
        if key not in critical:continue
        require(key not in fields,'duplicate checker field: '+key)
        fields[key]=value
    require(critical-{'storage_format_version'}<=fields.keys(),'missing checker evidence field')
    return fields
def verify(binary,path,page,storage_format='v1'):
    require(storage_format in ('v1','v2'),'invalid storage format')
    validate_page(page)
    env={k:v for k,v in os.environ.items() if not k.startswith('RUSTCACHE_')}
    env.update(RUSTCACHE_DB=str(path),RUSTCACHE_PAGE_CACHE_MB=str(page),RUSTCACHE_STORAGE_FORMAT=storage_format)
    result=subprocess.run([str(binary),'--check'],cwd=path.parent,env=env,
                          capture_output=True,text=True,check=True,timeout=600)
    fields=checker_fields(result.stdout)
    require(fields.get('integrity')=='ok','database integrity not verified')
    require(fields.get('storage_format_version','1')==('2' if storage_format=='v2' else '1'),'database format mismatch')
    require(int(fields['maintenance_page_cache_configured_bytes'])==page*CHUNK,'maintenance cache mismatch')
    values={k:int(fields[k]) for k in ('entries','ttl_entries','logical_bytes')}
    require(0<=values['ttl_entries']<=values['entries'] and values['logical_bytes']>=0,'invalid integrity summary')
    # The checker opens the DB read/write. Hash the verified copy afterwards.
    with source_file(path) as src:os.fsync(src.fileno())
    return values
def write_manifest(path,manifest):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'w') as out:
        json.dump(manifest,out,indent=2,allow_nan=False);out.write('\n');out.flush();os.fsync(out.fileno())
def backup(binary,source,directory,page,sha,storage_format='v1'):
    require(storage_format in ('v1','v2'),'invalid storage format')
    validate_page(page)
    require(re.fullmatch('[0-9a-f]{40}',sha) is not None,'full candidate SHA required')
    binary=binary.resolve(strict=True);source=source.absolute();directory=directory.absolute()
    # Exclusive new directory. The manifest is published atomically last.
    # Never delete a pre-existing directory or a potentially visible backup.
    checker_digest=hash_file(binary)
    directory.mkdir(mode=0o700)
    manifest_path=directory/'manifest.json'
    staged_manifest=directory/'.manifest.tmp'
    try:
        dest=directory/'database.redb'
        copied=copy_file(source,dest,True)
        require(hash_file(dest)==copied['sha256'],'backup copy checksum mismatch')
        require(hash_file(binary)==checker_digest,'checker binary changed before verification')
        summary=verify(binary,dest,page,storage_format)
        require(hash_file(binary)==checker_digest,'checker binary changed during verification')
        manifest={'schema':1,'storage_format':storage_format,'candidate_sha':sha,'complete':True,'scope':'operator-stopped offline backup',
                  'source_copy':copied,'backup_bytes':dest.stat().st_size,'backup_sha256':hash_file(dest),
                  'binary_sha256':checker_digest,'integrity':summary,'page_cache_mib':page,
                  'created_unix_seconds':int(time.time())}
        validate_manifest(manifest,sha,storage_format)
        write_manifest(staged_manifest,manifest)
        # Make the verified data and staged manifest directory entries
        # durable before exposing the completion marker. Never expose
        # partially serialized JSON or replace an existing marker.
        sync_dir(directory)
        os.link(staged_manifest,manifest_path,follow_symlinks=False)
        staged_manifest.unlink()
        sync_dir(directory);sync_dir(directory.parent)
        return manifest
    except BaseException as exc:
        # A visible marker may already have been consumed by a restore.
        # Preserve the archive on ambiguous publication/durability errors
        # (including interruption immediately after linking). Inspect and
        # verify it before use; never retry by overwriting the directory.
        if os.path.lexists(manifest_path):
            raise RuntimeError('backup manifest present; publication or directory durability uncertain; verify archive before use') from exc
        shutil.rmtree(directory);raise
def restore(binary,directory,dest,sha,page,storage_format='v1'):
    require(storage_format in ('v1','v2'),'invalid storage format')
    validate_page(page)
    require(re.fullmatch('[0-9a-f]{40}',sha) is not None,'full candidate SHA required')
    binary=binary.resolve(strict=True);directory=directory.absolute();dest=dest.absolute()
    require(not os.path.lexists(dest),'restore destination already exists')
    manifest_path=directory/'manifest.json'
    with source_file(manifest_path) as src:
        before=identity(os.fstat(src.fileno()))
        require(0<before[2]<=65536,'invalid manifest length')
        raw=src.read(65537)
        require(len(raw)==before[2] and identity(os.fstat(src.fileno()))==before,'manifest changed during read')
        require(identity(os.stat(manifest_path,follow_symlinks=False))==before,'manifest path changed during read')
    require(len(raw)<=65536,'manifest too large')
    m=json.loads(raw,object_pairs_hook=unique_object)
    validate_manifest(m,sha,storage_format)
    require(m['binary_sha256']==hash_file(binary),'checker binary differs from backup')
    # Private temporary directory on the destination filesystem. Hard-link
    # publication is atomic and refuses replacement even if destination
    # appeared during verification. No production path is opened for writes.
    with tempfile.TemporaryDirectory(prefix='.rustcache-restore-',dir=dest.parent) as tmp:
        staged=pathlib.Path(tmp)/'database.redb'
        copied=copy_file(directory/'database.redb',staged)
        require(copied['bytes']==m['backup_bytes'] and copied['sha256']==m['backup_sha256'],'backup checksum mismatch')
        require(m['binary_sha256']==hash_file(binary),'checker binary changed before verification')
        summary=verify(binary,staged,page,storage_format)
        require(m['binary_sha256']==hash_file(binary),'checker binary changed during verification')
        require(summary==m['integrity'],'restored integrity summary differs')
        digest=hash_file(staged)
        os.link(staged,dest,follow_symlinks=False)
        try:
            sync_dir(dest.parent)
        except OSError as e:
            # The link is visible but durability is unknown. Never delete a
            # published destination on an ambiguous fsync failure or retry
            # over it. Require operator inspection before activation.
            raise RuntimeError('restore published but directory durability uncertain; verify destination before activation') from e
    return {'candidate_sha':sha,'storage_format':storage_format,'complete':True,'backup_sha256':m['backup_sha256'],
            'restored_sha256':digest,'integrity':summary,'scope':'offline restore to new path; no automatic activation'}
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--binary',type=pathlib.Path,required=True)
    p.add_argument('--sha',required=True)
    p.add_argument('--storage-format',choices=('v1','v2'),default='v1')
    p.add_argument('--page-cache-mib',type=int,default=64)
    sub=p.add_subparsers(dest='operation',required=True)
    b=sub.add_parser('backup');b.add_argument('--source',type=pathlib.Path,required=True);b.add_argument('--directory',type=pathlib.Path,required=True)
    b.add_argument('--confirm-stopped',action='store_true',required=True,help='all database writers stopped for entire operation')
    r=sub.add_parser('restore');r.add_argument('--directory',type=pathlib.Path,required=True);r.add_argument('--destination',type=pathlib.Path,required=True)
    a=p.parse_args()
    result=backup(a.binary,a.source,a.directory,a.page_cache_mib,a.sha,a.storage_format) if a.operation=='backup' else restore(a.binary,a.directory,a.destination,a.sha,a.page_cache_mib,a.storage_format)
    print(json.dumps(result,indent=2))
if __name__=='__main__':main()
