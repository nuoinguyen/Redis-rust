import fcntl,json,os,pathlib,sys,tempfile,time,unittest
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from support import BIN,Client,start,init_v2
from offline_backup import backup,restore,hash_file,verify,snapshot_blocks
SHA='a'*40
FMT=os.getenv('RUSTCACHE_TEST_FORMAT','v1')
class BackupTests(unittest.TestCase):
    def test_snapshot_reads_only_original_length_and_detects_size_changes(self):
        import io
        class Recording(io.BytesIO):
            def __init__(self,data):
                super().__init__(data);self.requests=[]
            def read(self,size=-1):
                self.requests.append(size)
                return super().read(size)
        growing=Recording(b'original'+b'x'*100)
        with self.assertRaisesRegex(ValueError,'file grew during snapshot'):
            list(snapshot_blocks(growing,8))
        self.assertEqual(growing.requests,[8,1])
        self.assertEqual(growing.tell(),9)
        with self.assertRaisesRegex(ValueError,'file truncated during snapshot'):
            list(snapshot_blocks(Recording(b'short'),8))
        self.assertEqual(list(snapshot_blocks(Recording(b'original'),8)),[b'original'])
        self.assertEqual(list(snapshot_blocks(Recording(b''),0)),[])
        # Exercise real backup with a source that changes after its initial
        # stat. No partial archive or manifest may be published.
        import offline_backup
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);source=root/'source';checker=root/'checker';archive=root/'backup'
            source.write_bytes(b'original');checker.write_bytes(b'checker')
            real=offline_backup.snapshot_blocks
            def changed(src,size):
                if os.fstat(src.fileno()).st_ino==source.stat().st_ino:
                    with source.open('ab') as out:out.write(b'changed')
                yield from real(src,size)
            with patch('offline_backup.snapshot_blocks',side_effect=changed),patch('offline_backup.verify') as verify_mock:
                with self.assertRaisesRegex(ValueError,'file grew during snapshot'):
                    backup(checker,source,archive,8,SHA,FMT)
                verify_mock.assert_not_called()
            self.assertFalse(archive.exists())
            self.assertEqual(source.read_bytes(),b'originalchanged')
    def test_checker_evidence_is_unambiguous_and_page_rejected_early(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);db=root/'db';binary=root/'checker'
            db.write_bytes(b'fixture');binary.write_bytes(b'checker')
            prefix='storage_format_version='+('2' if FMT=='v2' else '1')
            output=prefix+' maintenance_page_cache_configured_bytes=8388608 integrity=ok entries=1 ttl_entries=0 logical_bytes=12'
            with patch('offline_backup.subprocess.run') as run:
                run.return_value=SimpleNamespace(stdout=output)
                self.assertEqual(verify(binary,db,8,FMT),{'entries':1,'ttl_entries':0,'logical_bytes':12})
                for extra in (' integrity=ok',' entries=1',' ttl_entries=9',' logical_bytes=13',
                              ' storage_format_version=1',' maintenance_page_cache_configured_bytes=8388608'):
                    run.return_value=SimpleNamespace(stdout=output+extra)
                    with self.subTest(extra=extra),self.assertRaisesRegex(ValueError,'duplicate checker field'):
                        verify(binary,db,8,FMT)
                run.return_value=SimpleNamespace(stdout=output.replace(' entries=1',''))
                with self.assertRaisesRegex(ValueError,'missing checker evidence field'):
                    verify(binary,db,8,FMT)
            with patch('offline_backup.copy_file') as copy:
                for page in (True,0,513):
                    with self.assertRaises(ValueError):backup(binary,db,root/'archive',page,SHA,FMT)
                    with self.assertRaises(ValueError):restore(binary,root/'archive',root/'target',SHA,page,FMT)
                copy.assert_not_called()
            self.assertFalse((root/'archive').exists());self.assertFalse((root/'target').exists())
    def test_manifest_and_checker_identity_fail_before_publication(self):
        # Exercise the real copy/hash/publication path with a controlled
        # checker, without pretending the fixture is a valid redb database.
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);source=root/'source';checker=root/'checker';archive=root/'backup'
            source.write_bytes(b'fixture data');checker.write_bytes(b'checker version one')
            summary={'entries':1,'ttl_entries':0,'logical_bytes':12}
            with patch('offline_backup.verify',return_value=summary):
                m=backup(checker,source,archive,8,SHA,FMT)
            manifest=archive/'manifest.json'
            invalid=[dict(m,backup_bytes=True),dict(m,backup_sha256='bad'),
                     dict(m,source_copy={'bytes':True,'sha256':m['backup_sha256']}),
                     dict(m,integrity=dict(summary,entries=True)),
                     dict(m,integrity=dict(summary,ttl_entries=2)),
                     dict(m,page_cache_mib=True)]
            with patch('offline_backup.verify') as verify:
                for i,record in enumerate(invalid):
                    manifest.write_text(json.dumps(record))
                    target=root/f'invalid-{i}'
                    with self.assertRaises(ValueError):restore(checker,archive,target,SHA,8,FMT)
                    self.assertFalse(target.exists())
                manifest.write_text(json.dumps(m)[:-1]+',"complete":true}')
                with self.assertRaisesRegex(ValueError,'duplicate manifest field'):
                    restore(checker,archive,root/'duplicate',SHA,8,FMT)
                verify.assert_not_called()
            manifest.write_bytes(b' '*65537)
            with self.assertRaisesRegex(ValueError,'invalid manifest length'):
                restore(checker,archive,root/'oversized',SHA,8,FMT)
            self.assertFalse((root/'oversized').exists())
            manifest.write_text(json.dumps(m))
            def changed_checker(*args):
                checker.write_bytes(b'checker version two')
                return summary
            with patch('offline_backup.verify',side_effect=changed_checker):
                with self.assertRaisesRegex(ValueError,'checker binary changed during verification'):
                    restore(checker,archive,root/'changed',SHA,8,FMT)
                self.assertFalse((root/'changed').exists())
                checker.write_bytes(b'checker version one')
                with self.assertRaisesRegex(ValueError,'checker binary changed during verification'):
                    backup(checker,source,root/'bad-backup',8,SHA,FMT)
                self.assertFalse((root/'bad-backup').exists())
            checker.write_bytes(b'checker version one')
            with patch('offline_backup.verify',return_value=summary),patch('offline_backup.sync_dir',side_effect=OSError('injected fsync failure')):
                with self.assertRaisesRegex(RuntimeError,'directory durability uncertain'):
                    restore(checker,archive,root/'published',SHA,8,FMT)
            self.assertEqual((root/'published').read_bytes(),source.read_bytes())
            with self.assertRaisesRegex(ValueError,'destination already exists'):
                restore(checker,archive,root/'published',SHA,8,FMT)
    def test_backup_manifest_publication_and_sync_failure_contract(self):
        import offline_backup
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);source=root/'source';checker=root/'checker'
            source.write_bytes(b'fixture data');checker.write_bytes(b'checker')
            summary={'entries':1,'ttl_entries':0,'logical_bytes':12}
            real_sync=offline_backup.sync_dir
            for failure in (1,2,3,None):
                archive=root/f'backup-{failure}';manifest=archive/'manifest.json'
                calls=[]
                def checkpoint(path):
                    calls.append(path)
                    if len(calls)==1:
                        self.assertFalse(manifest.exists())
                        self.assertTrue((archive/'.manifest.tmp').is_file())
                    else:
                        self.assertTrue(json.loads(manifest.read_text())['complete'])
                        self.assertFalse((archive/'.manifest.tmp').exists())
                    if len(calls)==failure:raise OSError('injected directory fsync failure')
                    real_sync(path)
                with patch('offline_backup.verify',return_value=summary),patch('offline_backup.sync_dir',side_effect=checkpoint):
                    if failure==1:
                        with self.assertRaisesRegex(OSError,'injected directory fsync failure'):
                            backup(checker,source,archive,8,SHA,FMT)
                    elif failure is not None:
                        with self.assertRaisesRegex(RuntimeError,'directory durability uncertain'):
                            backup(checker,source,archive,8,SHA,FMT)
                    else:
                        self.assertTrue(backup(checker,source,archive,8,SHA,FMT)['complete'])
                if failure==1:
                    self.assertFalse(archive.exists())
                    continue
                self.assertTrue(manifest.is_file())
                self.assertEqual((archive/'database.redb').read_bytes(),source.read_bytes())
                with self.assertRaises(FileExistsError):
                    backup(checker,source,archive,8,SHA,FMT)
                target=root/f'restored-{failure}'
                with patch('offline_backup.verify',return_value=summary):
                    result=restore(checker,archive,target,SHA,8,FMT)
                self.assertTrue(result['complete'])
                self.assertEqual(target.read_bytes(),source.read_bytes())
            self.assertEqual(source.read_bytes(),b'fixture data')
    def test_real_binary_backup_restore(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);source=root/'source.redb';target=root/'restored.redb';archive=root/'backup'
            value=b'\x00\xff'*524288
            if FMT=='v2':init_v2(source)
            opts={'RUSTCACHE_STORAGE_FORMAT':FMT,'RUSTCACHE_CLEANUP_MS':'60000'}
            p,port=start(source,'disk',16,opts)
            try:
                with Client(port) as c:
                    self.assertEqual(c.cmd('AUTH','test-only'),b'OK')
                    self.assertEqual(c.cmd('SET','binary',value),b'OK')
                    self.assertEqual(c.cmd('SET','ttl','value','EX',600),b'OK')
                    self.assertEqual(c.cmd('SET','expired','gone','PX',10),b'OK')
                    time.sleep(.03)
                p.terminate();self.assertEqual(p.wait(timeout=30),0)
            finally:
                if p.poll() is None:p.kill();p.wait()
            original=hash_file(source)
            with source.open('rb') as locked:
                fcntl.flock(locked,fcntl.LOCK_EX|fcntl.LOCK_NB)
                with self.assertRaises(ValueError):backup(BIN,source,root/'locked',8,SHA,FMT)
            self.assertFalse((root/'locked').exists())
            m=backup(BIN,source,archive,8,SHA,FMT)
            self.assertEqual(hash_file(source),original)
            self.assertTrue(m['complete'])
            self.assertEqual(m['source_copy']['sha256'],original)
            with self.assertRaises(FileExistsError):backup(BIN,source,archive,8,SHA,FMT)
            with self.assertRaises(ValueError):restore(BIN,archive,source,SHA,8,FMT)
            with self.assertRaises(ValueError):restore(BIN,archive,target,'b'*40,8,FMT)
            self.assertFalse(target.exists())
            with self.assertRaises(ValueError):restore(BIN,archive,target,SHA,8,'v1' if FMT=='v2' else 'v2')
            self.assertFalse(target.exists())
            result=restore(BIN,archive,target,SHA,8,FMT)
            self.assertEqual(result['storage_format'],FMT)
            self.assertEqual(result['integrity'],m['integrity'])
            self.assertEqual(hash_file(target),result['restored_sha256'])
            p,port=start(target,'hybrid',16,opts)
            try:
                with Client(port) as c:
                    self.assertEqual(c.cmd('AUTH','test-only'),b'OK')
                    self.assertEqual(c.cmd('GET','binary'),value)
                    self.assertEqual(c.cmd('GET','ttl'),b'value')
                    self.assertTrue(0<c.cmd('TTL','ttl')<=600)
                    self.assertIsNone(c.cmd('GET','expired'))
                    self.assertEqual(c.cmd('SET','after-restore','ok'),b'OK')
                p.terminate();self.assertEqual(p.wait(timeout=30),0)
            finally:
                if p.poll() is None:p.kill();p.wait()
            self.assertEqual(hash_file(source),original)
            with (archive/'database.redb').open('r+b') as out:
                out.seek(0);b=out.read(1);out.seek(0);out.write(bytes([b[0]^1]))
            corrupt=root/'corrupt-restore.redb'
            with self.assertRaises(ValueError):restore(BIN,archive,corrupt,SHA,8,FMT)
            self.assertFalse(corrupt.exists())
if __name__=='__main__':unittest.main()
