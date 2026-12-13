import copy,unittest
from page_cache_evidence import validate,MIB
SHA='a'*40;BIN='b'*64

def fixture():
    logical=32*(MIB+8+7)
    x=dict(sha=SHA,binary_sha256=BIN,complete=True,storage_format='v2',require_page_metrics=True,
           changed_writes=True,require_process_io=True,workers=4,keys=32,payload_bytes=MIB,cases=[])
    for mode in ('disk','hybrid'):
        for page in (8,32,64):
            hot=16 if mode=='hybrid' else 0;plan=64+8+page+hot+128
            b=dict(storage_format_version=2,page_cache_metrics_available=1,page_cache_configured_bytes=page*MIB,
                l1_capacity_bytes=hot*MIB,logical_bytes=logical,request_slot_limit=4,planned_memory_mb=plan,memory_budget_mb=320,
                storage_commit_uncertain=0,commit_errors=0,request_admission_rejections=0,response_timeouts=0,
                l1_hits=0,l1_misses=0,l1_entries=0,commit_attempts=32,expiry_only_commits=0,metadata_mutations=0,page_cache_evictions=10)
            a=dict(b,commit_attempts=160,expiry_only_commits=128,metadata_mutations=128,page_cache_evictions=12)
            c=dict(a,l1_hits=64 if hot else 0,l1_misses=64 if hot else 128,page_cache_evictions=16)
            e=dict(c,commit_attempts=224,page_cache_evictions=22)
            def phase(count,payload,offset,evictions):
                old=dict(read_bytes=offset,write_bytes=offset,cancelled_write_bytes=0)
                new=dict(read_bytes=offset+8,write_bytes=offset+16,cancelled_write_bytes=0)
                return dict(operations=count,seconds=2,ops_per_sec=count/2,p50_ms=1,p95_ms=2,p99_ms=3,
                    process_peak_rss_bytes=MIB,write_payload_bytes=payload,process_io_before=old,process_io_after=new,
                    process_io_delta=dict(read_bytes=8,write_bytes=16,cancelled_write_bytes=0),
                    process_write_io_to_payload_ratio=16/payload if payload else None,page_cache_evictions=evictions)
            x['cases'].append(dict(storage_format='v2',mode=mode,page_cache_mib=page,configured_page_bytes=page*MIB,
                planned_memory_mib=plan,page_cache_metrics_available=True,logical_bytes=logical,verified_records=32,
                recovered_records=32,file_length_bytes=logical+MIB,allocated_file_bytes=logical+MIB,
                integrity=f'storage_format_version=2 maintenance_page_cache_configured_bytes={page*MIB} integrity=ok entries=32 ttl_entries=0 logical_bytes={logical}',
                telemetry=dict(before=b,after_ttl=a,after_read=c,after_write=e),ttl=phase(128,0,0,2),
                reads=dict(phase(128,0,20,4),l1_hit_ratio=.5 if hot else 0),changed_writes=phase(64,64*MIB,40,6)))
    return x
class EvidenceTest(unittest.TestCase):
    def test_complete(self):self.assertEqual(len(validate(fixture(),SHA,BIN)),6)
    def test_identity(self):
        for sha,binary in [('c'*40,BIN),(SHA,'d'*64)]:
            with self.assertRaises(ValueError):validate(fixture(),sha,binary)
    def test_corruption(self):
        mutations=[
            lambda x:x['cases'].pop(),
            lambda x:x['cases'].__setitem__(1,copy.deepcopy(x['cases'][0])),
            lambda x:x['cases'][0].__setitem__('recovered_records',31),
            lambda x:x['cases'][0]['changed_writes'].__setitem__('process_write_io_to_payload_ratio',999),
            lambda x:x['cases'][0]['reads']['process_io_delta'].__setitem__('read_bytes',0),
            lambda x:x['cases'][0]['reads'].__setitem__('page_cache_evictions',0),
            lambda x:x['cases'][0]['telemetry']['after_write'].__setitem__('commit_attempts',223),
            lambda x:x['cases'][0]['ttl'].__setitem__('p99_ms',float('nan')),
            lambda x:x['cases'][0].__setitem__('page_cache_metrics_available',1),
            lambda x:x['cases'][0].__setitem__('integrity','integrity=ok entries=32 ttl_entries=0 logical_bytes=1'),
            lambda x:x['cases'][0]['reads']['process_io_before'].__setitem__('write_bytes',0),
        ]
        for i,mutate in enumerate(mutations):
            with self.subTest(i=i),self.assertRaises((ValueError,KeyError,TypeError)):
                x=fixture();mutate(x);validate(x,SHA,BIN)
if __name__=='__main__':unittest.main()
