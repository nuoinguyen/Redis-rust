import copy,unittest
from runtime_local_acceptance import *

def fixture(level='L0'):
    p=profile(level);d=p['dataset_mib'];m=p['memory_mib']*MIB
    mem=dict(limit_bytes=m,swap_limit_bytes=0,current_bytes=1,peak_bytes=m,events={'oom':0,'oom_kill':0})
    size=d*(MIB+8)+sum(len(f'data:{i}') for i in range(d))
    disk=dict(allocated_file_bytes=size,file_length_bytes=size,filesystem_available_bytes=p['required_free_bytes'])
    lat=dict(count=d,p50_ms=1,p95_ms=2,p99_ms=3,max_ms=4)
    return dict(p,sha=SHA,image_revision=SHA,image_id=PHYSICAL_IMAGE,storage_format='v2',
        complete=True,payload_pattern='shake256',acknowledged_records=d,verified_records=d,
        peak_overshoot_tolerance_bytes=0,initialization={'exit_code':0},logical_bytes=size,
        disk_initial=disk,initial=mem,before_restart=mem,restart_initial=mem,after_restart=mem,
        write_seconds=1000,verify_seconds=1000,write_latency=lat,read_latency=lat,
        write_checkpoints=[dict(records=i,elapsed_seconds=i/100,memory=mem) for i in range(256,d+1,256)],
        read_checkpoints=[dict(records=i,memory=mem) for i in range(d//CLIENTS,d+1,d//CLIENTS)],
        disk_after_write=disk,disk_after_restart=disk,
        offline_check={'exit_code':0,'stdout':f'integrity=ok storage_format_version=2 entries={d} ttl_entries=0 logical_bytes={size} maintenance_page_cache_configured_bytes={p["page_cache_mib"]*MIB}'})

class Tests(unittest.TestCase):
    def test_profiles(self):
        for level in PROFILES:
            self.assertEqual(validate_raw(fixture(level),level,0)['status'],'RAW_CONTENT_VALIDATED')
        self.assertEqual(profile('L2')['planned_memory_mib'],224)
        self.assertEqual(profile('L3')['planned_memory_mib'],392)
    def test_plan_boundaries(self):
        floor=profile('L0')['required_free_bytes']
        for host,volume,status in [(20*GIB+floor,floor,'ELIGIBLE_PLAN_ONLY'),
            (20*GIB+floor-1,floor,'BLOCKED'),(100*GIB,floor-1,'BLOCKED'),(100*GIB,None,'BLOCKED')]:
            self.assertEqual(plan(host,volume,4*GIB,4,max_level='L0')[0]['status'],status)
        self.assertEqual(plan(100*GIB,100*GIB,4*GIB,3)[0]['status'],'BLOCKED')
        self.assertEqual(plan(100*GIB,100*GIB,4*GIB-1,4)[0]['status'],'BLOCKED')
        with self.assertRaises(ValueError):plan(100*GIB,100*GIB,4*GIB,4,reserve=0)
    def test_reject_tampering(self):
        for k,v in [('complete',1),('sha','0'*40),('image_id','wrong'),('verified_records',319),
                    ('peak_overshoot_tolerance_bytes',4*MIB),('write_seconds',float('nan')),
                    ('write_checkpoints',[]),('read_checkpoints',[]),('cleanup_error','leftover')]:
            x=fixture();x[k]=v
            with self.subTest(k=k),self.assertRaises(ValueError):validate_raw(x,'L0',0)
        for events in ({'oom':0},{'oom':0,'oom_kill':1},{'oom':False,'oom_kill':0}):
            x=fixture();x['initial']=dict(x['initial'],events=events)
            with self.assertRaises(ValueError):validate_raw(x,'L0',0)
        x=fixture();x['offline_check']['stdout']+=' integrity=ok'
        with self.assertRaises(ValueError):validate_raw(x,'L0',0)

if __name__=='__main__':unittest.main()
