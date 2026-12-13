"""Offline unit tests for page-cache and per-phase process I/O evidence."""
import pathlib,sys,unittest
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from performance.ttl_page_matrix import parse_process_io,io_delta,record_io,page_eviction_delta,server_options

class TelemetryTest(unittest.TestCase):
    def test_process_io(self):
        before=parse_process_io('rchar: 10\nread_bytes: 1\nwrite_bytes: 20\ncancelled_write_bytes: 0\n')
        after=parse_process_io('read_bytes: 9\nwrite_bytes: 84\ncancelled_write_bytes: 4\n')
        row={}
        record_io(row,before,after,32)
        self.assertEqual(row['process_io_delta'],dict(read_bytes=8,write_bytes=64,cancelled_write_bytes=4))
        self.assertEqual(row['process_write_io_to_payload_ratio'],2)
        record_io(row,before,after)
        self.assertIsNone(row['process_write_io_to_payload_ratio'])
        record_io(row,None,after,32)
        self.assertIsNone(row['process_io_delta'])
        self.assertIsNone(row['process_write_io_to_payload_ratio'])
        with self.assertRaises(ValueError):io_delta(after,before)
    def test_invalid_samples(self):
        for raw in ('read_bytes: 1','read_bytes: -1\nwrite_bytes: 2\ncancelled_write_bytes: 0',
                    'read_bytes: 1\nread_bytes: 2\nwrite_bytes: 3\ncancelled_write_bytes: 0'):
            with self.subTest(raw=raw),self.assertRaises(ValueError):parse_process_io(raw)
    def test_isolated_server_options_preserve_safe_start_values(self):
        owned=('ADDR','DB','MODE','PASSWORD','LOGICAL_QUOTA_MB')
        env={f'RUSTCACHE_{k}':'operator-value' for k in owned}
        env.update(RUSTCACHE_CONFIG='/operator/config',RUSTCACHE_PASSWORD_FILE='/operator/secret',
                   RUSTCACHE_PHYSICAL_HIGH_WATER_MB='1',RUSTCACHE_MEMORY_SAMPLE_FILE='/operator/memory',
                   RUSTCACHE_PAGE_CACHE_MB='16384',RUSTCACHE_STORAGE_FORMAT='v1',PATH='/usr/bin')
        opts=server_options(32,'v2',env)
        for k in owned:self.assertNotIn(f'RUSTCACHE_{k}',opts)
        for k in ('CONFIG','PASSWORD_FILE','PHYSICAL_HIGH_WATER_MB','MEMORY_SAMPLE_FILE'):
            self.assertIsNone(opts[f'RUSTCACHE_{k}'])
        self.assertEqual(opts['RUSTCACHE_PAGE_CACHE_MB'],'32')
        self.assertEqual(opts['RUSTCACHE_STORAGE_FORMAT'],'v2')
        self.assertNotIn('PATH',opts)
    def test_cache_availability(self):
        self.assertIsNone(page_eviction_delta({'page_cache_metrics_available':0},{'page_cache_metrics_available':0}))
        before={'page_cache_metrics_available':1,'page_cache_evictions':2}
        after={'page_cache_metrics_available':1,'page_cache_evictions':7}
        self.assertEqual(page_eviction_delta(before,after),5)
        with self.assertRaises(AssertionError):page_eviction_delta(after,before)
        with self.assertRaises(AssertionError):page_eviction_delta(before,{'page_cache_metrics_available':0})

if __name__=='__main__':unittest.main()
