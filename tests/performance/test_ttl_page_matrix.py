"""Offline unit tests for page-cache and per-phase process I/O evidence."""
import pathlib,sys,unittest
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from performance.ttl_page_matrix import parse_process_io,io_delta,record_io,page_eviction_delta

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
    def test_cache_availability(self):
        self.assertIsNone(page_eviction_delta({'page_cache_metrics_available':0},{'page_cache_metrics_available':0}))
        before={'page_cache_metrics_available':1,'page_cache_evictions':2}
        after={'page_cache_metrics_available':1,'page_cache_evictions':7}
        self.assertEqual(page_eviction_delta(before,after),5)
        with self.assertRaises(AssertionError):page_eviction_delta(after,before)
        with self.assertRaises(AssertionError):page_eviction_delta(before,{'page_cache_metrics_available':0})

if __name__=='__main__':unittest.main()
