"""Offline RESP2 decoder regression; no Rust binary or network required."""
import io
import pathlib
import sys
import unittest

sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from support import Client

class DecoderTest(unittest.TestCase):
    def decode(self, wire, typed):
        client=Client.__new__(Client)
        client.f=io.BytesIO(wire)
        value=client.read(typed=typed)
        self.assertEqual(client.f.read(),b'')
        return value

    def test_types_and_legacy_values(self):
        cases=[
            (b'+OK\r\n',('simple',b'OK'),b'OK'),
            (b'$2\r\nOK\r\n',('bulk',b'OK'),b'OK'),
            (b'$-1\r\n',('bulk',None),None),
            (b'$0\r\n\r\n',('bulk',b''),b''),
            (b':-42\r\n',('integer',-42),-42),
            (b'*-1\r\n',('array',None),[]),
            (b'-ERR nope\r\n',('error',b'ERR nope'),('error',b'ERR nope')),
            (b'*3\r\n$3\r\n\x00\r\n\r\n$-1\r\n*1\r\n:7\r\n',
             ('array',[('bulk',b'\x00\r\n'),('bulk',None),('array',[('integer',7)])]),
             [b'\x00\r\n',None,[7]]),
        ]
        for wire,typed,legacy in cases:
            with self.subTest(wire=wire):
                self.assertEqual(self.decode(wire,True),typed)
                self.assertEqual(self.decode(wire,False),legacy)

    def test_invalid_lengths_and_truncated_payload(self):
        for wire in (b'$-2\r\n',b'*-2\r\n',b'$5\r\nabc',b'$3\r\nabc!!',b'+OK\n'):
            with self.subTest(wire=wire),self.assertRaises(AssertionError):
                self.decode(wire,True)

    def test_pipeline_keeps_reply_boundary(self):
        client=Client.__new__(Client)
        client.f=io.BytesIO(b'$4\r\n\x00\r\n\xff\r\n-ERR wrong arity\r\n+PONG\r\n')
        self.assertEqual(client.read(typed=True),('bulk',b'\x00\r\n\xff'))
        self.assertEqual(client.read(),('error',b'ERR wrong arity'))
        self.assertEqual(client.read(typed=True),('simple',b'PONG'))
        self.assertEqual(client.f.read(),b'')

if __name__=='__main__':
    unittest.main()
