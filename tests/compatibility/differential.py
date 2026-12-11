"""Compare supported RESP2 operations against an isolated redis-server.
Run after cargo build; requires redis-server on PATH. No production connection.
"""
import os, pathlib, shutil, socket, subprocess, tempfile, time
from support import Client, start

def reference(root):
    binary=shutil.which('redis-server')
    if not binary:raise RuntimeError('redis-server is required')
    with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
    p=subprocess.Popen([binary,'--bind','127.0.0.1','--port',str(port),'--save','','--appendonly','no','--dir',str(root),'--requirepass','test-only'],stdout=subprocess.DEVNULL)
    try:
        for _ in range(100):
            if p.poll() is not None:raise RuntimeError('redis exited')
            try:
                with Client(port):pass
                return p,port
            except OSError:time.sleep(.05)
        raise RuntimeError('redis startup timeout')
    except BaseException:
        p.kill();p.wait();raise

def boundaries(a,b,same):
    lo,hi=-(1<<63),(1<<63)-1
    def ttl_preserved(key):
        x,y=a.cmd('PTTL',key),b.cmd('PTTL',key)
        assert 0<x<=60000 and 0<y<=60000 and abs(x-y)<2000,(key,x,y)
    # DECRBY's argument must be negatable, independent of the stored value.
    same('SET','edge-counter',-1,'PX',60000)
    same('DECRBY','edge-counter',lo,error=True)
    same('GET','edge-counter');ttl_preserved('edge-counter')
    same('DECRBY','edge-counter',-hi)
    same('GET','edge-counter');ttl_preserved('edge-counter')
    same('INCRBY','edge-counter',2,error=True)
    same('GET','edge-counter');ttl_preserved('edge-counter')
    same('SET','edge-counter',0,'KEEPTTL')
    same('INCRBY','edge-counter',lo)
    same('DECR','edge-counter',error=True)
    same('GET','edge-counter');ttl_preserved('edge-counter')
    same('DECRBY','edge-absent',lo,error=True)
    same('GET','edge-absent')
    # Invalid relative expiry is an error even on a missing key. Negative
    # milliseconds are legal immediate expiry, unlike overflowing seconds.
    same('SET','edge-expiry',b'v\x00\xff','PX',60000)
    for key in ('edge-expiry','edge-absent'):
        for cmd,n in (('EXPIRE',lo),('EXPIRE',hi),('PEXPIRE',hi)):
            same(cmd,key,n,error=True)
        same('GET',key)
    ttl_preserved('edge-expiry')
    same('PEXPIRE','edge-absent',lo)
    same('PEXPIRE','edge-expiry',lo)
    same('GET','edge-expiry');same('PTTL','edge-expiry')
    # A mixed pipeline continues after command-level errors and preserves
    # binary keys/payloads and duplicate MGET ordering.
    key=b'edge\x00\xff';payload=bytes(range(256))*256
    cmds=[('sEt',key,payload),('DECRBY','edge-counter',lo),
          ('MGET',key,'edge-absent',key),('ECHO',b'\x00\r\n\xff'),('PING',)]
    expected=[b'OK',None,[payload,None,payload],b'\x00\r\n\xff',b'PONG']
    for client in (a,b):
        wire=b''.join(client.frame(*cmd) for cmd in cmds)
        # Split inside the first RESP header, then send the remaining
        # bytes in bounded pieces without assuming TCP packet boundaries.
        for start,end in ((0,1),(1,7),(7,len(wire))):
            client.s.sendall(wire[start:end])
        for i,want in enumerate(expected):
            got=client.read()
            if i==1:assert isinstance(got,tuple) and got[0]=='error',got
            else:assert got==want,(i,type(got))
    same('GET','edge-counter');ttl_preserved('edge-counter')
    same('DEL',key,'edge-counter')
    same('MGET',key,'edge-counter')

def wire_contract(a,b):
    # Check canonical types as well as values; normalized byte responses
    # alone cannot distinguish +OK from $2/OK or null from an empty bulk.
    key=b'wire\\x00\\xff'
    commands=[
        (('PING',),('simple',b'PONG')),
        (('PING',b''),('bulk',b'')),
        (('ECHO',b'\\x00\\r\\n\\xff'),('bulk',b'\\x00\\r\\n\\xff')),
        (('GET','wire-missing'),('bulk',None)),
        (('SET',key,b''),('simple',b'OK')),
        (('GET',key),('bulk',b'')),
        (('TYPE',key),('simple',b'string')),
        (('EXISTS',key,key,'wire-missing'),('integer',2)),
        (('MGET',key,'wire-missing',key),('array',[('bulk',b''),('bulk',None),('bulk',b'')])),
        (('CLIENT','SETNAME','wire-client'),('simple',b'OK')),
        (('CLIENT','GETNAME'),('bulk',b'wire-client')),
        (('CLIENT','SETNAME',''),('simple',b'OK')),
        (('CLIENT','GETNAME'),('bulk',None)),
        (('GET',),None),
        (('SET',key,b'x'),('simple',b'OK')),
        (('MGET',key,'wire-missing'),('array',[('bulk',b'x'),('bulk',None)])),
        (('DEL',key,key),('integer',1)),
        (('PING',),('simple',b'PONG')),
    ]
    for client in (a,b):
        client.s.sendall(b''.join(client.frame(*cmd) for cmd,_ in commands))
        for cmd,want in commands:
            got=client.read(typed=True)
            if want is None:
                assert isinstance(got,tuple) and got[0]=='error',(cmd,got)
            else:assert got==want,(cmd,got,want)

def run(a,b):
    def same(*args,error=False):
        x=a.cmd(*args,typed=True);y=b.cmd(*args,typed=True)
        if error:
            assert isinstance(x,tuple) and isinstance(y,tuple) and x[0]==y[0]=='error',(args,x,y)
        else:assert x==y,(args,x,y)
    for cmd in [
        ('AUTH','test-only'),('PING',),('GET','absent'),('TYPE','absent'),
        ('SET','binary',b'a\x00b'),('GET','binary'),('SET','binary','no','NX'),
        ('SET','missing','no','XX'),('SETNX','binary','no'),('SETNX','fresh','yes'),
        ('MSET','a','1','b','2','a','3'),('MGET','a','b','missing','a'),
        ('EXISTS','a','a','missing'),('DEL','b','b','missing'),('INCR','counter'),
        ('INCRBY','counter',10),('DECRBY','counter',2),('DECR','counter'),
        ('SET','max',9223372036854775807),('SET','noninteger','abc'),
        ('SET','ttl','value','EX',60),('SET','ttl','new','KEEPTTL'),
        ('SET','persistent','v'),('TTL','persistent'),('PTTL','absent')
    ]:same(*cmd)
    for command in [('INCR','max'),('INCR','noninteger'),('SET','x','v','EX',0)]:
        same(*command,error=True)
    x,y=a.cmd('PTTL','ttl'),b.cmd('PTTL','ttl')
    assert 0<x<=60000 and 0<y<=60000 and abs(x-y)<2000,(x,y)
    for cmd in [('EXPIRE','ttl',60),('PEXPIRE','ttl',30000),('GET','ttl'),('PERSIST','ttl'),('PERSIST','ttl'),('TTL','ttl'),('PEXPIRE','ttl',0),('GET','ttl'),('EXPIRE','missing',60),
                ('SETEX','temp',60,'value'),('MSET','temp','new'),('TTL','temp')]:same(*cmd)
    same('SET','gone','v','PX',80);time.sleep(.2);same('GET','gone');same('PTTL','gone')
    boundaries(a,b,same)
    wire_contract(a,b)
    for client in (a,b):
        client.s.sendall(client.frame('PING')+client.frame('GET','a'))
        assert client.read()==b'PONG' and client.read()==b'3'

if __name__=='__main__':
    with tempfile.TemporaryDirectory() as temp:
        root=pathlib.Path(temp)
        for mode in ('disk','hybrid'):
            p,port=start(root/f'{mode}.redb',mode)
            try:
                r,rport=reference(root)
                try:
                    with Client(port) as a,Client(rport) as b:run(a,b)
                finally:r.kill();r.wait()
            finally:p.kill();p.wait()
            print(f'differential {mode}: PASS')
