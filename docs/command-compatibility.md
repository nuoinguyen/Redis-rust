# RESP2 command compatibility

Supported: PING ECHO AUTH QUIT CLIENT SELECT (0) INFO COMMAND GET SET SETNX SETEX PSETEX DEL EXISTS TYPE EXPIRE PEXPIRE TTL PTTL PERSIST INCR DECR INCRBY DECRBY MGET MSET. SET supports NX XX EX PX KEEPTTL. COMMAND legacy six fields; CLIENT limited SETNAME GETNAME SETINFO. Other commands/RESP3 not supported. Limits: 8 MiB frame, 128 arguments, 4 KiB key, 4 MiB value. Tests: python3 tests/differential.py; see acceptance for deviations.
