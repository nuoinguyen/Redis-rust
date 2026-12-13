use rustcache_protocol::{Reply,uppercase_token,MAX_COMMAND_TOKEN};
use rustcache_storage::{Change,Entry,Engine};
use anyhow::{anyhow, bail, Result};
use bytes::Bytes;
const MAX_KEY: usize = 4096;
const MAX_VALUE: usize = 4 * 1024 * 1024;
fn err(s: &str) -> Reply { Reply::Error(format!("ERR {s}")) }
fn ok() -> Reply { Reply::Simple("OK".into()) }
fn integer(v: &[u8]) -> Result<i64> {
    // Match the previous canonical decimal round-trip contract, without
    // formatting an allocated string. Only "0" may start with zero.
    let invalid=||anyhow!("value is not an integer or out of range");
    let (negative,digits)=match v.strip_prefix(b"-"){Some(d)=>(true,d),None=>(false,v)};
    if digits.is_empty() || digits.len()>19 || !digits.iter().all(u8::is_ascii_digit)
        || (digits[0]==b'0' && (negative || digits.len()!=1)){return Err(invalid());}
    std::str::from_utf8(v).map_err(|_|invalid())?.parse::<i64>().map_err(|_|invalid())
}
fn expires(now: u64, val: &[u8], multiplier: u64) -> Result<u64> {
    expiry_delta(now,integer(val)?,multiplier)
}
fn expiry_delta(now:u64,n:i64,multiplier:u64)->Result<u64>{
    if n <= 0 { bail!("invalid expire time"); }
    (n as u64).checked_mul(multiplier).and_then(|d| now.checked_add(d)).filter(|v| *v <= i64::MAX as u64).ok_or_else(|| anyhow!("invalid expire time"))
}
// EXPIRE/PEXPIRE allow nonpositive durations, unlike SET EX/PX. Validate
// signed unit conversion and absolute timestamp before checking existence.
fn relative_expiry(now:u64,n:i64,multiplier:i64)->Result<i64>{
    let base=i64::try_from(now).map_err(|_|anyhow!("invalid expire time"))?;
    n.checked_mul(multiplier).and_then(|d|base.checked_add(d))
        .ok_or_else(||anyhow!("invalid expire time"))
}
// Persisted storage timestamps are unsigned. Normal command writes are
// bounded to i64::MAX, but restored or directly staged metadata may be
// larger. Round TTL without addition overflow and never wrap a PTTL
// into a negative RESP integer (which could look like a missing key).
fn remaining_ttl(expiry:u64,now:u64,seconds:bool)->Result<i64>{
    let d=expiry.saturating_sub(now);
    let remaining=if seconds{d/1000+u64::from(d%1000>=500)}else{d};
    i64::try_from(remaining).map_err(|_|anyhow!("remaining expire time out of range"))
}
fn counter_delta(cmd:&[u8],n:i64)->Result<i64>{
    if matches!(cmd,b"DECR"|b"DECRBY"){
        n.checked_neg().ok_or_else(||anyhow!("decrement would overflow"))
    }else{Ok(n)}
}
// Legacy six-field metadata compatible with RESP2 clients. Unsupported names
// return nil, rather than advertising unimplemented commands.
const COMMANDS: &[(&str, i64, bool, i64, i64, i64)] = &[
    ("ping",-1,false,0,0,0),("echo",2,false,0,0,0),
    ("auth",2,false,0,0,0),("quit",1,false,0,0,0),
    ("client",-2,false,0,0,0),("select",2,false,0,0,0),
    ("info",-1,false,0,0,0),("command",-1,false,0,0,0),
    ("get",2,false,1,1,1),("set",-3,true,1,1,1),
    ("setnx",3,true,1,1,1),("setex",4,true,1,1,1),("psetex",4,true,1,1,1),
    ("del",-2,true,1,-1,1),("exists",-2,false,1,-1,1),
    ("type",2,false,1,1,1),("expire",3,true,1,1,1),("pexpire",3,true,1,1,1),
    ("ttl",2,false,1,1,1),("pttl",2,false,1,1,1),("persist",2,true,1,1,1),
    ("incr",2,true,1,1,1),("decr",2,true,1,1,1),
    ("incrby",3,true,1,1,1),("decrby",3,true,1,1,1),
    ("mget",-2,false,1,-1,1),("mset",-3,true,1,-1,2),
];
fn command_row(c: &(&str,i64,bool,i64,i64,i64)) -> Reply {
    let (name,arity,write,first,last,step) = *c;
    let flags = if write { vec![Reply::Simple("write".into())] }
        else if first > 0 { vec![Reply::Simple("readonly".into())] } else { vec![] };
    Reply::Array(vec![Reply::Bulk(Some(name.as_bytes().to_vec())),Reply::Integer(arity),
        Reply::Array(flags),Reply::Integer(first),Reply::Integer(last),Reply::Integer(step)])
}
fn command_info(args: &[Bytes]) -> Result<Reply> {
    if args.len() == 1 { return Ok(Reply::Array(COMMANDS.iter().map(command_row).collect())); }
    let mut token=[0;MAX_COMMAND_TOKEN];
    match uppercase_token(&args[1],&mut token) {
        b"COUNT" if args.len()==2 => Ok(Reply::Integer(COMMANDS.len() as i64)),
        b"INFO" if args.len()==2 => Ok(Reply::Array(COMMANDS.iter().map(command_row).collect())),
        b"INFO" => Ok(Reply::Array(args[2..].iter().map(|name| {
            COMMANDS.iter().find(|c|name.eq_ignore_ascii_case(c.0.as_bytes()))
                .map(command_row).unwrap_or(Reply::Bulk(None))
        }).collect())),
        _ => Ok(err("unsupported COMMAND subcommand")),
    }
}
fn execute_inner(store: &impl Engine, args: &[Bytes]) -> Result<Reply> {
    if args.is_empty() { bail!("empty command"); }
    let mut token=[0;MAX_COMMAND_TOKEN];
    let cmd=uppercase_token(&args[0],&mut token);
    let argc = args.len();
    let arity = |n| if argc == n { Ok(()) } else { Err(anyhow!("wrong number of arguments")) };
    match cmd {
        b"PING" if argc == 1 => return Ok(Reply::Simple("PONG".into())),
        b"PING" | b"ECHO" => { arity(2)?; return Ok(Reply::SharedBulk(args[1].clone())); }
        b"SELECT" => { arity(2)?; return Ok(if args[1].as_ref() == b"0" { ok() } else { err("only database 0 is supported") }); }
        b"COMMAND" => return command_info(args),
        b"INFO" if argc == 1 || argc == 2 => return Ok(Reply::Bulk(Some(store.info()?))),
        b"MGET" | b"DEL" | b"EXISTS" => {
            if argc < 2 { bail!("wrong number of arguments"); }
            let keys=&args[1..];
            if keys.iter().any(|k|k.len()>MAX_KEY) { bail!("key too large"); }
            return if cmd==b"MGET" { Ok(Reply::Array(store.mget(keys)?.into_iter().map(Reply::shared_bulk).collect())) }
            else { Ok(Reply::Integer(store.count_keys(keys,cmd==b"DEL")?)) };
        }
        // Unconditional SET never needs the old payload. The transaction
        // handles quota and expiry replacement atomically via the MSET path.
        b"SET" if argc==3 => {
            if args[1].len()>MAX_KEY || args[2].len()>MAX_VALUE {bail!("key or value too large");}
            store.mset(&args[1..])?;return Ok(ok());
        }
        b"MSET" => {
            if argc<3 || argc%2==0 { bail!("wrong number of arguments"); }
            for pair in args[1..].chunks_exact(2) {
                if pair[0].len()>MAX_KEY || pair[1].len()>MAX_VALUE {bail!("key or value too large");}
            }
            store.mset(&args[1..])?; return Ok(ok());
        }
        b"GET" | b"SET" | b"SETNX" | b"SETEX" | b"PSETEX" | b"TYPE" | b"TTL" | b"PTTL" | b"PERSIST" | b"EXPIRE" | b"PEXPIRE" | b"INCR" | b"DECR" | b"INCRBY" | b"DECRBY" => {},
        _ => return Ok(err("unsupported command")),
    }
    if argc < 2 { bail!("wrong number of arguments"); }
    let key = &args[1];
    if key.len() > MAX_KEY { bail!("key too large"); }
    // Pure reads use only the affected shard, even with eviction enabled.
    if matches!(cmd, b"GET" | b"TYPE" | b"TTL" | b"PTTL") {
        arity(2)?;
        if cmd==b"GET" {
            return store.inspect(key,|old,_|Ok(Reply::shared_bulk(old.map(|e|e.value.clone()))));
        }
        return store.inspect_meta(key, |old,now| {
            Ok(match cmd {
                b"TYPE" => Reply::Simple(if old.is_some() {"string"} else {"none"}.into()),
                _ => {
                    let n=match old {
                        None=>-2,
                        Some(e)=>match e.expires_ms {
                            None=>-1,
                            Some(t)=>remaining_ttl(t,now,cmd==b"TTL")?
                        }
                    };
                    Reply::Integer(n)
                }
            })
        });
    }
    // SET replacements need only existence and expiry of the prior entry.
    // Parse and decide under the mutation lock, never inspect then write in
    // separate operations. Failed NX/XX do not allocate or promote old values.
    if matches!(cmd,b"SET"|b"SETNX"|b"SETEX"|b"PSETEX"){
        return store.apply_meta(key,|old,now|{
            let keep=|r|Ok(Change::Keep(r));
            let int=|n|Reply::Integer(n);
                let (value, mut nx, mut xx, mut expiration, mut keepttl) = match cmd {
                    b"SETNX" => {arity(3)?; (&args[2],true,false,None,false)},
                    b"SETEX" | b"PSETEX" => {arity(4)?; (&args[3],false,false,Some(expires(now,&args[2],if cmd==b"SETEX" {1000} else {1})?),false)},
                    _ => { if argc<3 {bail!("wrong number of arguments");} (&args[2],false,false,None,false) }
                };
                if value.len() > MAX_VALUE { bail!("value too large"); }
                if cmd==b"SET" {
                    let mut i=3;
                    let mut option=[0;MAX_COMMAND_TOKEN];
                    while i<argc {
                        match uppercase_token(&args[i],&mut option) {
                            b"NX" if !nx && !xx => nx=true,
                            b"XX" if !nx && !xx => xx=true,
                            b"KEEPTTL" if !keepttl && expiration.is_none() => keepttl=true,
                            b"EX" | b"PX" if !keepttl && expiration.is_none() && i+1<argc => {expiration=Some(expires(now,&args[i+1],if args[i].eq_ignore_ascii_case(b"EX") {1000} else {1})?); i+=1;},
                            _ => bail!("syntax error"),
                        }
                        i+=1;
                    }
                }
                if (nx && old.is_some()) || (xx && old.is_none()) {return keep(if cmd==b"SETNX" {int(0)} else {Reply::Bulk(None)});}
                if keepttl { expiration=old.and_then(|e|e.expires_ms); }
                Ok(Change::Put(Entry{value:Bytes::copy_from_slice(value),expires_ms:expiration},if cmd==b"SETNX" {int(1)} else {ok()}))
        });
    }
    // Expiry-only operations inspect metadata; deletion and no-op never
    // materialize the old payload. Changed TTL uses a dedicated disk stage.
    if matches!(cmd,b"PERSIST"|b"EXPIRE"|b"PEXPIRE"){
        return store.apply_meta(key,|old,now|{
            if cmd==b"PERSIST"{
                arity(2)?;
                return Ok(if old.is_some_and(|e|e.expires_ms.is_some()){
                    Change::SetExpiry(None,Reply::Integer(1))
                }else{Change::Keep(Reply::Integer(0))});
            }
            arity(3)?;
            let n=integer(&args[2])?;
            let expiry=relative_expiry(now,n,if cmd==b"EXPIRE"{1000}else{1})?;
            if old.is_none(){return Ok(Change::Keep(Reply::Integer(0)));}
            if n<=0{return Ok(Change::Delete(Reply::Integer(1)));}
            Ok(Change::SetExpiry(Some(expiry as u64),Reply::Integer(1)))
        });
    }
    // Mutations hold shard locks through commit and L1 publication.
    store.apply(key, |old, now| {
        let int = |n| Reply::Integer(n);
        match cmd {
            b"INCR" | b"DECR" | b"INCRBY" | b"DECRBY" => {
                let delta = if cmd==b"INCR" || cmd==b"DECR" { arity(2)?; 1 } else { arity(3)?; integer(&args[2])? };
                // Redis rejects DECRBY i64::MIN even when subtraction
                // from a negative stored value would fit in i64.
                let delta=counter_delta(cmd,delta)?;
                let current = old.map(|e| integer(&e.value)).transpose()?.unwrap_or(0);
                let n = current.checked_add(delta).ok_or_else(|| anyhow!("increment or decrement would overflow"))?;
                Ok(Change::Put(Entry{value:Bytes::from(n.to_string()),expires_ms:old.and_then(|e|e.expires_ms)},int(n)))
            }
            _ => unreachable!(),
        }
    })
}
pub fn execute(store: &impl Engine, args: &[Bytes]) -> Reply {
    match execute_inner(store,args) { Ok(r)=>r, Err(e)=>err(&e.to_string()) }
}

#[cfg(test)]
mod parser_tests{
    use super::*;
    fn reference(v:&[u8])->Option<i64>{
        let s=std::str::from_utf8(v).ok()?;
        let n=s.parse::<i64>().ok()?;
        (n.to_string()==s).then_some(n)
    }
    #[test]
    fn canonical_decimal_matches_prior_contract(){
        for n in [i64::MIN,i64::MAX,-100,-1,0,1,100]{
            assert_eq!(integer(n.to_string().as_bytes()).unwrap(),n);
        }
        for v in [b"".as_slice(),b"-",b"+1",b"-0",b"00",b"01",b"-01",b" 1",b"1 ",b"1e2",
                  b"9223372036854775808",b"-9223372036854775809",b"18446744073709551615"]{
            assert_eq!(integer(v).ok(),reference(v));
            assert!(integer(v).is_err());
        }
        let alphabet=b"-+0123 x";
        for &a in alphabet{for &b in alphabet{for &c in alphabet{
            let v=[a,b,c];assert_eq!(integer(&v).ok(),reference(&v));
        }}}
        for byte in 0..=255u8{
            let v=[byte];assert_eq!(integer(&v).ok(),reference(&v));
        }
    }
    #[test]
    fn signed_expire_and_counter_boundaries(){
        assert_eq!(relative_expiry(123,2,1000).unwrap(),2123);
        assert_eq!(relative_expiry(123,-1,1000).unwrap(),-877);
        assert_eq!(relative_expiry(123,0,1).unwrap(),123);
        assert_eq!(relative_expiry(123,i64::MIN,1).unwrap(),i64::MIN+123);
        assert!(relative_expiry(123,i64::MIN,1000).is_err());
        assert!(relative_expiry(123,i64::MAX,1000).is_err());
        assert!(relative_expiry(123,i64::MAX,1).is_err());
        assert!(relative_expiry(u64::MAX,0,1).is_err());
        assert!(counter_delta(b"DECRBY",i64::MIN).is_err());
        assert_eq!(counter_delta(b"DECRBY",-i64::MAX).unwrap(),i64::MAX);
        assert_eq!(counter_delta(b"INCRBY",i64::MIN).unwrap(),i64::MIN);
        assert_eq!(counter_delta(b"DECR",1).unwrap(),-1);
    }
    #[test]
    fn remaining_ttl_preserves_rounding_and_signed_reply_bounds(){
        for (delta,rounded) in [(0,0),(1,0),(499,0),(500,1),(999,1),(1000,1),(1499,1),(1500,2)]{
            assert_eq!(remaining_ttl(123+delta,123,true).unwrap(),rounded);
            assert_eq!(remaining_ttl(123+delta,123,false).unwrap(),delta as i64);
        }
        assert_eq!(remaining_ttl(1,2,false).unwrap(),0);
        assert_eq!(remaining_ttl(i64::MAX as u64,0,false).unwrap(),i64::MAX);
        assert!(remaining_ttl(i64::MAX as u64+1,0,false).is_err());
        assert_eq!(remaining_ttl(u64::MAX,0,true).unwrap(),18_446_744_073_709_552);
        assert!(remaining_ttl(u64::MAX,0,false).is_err());
        assert_eq!(remaining_ttl(u64::MAX,u64::MAX-1,false).unwrap(),1);
        // Ordinary values match the prior rounding formula.
        for d in 0..10_000u64{
            assert_eq!(remaining_ttl(d,0,true).unwrap(),((d+500)/1000) as i64);
        }
    }
    #[test]
    fn expiry_delta_preserves_overflow_and_positive_rules(){
        assert_eq!(expiry_delta(123,2,1000).unwrap(),2123);
        assert!(expiry_delta(123,0,1).is_err());
        assert!(expiry_delta(123,-1,1).is_err());
        assert!(expiry_delta(i64::MAX as u64,1,1).is_err());
        assert!(expiry_delta(1,i64::MAX,1000).is_err());
        assert!(expiry_delta(u64::MAX,1,1).is_err());
    }
}
