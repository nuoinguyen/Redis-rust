use rustcache_protocol::Reply;
use subtle::ConstantTimeEq;
pub fn authenticate(password:Option<&[u8]>,args:&[impl AsRef<[u8]>],authorized:&mut bool)->Reply {
            match (password,args) {
                (Some(p), [_,candidate]) if candidate.as_ref().len() <= 4096 && bool::from(p.ct_eq(candidate.as_ref())) => { *authorized=true; Reply::Simple("OK".into()) }
                (Some(_), [_,_]) => { *authorized=false; Reply::Error("WRONGPASS invalid username-password pair".into()) }
                (None, [_,_]) => Reply::Error("ERR AUTH called without configured password".into()),
                _ => Reply::Error("ERR wrong number of arguments for AUTH".into()),
            }

}
