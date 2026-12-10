use anyhow::{bail,Result};
use bytes::Bytes;
#[derive(Clone, Debug)]
pub struct Entry { pub value: Bytes, pub expires_ms: Option<u64> }
impl Entry {
    pub fn encode(&self) -> Vec<u8> {
        let mut out=Vec::with_capacity(8+self.value.len());
        out.extend_from_slice(&self.expires_ms.unwrap_or(0).to_be_bytes());
        out.extend_from_slice(&self.value); out
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        Ok(Self { expires_ms: Self::expiry(bytes)?, value: Bytes::copy_from_slice(&bytes[8..]) })
    }
    pub fn expiry(bytes: &[u8]) -> Result<Option<u64>> {
        if bytes.len() < 8 { bail!("invalid stored entry"); }
        let exp = u64::from_be_bytes(bytes[..8].try_into()?);
        Ok((exp != 0).then_some(exp))
    }
    pub fn live(&self, now: u64) -> bool { self.expires_ms.map_or(true, |e| e > now) }
    pub fn size(&self, key: &[u8]) -> u64 { (8 + key.len() + self.value.len()) as u64 }
}
pub enum Change<T> { Keep(T), Put(Entry, T), Delete(T) }

pub trait Engine: Send + Sync {
 fn inspect<T>(&self,key:&[u8],f:impl FnOnce(Option<&Entry>,u64)->Result<T>)->Result<T>;
 fn apply<T>(&self,key:&[u8],f:impl FnOnce(Option<&Entry>,u64)->Result<Change<T>>)->Result<T>;
 fn mget(&self,keys:&[Vec<u8>])->Result<Vec<Option<Bytes>>>;
 fn mset(&self,pairs:&[Vec<u8>])->Result<()>;
 fn count_keys(&self,keys:&[Vec<u8>],delete:bool)->Result<i64>;
 fn info(&self)->Result<Vec<u8>>;
}
