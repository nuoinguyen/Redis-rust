use anyhow::{bail,Result};
use bytes::Bytes;
#[derive(Clone, Debug)]
pub struct Entry { pub value: Bytes, pub expires_ms: Option<u64> }
impl Entry {
    pub fn encode(&self) -> Vec<u8> {
        let mut out=Vec::with_capacity(8+self.value.len());
        self.encode_into(&mut out);out
    }
    /// Reuse transaction-local scratch across sequential inserts.
    pub fn encode_into(&self,out:&mut Vec<u8>){
        out.clear();out.reserve(8+self.value.len());
        out.extend_from_slice(&self.expires_ms.unwrap_or(0).to_be_bytes());
        out.extend_from_slice(&self.value);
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
pub enum Change<T> { Keep(T), Put(Entry, T), Delete(T), SetExpiry(Option<u64>, T) }

pub trait Engine: Send + Sync {
 fn inspect<T>(&self,key:&[u8],f:impl FnOnce(Option<&Entry>,u64)->Result<T>)->Result<T>;
 fn inspect_meta<T>(&self,key:&[u8],f:impl FnOnce(Option<EntryMeta>,u64)->Result<T>)->Result<T>;
 fn apply<T>(&self,key:&[u8],f:impl FnOnce(Option<&Entry>,u64)->Result<Change<T>>)->Result<T>;
 /// Conditional replacement without materializing the old payload. The
 /// metadata decision and mutation must share the same mutation lock scope.
 fn apply_meta<T>(&self,key:&[u8],f:impl FnOnce(Option<EntryMeta>,u64)->Result<Change<T>>)->Result<T>;
 fn mget(&self,keys:&[impl AsRef<[u8]>])->Result<Vec<Option<Bytes>>>;
 fn mset(&self,pairs:&[impl AsRef<[u8]>])->Result<()>;
 fn count_keys(&self,keys:&[impl AsRef<[u8]>],delete:bool)->Result<i64>;
 fn info(&self)->Result<Vec<u8>>;
}

pub type Mutations=std::collections::BTreeMap<Vec<u8>,Option<Entry>>;
pub type ExpiryCandidate=(u64,Vec<u8>);
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct EntryMeta {pub expires_ms:Option<u64>,pub logical_bytes:u64}
impl EntryMeta {
    pub fn live(&self,now:u64)->bool {self.expires_ms.map_or(true,|ts|ts>now)}
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Projection {pub before:u64,pub after:u64}
impl Projection {
    pub fn fits(self,quota:u64)->bool {self.after<=quota || self.after<=self.before}
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Integrity {pub entries:u64,pub ttl_entries:u64,pub logical_bytes:u64}
/// Quota rejection stages no changes. All other errors require aborting the
/// entire transaction; implementations must reject commit after an operation
/// error, even if a caller accidentally catches the error. QuotaRejected is
/// not an error and permits further staging.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Stage {Applied,QuotaRejected}
/// One write snapshot. Dropping without commit aborts. Commit consumes self;
/// an error may have an ambiguous durability outcome.
pub trait Transaction:Sized {
    fn project(&self,changes:&Mutations)->Result<Projection>;
    fn project_entry(&self,key:&[u8],entry:&Entry)->Result<Projection>;
    fn visit_window(&self,cursor:Option<&[u8]>,limit:usize,mut visit:impl FnMut(&[u8],EntryMeta)->Result<()>)->Result<(Option<Vec<u8>>,usize)>{
        self.visit_window_until(cursor,limit,|key,meta|{visit(key,meta)?;Ok(true)})
    }
    /// Return false to stop immediately after the current row. The returned
    /// cursor and count include that row; errors still poison the writer.
    fn visit_window_until(&self,cursor:Option<&[u8]>,limit:usize,visit:impl FnMut(&[u8],EntryMeta)->Result<bool>)->Result<(Option<Vec<u8>>,usize)>;
    fn stage(&self,quota:u64,changes:&Mutations)->Result<Stage>;
    /// Single borrowed replacement. Same quota, abort and poison semantics
    /// as stage; each call observes the current write snapshot.
    fn stage_entry(&self,quota:u64,key:&[u8],entry:&Entry)->Result<Stage>{
        self.stage(quota,&Mutations::from([(key.to_vec(),Some(entry.clone()))]))
    }
    /// Stage removal of expired entries and stale expiry-index rows.
    /// Return deleted keys and whether anything changed.
    fn prune_expired(&self,quota:u64,candidates:&[ExpiryCandidate],now:u64)->Result<(Vec<Vec<u8>>,bool)>{
        self.prune_expired_bounded(quota,candidates,now,u64::MAX)
    }
    /// Limit logical bytes of expired entries removed in one transaction.
    /// Stop before the next matching live-storage row would exceed the
    /// budget, except allow one oversized first row to guarantee progress.
    /// Stale index removal is bounded by candidate count, not payload bytes.
    /// Deferred candidates remain indexed for the next cleanup pass.
    fn prune_expired_bounded(&self,quota:u64,candidates:&[ExpiryCandidate],now:u64,max_deleted_bytes:u64)->Result<(Vec<Vec<u8>>,bool)>;
    fn commit(self)->Result<()>;
}
/// Backend capabilities. Read helpers use a single consistent snapshot.
pub trait Backend:Send+Sync {
    type Tx:Transaction;
    /// Optional backend cache-eviction counter, since this database was
    /// opened. None means instrumentation is unavailable, not zero evictions.
    fn page_cache_evictions(&self)->Option<u64>{None}
    fn begin(&self)->Result<Self::Tx>;
    /// Fresh write transaction with a staged expiry-only change. Validate
    /// expected metadata; preserve payload and logical quota. Drop aborts.
    /// Never use a committed read snapshot to overwrite earlier staged writes.
    fn begin_expiry(&self,key:&[u8],expected:EntryMeta,expiry:Option<u64>)->Result<Self::Tx>;
    fn read(&self,key:&[u8])->Result<Option<Entry>>;
    /// Live-only read; inspect expiry before materializing the payload.
    fn read_live(&self,key:&[u8],now:u64)->Result<Option<Entry>>;
    /// Mutation snapshot: retain metadata for physically present expired
    /// rows, but materialize only a live value. Both describe one snapshot.
    fn read_for_mutation(&self,key:&[u8],now:u64)->Result<(Option<EntryMeta>,Option<Entry>)>;
    /// Read metadata without copying or materializing the value.
    fn read_meta(&self,key:&[u8])->Result<Option<EntryMeta>>;
    /// One snapshot, ordered results, live entries only. Enforce cumulative
    /// payload budget before allocating each value (duplicates count on wire,
    /// but may share the same immutable decoded payload).
    fn read_live_many(&self,keys:&[&[u8]],now:u64,max_bytes:usize)->Result<Vec<Option<Entry>>>;
    fn logical_bytes(&self)->Result<u64>;
    fn count_keys(&self,keys:&[impl AsRef<[u8]>],delete:bool,now:u64)->Result<(i64,Mutations)>;
    fn expiry_candidates(&self,now:u64,limit:usize)->Result<Vec<ExpiryCandidate>>;
    fn verify(&self)->Result<Integrity>;
}
