use anyhow::{anyhow, bail, Result};
use moka::sync::Cache;
use redb::{Database, ReadableTable, TableDefinition, WriteTransaction};
use std::{collections::{BTreeMap, BTreeSet, hash_map::RandomState}, hash::{Hash, Hasher}, sync::{Arc, Mutex, MutexGuard, atomic::{AtomicU64, Ordering}}, time::{SystemTime, UNIX_EPOCH}};

const TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("entries_v1");
const EXPIRY: TableDefinition<&[u8], u8> = TableDefinition::new("expiry_v1");
const META: TableDefinition<&str, u64> = TableDefinition::new("meta_v1");
const SHARDS: usize = 64;
const USED: &str = "logical_bytes";
const MAX_RESPONSE: usize = 8 * 1024 * 1024;
#[derive(Clone, Debug)]
pub struct Entry { pub value: Vec<u8>, pub expires_ms: Option<u64> }
impl Entry {
    fn encode(&self) -> Vec<u8> {
        let mut out = self.expires_ms.unwrap_or(0).to_be_bytes().to_vec();
        out.extend_from_slice(&self.value); out
    }
    fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 8 { bail!("invalid stored entry"); }
        let exp = u64::from_be_bytes(bytes[..8].try_into()?);
        Ok(Self { value: bytes[8..].to_vec(), expires_ms: (exp != 0).then_some(exp) })
    }
    fn live(&self, now: u64) -> bool { self.expires_ms.map_or(true, |e| e > now) }
    fn size(&self, key: &[u8]) -> u64 { (8 + key.len() + self.value.len()) as u64 }
}
pub fn now_ms() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis().min(u64::MAX as u128) as u64 }
fn expiry_key(ts: u64, key: &[u8]) -> Vec<u8> { let mut b=ts.to_be_bytes().to_vec(); b.extend_from_slice(key); b }
#[derive(Default)]
struct Metrics { hits: AtomicU64, misses: AtomicU64, expired: AtomicU64, rejected: AtomicU64, evicted: AtomicU64, physical_rejected: AtomicU64 }
pub struct Store {
    db: Database,
    cache: Option<Cache<Vec<u8>, Arc<Entry>>>,
    locks: Vec<Mutex<()>>,
    hasher: RandomState,
    quota: u64,
    path: std::path::PathBuf,
    physical_high_water: u64,
    eviction: bool,
    metrics: Metrics,
}
pub enum Change<T> { Keep(T), Put(Entry, T), Delete(T) }
impl Store {
    pub fn open(path: &str, page_cache: usize, hot_cache: u64, quota: u64, physical_high_water: u64, eviction: bool) -> Result<Self> {
        let db = Database::builder().set_cache_size(page_cache).create(path)?;
        // Upgrade an old v1 database once, without loading the dataset into RAM.
        let txn = db.begin_write()?;
        {
            let t=txn.open_table(TABLE)?;
            let mut index=txn.open_table(EXPIRY)?;
            let mut meta=txn.open_table(META)?;
            let initialized=meta.get(USED)?.is_some();
            if !initialized {
                let mut total=0u64;
                for row in t.iter()? {
                    let (k,v)=row?; let e=Entry::decode(v.value())?;
                    total=total.checked_add(e.size(k.value())).ok_or_else(|| anyhow!("size overflow"))?;
                    if let Some(ts)=e.expires_ms { let ik=expiry_key(ts,k.value()); index.insert(ik.as_slice(),0u8)?; }
                }
                meta.insert(USED,total)?;
            }
        }
        txn.commit()?;
        let cache = (hot_cache > 0).then(|| Cache::builder().max_capacity(hot_cache)
            .weigher(|k: &Vec<u8>, v: &Arc<Entry>| (k.len().saturating_add(v.value.len()).saturating_add(128)).min(u32::MAX as usize) as u32).build());
        Ok(Self { db, cache, locks: (0..SHARDS).map(|_| Mutex::new(())).collect(), hasher: RandomState::new(), quota, path: std::path::PathBuf::from(path), physical_high_water, eviction, metrics: Metrics::default() })
    }
    fn shard(&self, key: &[u8]) -> usize {
        use std::hash::BuildHasher;
        let mut h=self.hasher.build_hasher(); key.hash(&mut h); h.finish() as usize % SHARDS
    }
    fn lock_keys<'a>(&'a self, keys: impl IntoIterator<Item=&'a [u8]>) -> Result<Vec<MutexGuard<'a, ()>>> {
        let ids:BTreeSet<_>=keys.into_iter().map(|k| self.shard(k)).collect();
        ids.into_iter().map(|id| self.locks[id].lock().map_err(|_| anyhow!("shard lock poisoned"))).collect()
    }
    // Optional eviction can affect unrelated keys. Use ordered global shard
    // acquisition in that mode to keep victim invalidation and publication atomic.
    fn lock_for_mutation<'a>(&'a self, keys: impl IntoIterator<Item=&'a [u8]>) -> Result<Vec<MutexGuard<'a, ()>>> {
        if self.eviction {
            self.locks.iter().map(|lock| lock.lock().map_err(|_| anyhow!("shard lock poisoned"))).collect()
        } else {
            self.lock_keys(keys)
        }
    }
    fn read(&self,key:&[u8]) -> Result<Option<Arc<Entry>>> {
        if let Some(e)=self.cache.as_ref().and_then(|c| c.get(key)) { self.metrics.hits.fetch_add(1,Ordering::Relaxed); return Ok(Some(e)); }
        self.metrics.misses.fetch_add(1,Ordering::Relaxed);
        let tx=self.db.begin_read()?; let t=tx.open_table(TABLE)?;
        let entry=t.get(key)?.map(|v|Entry::decode(v.value())).transpose()?.map(Arc::new);
        if let (Some(c),Some(e))=(&self.cache,&entry) { if e.live(now_ms()) { c.insert(key.to_vec(),e.clone()); } }
        Ok(entry)
    }
    // All changed entries, TTL index and logical quota are committed together.
    // Callers hold the affected shard locks until cache publication completes.
    fn mutate(&self, tx:&WriteTransaction, changes:&BTreeMap<Vec<u8>,Option<Entry>>) -> Result<()> {
        let mut table=tx.open_table(TABLE)?;
        let mut index=tx.open_table(EXPIRY)?;
        let mut meta=tx.open_table(META)?;
        let before=meta.get(USED)?.ok_or_else(||anyhow!("missing quota metadata"))?.value();
        let mut total=before;
        // Account for net change before mutating the database; updates are all-or-nothing.
        for (k,new) in changes {
            let old=table.get(k.as_slice())?.map(|v|Entry::decode(v.value())).transpose()?;
            if let Some(e)=old { total=total.checked_sub(e.size(k)).ok_or_else(||anyhow!("quota underflow"))?; }
            if let Some(e)=new { total=total.checked_add(e.size(k)).ok_or_else(||anyhow!("quota overflow"))?; }
        }
        if total>self.quota && total>before { self.metrics.rejected.fetch_add(1,Ordering::Relaxed); bail!("logical disk quota exceeded"); }
        for (k,new) in changes {
            let old=table.get(k.as_slice())?.map(|v|Entry::decode(v.value())).transpose()?;
            if let Some(ts)=old.and_then(|e|e.expires_ms) { let ik=expiry_key(ts,k); index.remove(ik.as_slice())?; }
            if let Some(e)=new {
                let raw=e.encode(); table.insert(k.as_slice(),raw.as_slice())?;
                if let Some(ts)=e.expires_ms { let ik=expiry_key(ts,k); index.insert(ik.as_slice(),0u8)?; }
            } else { table.remove(k.as_slice())?; }
        }
        meta.insert(USED,total)?;
        Ok(())
    }
    // Plan a bounded allkeys eviction inside the same transaction as the
    // incoming write. Victims are chosen in storage order, not advertised as LRU.
    // Incoming keys are protected; failed admissions roll back all victims.
    fn plan_evictions(&self, tx:&WriteTransaction, changes:&mut BTreeMap<Vec<u8>,Option<Entry>>) -> Result<usize> {
        if !self.eviction || !changes.values().any(Option::is_some) { return Ok(0); }
        let table=tx.open_table(TABLE)?;
        let meta=tx.open_table(META)?;
        let before=meta.get(USED)?.ok_or_else(||anyhow!("missing quota metadata"))?.value();
        let mut total=before;
        for (key,new) in changes.iter() {
            if let Some(old)=table.get(key.as_slice())? {
                total=total.checked_sub((key.len()+old.value().len()) as u64).ok_or_else(||anyhow!("quota underflow"))?;
            }
            if let Some(e)=new { total=total.checked_add(e.size(key)).ok_or_else(||anyhow!("quota overflow"))?; }
        }
        if total<=self.quota || total<=before { return Ok(0); }
        let mut victims=0usize;
        for row in table.iter()?.take(4096) {
            let (key,value)=row?;
            if changes.contains_key(key.value()) { continue; }
            total=total.checked_sub((key.value().len()+value.value().len()) as u64).ok_or_else(||anyhow!("quota underflow"))?;
            changes.insert(key.value().to_vec(),None);
            victims+=1;
            if total<=self.quota || victims>=256 { break; }
        }
        if total>self.quota {
            self.metrics.rejected.fetch_add(1,Ordering::Relaxed);
            bail!("logical disk quota exceeded; eviction budget exhausted");
        }
        Ok(victims)
    }
    fn commit_changes(&self, mut changes:BTreeMap<Vec<u8>,Option<Entry>>) -> Result<()> {
        if changes.is_empty() {return Ok(());}
        let tx=self.db.begin_write()?;
        // Soft pre-write file-length guard, not a filesystem-enforced quota.
        // Deletions/expiration remain available for recovery.
        if self.physical_high_water>0 && changes.values().any(Option::is_some)
            && std::fs::metadata(&self.path)?.len()>=self.physical_high_water {
            self.metrics.physical_rejected.fetch_add(1,Ordering::Relaxed);
            bail!("physical file high-water mark reached");
        }
        let victims=self.plan_evictions(&tx,&mut changes)?;
        self.mutate(&tx,&changes)?; tx.commit()?;
        self.metrics.evicted.fetch_add(victims as u64,Ordering::Relaxed);
        if let Some(c)=&self.cache { for (k,v) in changes { if let Some(e)=v {c.insert(k,Arc::new(e));} else {c.invalidate(&k);} } }
        Ok(())
    }
    pub fn apply<T>(&self, key: &[u8], f: impl FnOnce(Option<&Entry>, u64) -> Result<Change<T>>) -> Result<T> {
        let _guard=self.lock_for_mutation([key])?;
        let old=self.read(key)?; let now=now_ms();
        let expired=old.as_ref().is_some_and(|e|!e.live(now));
        let change=f(old.as_deref().filter(|e|e.live(now)),now)?;
        match change {
            Change::Keep(result) if !expired => Ok(result),
            Change::Keep(result)|Change::Delete(result) => {
                if old.is_some() { self.commit_changes(BTreeMap::from([(key.to_vec(),None)]))?; }
                if expired {self.metrics.expired.fetch_add(1,Ordering::Relaxed);}
                Ok(result)
            }
            Change::Put(entry,result) => { self.commit_changes(BTreeMap::from([(key.to_vec(),Some(entry))]))?; Ok(result) }
        }
    }
    pub fn mget(&self, keys:&[Vec<u8>]) -> Result<Vec<Option<Vec<u8>>>> {
        let _guards=self.lock_keys(keys.iter().map(Vec::as_slice))?;
        let now=now_ms(); let mut result=Vec::with_capacity(keys.len()); let mut size=0usize;
        for k in keys {
            let e=self.read(k)?.filter(|e|e.live(now));
            if let Some(e)=&e { size=size.checked_add(e.value.len()).ok_or_else(||anyhow!("response too large"))?; if size>MAX_RESPONSE {bail!("response too large");} }
            result.push(e.map(|e|e.value.clone()));
        }
        Ok(result)
    }
    pub fn mset(&self, pairs:&[(Vec<u8>,Vec<u8>)]) -> Result<()> {
        let _guards=self.lock_for_mutation(pairs.iter().map(|(k,_)|k.as_slice()))?;
        let changes=pairs.iter().map(|(k,v)|(k.clone(),Some(Entry{value:v.clone(),expires_ms:None}))).collect();
        self.commit_changes(changes)
    }
    pub fn count_keys(&self, keys:&[Vec<u8>], delete:bool) -> Result<i64> {
        let _guards=self.lock_keys(keys.iter().map(Vec::as_slice))?;
        let now=now_ms(); let mut count=0; let mut changes=BTreeMap::new();
        for k in keys {
            if delete && changes.contains_key(k) {continue;}
            if let Some(e)=self.read(k)? { if e.live(now) {count+=1;} if delete {changes.insert(k.clone(),None);} }
        }
        if delete {self.commit_changes(changes)?;} Ok(count)
    }
    // Read a bounded number of candidates from the ordered disk TTL index, then
    // recheck under key locks so concurrent SET/PERSIST cannot be deleted.
    pub fn cleanup_expired(&self, limit:usize) -> Result<usize> {
        let now=now_ms();
        let keys={let tx=self.db.begin_read()?; let t=tx.open_table(EXPIRY)?; let mut keys=Vec::new();
            for row in t.iter()?.take(limit) { let (k,_)=row?; let raw=k.value(); if raw.len()<8 {bail!("invalid TTL index");}
                let ts=u64::from_be_bytes(raw[..8].try_into()?); if ts>now {break;} keys.push(raw[8..].to_vec()); }
            keys};
        // Lock affected shards in sorted order and batch deletes in one transaction.
        let _guards=self.lock_keys(keys.iter().map(Vec::as_slice))?;
        let now=now_ms(); let mut changes=BTreeMap::new();
        for key in &keys { if self.read(key)?.is_some_and(|e|!e.live(now)) {changes.insert(key.clone(),None);} }
        let count=changes.len(); self.commit_changes(changes)?;
        self.metrics.expired.fetch_add(count as u64,Ordering::Relaxed); Ok(count)
    }
    pub fn prometheus(&self) -> Result<String> {
        let info=String::from_utf8(self.info()?)?;
        let mut out=String::new();
        for (key,kind,suffix) in [
            ("logical_bytes","gauge",""),("logical_quota_bytes","gauge",""),
            ("physical_file_bytes","gauge",""),("physical_high_water_bytes","gauge",""),
            ("l1_entries","gauge",""),("l1_weighted_bytes","gauge",""),
            ("l1_hits","counter","_total"),("l1_misses","counter","_total"),
            ("expired_keys","counter","_total"),("quota_rejections","counter","_total"),
            ("evicted_keys","counter","_total"),("physical_rejections","counter","_total"),
        ] {
            let prefix=format!("{key}:");
            if let Some(value)=info.lines().find_map(|line| line.strip_prefix(&prefix)) {
                let name=format!("rustcache_{key}{suffix}");
                out.push_str(&format!("# TYPE {name} {kind}\n{name} {value}\n"));
            }
        }
        Ok(out)
    }
    pub fn info(&self) -> Result<Vec<u8>> {
        let tx=self.db.begin_read()?; let t=tx.open_table(META)?;
        let used=t.get(USED)?.ok_or_else(||anyhow!("missing quota metadata"))?.value();
        let physical=std::fs::metadata(&self.path)?.len();
        let (entries,weight)=self.cache.as_ref().map(|c|(c.entry_count(),c.weighted_size())).unwrap_or((0,0));
        Ok(format!("# Server\r\nrustcache_version:{}\r\n# Storage\r\nlogical_bytes:{used}\r\nlogical_quota_bytes:{}\r\nphysical_file_bytes:{physical}\r\nphysical_high_water_bytes:{}\r\n# Cache\r\nl1_entries:{entries}\r\nl1_weighted_bytes:{weight}\r\nl1_hits:{}\r\nl1_misses:{}\r\nexpired_keys:{}\r\nquota_rejections:{}\r\nevicted_keys:{}\r\nphysical_rejections:{}\r\n",env!("CARGO_PKG_VERSION"),self.quota,self.physical_high_water,self.metrics.hits.load(Ordering::Relaxed),self.metrics.misses.load(Ordering::Relaxed),self.metrics.expired.load(Ordering::Relaxed),self.metrics.rejected.load(Ordering::Relaxed),self.metrics.evicted.load(Ordering::Relaxed),self.metrics.physical_rejected.load(Ordering::Relaxed)).into_bytes())
    }
}
