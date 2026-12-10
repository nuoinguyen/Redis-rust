use anyhow::{anyhow, bail, Result};
use moka::sync::Cache;
use bytes::Bytes;
use crate::frequency::Frequency;
use redb::{Database, ReadableTable, TableDefinition, WriteTransaction};
use std::{collections::{BTreeMap, BinaryHeap, hash_map::RandomState}, hash::{Hash, Hasher}, sync::{Arc, Mutex, MutexGuard, atomic::{AtomicBool, AtomicU64, Ordering}}, time::{Instant, SystemTime, UNIX_EPOCH}};

const TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("entries_v1");
const EXPIRY: TableDefinition<&[u8], u8> = TableDefinition::new("expiry_v1");
const META: TableDefinition<&str, u64> = TableDefinition::new("meta_v1");
const SHARDS: usize = 64;
const USED: &str = "logical_bytes";
const MAX_RESPONSE: usize = 8 * 1024 * 1024;
#[derive(Clone, Debug)]
pub struct Entry { pub value: Bytes, pub expires_ms: Option<u64> }
impl Entry {
    fn encode(&self) -> Vec<u8> {
        let mut out=Vec::with_capacity(8+self.value.len());
        out.extend_from_slice(&self.expires_ms.unwrap_or(0).to_be_bytes());
        out.extend_from_slice(&self.value); out
    }
    fn decode(bytes: &[u8]) -> Result<Self> {
        Ok(Self { expires_ms: Self::expiry(bytes)?, value: Bytes::copy_from_slice(&bytes[8..]) })
    }
    fn expiry(bytes: &[u8]) -> Result<Option<u64>> {
        if bytes.len() < 8 { bail!("invalid stored entry"); }
        let exp = u64::from_be_bytes(bytes[..8].try_into()?);
        Ok((exp != 0).then_some(exp))
    }
    fn live(&self, now: u64) -> bool { self.expires_ms.map_or(true, |e| e > now) }
    fn size(&self, key: &[u8]) -> u64 { (8 + key.len() + self.value.len()) as u64 }
}
pub fn now_ms() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis().min(u64::MAX as u128) as u64 }
fn expiry_key(ts: u64, key: &[u8]) -> Vec<u8> { let mut b=ts.to_be_bytes().to_vec(); b.extend_from_slice(key); b }
#[derive(Default)]
struct Metrics { hits: AtomicU64, misses: AtomicU64, expired: AtomicU64, rejected: AtomicU64, evicted: AtomicU64, physical_rejected: AtomicU64, writer_acquires: AtomicU64, writer_wait_ns: AtomicU64, writer_wait_max_ns: AtomicU64, commit_attempts: AtomicU64, commit_errors: AtomicU64, commit_ns: AtomicU64, commit_max_ns: AtomicU64, group_commits: AtomicU64, group_writes: AtomicU64, group_rejections: AtomicU64 }
pub struct Store {
    db: Database,
    cache: Option<Cache<Vec<u8>, Arc<Entry>>>,
    locks: Vec<Mutex<()>>,
    hasher: RandomState,
    quota: u64,
    path: std::path::PathBuf,
    physical_high_water: u64,
    eviction: bool,
    pub(crate) frequency: Option<Frequency>,
    metrics: Metrics,
    uncertain: AtomicBool,
    writer_gate: Mutex<()>,
    pub(crate) pressure: crate::pressure::Pressure,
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
                    let (k,v)=row?; let expiry=Entry::expiry(v.value())?;
                    total=total.checked_add((k.value().len()+v.value().len()) as u64).ok_or_else(|| anyhow!("size overflow"))?;
                    if let Some(ts)=expiry { let ik=expiry_key(ts,k.value()); index.insert(ik.as_slice(),0u8)?; }
                }
                meta.insert(USED,total)?;
            }
        }
        txn.commit()?;
        let cache = (hot_cache > 0).then(|| Cache::builder().max_capacity(hot_cache)
            .weigher(|k: &Vec<u8>, v: &Arc<Entry>| (k.len().saturating_add(v.value.len()).saturating_add(128)).min(u32::MAX as usize) as u32).build());
        Ok(Self { db, cache, locks: (0..SHARDS).map(|_| Mutex::new(())).collect(), hasher: RandomState::new(), quota, path: std::path::PathBuf::from(path), physical_high_water, eviction, frequency: None, metrics: Metrics::default(), uncertain: AtomicBool::new(false), writer_gate: Mutex::new(()), pressure: crate::pressure::Pressure::default() })
    }
    fn key_hash(&self,key:&[u8])->u64 {
        use std::hash::BuildHasher;
        let mut h=self.hasher.build_hasher(); key.hash(&mut h); h.finish()
    }
    fn shard(&self,key:&[u8])->usize {self.key_hash(key) as usize % SHARDS}
    fn record_access(&self,key:&[u8]) {
        if let Some(f)=&self.frequency {f.record(self.key_hash(key));}
    }
    fn lock_keys<'a>(&'a self, keys: impl IntoIterator<Item=&'a [u8]>) -> Result<Vec<MutexGuard<'a, ()>>> {
        // 64 shards fit in one bitset: dedup and acquire in increasing order
        // without a tree allocation per request.
        let ids=keys.into_iter().fold(0u64,|mask,k|mask|(1u64<<self.shard(k)));
        let mut guards=Vec::with_capacity(ids.count_ones() as usize);
        let mut remaining=ids;
        while remaining!=0 {
            let id=remaining.trailing_zeros() as usize;
            guards.push(self.locks[id].lock().map_err(|_|anyhow!("shard lock poisoned"))?);
            remaining&=remaining-1;
        }
        Ok(guards)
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
    fn lock_writer(&self)->Result<MutexGuard<'_,()>> {
        let start=Instant::now();
        let guard=self.writer_gate.lock().map_err(|_|anyhow!("writer gate poisoned"))?;
        let ns=start.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        self.metrics.writer_acquires.fetch_add(1,Ordering::Relaxed);
        self.metrics.writer_wait_ns.fetch_add(ns,Ordering::Relaxed);
        self.metrics.writer_wait_max_ns.fetch_max(ns,Ordering::Relaxed);
        Ok(guard)
    }
    fn commit_measured(&self,tx:WriteTransaction)->Result<()> {
        self.metrics.commit_attempts.fetch_add(1,Ordering::Relaxed);
        let start=Instant::now();
        let result=tx.commit();
        let ns=start.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        self.metrics.commit_ns.fetch_add(ns,Ordering::Relaxed);
        self.metrics.commit_max_ns.fetch_max(ns,Ordering::Relaxed);
        if let Err(e)=result {
            self.metrics.commit_errors.fetch_add(1,Ordering::Relaxed);
            self.fail_commit();
            return Err(e.into());
        }
        Ok(())
    }
    fn ensure_healthy(&self)->Result<()> {
        if self.uncertain.load(Ordering::Acquire) {bail!("storage commit outcome uncertain; restart and verify database");}
        Ok(())
    }
    fn fail_commit(&self) {
        // A failed commit may be ambiguous. Do not serve potentially stale L1
        // data or accept new storage operations until an operator restarts.
        self.uncertain.store(true,Ordering::Release);
        if let Some(cache)=&self.cache {cache.invalidate_all();}
    }
    fn read(&self,key:&[u8]) -> Result<Option<Arc<Entry>>> {
        self.ensure_healthy()?;
        self.record_access(key);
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
            if let Some(old)=table.get(k.as_slice())? {
                Entry::expiry(old.value())?;
                total=total.checked_sub((k.len()+old.value().len()) as u64).ok_or_else(||anyhow!("quota underflow"))?;
            }
            if let Some(e)=new { total=total.checked_add(e.size(k)).ok_or_else(||anyhow!("quota overflow"))?; }
        }
        if total>self.quota && total>before { self.metrics.rejected.fetch_add(1,Ordering::Relaxed); bail!("logical disk quota exceeded"); }
        for (k,new) in changes {
            let old_expiry=table.get(k.as_slice())?.map(|v|Entry::expiry(v.value())).transpose()?.flatten();
            if let Some(ts)=old_expiry { let ik=expiry_key(ts,k); index.remove(ik.as_slice())?; }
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
        if let Some(frequency)=&self.frequency {
            // Keep the best 256 eviction candidates in a bounded max heap.
            // Scan at most 4096 storage-order rows; this is approximate LFU,
            // not a uniform sample or an exact global ranking.
            let now=now_ms();
            let mut heap:BinaryHeap<(u16,Vec<u8>,u64)>=BinaryHeap::new();
            for row in table.iter()?.take(4096) {
                let (key,value)=row?;
                if changes.contains_key(key.value()) {continue;}
                let expiry=Entry::expiry(value.value())?;
                let score=if expiry.is_some_and(|ts|ts<=now) {0} else {1+u16::from(frequency.estimate(self.key_hash(key.value())))};
                let size=(key.value().len()+value.value().len()) as u64;
                if heap.len()<256 {
                    heap.push((score,key.value().to_vec(),size));
                } else if heap.peek().is_some_and(|worst| score<worst.0 || (score==worst.0 && key.value()<worst.1.as_slice())) {
                    heap.pop();heap.push((score,key.value().to_vec(),size));
                }
            }
            for (_,key,size) in heap.into_sorted_vec() {
                total=total.checked_sub(size).ok_or_else(||anyhow!("quota underflow"))?;
                changes.insert(key,None);victims+=1;
                if total<=self.quota {break;}
            }
        } else {
            for row in table.iter()?.take(4096) {
                let (key,value)=row?;
                if changes.contains_key(key.value()) { continue; }
                total=total.checked_sub((key.value().len()+value.value().len()) as u64).ok_or_else(||anyhow!("quota underflow"))?;
                changes.insert(key.value().to_vec(),None);
                victims+=1;
                if total<=self.quota || victims>=256 { break; }
            }
        }
        if total>self.quota {
            self.metrics.rejected.fetch_add(1,Ordering::Relaxed);
            bail!("logical disk quota exceeded; eviction budget exhausted");
        }
        Ok(victims)
    }
    fn commit_changes(&self, mut changes:BTreeMap<Vec<u8>,Option<Entry>>) -> Result<()> {
        self.ensure_healthy()?;
        if changes.is_empty() {return Ok(());}
        // Lock order is shard(s) -> writer gate -> redb. The gate covers the
        // commit outcome so a new writer cannot pass admission before failure is latched.
        let _writer=self.lock_writer()?;
        self.ensure_healthy()?;
        let tx=self.db.begin_write()?;
        // Soft pre-write file-length guard, not a filesystem-enforced quota.
        // Deletions/expiration remain available for recovery.
        if self.physical_high_water>0 && changes.values().any(Option::is_some)
            && std::fs::metadata(&self.path)?.len()>=self.physical_high_water {
            self.metrics.physical_rejected.fetch_add(1,Ordering::Relaxed);
            bail!("physical file high-water mark reached");
        }
        let victims=self.plan_evictions(&tx,&mut changes)?;
        self.mutate(&tx,&changes)?;
        self.commit_measured(tx)?;
        self.metrics.evicted.fetch_add(victims as u64,Ordering::Relaxed);
        if let Some(c)=&self.cache { for (k,v) in changes { if let Some(e)=v {c.insert(k,Arc::new(e));} else {c.invalidate(&k);} } }
        Ok(())
    }
    // Read-only operations cannot introduce eviction victims. Do not acquire all
    // shards, even when the eviction policy is enabled. Expired keys are logically
    // absent; physical removal is left to the background cleaner.
    pub fn inspect<T>(&self, key: &[u8], f: impl FnOnce(Option<&Entry>, u64) -> Result<T>) -> Result<T> {
        let _guard=self.locks[self.shard(key)].lock().map_err(|_|anyhow!("shard lock poisoned"))?;
        let entry=self.read(key)?;
        let now=now_ms();
        f(entry.as_deref().filter(|e|e.live(now)),now)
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
    pub fn mget(&self, keys:&[Vec<u8>]) -> Result<Vec<Option<Bytes>>> {
        let _guards=self.lock_keys(keys.iter().map(Vec::as_slice))?;
        let now=now_ms(); let mut result=Vec::with_capacity(keys.len()); let mut size=0usize;
        for k in keys {
            let e=self.read(k)?.filter(|e|e.live(now));
            if let Some(e)=&e { size=size.checked_add(e.value.len()).ok_or_else(||anyhow!("response too large"))?; if size>MAX_RESPONSE {bail!("response too large");} }
            result.push(e.map(|e|e.value.clone()));
        }
        Ok(result)
    }
    // Only unconditional SET without options is eligible. A shared transaction
    // observes requests in queue order. Quota rejection is decided before
    // mutating the request; unexpected storage errors abort the whole group.
    pub(crate) fn group_set(&self, requests:&[(Vec<u8>,Bytes)]) -> Result<Vec<bool>> {
        if self.eviction || self.physical_high_water!=0 {bail!("group commit incompatible with eviction or physical guard");}
        if requests.is_empty() || requests.len()>64 {bail!("invalid group size");}
        if requests.iter().any(|(k,v)|k.len()>4096 || v.len()>256*1024) {bail!("invalid grouped SET size");}
        let _guards=self.lock_keys(requests.iter().map(|(k,_)|k.as_slice()))?;
        let _writer=self.lock_writer()?;
        self.ensure_healthy()?;
        let tx=self.db.begin_write()?;
        let mut results=Vec::with_capacity(requests.len());
        let mut publish=BTreeMap::new();
        let mut accepted=0u64;
        for (key,value) in requests {
            let entry=Entry{value:value.clone(),expires_ms:None};
            let fits={
                let table=tx.open_table(TABLE)?;
                let meta=tx.open_table(META)?;
                let before=meta.get(USED)?.ok_or_else(||anyhow!("missing quota metadata"))?.value();
                let old=table.get(key.as_slice())?;
                let old_size=if let Some(raw)=old {Entry::expiry(raw.value())?;(key.len()+raw.value().len()) as u64}else{0};
                let after=before.checked_sub(old_size).and_then(|n|n.checked_add(entry.size(key))).ok_or_else(||anyhow!("quota accounting overflow"))?;
                after<=self.quota || after<=before
            };
            if !fits {
                self.metrics.rejected.fetch_add(1,Ordering::Relaxed);
                self.metrics.group_rejections.fetch_add(1,Ordering::Relaxed);
                results.push(false);
                continue;
            }
            // mutate updates entries, expiry and quota together; a later request
            // reads those uncommitted changes from this same transaction.
            let change=BTreeMap::from([(key.clone(),Some(entry.clone()))]);
            self.mutate(&tx,&change)?;
            publish.insert(key.clone(),entry);
            accepted+=1;
            results.push(true);
        }
        if accepted>0 {
            self.commit_measured(tx)?;
            // Hold every affected shard until the final value is published.
            if let Some(cache)=&self.cache {
                for (key,entry) in publish {cache.insert(key,Arc::new(entry));}
            }
            self.metrics.group_commits.fetch_add(1,Ordering::Relaxed);
            self.metrics.group_writes.fetch_add(accepted,Ordering::Relaxed);
        }
        Ok(results)
    }
    pub fn mset(&self, pairs:&[Vec<u8>]) -> Result<()> {
        if pairs.is_empty() || pairs.len()%2!=0 {bail!("invalid key/value pairs");}
        let _guards=self.lock_for_mutation(pairs.chunks_exact(2).map(|p|p[0].as_slice()))?;
        // Borrow parsed arguments until building the one transaction-owned map.
        // Duplicate keys retain the last value.
        let changes=pairs.chunks_exact(2).map(|p|(p[0].clone(),Some(Entry{value:Bytes::copy_from_slice(&p[1]),expires_ms:None}))).collect();
        self.commit_changes(changes)
    }
    pub fn count_keys(&self, keys:&[Vec<u8>], delete:bool) -> Result<i64> {
        let _guards=self.lock_keys(keys.iter().map(Vec::as_slice))?;
        self.ensure_healthy()?;
        let now=now_ms(); let mut count=0; let mut changes=BTreeMap::new();
        {
            // A single snapshot under the same ordered shard locks. Do not
            // materialize value payloads or promote keys just to count/delete.
            let tx=self.db.begin_read()?;let table=tx.open_table(TABLE)?;
            for k in keys {
                if delete && changes.contains_key(k) {continue;}
                if let Some(raw)=table.get(k.as_slice())? {
                    if Entry::expiry(raw.value())?.map_or(true,|ts|ts>now) {count+=1;}
                    if delete {changes.insert(k.clone(),None);}
                }
            }
        }
        if delete {self.commit_changes(changes)?;} Ok(count)
    }
    // Read a bounded number of candidates from the ordered disk TTL index, then
    // recheck under key locks so concurrent SET/PERSIST cannot be deleted.
    pub fn cleanup_expired(&self, limit:usize) -> Result<usize> {
        self.ensure_healthy()?;
        if let Some(f)=&self.frequency {f.age_if_due();}
        let now=now_ms();
        let keys={let tx=self.db.begin_read()?; let t=tx.open_table(EXPIRY)?; let mut keys=Vec::new();
            for row in t.iter()?.take(limit) { let (k,_)=row?; let raw=k.value(); if raw.len()<8 {bail!("invalid TTL index");}
                let ts=u64::from_be_bytes(raw[..8].try_into()?); if ts>now {break;} keys.push((ts,raw[8..].to_vec())); }
            keys};
        // Lock affected shards in sorted order and batch deletes in one transaction.
        let _guards=self.lock_keys(keys.iter().map(|(_,key)|key.as_slice()))?;
        if keys.is_empty() {return Ok(0);}
        let now=now_ms(); let mut changes=BTreeMap::new();
        // Lock order is shard(s) -> writer gate -> redb. The gate covers the
        // commit outcome so a new writer cannot pass admission before failure is latched.
        let _writer=self.lock_writer()?;
        self.ensure_healthy()?;
        let tx=self.db.begin_write()?;
        {
            let table=tx.open_table(TABLE)?;
            let mut index=tx.open_table(EXPIRY)?;
            for (candidate,key) in &keys {
                let expiry=table.get(key.as_slice())?.map(|v|Entry::expiry(v.value())).transpose()?.flatten();
                if expiry==Some(*candidate) && *candidate<=now {
                    changes.insert(key.clone(),None);
                } else if expiry!=Some(*candidate) {
                    // Remove stale index rows so they cannot starve subsequent
                    // candidates. Never delete a live or newly rescheduled entry.
                    let stale=expiry_key(*candidate,key);
                    index.remove(stale.as_slice())?;
                }
            }
        }
        self.mutate(&tx,&changes)?;
        self.commit_measured(tx)?;
        if let Some(cache)=&self.cache {
            for key in changes.keys() {cache.invalidate(key);}
        }
        let count=changes.len();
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
            ("storage_commit_uncertain","gauge",""),("memory_pressure_enabled","gauge",""),
            ("memory_pressure_valid","gauge",""),("memory_pressure_blocked","gauge",""),
            ("memory_sample_bytes","gauge",""),("memory_high_bytes","gauge",""),("memory_low_bytes","gauge",""),
            ("memory_pressure_rejections","counter","_total"),("memory_sample_errors","counter","_total"),
            ("lfu_tracking_bytes","gauge",""),
            ("writer_acquires","counter","_total"),("writer_wait_ns","counter","_total"),("writer_wait_max_ns","gauge",""),
            ("commit_attempts","counter","_total"),("commit_errors","counter","_total"),("commit_ns","counter","_total"),("commit_max_ns","gauge",""),
            ("group_commits","counter","_total"),("group_writes","counter","_total"),("group_rejections","counter","_total"),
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
        let mut output=format!("# Server\r\nrustcache_version:{}\r\n# Storage\r\nlogical_bytes:{used}\r\nlogical_quota_bytes:{}\r\nphysical_file_bytes:{physical}\r\nphysical_high_water_bytes:{}\r\n# Cache\r\nl1_entries:{entries}\r\nl1_weighted_bytes:{weight}\r\nl1_hits:{}\r\nl1_misses:{}\r\nexpired_keys:{}\r\nquota_rejections:{}\r\nevicted_keys:{}\r\nphysical_rejections:{}\r\n",env!("CARGO_PKG_VERSION"),self.quota,self.physical_high_water,self.metrics.hits.load(Ordering::Relaxed),self.metrics.misses.load(Ordering::Relaxed),self.metrics.expired.load(Ordering::Relaxed),self.metrics.rejected.load(Ordering::Relaxed),self.metrics.evicted.load(Ordering::Relaxed),self.metrics.physical_rejected.load(Ordering::Relaxed));
        output.push_str(&format!("storage_commit_uncertain:{}\r\n",self.uncertain.load(Ordering::Acquire) as u8));
        output.push_str(&self.pressure.info());
        output.push_str(&format!("lfu_tracking_bytes:{}\r\n",self.frequency.as_ref().map_or(0,Frequency::tracking_bytes)));
        for (name,counter) in [
            ("writer_acquires",&self.metrics.writer_acquires),("writer_wait_ns",&self.metrics.writer_wait_ns),
            ("writer_wait_max_ns",&self.metrics.writer_wait_max_ns),("commit_attempts",&self.metrics.commit_attempts),
            ("commit_errors",&self.metrics.commit_errors),("commit_ns",&self.metrics.commit_ns),("commit_max_ns",&self.metrics.commit_max_ns),
            ("group_commits",&self.metrics.group_commits),("group_writes",&self.metrics.group_writes),("group_rejections",&self.metrics.group_rejections)
        ] {output.push_str(&format!("{name}:{}\r\n",counter.load(Ordering::Relaxed)));}
        Ok(output.into_bytes())
    }
}

#[derive(Debug,PartialEq,Eq)]
struct Integrity { entries:u64, ttl_entries:u64, logical_bytes:u64 }

fn verify_schema(db:&Database)->Result<Integrity> {
    let tx=db.begin_read()?;
    let table=tx.open_table(TABLE)?;
    let index=tx.open_table(EXPIRY)?;
    let meta=tx.open_table(META)?;
    let mut report=Integrity{entries:0,ttl_entries:0,logical_bytes:0};
    for row in table.iter()? {
        let (key,raw)=row?;
        let expires=Entry::expiry(raw.value())?;
        report.entries=report.entries.checked_add(1).ok_or_else(||anyhow!("entry count overflow"))?;
        report.logical_bytes=report.logical_bytes.checked_add((key.value().len()+raw.value().len()) as u64).ok_or_else(||anyhow!("size overflow"))?;
        if let Some(ts)=expires {
            let ik=expiry_key(ts,key.value());
            if index.get(ik.as_slice())?.is_none() {bail!("missing expiry index row");}
            report.ttl_entries+=1;
        }
    }
    let mut indexed=0u64;
    for row in index.iter()? {
        let (ik,_)=row?;
        let raw=ik.value();
        if raw.len()<8 {bail!("invalid expiry index key");}
        let ts=u64::from_be_bytes(raw[..8].try_into()?);
        let entry=table.get(&raw[8..])?.ok_or_else(||anyhow!("orphan expiry index row"))?;
        if Entry::expiry(entry.value())?!=Some(ts) {bail!("stale expiry index row");}
        indexed+=1;
    }
    if indexed!=report.ttl_entries {bail!("expiry index count mismatch");}
    let recorded=meta.get(USED)?.ok_or_else(||anyhow!("missing quota metadata"))?.value();
    if recorded!=report.logical_bytes {bail!("logical quota metadata mismatch: recorded={recorded}, actual={}",report.logical_bytes);}
    Ok(report)
}

// Maintenance is an offline operation on an existing file. redb owns its
// exclusive database lock for the entire verification / compaction session.
pub fn maintenance(path:&str,compact:bool)->Result<()> {
    let before=std::fs::metadata(path)?.len();
    let mut db=Database::open(path)?;
    let expected=verify_schema(&db)?;
    if compact {
        let changed=db.compact()?;
        let actual=verify_schema(&db)?;
        if actual!=expected {bail!("integrity summary changed during compaction");}
        println!("compacted={changed}");
    }
    let after=std::fs::metadata(path)?.len();
    println!("integrity=ok entries={} ttl_entries={} logical_bytes={} file_before_bytes={before} file_after_bytes={after}",
        expected.entries,expected.ttl_entries,expected.logical_bytes);
    Ok(())
}

#[cfg(test)]
mod integrity_tests {
    use super::*;
    #[test]
    fn group_quota_rejection_and_duplicate_keys() -> Result<()> {
        let path=std::env::temp_dir().join(format!("rustcache-group-{}-{}.redb",std::process::id(),now_ms()));
        let result=(||->Result<()> {
            let store=Store::open(path.to_str().ok_or_else(||anyhow!("bad path"))?,8*1024*1024,1024*1024,32,0,false)?;
            store.apply(b"a",|_,now|Ok(Change::Put(Entry{value:Bytes::from_static(b"old"),expires_ms:Some(now+60000)},())))?;
            let writes=vec![(b"a".to_vec(),Bytes::from_static(b"new")),(b"b".to_vec(),Bytes::from(vec![0;30])),
                (b"a".to_vec(),Bytes::from_static(b"last")),(b"c".to_vec(),Bytes::from_static(b"x"))];
            assert_eq!(store.group_set(&writes)?,vec![true,false,true,true]);
            assert_eq!(store.inspect(b"a",|e,_|Ok(e.map(|e|(e.value.clone(),e.expires_ms))))?,Some((Bytes::from_static(b"last"),None)));
            assert_eq!(store.inspect(b"b",|e,_|Ok(e.is_none()))?,true);
            assert_eq!(verify_schema(&store.db)?.logical_bytes,23);
            assert_eq!(store.metrics.group_commits.load(Ordering::Relaxed),1);
            assert_eq!(store.metrics.group_writes.load(Ordering::Relaxed),3);
            Ok(())
        })();
        let _=std::fs::remove_file(path);
        result
    }
    #[test]
    fn detects_stale_index_and_quota_and_cleanup_preserves_live_value() -> Result<()> {
        let path=std::env::temp_dir().join(format!("rustcache-integrity-{}-{}.redb",std::process::id(),now_ms()));
        let name=path.to_str().ok_or_else(||anyhow!("invalid temporary path"))?;
        let result=(||->Result<()> {
            let store=Store::open(name,8*1024*1024,0,1024*1024,0,false)?;
            store.apply(b"key",|_,_|Ok(Change::Put(Entry{value:Bytes::from_static(b"value"),expires_ms:None},())))?;
            assert_eq!(verify_schema(&store.db)?.logical_bytes,16);
            let tx=store.db.begin_write()?;
            {let mut index=tx.open_table(EXPIRY)?; let key=expiry_key(1,b"key"); index.insert(key.as_slice(),0u8)?;}
            tx.commit()?;
            assert!(verify_schema(&store.db).is_err());
            assert_eq!(store.cleanup_expired(8)?,0);
            assert_eq!(store.inspect(b"key",|e,_|Ok(e.map(|x|x.value.clone())))?,Some(Bytes::from_static(b"value")));
            assert_eq!(verify_schema(&store.db)?.ttl_entries,0);
            let tx=store.db.begin_write()?;
            {let mut meta=tx.open_table(META)?;meta.insert(USED,0)?;}
            tx.commit()?;
            assert!(verify_schema(&store.db).is_err());
            store.fail_commit();
            assert!(store.inspect(b"key",|_,_|Ok(())).is_err());
            assert!(store.apply(b"key",|_,_|Ok(Change::Keep(()))).is_err());
            Ok(())
        })();
        let _=std::fs::remove_file(path);
        result
    }
}
