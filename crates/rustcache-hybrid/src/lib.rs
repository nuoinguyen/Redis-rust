use anyhow::{anyhow,bail,Result};
use bytes::Bytes;
use rustcache_storage::Engine;
pub use rustcache_storage::{Entry,Change};
use rustcache_disk::{Database,ReadableTable,WriteTransaction,TABLE,EXPIRY,META,USED};
#[cfg(test)] use rustcache_disk::verify_schema;
use rustcache_memory::{Frequency,Pressure,HotCache};
use rustcache_expiration::{now_ms,expiry_key};
use rustcache_metrics::Metrics;
use std::{collections::{BTreeMap,BinaryHeap,hash_map::RandomState},hash::{Hash,Hasher},sync::{Arc,Mutex,MutexGuard,atomic::{AtomicBool,Ordering}},time::Instant};
const SHARDS:usize=64;
const MAX_RESPONSE:usize=8*1024*1024;
pub struct Store {
    db: Database,
    cache: Option<HotCache>,
    locks: Vec<Mutex<()>>,
    hasher: RandomState,
    quota: u64,
    path: std::path::PathBuf,
    physical_high_water: u64,
    eviction: bool,
    pub frequency: Option<Frequency>,
    metrics: Metrics,
    uncertain: AtomicBool,
    writer_gate: Mutex<()>,
    eviction_cursor: Mutex<Option<Vec<u8>>>,
    pub pressure: Pressure,
}
impl Store {
    pub fn open(path: &str, page_cache: usize, hot_cache: u64, quota: u64, physical_high_water: u64, eviction: bool) -> Result<Self> {
        let db=rustcache_disk::open(path,page_cache)?;
        let cache=rustcache_memory::hot_cache(hot_cache);
        Ok(Self { db, cache, locks: (0..SHARDS).map(|_| Mutex::new(())).collect(), hasher: RandomState::new(), quota, path: std::path::PathBuf::from(path), physical_high_water, eviction, frequency: None, metrics: Metrics::default(), uncertain: AtomicBool::new(false), writer_gate: Mutex::new(()), eviction_cursor: Mutex::new(None), pressure: Pressure::default() })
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
        if let Some(e)=self.cache.as_ref().and_then(|c| c.get(key)) {
            self.metrics.hits.fetch_add(1,Ordering::Relaxed);
            if e.live(now_ms()) {self.record_access(key);}
            return Ok(Some(e));
        }
        self.metrics.misses.fetch_add(1,Ordering::Relaxed);
        let entry=rustcache_disk::read_entry(&self.db,key)?.map(Arc::new);
        if let Some(e)=entry.as_ref().filter(|e|e.live(now_ms())) {
            self.record_access(key);
            if let Some(c)=&self.cache {c.insert(key.to_vec(),e.clone());}
        }
        Ok(entry)
    }
    // All changed entries, TTL index and logical quota are committed together.
    // Callers hold the affected shard locks until cache publication completes.
    fn mutate(&self,tx:&WriteTransaction,changes:&BTreeMap<Vec<u8>,Option<Entry>>)->Result<()> {
        rustcache_disk::mutate(self.quota,&self.metrics.rejected,tx,changes)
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
        // redb write transactions permit only one open handle per table.
        // Release projection handles before the disk visitor reopens entries.
        drop(table);drop(meta);
        // A write larger than the entire logical quota cannot be admitted by
        // evicting unrelated keys. Avoid pointless scans or moving the cursor.
        let incoming=changes.iter().try_fold(0u64,|n,(key,value)| {
            n.checked_add(value.as_ref().map_or(0,|e|e.size(key))).ok_or_else(||anyhow!("quota overflow"))
        })?;
        if incoming>self.quota {
            self.metrics.rejected.fetch_add(1,Ordering::Relaxed);
            bail!("logical disk quota exceeded; incoming entries exceed quota");
        }
        let mut victims=0usize;
        if let Some(frequency)=&self.frequency {
            // Rotate a bounded scan window rather than always scanning the
            // first lexical prefix. Cursor is process-local; writer gate
            // already serializes eviction planning. Tie-break by keyed hash.
            let now=now_ms();
            let mut heap:BinaryHeap<(u16,u64,Vec<u8>,u64)>=BinaryHeap::new();
            let mut cursor=self.eviction_cursor.lock().map_err(|_|anyhow!("eviction cursor poisoned"))?;
            let (next,scanned)=rustcache_disk::visit_eviction_window(tx,cursor.as_deref(),4096,|key,value|{
                if changes.contains_key(key){return Ok(());}
                let expiry=Entry::expiry(value)?;
                let hash=self.key_hash(key);
                let score=if expiry.is_some_and(|ts|ts<=now){0}else{1+u16::from(frequency.estimate(hash))};
                let size=(key.len()+value.len()) as u64;
                if heap.len()<256 {
                    heap.push((score,hash,key.to_vec(),size));
                } else if heap.peek().is_some_and(|worst| (score,hash,key)<(worst.0,worst.1,worst.2.as_slice())) {
                    heap.pop();heap.push((score,hash,key.to_vec(),size));
                }
                Ok(())
            })?;
            // Advance even when the bounded candidates cannot admit the write;
            // a later attempt explores a different window. No data is changed here.
            *cursor=next;
            self.metrics.lfu_scanned.fetch_add(scanned as u64,Ordering::Relaxed);
            self.metrics.lfu_windows.fetch_add(1,Ordering::Relaxed);
            for (_,_,key,size) in heap.into_sorted_vec() {
                total=total.checked_sub(size).ok_or_else(||anyhow!("quota underflow"))?;
                changes.insert(key,None);victims+=1;
                if total<=self.quota {break;}
            }
        } else {
            let table=tx.open_table(TABLE)?;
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
    pub fn group_set(&self, requests:&[(Vec<u8>,Bytes)]) -> Result<Vec<bool>> {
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
            ("lfu_tracking_bytes","gauge",""),("lfu_scanned","counter","_total"),("lfu_windows","counter","_total"),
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
        let used=rustcache_disk::logical_bytes(&self.db)?;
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
            ("group_commits",&self.metrics.group_commits),("group_writes",&self.metrics.group_writes),("group_rejections",&self.metrics.group_rejections),
            ("lfu_scanned",&self.metrics.lfu_scanned),("lfu_windows",&self.metrics.lfu_windows)
        ] {output.push_str(&format!("{name}:{}\r\n",counter.load(Ordering::Relaxed)));}
        Ok(output.into_bytes())
    }
}

#[cfg(test)]
mod integrity_tests {
    use super::*;
    #[test]
    fn lfu_eviction_reopens_table_and_preserves_hot_key()->Result<()> {
        let path=std::env::temp_dir().join(format!("rustcache-lfu-reopen-{}-{}.redb",std::process::id(),now_ms()));
        let result=(||->Result<()>{
            let mut store=Store::open(path.to_str().ok_or_else(||anyhow!("path"))?,8*1024*1024,1024*1024,128,0,true)?;
            store.frequency=Some(Frequency::new());
            store.mset(&[b"a-hot".to_vec(),vec![b'h';40],b"z-cold".to_vec(),vec![b'c';40]])?;
            for _ in 0..40 {store.inspect(b"a-hot",|_,_|Ok(()))?;}
            store.apply(b"new",|_,_|Ok(Change::Put(Entry{value:Bytes::from(vec![b'n';50]),expires_ms:None},())))?;
            assert_eq!(store.inspect(b"a-hot",|e,_|Ok(e.map(|v|v.value.len())))?,Some(40));
            assert!(store.inspect(b"z-cold",|e,_|Ok(e.is_none()))?);
            assert_eq!(verify_schema(&store.db)?.entries,2);
            assert_eq!(store.metrics.lfu_windows.load(Ordering::Relaxed),1);
            Ok(())
        })();
        let _=std::fs::remove_file(path);result
    }
    #[test]
    fn absent_reads_do_not_inflate_lfu_frequency()->Result<()> {
        let path=std::env::temp_dir().join(format!("rustcache-lfu-miss-{}-{}.redb",std::process::id(),now_ms()));
        let result=(||->Result<()>{
            let mut store=Store::open(path.to_str().ok_or_else(||anyhow!("path"))?,8*1024*1024,0,1024*1024,0,true)?;
            store.frequency=Some(Frequency::new());
            for _ in 0..100 {assert!(store.inspect(b"absent",|e,_|Ok(e.is_none()))?);}
            assert_eq!(store.frequency.as_ref().unwrap().estimate(store.key_hash(b"absent")),0);
            store.apply(b"absent",|_,_|Ok(Change::Put(Entry{value:Bytes::from_static(b"v"),expires_ms:None},())))?;
            for _ in 0..10 {store.inspect(b"absent",|_,_|Ok(()))?;}
            assert_eq!(store.frequency.as_ref().unwrap().estimate(store.key_hash(b"absent")),10);
            Ok(())
        })();
        let _=std::fs::remove_file(path);result
    }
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


impl Engine for Store {
 fn inspect<T>(&self,key:&[u8],f:impl FnOnce(Option<&Entry>,u64)->Result<T>)->Result<T>{Store::inspect(self,key,f)}
 fn apply<T>(&self,key:&[u8],f:impl FnOnce(Option<&Entry>,u64)->Result<Change<T>>)->Result<T>{Store::apply(self,key,f)}
 fn mget(&self,keys:&[Vec<u8>])->Result<Vec<Option<Bytes>>>{Store::mget(self,keys)}
 fn mset(&self,pairs:&[Vec<u8>])->Result<()>{Store::mset(self,pairs)}
 fn count_keys(&self,keys:&[Vec<u8>],delete:bool)->Result<i64>{Store::count_keys(self,keys,delete)}
 fn info(&self)->Result<Vec<u8>>{Store::info(self)}
}
