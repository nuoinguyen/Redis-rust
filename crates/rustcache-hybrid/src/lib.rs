use anyhow::{anyhow,bail,Result};
use bytes::Bytes;
pub use rustcache_storage::Backend;
use rustcache_storage::{Engine,EntryMeta,Stage,Transaction};
pub use rustcache_storage::{Entry,Change};
pub use rustcache_disk::Disk;
use rustcache_memory::{Frequency,Pressure,HotCache};
use rustcache_expiration::now_ms;
use rustcache_metrics::Metrics;
use std::{collections::{BTreeMap,BTreeSet,BinaryHeap,hash_map::RandomState},hash::{Hash,Hasher},sync::{Arc,Mutex,MutexGuard,RwLock,atomic::{AtomicBool,Ordering}},time::Instant};
const SHARDS:usize=64;
const MAX_RESPONSE:usize=8*1024*1024;
// Bound logical deletion work, not redb's physical I/O or allocator RSS.
const TTL_CLEANUP_BYTES:u64=32*1024*1024;
// Match the maximum accepted by both transaction adapters. Reject before
// opening a read snapshot or allocating a list of candidate keys.
const TTL_CLEANUP_MAX_CANDIDATES:usize=4096;
// Keep a single shard guard inline. Multi-key requests still acquire unique
// shards in ascending order and hold them until the whole operation ends.
enum ShardGuards<'a>{
    Empty,
    One{_guard:ShardGuard<'a>},
    Many{_guards:Vec<ShardGuard<'a>>},
}
// Publish the failure before releasing the poisoned mutex, even when a
// callback panics before taking the writer gate. No cache work in Drop.
struct ShardGuard<'a>{
    _guard:MutexGuard<'a,()>,
    failed:&'a AtomicBool,
}
impl Drop for ShardGuard<'_>{
    fn drop(&mut self){
        if std::thread::panicking(){self.failed.store(true,Ordering::Release);}
    }
}
// Keep the failure latch armed until durable commit AND cache publication
// have completed. The guard is dropped before the mutex unlocks.
struct WriterGuard<'a>{
    _guard:MutexGuard<'a,()>,
    uncertain:&'a AtomicBool,
}
impl Drop for WriterGuard<'_>{
    fn drop(&mut self){
        if std::thread::panicking(){
            // Do not allocate or invoke cache callbacks during unwinding.
            // New operations and late cache promotions check this latch.
            self.uncertain.store(true,Ordering::Release);
        }
    }
}
pub struct Store<B:Backend=Disk> {
    db: B,
    storage_format:u8,
    storage_chunk_bytes:usize,
    page_cache_bytes:usize,
    cache: Option<HotCache>,
    // Shared admission, exclusive pressure sweep. Never acquired before a shard or writer gate.
    cache_admission: RwLock<()>,
    cache_capacity:u64,
    cache_entry_limit:u64,
    cache_write_allocate:bool,
    locks: Vec<Mutex<()>>,
    hasher: RandomState,
    quota: u64,
    path: std::path::PathBuf,
    #[cfg(unix)]
    file_identity:(u64,u64),
    physical_high_water: u64,
    disk_reserve_bytes:u64,
    eviction: bool,
    pub frequency: Option<Frequency>,
    metrics: Metrics,
    uncertain: AtomicBool,
    shard_failed:AtomicBool,
    // Unit-test-only, one-shot injection around the actual backend commit.
    #[cfg(test)]
    commit_fault:std::sync::atomic::AtomicU8,
    writer_gate: Mutex<()>,
    eviction_cursor: Mutex<Option<Vec<u8>>>,
    pub pressure: Pressure,
}
impl Store<Disk> {
    pub fn open(path: &str, page_cache: usize, hot_cache: u64, quota: u64, physical_high_water: u64, eviction: bool) -> Result<Self> {
        Self::from_backend(Disk::open(path,page_cache)?,1,0,path,page_cache,hot_cache,quota,physical_high_water,eviction)
    }
}
#[cfg(feature="experimental-v2")]
impl Store<rustcache_disk::experimental_v2::ExperimentalDisk> {
    /// Open an already-created V2 database; never implicitly migrate V1.
    /// Experimental only: server must explicitly opt in.
    pub fn open_v2(path:&str,page_cache:usize,hot_cache:u64,quota:u64,physical_high_water:u64,eviction:bool)->Result<Self>{
        let db=rustcache_disk::experimental_v2::ExperimentalDisk::open(std::path::Path::new(path),page_cache)?;
        let chunk=db.chunk_size();
        Self::from_backend(db,2,chunk,path,page_cache,hot_cache,quota,physical_high_water,eviction)
    }
}
impl<B:Backend> Store<B> {
    fn from_backend(db:B,storage_format:u8,storage_chunk_bytes:usize,path:&str,page_cache:usize,hot_cache:u64,quota:u64,physical_high_water:u64,eviction:bool)->Result<Self>{
        let cache=rustcache_memory::hot_cache(hot_cache);
        // Pin the identity observed at startup, not just a pathname that
        // could later refer to an unrelated file or filesystem.
        #[cfg(unix)]
        let file_identity={
            use std::os::unix::fs::MetadataExt;
            let meta=std::fs::metadata(path)?;
            (meta.dev(),meta.ino())
        };
        Ok(Self { db, storage_format, storage_chunk_bytes, page_cache_bytes:page_cache, cache, cache_admission:RwLock::new(()), cache_capacity:hot_cache, cache_entry_limit:hot_cache, cache_write_allocate:true, locks: (0..SHARDS).map(|_| Mutex::new(())).collect(), hasher: RandomState::new(), quota, path: std::path::PathBuf::from(path), #[cfg(unix)] file_identity, physical_high_water, disk_reserve_bytes:0, eviction, frequency: None, metrics: Metrics::default(), uncertain: AtomicBool::new(false), shard_failed:AtomicBool::new(false), #[cfg(test)] commit_fault:std::sync::atomic::AtomicU8::new(0), writer_gate: Mutex::new(()), eviction_cursor: Mutex::new(None), pressure: Pressure::default() })
    }
    fn storage_metadata(&self)->Result<std::fs::Metadata>{
        let meta=std::fs::metadata(&self.path)?;
        if !meta.is_file(){bail!("database path is not a regular file");}
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if (meta.dev(),meta.ino())!=self.file_identity{
                bail!("database path identity changed; restore original path and verify database");
            }
        }
        Ok(meta)
    }
    fn storage_space(&self)->Result<rustcache_disk::Space>{
        // Bracket the pathname-based statvfs sample. Detect ordinary
        // rename/replacement, not an adversarial swap-and-restore race.
        self.storage_metadata()?;
        let sample=rustcache_disk::space(&self.path)?;
        self.storage_metadata()?;
        Ok(sample)
    }
    // Growth admission must check the opened database's pathname even
    // when optional capacity guards are disabled. Otherwise a successful SET
    // could target a renamed/unlinked inode that will not reopen at this path.
    // Existing physical/reserve guards already check identity; avoid an
    // extra stat in those configurations. This is not an adversarial race
    // prevention mechanism: the database directory must remain trusted.
    fn guard_storage_identity(&self)->Result<()>{
        if let Err(e)=self.storage_metadata(){
            self.metrics.disk_sample_errors.fetch_add(1,Ordering::Relaxed);
            bail!("database identity unavailable: {e}");
        }
        Ok(())
    }
    fn guard_unguarded_growth(&self)->Result<()>{
        if self.physical_high_water==0 && self.disk_reserve_bytes==0{
            self.guard_storage_identity()?;
        }
        Ok(())
    }
    fn guard_physical_growth(&self)->Result<()>{
        if self.physical_high_water==0{return Ok(());}
        let size=match self.storage_metadata(){
            Ok(meta)=>meta.len(),
            Err(e)=>{
                self.metrics.disk_sample_errors.fetch_add(1,Ordering::Relaxed);
                bail!("database capacity unavailable: {e}");
            }
        };
        if size>=self.physical_high_water{
            self.metrics.physical_rejected.fetch_add(1,Ordering::Relaxed);
            bail!("physical file high-water mark reached");
        }
        Ok(())
    }
    /// Enable a best-effort filesystem headroom guard. On unsupported
    /// platforms or invalid paths, fail startup rather than silently bypass it.
    pub fn configure_disk_reserve(&mut self,bytes:u64)->Result<()> {
        if bytes>0 {self.storage_space()?;}
        self.disk_reserve_bytes=bytes;Ok(())
    }
    fn guard_disk_growth(&self,incoming:u64)->Result<()> {
        if self.disk_reserve_bytes==0{return Ok(());}
        let space=match self.storage_space(){
            Ok(s)=>s,Err(e)=>{
                self.metrics.disk_sample_errors.fetch_add(1,Ordering::Relaxed);
                bail!("filesystem capacity unavailable: {e}");
            }
        };
        if !space.admits(self.disk_reserve_bytes,incoming){
            self.metrics.disk_reserve_rejections.fetch_add(1,Ordering::Relaxed);
            bail!("filesystem recovery reserve would be breached");
        }
        Ok(())
    }
    fn key_hash(&self,key:&[u8])->u64 {
        use std::hash::BuildHasher;
        let mut h=self.hasher.build_hasher(); key.hash(&mut h); h.finish()
    }
    fn shard(&self,key:&[u8])->usize {self.key_hash(key) as usize % SHARDS}
    fn record_access(&self,key:&[u8]) {
        if let Some(f)=&self.frequency {f.record(self.key_hash(key));}
    }
    fn lock_shard(&self,id:usize)->Result<ShardGuard<'_>>{
        let guard=self.locks[id].lock().map_err(|_|{
            self.shard_failed.store(true,Ordering::Release);
            anyhow!("shard lock poisoned; restart and verify database")
        })?;
        Ok(ShardGuard{_guard:guard,failed:&self.shard_failed})
    }
    fn lock_mask(&self,ids:u64)->Result<ShardGuards<'_>>{
        self.ensure_healthy()?;
        if ids==0{return Ok(ShardGuards::Empty);}
        if ids.is_power_of_two(){
            let id=ids.trailing_zeros() as usize;
            return Ok(ShardGuards::One{_guard:self.lock_shard(id)?});
        }
        let mut guards=Vec::with_capacity(ids.count_ones() as usize);
        let mut remaining=ids;
        while remaining!=0{
            let id=remaining.trailing_zeros() as usize;
            guards.push(self.lock_shard(id)?);
            remaining&=remaining-1;
        }
        Ok(ShardGuards::Many{_guards:guards})
    }
    fn lock_keys<'a>(&'a self,keys:impl IntoIterator<Item=&'a [u8]>)->Result<ShardGuards<'a>>{
        // 64 shards fit in one bitset, including repeated/colliding keys.
        let ids=keys.into_iter().fold(0u64,|mask,k|mask|(1u64<<self.shard(k)));
        self.lock_mask(ids)
    }
    // Eviction can affect unrelated keys. Preserve global shard acquisition
    // for mutation in eviction mode, regardless of the incoming key count.
    fn lock_for_mutation<'a>(&'a self,keys:impl IntoIterator<Item=&'a [u8]>)->Result<ShardGuards<'a>>{
        if self.eviction{self.lock_mask(u64::MAX)}else{self.lock_keys(keys)}
    }
    fn lock_writer(&self)->Result<WriterGuard<'_>> {
        let start=Instant::now();
        let guard=self.writer_gate.lock().map_err(|_|{
            self.uncertain.store(true,Ordering::Release);
            anyhow!("writer gate poisoned; restart and verify database")
        })?;
        let ns=start.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        self.metrics.writer_acquires.fetch_add(1,Ordering::Relaxed);
        self.metrics.writer_wait_ns.fetch_add(ns,Ordering::Relaxed);
        self.metrics.writer_wait_max_ns.fetch_max(ns,Ordering::Relaxed);
        Ok(WriterGuard{_guard:guard,uncertain:&self.uncertain})
    }
    // Backend failures before commit abort the write snapshot. They are
    // observable separately from quota rejection and ambiguous durability.
    fn precommit<T>(&self,result:Result<T>)->Result<T>{
        if result.is_err(){self.metrics.precommit_errors.fetch_add(1,Ordering::Relaxed);}
        result
    }
    fn commit_measured(&self,tx:B::Tx)->Result<()> {
        self.commit_measured_with(tx,|tx|{
            #[cfg(not(test))]
            {tx.commit()}
            #[cfg(test)]
            {match self.commit_fault.swap(0,Ordering::AcqRel){
                1=>{drop(tx);Err(anyhow!("injected commit error before durable commit"))}
                2=>tx.commit().and_then(|()|Err(anyhow!("injected error after durable commit"))),
                _=>tx.commit(),
            }}
        })
    }
    fn commit_measured_with(&self,tx:B::Tx,commit:impl FnOnce(B::Tx)->Result<()>)->Result<()>{
        // Capacity admission occurred before staging; recheck only identity,
        // not capacity (deletion must remain possible under low space).
        // A rejected snapshot has not attempted a durable commit.
        self.ensure_healthy()?;
        self.guard_storage_identity()?;
        self.metrics.commit_attempts.fetch_add(1,Ordering::Relaxed);
        let start=Instant::now();
        let result=commit(tx);
        let ns=start.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        self.metrics.commit_ns.fetch_add(ns,Ordering::Relaxed);
        self.metrics.commit_max_ns.fetch_max(ns,Ordering::Relaxed);
        if let Err(e)=result {
            self.metrics.commit_errors.fetch_add(1,Ordering::Relaxed);
            self.fail_commit();
            return Err(e.into());
        }
        // redb may have committed to the original inode while the configured
        // path was replaced. Do not publish cache or ACK that result. This
        // is a service-level uncertain outcome, not a backend commit error.
        if let Err(e)=self.guard_storage_identity(){
            self.fail_commit();
            bail!("commit succeeded but storage identity unavailable; verify original database before restart: {e}");
        }
        Ok(())
    }
    /// Sticky until reopen; includes a durable commit whose configured
    /// pathname could not be confirmed. Safe to observe without disk I/O.
    pub fn commit_outcome_uncertain(&self)->bool{self.uncertain.load(Ordering::Acquire)}
    /// Fatal runtime state is distinct from an ordinary precommit error.
    /// Neither latch is reset in the live store.
    pub fn storage_failure_reason(&self)->Option<&'static str>{
        if self.commit_outcome_uncertain(){Some("storage_commit_uncertain")}
        else if self.shard_failed.load(Ordering::Acquire){Some("storage_shard_failed")}
        else{None}
    }
    fn ensure_healthy(&self)->Result<()> {
        if let Some(reason)=self.storage_failure_reason(){bail!("{reason}; restart and verify database");}
        Ok(())
    }
    fn fail_commit(&self) {
        // A failed commit may be ambiguous. Do not serve potentially stale L1
        // data or accept new storage operations until an operator restarts.
        self.uncertain.store(true,Ordering::Release);
        if let Some(cache)=&self.cache {
            // No protected payload lives in this coordination lock; recover
            // a poisoned guard solely to finish invalidation.
            let _gate=self.cache_admission.write().unwrap_or_else(|e|e.into_inner());
            cache.invalidate_all();
            cache.run_pending_tasks();
        }
    }
    /// Sample pressure and discard expendable L1 state. Disk remains authoritative.
    /// Serialize the pressure transition and sweep with L1 publication.
    /// A pre-transition insert is swept; a post-transition insert is refused.
    pub fn sample_pressure(&self)->Result<()> {
        let _gate=self.cache_admission.write().unwrap_or_else(|e|e.into_inner());
        let result=self.pressure.sample();
        self.sweep_under_pressure();
        result
    }
    /// Used when the sampling task itself fails, rather than returning a
    /// normal sample error. Refuse new admissions and sweep under the same
    /// gate as a normal pressure transition.
    pub fn invalidate_pressure_sample(&self){
        let _gate=self.cache_admission.write().unwrap_or_else(|e|e.into_inner());
        self.pressure.invalidate_sample();
        self.sweep_under_pressure();
    }
    fn sweep_under_pressure(&self){
        if self.pressure.under_pressure() {
            if let Some(cache)=&self.cache {
                cache.invalidate_all();
                cache.run_pending_tasks();
                self.metrics.l1_pressure_sweeps.fetch_add(1,Ordering::Relaxed);
            }
        }
    }
    /// Limit the weight of one cache entry independently of total L1 capacity.
    /// Configure before serving requests. Zero means the existing full capacity.
    pub fn configure_cache_entry_limit(&mut self,bytes:u64){
        self.cache_entry_limit=if bytes==0{self.cache_capacity}else{bytes.min(self.cache_capacity)};
    }
    /// Configure before sharing Store. In read-fill mode new blind writes
    /// do not allocate L1; already-cached keys still publish after commit.
    pub fn configure_cache_write_allocate(&mut self,enabled:bool){
        self.cache_write_allocate=enabled;
    }
    fn admit_cache(&self,key:&[u8],entry:&Entry)->bool {
        self.storage_failure_reason().is_none() && !self.pressure.under_pressure() && entry.live(now_ms()) &&
            (key.len().saturating_add(entry.value.len()).saturating_add(128) as u64)<=self.cache_entry_limit
    }
    #[cfg(test)]
    fn promote(&self,key:&[u8],entry:&Arc<Entry>) {
        if let Some(cache)=&self.cache {
            let _gate=self.cache_admission.read().unwrap_or_else(|e|e.into_inner());
            if self.admit_cache(key,entry) {cache.insert(key.to_vec(),entry.clone());}
            else {self.metrics.l1_admission_skips.fetch_add(1,Ordering::Relaxed);}
        }
    }
    // GET borrows a cold entry directly. Clone its immutable Bytes and
    // allocate an Arc only when cache admission is actually attempted.
    fn promote_borrowed(&self,key:&[u8],entry:&Entry){
        if let Some(cache)=&self.cache{
            let _gate=self.cache_admission.read().unwrap_or_else(|e|e.into_inner());
            if self.admit_cache(key,entry){cache.insert(key.to_vec(),Arc::new(entry.clone()));}
            else{self.metrics.l1_admission_skips.fetch_add(1,Ordering::Relaxed);}
        }
    }
    // Owned cold read: allocate an Arc only if L1 actually accepts it.
    fn promote_owned(&self,key:&[u8],entry:Entry){
        if let Some(cache)=&self.cache{
            let _gate=self.cache_admission.read().unwrap_or_else(|e|e.into_inner());
            if self.admit_cache(key,&entry){cache.insert(key.to_vec(),Arc::new(entry));}
            else{self.metrics.l1_admission_skips.fetch_add(1,Ordering::Relaxed);}
        }
    }
    // Must be called under the affected shard locks, after durable commit.
    // A skipped replacement must invalidate the previous cached value.
    fn publish(&self,key:Vec<u8>,entry:Option<Entry>) {
        if let Some(cache)=&self.cache {
            let _gate=self.cache_admission.read().unwrap_or_else(|e|e.into_inner());
            match entry {
                Some(e) if self.admit_cache(&key,&e) && (self.cache_write_allocate || cache.contains_key(&key))=>cache.insert(key,Arc::new(e)),
                Some(_)=>{cache.invalidate(&key);self.metrics.l1_admission_skips.fetch_add(1,Ordering::Relaxed);}
                None=>cache.invalidate(&key)
            }
        }
    }
    // All changed entries, TTL index and logical quota are committed together.
    // Callers hold the affected shard locks until cache publication completes.
    fn mutate(&self,tx:&B::Tx,changes:&BTreeMap<Vec<u8>,Option<Entry>>)->Result<()> {
        self.require_applied(tx.stage(self.quota,changes))
    }
    fn require_applied(&self,result:Result<Stage>)->Result<()>{
        match self.precommit(result)? {
            Stage::Applied=>Ok(()),
            Stage::QuotaRejected=>{self.metrics.rejected.fetch_add(1,Ordering::Relaxed);bail!("logical disk quota exceeded")}
        }
    }
    // Plan a bounded allkeys eviction inside the same transaction as the
    // incoming write. Victims are chosen in storage order, not advertised as LRU.
    // Incoming keys are protected; failed admissions roll back all victims.
    fn plan_evictions(&self, tx:&B::Tx, changes:&mut BTreeMap<Vec<u8>,Option<Entry>>) -> Result<usize> {
        if !self.eviction || !changes.values().any(Option::is_some) { return Ok(0); }
        let projection=self.precommit(tx.project(changes))?;
        let mut total=projection.after;
        if projection.fits(self.quota){return Ok(0);}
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
            let mut heap:BinaryHeap<(u16,u64,Vec<u8>,u64)>=BinaryHeap::with_capacity(256);
            let mut cursor=self.eviction_cursor.lock().map_err(|_|anyhow!("eviction cursor poisoned"))?;
            let (next,scanned)=self.precommit(tx.visit_window(cursor.as_deref(),4096,|key,value|{
                if changes.contains_key(key){return Ok(());}
                let expiry=value.expires_ms;
                let hash=self.key_hash(key);
                let score=if expiry.is_some_and(|ts|ts<=now){0}else{1+u16::from(frequency.estimate(hash))};
                let size=value.logical_bytes;
                if heap.len()<256 {
                    heap.push((score,hash,key.to_vec(),size));
                } else if heap.peek().is_some_and(|worst| (score,hash,key)<(worst.0,worst.1,worst.2.as_slice())) {
                    // Reuse the rejected candidate's key allocation.
                    // PeekMut restores heap order on drop.
                    let mut worst=heap.peek_mut().expect("bounded heap nonempty");
                    worst.0=score;worst.1=hash;
                    worst.2.clear();worst.2.extend_from_slice(key);
                    worst.3=size;
                }
                Ok(())
            }))?;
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
            // Storage-order selection does not need to inspect later rows
            // once the target or victim cap is reached. LFU above must still
            // inspect its entire bounded window to rank candidates.
            self.precommit(tx.visit_window_until(None,4096,|key,meta|{
                if changes.contains_key(key){return Ok(true);}
                total=total.checked_sub(meta.logical_bytes).ok_or_else(||anyhow!("quota underflow"))?;
                changes.insert(key.to_vec(),None);victims+=1;
                Ok(total>self.quota&&victims<256)
            }))?;
        }
        if total>self.quota {
            self.metrics.rejected.fetch_add(1,Ordering::Relaxed);
            bail!("logical disk quota exceeded; eviction budget exhausted");
        }
        Ok(victims)
    }
    // One replacement without eviction does not need an owned key or a
    // mutation map. Reuse the backend's single-entry staging contract.
    // The caller retains the affected shard(s) through publication.
    fn commit_entry(&self,key:&[u8],entry:Entry)->Result<()>{
        if self.eviction{
            return self.commit_changes(BTreeMap::from([(key.to_vec(),Some(entry))]));
        }
        self.ensure_healthy()?;
        let _writer=self.lock_writer()?;
        self.ensure_healthy()?;
        self.guard_unguarded_growth()?;
        self.guard_physical_growth()?;
        self.guard_disk_growth(entry.size(key))?;
        let tx=self.precommit(self.db.begin())?;
        self.require_applied(tx.stage_entry(self.quota,key,&entry))?;
        self.commit_measured(tx)?;
        if self.cache.is_some(){self.publish(key.to_vec(),Some(entry));}
        Ok(())
    }
    fn commit_changes(&self, mut changes:BTreeMap<Vec<u8>,Option<Entry>>) -> Result<()> {
        self.ensure_healthy()?;
        if changes.is_empty() {return Ok(());}
        // Lock order is shard(s) -> writer gate -> redb. The gate covers the
        // commit outcome so a new writer cannot pass admission before failure is latched.
        let _writer=self.lock_writer()?;
        self.ensure_healthy()?;
        // Capacity constraints are distinct from identity. Deletion remains
        // available under low space/high-water, but must never acknowledge
        // a mutation on an inode detached from the configured database path.
        let growth=changes.values().any(Option::is_some);
        if growth{
            self.guard_unguarded_growth()?;
            self.guard_physical_growth()?;
        }else{
            self.guard_storage_identity()?;
        }
        if self.disk_reserve_bytes>0 && growth {
            let incoming=changes.iter().try_fold(0u64,|sum,(k,e)|sum.checked_add(e.as_ref().map_or(0,|e|e.size(k))).ok_or_else(||anyhow!("incoming size overflow")))?;
            self.guard_disk_growth(incoming)?;
        }
        let tx=self.precommit(self.db.begin())?;
        let victims=self.plan_evictions(&tx,&mut changes)?;
        self.mutate(&tx,&changes)?;
        self.commit_measured(tx)?;
        self.metrics.evicted.fetch_add(victims as u64,Ordering::Relaxed);
        for (key,entry) in changes {self.publish(key,entry);}
        Ok(())
    }
    // Read-only operations cannot introduce eviction victims. Do not acquire all
    // shards, even when the eviction policy is enabled. Expired keys are logically
    // absent; physical removal is left to the background cleaner.
    pub fn inspect<T>(&self, key: &[u8], f: impl FnOnce(Option<&Entry>, u64) -> Result<T>) -> Result<T> {
        let _guard=self.lock_shard(self.shard(key))?;
        self.ensure_healthy()?;
        if let Some(entry)=self.cache.as_ref().and_then(|cache|cache.get(key)){
            self.metrics.hits.fetch_add(1,Ordering::Relaxed);
            let now=now_ms();
            let live=entry.live(now);
            if live{self.record_access(key);}
            let result=f(live.then_some(entry.as_ref()),now)?;
            self.ensure_healthy()?;
            return Ok(result);
        }
        self.metrics.misses.fetch_add(1,Ordering::Relaxed);
        // The cold entry is owned by this inspection, even in hybrid mode.
        // Avoid an Arc for disk-only, oversized or pressure-blocked reads.
        let entry=self.db.read_live(key,now_ms())?;
        if let Some(e)=entry.as_ref().filter(|e|e.live(now_ms())){
            self.record_access(key);
            self.promote_borrowed(key,e);
        }
        let now=now_ms();
        let result=f(entry.as_ref().filter(|e|e.live(now)),now)?;
        // Another shard may have latched a fatal error while this read ran.
        // Recheck before returning success; this is not an atomic wire ACK.
        self.ensure_healthy()?;
        Ok(result)
    }
    /// Caller holds the key shard (and all shards when required by eviction).
    /// Raw metadata includes expired rows so mutation cleanup can distinguish
    /// physical presence from logical absence. No payload promotion.
    fn read_metadata(&self,key:&[u8])->Result<Option<EntryMeta>>{
        self.ensure_healthy()?;
        self.metrics.metadata_reads.fetch_add(1,Ordering::Relaxed);
        if let Some(e)=self.cache.as_ref().and_then(|c|c.get(key)){
            Ok(Some(EntryMeta{expires_ms:e.expires_ms,logical_bytes:e.size(key)}))
        }else{
            self.metrics.metadata_disk_reads.fetch_add(1,Ordering::Relaxed);
            self.db.read_meta(key)
        }
    }
    /// TYPE/TTL/PTTL should never allocate a cold value or promote it to L1.
    pub fn inspect_meta<T>(&self,key:&[u8],f:impl FnOnce(Option<EntryMeta>,u64)->Result<T>)->Result<T>{
        let _guard=self.lock_shard(self.shard(key))?;
        let meta=self.read_metadata(key)?;
        let now=now_ms();
        let live=meta.filter(|e|e.live(now));
        if live.is_some(){self.record_access(key);}
        let result=f(live,now)?;
        self.ensure_healthy()?;
        Ok(result)
    }
    pub fn apply_meta<T>(&self,key:&[u8],f:impl FnOnce(Option<EntryMeta>,u64)->Result<Change<T>>)->Result<T>{
        let _guards=self.lock_for_mutation([key])?;
        self.metrics.metadata_mutations.fetch_add(1,Ordering::Relaxed);
        let old=self.read_metadata(key)?;
        let now=now_ms();
        let live=old.filter(|e|e.live(now));
        if live.is_some(){self.record_access(key);}
        let change=f(live,now)?;
        self.finish_change(key,old,now,change)
    }
    pub fn apply<T>(&self, key: &[u8], f: impl FnOnce(Option<&Entry>, u64) -> Result<Change<T>>) -> Result<T> {
        let _guard=self.lock_for_mutation([key])?;
        self.ensure_healthy()?;
        // Use one command time under the mutation lock for both the storage
        // snapshot and callback. Retain expired metadata without allocating
        // expired values, and borrow live cold values rather than an Arc.
        let now=now_ms();
        if let Some(old)=self.cache.as_ref().and_then(|c|c.get(key)){
            self.metrics.hits.fetch_add(1,Ordering::Relaxed);
            let live=old.live(now);
            if live{self.record_access(key);}
            let meta=EntryMeta{expires_ms:old.expires_ms,logical_bytes:old.size(key)};
            let change=f(live.then_some(old.as_ref()),now)?;
            return self.finish_change(key,Some(meta),now,change);
        }
        self.metrics.misses.fetch_add(1,Ordering::Relaxed);
        let (meta,old)=self.db.read_for_mutation(key,now)?;
        if let Some(entry)=old.as_ref(){
            self.record_access(key);
            self.promote_borrowed(key,entry);
        }
        let change=f(old.as_ref(),now)?;
        self.finish_change(key,meta,now,change)
    }
    // Both payload and metadata mutation paths share the same commit and
    // expired-row cleanup policy. Caller retains mutation locks throughout.
    fn finish_change<T>(&self,key:&[u8],old:Option<EntryMeta>,now:u64,change:Change<T>)->Result<T>{
        // A callback can span a concurrent fatal failure, even if it
        // ultimately requests no write. Recheck before returning success.
        self.ensure_healthy()?;
        let expired=old.is_some_and(|e|!e.live(now));
        match change {
            Change::Keep(result) if !expired => Ok(result),
            Change::Keep(result)|Change::Delete(result) => {
                if old.is_some() { self.commit_changes(BTreeMap::from([(key.to_vec(),None)]))?; }
                if expired {self.metrics.expired.fetch_add(1,Ordering::Relaxed);}
                Ok(result)
            }
            Change::Put(entry,result) => { self.commit_entry(key,entry)?; Ok(result) }
            Change::SetExpiry(expiry,result)=>{
                let expected=old.filter(|e|e.live(now)).ok_or_else(||anyhow!("expiry mutation requires live entry"))?;
                self.commit_expiry(key,expected,expiry)?;
                Ok(result)
            }
        }
    }
    fn commit_expiry(&self,key:&[u8],expected:EntryMeta,expiry:Option<u64>)->Result<()>{
        let _writer=self.lock_writer()?;
        self.ensure_healthy()?;
        // Preserve the same physical admission policy as a full replacement.
        // Logical size never increases, so no quota eviction is necessary.
        self.guard_unguarded_growth()?;
        self.guard_physical_growth()?;
        self.guard_disk_growth(expected.logical_bytes)?;
        let tx=self.precommit(self.db.begin_expiry(key,expected,expiry))?;
        self.commit_measured(tx)?;
        self.metrics.expiry_only_commits.fetch_add(1,Ordering::Relaxed);
        // Never materialize a cold payload just to publish TTL. Existing
        // resident entries share their immutable Bytes with the replacement.
        if let Some(cache)=&self.cache{
            if let Some(old)=cache.get(key){
                let mut entry=old.as_ref().clone();
                entry.expires_ms=expiry;
                self.publish(key.to_vec(),Some(entry));
            }
        }
        Ok(())
    }
    pub fn mget(&self, keys:&[impl AsRef<[u8]>]) -> Result<Vec<Option<Bytes>>> {
        let _guards=self.lock_keys(keys.iter().map(|k|k.as_ref()))?;
        self.ensure_healthy()?;
        let now=now_ms();
        if self.cache.is_none(){
            // No hit/miss partition, position vector or initialized output
            // buffer is needed when every request goes to disk. Preserve
            // the same snapshot and per-occurrence response accounting.
            if keys.is_empty(){return Ok(Vec::new());}
            if keys.len()==1{return self.mget_disk(&[keys[0].as_ref()],now);}
            let borrowed:Vec<&[u8]>=keys.iter().map(|k|k.as_ref()).collect();
            return self.mget_disk(&borrowed,now);
        }
        let mut result=vec![None;keys.len()];
        let mut missing=Vec::new();
        let mut positions=Vec::new();
        let mut remaining=MAX_RESPONSE;
        // All affected shards remain locked through the disk snapshot and
        // cache publication. Account repeated keys for every wire occurrence.
        for (i,k) in keys.iter().enumerate(){
            let key=k.as_ref();
            if let Some(e)=self.cache.as_ref().and_then(|c|c.get(key)){
                self.metrics.hits.fetch_add(1,Ordering::Relaxed);
                if e.live(now){
                    remaining=remaining.checked_sub(e.value.len()).ok_or_else(||anyhow!("response too large"))?;
                    self.record_access(key);
                    result[i]=Some(e.value.clone());
                }
            }else{
                self.metrics.misses.fetch_add(1,Ordering::Relaxed);
                missing.push(key);positions.push(i);
            }
        }
        if !missing.is_empty(){
            self.metrics.mget_disk_batches.fetch_add(1,Ordering::Relaxed);
            self.metrics.mget_disk_keys.fetch_add(missing.len() as u64,Ordering::Relaxed);
            let entries=self.db.read_live_many(&missing,now,remaining)?;
            anyhow::ensure!(entries.len()==missing.len(),"invalid backend response length");
            // Backend accounts every wire occurrence, including duplicates.
            // Promote a cold key at most once per successful response.
            let mut promoted=BTreeSet::<&[u8]>::new();
            let multiple=missing.len()>1;
            for ((key,i),entry) in missing.into_iter().zip(positions).zip(entries){
                if let Some(entry)=entry{
                    self.record_access(key);
                    if !multiple || promoted.insert(key){
                        result[i]=Some(entry.value.clone());
                        self.promote_owned(key,entry);
                    }else{
                        result[i]=Some(entry.value);
                    }
                }
            }
        }
        self.ensure_healthy()?;
        Ok(result)
    }
    // Caller retains all affected shards and has checked the failure latch.
    fn mget_disk(&self,keys:&[&[u8]],now:u64)->Result<Vec<Option<Bytes>>>{
        let n=keys.len() as u64;
        self.metrics.misses.fetch_add(n,Ordering::Relaxed);
        self.metrics.mget_disk_batches.fetch_add(1,Ordering::Relaxed);
        self.metrics.mget_disk_keys.fetch_add(n,Ordering::Relaxed);
        let entries=self.db.read_live_many(keys,now,MAX_RESPONSE)?;
        anyhow::ensure!(entries.len()==keys.len(),"invalid backend response length");
        let result=keys.iter().zip(entries).map(|(key,entry)|entry.map(|e|{
            self.record_access(key);
            e.value
        })).collect();
        self.ensure_healthy()?;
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
        self.guard_unguarded_growth()?;
        if self.disk_reserve_bytes>0 {
            let incoming=requests.iter().try_fold(0u64,|sum,(k,v)|sum.checked_add((k.len()+v.len()+8) as u64).ok_or_else(||anyhow!("incoming size overflow")))?;
            self.guard_disk_growth(incoming)?;
        }
        let tx=self.precommit(self.db.begin())?;
        let mut results=Vec::with_capacity(requests.len());
        // Borrow keys until final publication; a disk-only store has no
        // publication map entries to retain.
        let mut publish:BTreeMap<&[u8],Entry>=BTreeMap::new();
        let mut accepted=0u64;
        for (key,value) in requests {
            let entry=Entry{value:value.clone(),expires_ms:None};
            // Stage already projects quota before mutation. Avoid a second
            // read of entry metadata and quota for each request in the group.
            match self.precommit(tx.stage_entry(self.quota,key,&entry))? {
                Stage::Applied=>{},
                Stage::QuotaRejected=>{
                    self.metrics.rejected.fetch_add(1,Ordering::Relaxed);
                    self.metrics.group_rejections.fetch_add(1,Ordering::Relaxed);
                    results.push(false);
                    continue;
                }
            }
            if self.cache.is_some(){publish.insert(key.as_slice(),entry);}
            accepted+=1;
            results.push(true);
        }
        if accepted>0 {
            self.commit_measured(tx)?;
            // Hold every affected shard until the final value is published.
            for (key,entry) in publish {self.publish(key.to_vec(),Some(entry));}
            self.metrics.group_commits.fetch_add(1,Ordering::Relaxed);
            self.metrics.group_writes.fetch_add(accepted,Ordering::Relaxed);
        }
        Ok(results)
    }
    pub fn mset(&self, pairs:&[impl AsRef<[u8]>]) -> Result<()> {
        if pairs.is_empty() || pairs.len()%2!=0 {bail!("invalid key/value pairs");}
        self.ensure_healthy()?;
        // Direct Engine callers must obey the same per-argument limits as
        // RESP commands. Validate even superseded duplicates, before
        // acquiring mutation locks or copying any retained payload.
        for pair in pairs.chunks_exact(2){
            if pair[0].as_ref().len()>4096 || pair[1].as_ref().len()>4*1024*1024{
                bail!("key or value too large");
            }
        }
        // Unconditional writes have no dependency on old values. Prepare
        // detached request payloads before taking any shard lock, so a
        // large memcpy cannot delay unrelated readers on the same shard.
        if pairs.len()==2{
            let key=pairs[0].as_ref();
            let entry=Entry{value:Bytes::copy_from_slice(pairs[1].as_ref()),expires_ms:None};
            let _guards=self.lock_for_mutation([key])?;
            return self.commit_entry(key,entry);
        }
        // Walk backwards and allocate a detached payload only for the final
        // occurrence of each key. Earlier duplicate values cannot become
        // visible; do not copy them or retain their request buffer.
        let mut changes=BTreeMap::new();
        for p in pairs.chunks_exact(2).rev(){
            changes.entry(p[0].as_ref().to_vec()).or_insert_with(||Some(Entry{
                value:Bytes::copy_from_slice(p[1].as_ref()),expires_ms:None,
            }));
        }
        // The mask is derived from final distinct keys without retaining a
        // borrow of the map. Eviction still acquires every shard. Recheck
        // health on admission; quota, TTL and commit remain under locks.
        let mask=if self.eviction{u64::MAX}else{
            changes.keys().fold(0u64,|mask,key|mask|(1u64<<self.shard(key)))
        };
        let _guards=self.lock_mask(mask)?;
        self.commit_changes(changes)
    }
    pub fn count_keys(&self, keys:&[impl AsRef<[u8]>], delete:bool) -> Result<i64> {
        let _guards=self.lock_keys(keys.iter().map(|k|k.as_ref()))?;
        self.ensure_healthy()?;
        let (count,changes)=self.db.count_keys(keys,delete,now_ms())?;
        if delete {self.commit_changes(changes)?;}else{self.ensure_healthy()?;}
        Ok(count)
    }
    // Read a bounded number of candidates from the ordered disk TTL index, then
    // recheck under key locks so concurrent SET/PERSIST cannot be deleted.
    pub fn cleanup_expired(&self, limit:usize) -> Result<usize> {
        self.ensure_healthy()?;
        anyhow::ensure!(limit<=TTL_CLEANUP_MAX_CANDIDATES,"expiry batch too large");
        if limit==0{return Ok(0);}
        if let Some(f)=&self.frequency {f.age_if_due();}
        let now=now_ms();
        let keys=self.db.expiry_candidates(now,limit)?;
        // Lock affected shards in sorted order and batch deletes in one transaction.
        let _guards=self.lock_keys(keys.iter().map(|(_,key)|key.as_slice()))?;
        if keys.is_empty() {self.ensure_healthy()?;return Ok(0);}
        let now=now_ms();
        // Lock order is shard(s) -> writer gate -> redb. The gate covers the
        // commit outcome so a new writer cannot pass admission before failure is latched.
        let _writer=self.lock_writer()?;
        self.ensure_healthy()?;
        // Expiry removal is a write too. Keep low-space recovery available,
        // but do not mutate a renamed/replaced database.
        self.guard_storage_identity()?;
        let tx=self.precommit(self.db.begin())?;
        let (deleted,dirty)=self.precommit(tx.prune_expired_bounded(self.quota,&keys,now,TTL_CLEANUP_BYTES))?;
        if !dirty {self.ensure_healthy()?;return Ok(0);}
        self.commit_measured(tx)?;
        if let Some(cache)=&self.cache {
            for key in &deleted {cache.invalidate(key);}
        }
        let count=deleted.len();
        self.metrics.expired.fetch_add(count as u64,Ordering::Relaxed); Ok(count)
    }
    pub fn configure_request_budget(&self,slots:usize,planned:usize,budget:usize){
        self.metrics.request_slot_limit.store(slots as u64,Ordering::Relaxed);
        self.metrics.planned_memory_mb.store(planned as u64,Ordering::Relaxed);
        self.metrics.memory_budget_mb.store(budget as u64,Ordering::Relaxed);
    }
    pub fn configure_connection_limit(&self,limit:usize){self.metrics.connection_limit.store(limit as u64,Ordering::Relaxed);}
    pub fn note_connection_acquire(&self){
        let n=self.metrics.active_connections.fetch_add(1,Ordering::Relaxed)+1;
        self.metrics.connection_peak.fetch_max(n,Ordering::Relaxed);
    }
    pub fn note_connection_release(&self){self.metrics.active_connections.fetch_sub(1,Ordering::Relaxed);}
    pub fn note_connection_rejection(&self){self.metrics.connection_admission_rejections.fetch_add(1,Ordering::Relaxed);}
    pub fn note_worker_rejection(&self){self.metrics.worker_admission_rejections.fetch_add(1,Ordering::Relaxed);}
    pub fn note_request_acquire(&self){
        let n=self.metrics.active_request_slots.fetch_add(1,Ordering::Relaxed)+1;
        self.metrics.active_request_peak.fetch_max(n,Ordering::Relaxed);
    }
    pub fn note_request_release(&self){self.metrics.active_request_slots.fetch_sub(1,Ordering::Relaxed);}
    pub fn note_auth_failure(&self,close:bool){
        self.metrics.auth_failures.fetch_add(1,Ordering::Relaxed);
        if close{self.metrics.auth_limit_disconnects.fetch_add(1,Ordering::Relaxed);}
    }
    pub fn note_auth_timeout(&self){self.metrics.auth_timeout_disconnects.fetch_add(1,Ordering::Relaxed);}
    pub fn note_response_timeout(&self){self.metrics.response_timeouts.fetch_add(1,Ordering::Relaxed);}
    pub fn note_request_rejection(&self){self.metrics.request_admission_rejections.fetch_add(1,Ordering::Relaxed);}
    pub fn note_group_admission_rejection(&self){
        self.metrics.group_admission_rejections.fetch_add(1,Ordering::Relaxed);
    }
    pub fn note_group_dispatch(&self,n:usize,wait_ns:u64,max_ns:u64){
        self.metrics.group_dispatched.fetch_add(1,Ordering::Relaxed);
        self.metrics.group_dispatch_requests.fetch_add(n as u64,Ordering::Relaxed);
        if n==1{self.metrics.group_singletons.fetch_add(1,Ordering::Relaxed);}
        self.metrics.group_queue_wait_ns.fetch_add(wait_ns,Ordering::Relaxed);
        self.metrics.group_queue_wait_max_ns.fetch_max(max_ns,Ordering::Relaxed);
    }
    /// Cheap operational readiness, not a full integrity scan or promise
    /// that an arbitrary future write will fit. Never clear the uncertain latch.
    pub fn readiness(&self)->Option<&'static str>{
        if let Some(reason)=self.storage_failure_reason(){return Some(reason);}
        if self.pressure.under_pressure(){return Some("memory_pressure");}
        let physical=match self.storage_metadata(){Ok(m)=>m.len(),Err(_)=>return Some("storage_identity_unavailable")};
        if self.physical_high_water>0&&physical>=self.physical_high_water{return Some("physical_high_water");}
        if self.disk_reserve_bytes>0{
            match self.storage_space(){
                Ok(space) if space.admits(self.disk_reserve_bytes,0)=>{},
                Ok(_)=>return Some("disk_reserve"),
                Err(_)=>return Some("disk_space_unavailable"),
            }
        }
        if self.db.logical_bytes().is_err(){return Some("storage_metadata_unavailable");}
        if let Some(reason)=self.storage_failure_reason(){return Some(reason);}
        if self.pressure.under_pressure(){return Some("memory_pressure");}
        None
    }
    pub fn prometheus(&self) -> Result<String> {
        let info=String::from_utf8(self.info_snapshot(false)?)?;
        let mut out=String::new();
        for (key,kind,suffix) in [
            ("storage_format_version","gauge",""),("storage_chunk_bytes","gauge",""),("logical_bytes","gauge",""),("logical_quota_bytes","gauge",""),("page_cache_configured_bytes","gauge",""),("page_cache_metrics_available","gauge",""),("page_cache_evictions","counter","_total"),
            ("storage_identity_valid","gauge",""),("storage_logical_sample_valid","gauge",""),("physical_file_bytes","gauge",""),("physical_high_water_bytes","gauge",""),("disk_reserve_bytes","gauge",""),("disk_space_valid","gauge",""),("disk_available_bytes","gauge",""),("disk_total_bytes","gauge",""),("disk_reserve_rejections","counter","_total"),("disk_sample_errors","counter","_total"),
            ("active_connections","gauge",""),("connection_peak","gauge",""),("connection_limit","gauge",""),("connection_admission_rejections","counter","_total"),("worker_admission_rejections","counter","_total"),
            ("active_request_slots","gauge",""),("active_request_peak","gauge",""),("request_slot_limit","gauge",""),("request_admission_rejections","counter","_total"),("response_timeouts","counter","_total"),("auth_failures","counter","_total"),("auth_limit_disconnects","counter","_total"),("auth_timeout_disconnects","counter","_total"),("planned_memory_mb","gauge",""),("memory_budget_mb","gauge",""),
            ("l1_entries","gauge",""),("l1_weighted_bytes","gauge",""),("l1_capacity_bytes","gauge",""),("l1_entry_limit_bytes","gauge",""),("l1_write_allocate","gauge",""),("l1_pressure_sweeps","counter","_total"),("l1_admission_skips","counter","_total"),
            ("l1_hits","counter","_total"),("l1_misses","counter","_total"),("metadata_reads","counter","_total"),("metadata_disk_reads","counter","_total"),("metadata_mutations","counter","_total"),("expiry_only_commits","counter","_total"),("mget_disk_batches","counter","_total"),("mget_disk_keys","counter","_total"),
            ("expired_keys","counter","_total"),("quota_rejections","counter","_total"),
            ("evicted_keys","counter","_total"),("physical_rejections","counter","_total"),
            ("storage_commit_uncertain","gauge",""),("storage_shard_failed","gauge",""),("memory_pressure_enabled","gauge",""),
            ("memory_pressure_valid","gauge",""),("memory_pressure_blocked","gauge",""),
            ("memory_sample_bytes","gauge",""),("memory_high_bytes","gauge",""),("memory_low_bytes","gauge",""),
            ("memory_pressure_rejections","counter","_total"),("memory_sample_errors","counter","_total"),
            ("lfu_tracking_bytes","gauge",""),("lfu_scanned","counter","_total"),("lfu_windows","counter","_total"),
            ("writer_acquires","counter","_total"),("writer_wait_ns","counter","_total"),("writer_wait_max_ns","gauge",""),
            ("commit_attempts","counter","_total"),("commit_errors","counter","_total"),("precommit_errors","counter","_total"),("commit_ns","counter","_total"),("commit_max_ns","gauge",""),
            ("group_commits","counter","_total"),("group_writes","counter","_total"),("group_rejections","counter","_total"),
            ("group_admission_rejections","counter","_total"),("group_dispatched","counter","_total"),("group_dispatch_requests","counter","_total"),("group_singletons","counter","_total"),("group_queue_wait_ns","counter","_total"),("group_queue_wait_max_ns","gauge",""),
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
        self.info_snapshot(true)
    }
    // INFO preserves its strict storage snapshot contract. Monitoring must
    // remain useful during identity/metadata failure: expose validity and
    // omit unavailable measurements, never substitute a successful zero.
    fn info_snapshot(&self,strict:bool) -> Result<Vec<u8>> {
        let logical=self.db.logical_bytes();
        let physical=self.storage_metadata().map(|m|m.len());
        let (used,physical)=if strict{
            (Some(logical?),Some(physical?))
        }else{
            (logical.ok(),physical.ok())
        };
        let (entries,weight)=self.cache.as_ref().map(|c|(c.entry_count(),c.weighted_size())).unwrap_or((0,0));
        let mut output=format!("# Server\r\nrustcache_version:{}\r\n# Storage\r\n",env!("CARGO_PKG_VERSION"));
        if let Some(used)=used{output.push_str(&format!("logical_bytes:{used}\r\n"));}
        if let Some(physical)=physical{output.push_str(&format!("physical_file_bytes:{physical}\r\n"));}
        output.push_str(&format!("storage_identity_valid:{}\r\nstorage_logical_sample_valid:{}\r\nlogical_quota_bytes:{}\r\nphysical_high_water_bytes:{}\r\n# Cache\r\nl1_entries:{entries}\r\nl1_weighted_bytes:{weight}\r\nl1_hits:{}\r\nl1_misses:{}\r\nexpired_keys:{}\r\nquota_rejections:{}\r\nevicted_keys:{}\r\nphysical_rejections:{}\r\n",physical.is_some() as u8,used.is_some() as u8,self.quota,self.physical_high_water,self.metrics.hits.load(Ordering::Relaxed),self.metrics.misses.load(Ordering::Relaxed),self.metrics.expired.load(Ordering::Relaxed),self.metrics.rejected.load(Ordering::Relaxed),self.metrics.evicted.load(Ordering::Relaxed),self.metrics.physical_rejected.load(Ordering::Relaxed)));
        output.push_str(&format!("storage_commit_uncertain:{}\r\n",self.uncertain.load(Ordering::Acquire) as u8));
        output.push_str(&format!("storage_shard_failed:{}\r\n",self.shard_failed.load(Ordering::Acquire) as u8));
        let sample=self.storage_space().ok();
        output.push_str(&format!("disk_reserve_bytes:{}\r\ndisk_space_valid:{}\r\ndisk_available_bytes:{}\r\ndisk_total_bytes:{}\r\n",self.disk_reserve_bytes,sample.is_some() as u8,sample.map_or(0,|s|s.available_bytes),sample.map_or(0,|s|s.total_bytes)));
        output.push_str(&format!("storage_format_version:{}\r\nstorage_chunk_bytes:{}\r\npage_cache_configured_bytes:{}\r\n",self.storage_format,self.storage_chunk_bytes,self.page_cache_bytes));
        let page_evictions=self.db.page_cache_evictions();
        output.push_str(&format!("page_cache_metrics_available:{}\r\n",page_evictions.is_some() as u8));
        if let Some(n)=page_evictions{output.push_str(&format!("page_cache_evictions:{n}\r\n"));}
        output.push_str(&self.pressure.info());
        output.push_str(&format!("l1_capacity_bytes:{}\r\nl1_entry_limit_bytes:{}\r\nl1_write_allocate:{}\r\n",self.cache_capacity,self.cache_entry_limit,self.cache_write_allocate as u8));
        output.push_str(&format!("lfu_tracking_bytes:{}\r\n",self.frequency.as_ref().map_or(0,Frequency::tracking_bytes)));
        for (name,counter) in [
            ("active_connections",&self.metrics.active_connections),("connection_peak",&self.metrics.connection_peak),("connection_limit",&self.metrics.connection_limit),("connection_admission_rejections",&self.metrics.connection_admission_rejections),("worker_admission_rejections",&self.metrics.worker_admission_rejections),
            ("active_request_slots",&self.metrics.active_request_slots),("active_request_peak",&self.metrics.active_request_peak),("request_slot_limit",&self.metrics.request_slot_limit),("request_admission_rejections",&self.metrics.request_admission_rejections),("response_timeouts",&self.metrics.response_timeouts),("auth_failures",&self.metrics.auth_failures),("auth_limit_disconnects",&self.metrics.auth_limit_disconnects),("auth_timeout_disconnects",&self.metrics.auth_timeout_disconnects),("planned_memory_mb",&self.metrics.planned_memory_mb),("memory_budget_mb",&self.metrics.memory_budget_mb),
            ("disk_reserve_rejections",&self.metrics.disk_reserve_rejections),("disk_sample_errors",&self.metrics.disk_sample_errors),
            ("metadata_reads",&self.metrics.metadata_reads),("metadata_disk_reads",&self.metrics.metadata_disk_reads),("metadata_mutations",&self.metrics.metadata_mutations),("expiry_only_commits",&self.metrics.expiry_only_commits),("mget_disk_batches",&self.metrics.mget_disk_batches),("mget_disk_keys",&self.metrics.mget_disk_keys),
            ("l1_pressure_sweeps",&self.metrics.l1_pressure_sweeps),("l1_admission_skips",&self.metrics.l1_admission_skips),
            ("writer_acquires",&self.metrics.writer_acquires),("writer_wait_ns",&self.metrics.writer_wait_ns),
            ("writer_wait_max_ns",&self.metrics.writer_wait_max_ns),("commit_attempts",&self.metrics.commit_attempts),
            ("commit_errors",&self.metrics.commit_errors),("precommit_errors",&self.metrics.precommit_errors),("commit_ns",&self.metrics.commit_ns),("commit_max_ns",&self.metrics.commit_max_ns),
            ("group_commits",&self.metrics.group_commits),("group_writes",&self.metrics.group_writes),("group_rejections",&self.metrics.group_rejections),
            ("lfu_scanned",&self.metrics.lfu_scanned),("lfu_windows",&self.metrics.lfu_windows),
            ("group_admission_rejections",&self.metrics.group_admission_rejections),("group_dispatched",&self.metrics.group_dispatched),("group_dispatch_requests",&self.metrics.group_dispatch_requests),("group_singletons",&self.metrics.group_singletons),("group_queue_wait_ns",&self.metrics.group_queue_wait_ns),("group_queue_wait_max_ns",&self.metrics.group_queue_wait_max_ns)
        ] {output.push_str(&format!("{name}:{}\r\n",counter.load(Ordering::Relaxed)));}
        Ok(output.into_bytes())
    }
}

#[cfg(test)]
fn page_cache_telemetry_contract<B:Backend>(store:&Store<B>)->Result<()>{
    let before=store.db.page_cache_evictions();
    assert_eq!(before.is_some(),cfg!(feature="page-cache-metrics"));
    let info=String::from_utf8(store.info()?)?;
    assert!(info.contains(&format!("page_cache_metrics_available:{}\r\n",before.is_some() as u8)));
    let metrics=store.prometheus()?;
    assert!(metrics.contains(&format!("rustcache_page_cache_metrics_available {}\n",before.is_some() as u8)));
    assert_eq!(metrics.contains("# TYPE rustcache_page_cache_evictions_total counter\n"),before.is_some());
    // Force a working set larger than the 1 MiB configured page cache.
    let payload=vec![42;512*1024];
    for i in 0..16{
        let key=format!("page:{i:02}");
        store.mset(&[key.as_bytes(),payload.as_slice()])?;
    }
    for i in 0..16{
        let key=format!("page:{i:02}");
        assert_eq!(store.inspect(key.as_bytes(),|e,_|Ok(e.unwrap().value.len()))?,payload.len());
    }
    let after=store.db.page_cache_evictions();
    if let Some(n)=before{
        assert!(after.unwrap()>n,"expected evictions for oversized working set");
        let info=String::from_utf8(store.info()?)?;
        let observed=info.lines().find_map(|line|line.strip_prefix("page_cache_evictions:")).unwrap().parse::<u64>()?;
        assert!(observed>=after.unwrap());
    }else{
        assert!(after.is_none());
        assert!(!String::from_utf8(store.info()?)?.contains("page_cache_evictions:"));
    }
    assert_eq!(store.db.verify()?.entries,16);
    Ok(())
}
#[cfg(all(test,unix))]
fn commit_identity_boundary_contract<B:Backend>(store:Store<B>,path:&std::path::Path,reopen:impl FnOnce()->Result<Store<B>>)->Result<()>{
    store.mset(&[b"k".as_slice(),b"old".as_slice()])?;
    let original=path.with_extension("commit-original");
    let before=store.db.verify()?;
    let attempts=store.metrics.commit_attempts.load(Ordering::Relaxed);
    let errors=store.metrics.commit_errors.load(Ordering::Relaxed);
    let samples=store.metrics.disk_sample_errors.load(Ordering::Relaxed);
    let entry=Entry{value:Bytes::from_static(b"new"),expires_ms:None};
    {
        let _shard=store.lock_shard(store.shard(b"k"))?;
        let _writer=store.lock_writer()?;
        let tx=store.db.begin()?;
        assert_eq!(tx.stage_entry(store.quota,b"k",&entry)?,Stage::Applied);
        std::fs::rename(path,&original)?;
        std::fs::write(path,b"replacement")?;
        assert!(store.commit_measured_with(tx,|_|panic!("detached transaction must not commit")).is_err());
    }
    assert!(!store.commit_outcome_uncertain());
    assert_eq!(store.metrics.commit_attempts.load(Ordering::Relaxed),attempts);
    assert_eq!(store.db.verify()?,before);
    assert_eq!(store.db.read(b"k")?.unwrap().value.as_ref(),b"old");
    assert_eq!(std::fs::read(path)?,b"replacement");
    std::fs::remove_file(path)?;std::fs::rename(&original,path)?;
    {
        let _shard=store.lock_shard(store.shard(b"k"))?;
        let _writer=store.lock_writer()?;
        let tx=store.db.begin()?;
        assert_eq!(tx.stage_entry(store.quota,b"k",&entry)?,Stage::Applied);
        let result=store.commit_measured_with(tx,|tx|{
            tx.commit()?;
            // Deterministic external replacement after actual durable
            // commit, before cache publication or client acknowledgement.
            std::fs::rename(path,&original)?;
            std::fs::write(path,b"replacement")?;
            Ok(())
        });
        assert!(result.unwrap_err().to_string().contains("commit succeeded but storage identity unavailable"));
    }
    assert!(store.commit_outcome_uncertain());
    assert_eq!(store.metrics.commit_attempts.load(Ordering::Relaxed),attempts+1);
    assert_eq!(store.metrics.commit_errors.load(Ordering::Relaxed),errors);
    assert_eq!(store.metrics.disk_sample_errors.load(Ordering::Relaxed),samples+2);
    assert_eq!(store.db.read(b"k")?.unwrap().value.as_ref(),b"new");
    assert_eq!(store.db.verify()?,before);
    assert!(store.inspect(b"k",|_,_|Ok(())).is_err());
    assert_eq!(store.readiness(),Some("storage_commit_uncertain"));
    assert_eq!(std::fs::read(path)?,b"replacement");
    std::fs::remove_file(path)?;std::fs::rename(&original,path)?;
    assert!(store.mset(&[b"k".as_slice(),b"wrong".as_slice()]).is_err());
    drop(store);
    let reopened=reopen()?;
    assert_eq!(reopened.inspect(b"k",|e,_|Ok(e.unwrap().value.clone()))?.as_ref(),b"new");
    assert_eq!(reopened.db.verify()?,before);
    reopened.mset(&[b"k".as_slice(),b"recovered".as_slice()])?;
    Ok(())
}
#[cfg(all(test,unix))]
fn unguarded_growth_identity_contract<B:Backend>(store:&Store<B>,path:&std::path::Path)->Result<()>{
    store.mset(&[b"k".as_slice(),b"old".as_slice(),b"delete".as_slice(),b"old".as_slice()])?;
    store.apply(b"expired",|_,_|Ok(Change::Put(Entry{value:Bytes::from_static(b"old"),expires_ms:Some(1)},())))?;
    let original=path.with_extension("original");
    let commits=store.metrics.commit_attempts.load(Ordering::Relaxed);
    let errors=store.metrics.disk_sample_errors.load(Ordering::Relaxed);
    std::fs::rename(path,&original)?;
    // Test both a missing pathname and a replacement with another inode.
    for replacement in [false,true]{
        if replacement{std::fs::write(path,b"unrelated")?;}
        assert!(store.mset(&[b"k".as_slice(),b"wrong".as_slice()]).is_err());
        assert!(store.group_set(&[(b"k".to_vec(),Bytes::from_static(b"wrong"))]).is_err());
        assert!(store.apply_meta(b"k",|_,now|Ok(Change::SetExpiry(Some(now+60000),()))).is_err());
        assert!(store.count_keys(&[b"delete"],true).is_err());
        assert!(store.apply_meta(b"delete",|_,_|Ok(Change::Delete(()))).is_err());
        assert!(store.cleanup_expired(8).is_err());
        assert_eq!(store.metrics.commit_attempts.load(Ordering::Relaxed),commits);
        // Reads still use the original handle for diagnostics; no mutation
        // may be acknowledged on either the detached or replacement inode.
        assert_eq!(store.inspect(b"k",|e,_|Ok(e.unwrap().value.clone()))?.as_ref(),b"old");
        assert_eq!(store.inspect(b"delete",|e,_|Ok(e.unwrap().value.clone()))?.as_ref(),b"old");
        assert_eq!(store.db.verify()?.entries,3);
        assert_eq!(store.db.verify()?.ttl_entries,1);
    }
    assert_eq!(store.metrics.disk_sample_errors.load(Ordering::Relaxed),errors+12);
    assert!(!store.uncertain.load(Ordering::Acquire));
    assert_eq!(std::fs::read(path)?,b"unrelated");
    std::fs::remove_file(path)?;
    std::fs::rename(original,path)?;
    assert_eq!(store.count_keys(&[b"delete"],true)?,1);
    assert_eq!(store.cleanup_expired(8)?,1);
    store.mset(&[b"k".as_slice(),b"restored".as_slice()])?;
    assert_eq!(store.group_set(&[(b"g".to_vec(),Bytes::from_static(b"group"))])?,vec![true]);
    store.apply_meta(b"k",|_,now|Ok(Change::SetExpiry(Some(now+60000),())))?;
    assert_eq!(store.db.verify()?.entries,2);
    assert_eq!(store.db.verify()?.ttl_entries,1);
    Ok(())
}
#[cfg(test)]
fn precommit_failure_contract<B:Backend>(store:&Store<B>)->Result<()>{
    store.mset(&[b"k".as_slice(),b"old".as_slice()])?;
    let commits=store.metrics.commit_attempts.load(Ordering::Relaxed);
    let before=store.db.verify()?;
    assert!(store.mset(&[b"big".as_slice(),vec![0;1024].as_slice()]).is_err());
    assert_eq!(store.metrics.precommit_errors.load(Ordering::Relaxed),0);
    assert!(store.apply_meta(b"k",|_,_|Ok(Change::SetExpiry(Some(0),()))).is_err());
    assert!(store.apply_meta(b"k",|_,_|Ok(Change::Put(Entry{value:Bytes::from_static(b"bad"),expires_ms:Some(0)},()))).is_err());
    assert_eq!(store.metrics.precommit_errors.load(Ordering::Relaxed),2);
    assert_eq!(store.metrics.commit_errors.load(Ordering::Relaxed),0);
    assert_eq!(store.metrics.commit_attempts.load(Ordering::Relaxed),commits);
    assert!(!store.uncertain.load(Ordering::Acquire));
    assert_eq!(store.db.verify()?,before);
    assert_eq!(store.inspect(b"k",|e,_|Ok(e.unwrap().value.clone()))?.as_ref(),b"old");
    assert!(String::from_utf8(store.info()?)?.contains("precommit_errors:2"));
    assert!(store.prometheus()?.contains("rustcache_precommit_errors_total 2"));
    store.mset(&[b"k".as_slice(),b"new".as_slice()])?;
    assert_eq!(store.inspect(b"k",|e,_|Ok(e.unwrap().value.clone()))?.as_ref(),b"new");
    Ok(())
}
#[cfg(test)]
fn bounded_ttl_cleanup_contract<B:Backend>(store:&Store<B>)->Result<()>{
    let value=Bytes::from(vec![42;4*1024*1024]);
    let entry=Entry{value:value.clone(),expires_ms:Some(1)};
    // Seed nine maximum-sized expired entries in independent transactions.
    for i in 0..9{
        let key=format!("expired:{i}");
        let tx=store.db.begin()?;
        assert_eq!(tx.stage_entry(store.quota,key.as_bytes(),&entry)?,Stage::Applied);
        tx.commit()?;
    }
    store.mset(&[b"live".as_slice(),b"keep".as_slice()])?;
    let before=store.db.verify()?;
    let commits=store.metrics.commit_attempts.load(Ordering::Relaxed);
    assert_eq!(before.ttl_entries,9);
    let errors=store.metrics.precommit_errors.load(Ordering::Relaxed);
    let writers=store.metrics.writer_acquires.load(Ordering::Relaxed);
    // Reject the requested size, not just the number of rows that happen
    // to exist. Invalid or disabled cleanup must not stage a transaction.
    for limit in [TTL_CLEANUP_MAX_CANDIDATES+1,usize::MAX]{
        assert!(store.cleanup_expired(limit).unwrap_err().to_string().contains("expiry batch too large"));
    }
    assert_eq!(store.cleanup_expired(0)?,0);
    assert_eq!(store.db.verify()?,before);
    assert_eq!(store.metrics.commit_attempts.load(Ordering::Relaxed),commits);
    assert_eq!(store.metrics.writer_acquires.load(Ordering::Relaxed),writers);
    assert_eq!(store.metrics.precommit_errors.load(Ordering::Relaxed),errors);
    assert_eq!(store.metrics.expired.load(Ordering::Relaxed),0);
    assert_eq!(store.cleanup_expired(TTL_CLEANUP_MAX_CANDIDATES)?,7);
    let middle=store.db.verify()?;
    assert_eq!(middle.ttl_entries,2);
    assert_eq!(middle.entries,3);
    assert!(before.logical_bytes-middle.logical_bytes<=TTL_CLEANUP_BYTES);
    assert_eq!(store.db.expiry_candidates(now_ms(),4096)?,vec![(1,b"expired:7".to_vec()),(1,b"expired:8".to_vec())]);
    assert_eq!(store.cleanup_expired(4096)?,2);
    let after=store.db.verify()?;
    assert_eq!(after.ttl_entries,0);assert_eq!(after.entries,1);
    assert_eq!(store.metrics.expired.load(Ordering::Relaxed),9);
    assert_eq!(store.metrics.commit_attempts.load(Ordering::Relaxed),commits+2);
    assert_eq!(store.cleanup_expired(4096)?,0);
    assert!(store.cleanup_expired(usize::MAX).is_err());
    assert_eq!(store.cleanup_expired(0)?,0);
    assert_eq!(store.db.verify()?,after);
    assert_eq!(store.metrics.commit_attempts.load(Ordering::Relaxed),commits+2);
    assert_eq!(store.inspect(b"live",|e,_|Ok(e.unwrap().value.clone()))?.as_ref(),b"keep");
    // A caller with a tiny budget still makes progress on one row.
    for k in [b"a",b"b"]{
        let tx=store.db.begin()?;
        assert_eq!(tx.stage_entry(store.quota,k,&Entry{value:Bytes::from_static(b"x"),expires_ms:Some(1)})?,Stage::Applied);tx.commit()?;
    }
    let keys=store.db.expiry_candidates(1,2)?;
    let tx=store.db.begin()?;
    assert_eq!(tx.prune_expired_bounded(store.quota,&keys,1,1)?,(vec![b"a".to_vec()],true));
    tx.commit()?;
    assert_eq!(store.db.expiry_candidates(1,2)?,vec![(1,b"b".to_vec())]);
    assert_eq!(store.cleanup_expired(4096)?,1);
    assert_eq!(store.db.verify()?,after);
    Ok(())
}
#[cfg(all(test,unix))]
fn readiness_contract<B:Backend>(store:&mut Store<B>,path:&std::path::Path)->Result<()>{
    assert_eq!(store.readiness(),None);
    store.mset(&[b"k".as_slice(),b"v".as_slice()])?;
    let original=path.with_extension("readiness-original");
    std::fs::rename(path,&original)?;
    assert_eq!(store.readiness(),Some("storage_identity_unavailable"));
    assert!(store.info().is_err());
    let metrics=store.prometheus()?;
    assert!(metrics.lines().any(|x|x=="rustcache_storage_identity_valid 0"));
    assert!(metrics.lines().any(|x|x=="rustcache_storage_logical_sample_valid 1"));
    assert!(!metrics.lines().any(|x|x.starts_with("rustcache_physical_file_bytes ")));
    assert!(metrics.lines().any(|x|x.starts_with("rustcache_logical_bytes ")));
    assert!(metrics.lines().any(|x|x=="rustcache_storage_commit_uncertain 0"));
    std::fs::write(path,b"unrelated")?;
    assert_eq!(store.readiness(),Some("storage_identity_unavailable"));
    std::fs::remove_file(path)?;std::fs::rename(&original,path)?;
    assert_eq!(store.readiness(),None);
    let metrics=store.prometheus()?;
    assert!(metrics.lines().any(|x|x=="rustcache_storage_identity_valid 1"));
    assert!(metrics.lines().any(|x|x.starts_with("rustcache_physical_file_bytes ")));
    store.physical_high_water=1;
    assert_eq!(store.readiness(),Some("physical_high_water"));
    store.physical_high_water=0;
    store.configure_disk_reserve(u64::MAX)?;
    assert_eq!(store.readiness(),Some("disk_reserve"));
    store.configure_disk_reserve(0)?;
    let sample=path.with_extension("pressure");
    std::fs::write(&sample,b"100")?;
    store.pressure=Pressure::new(Some(sample.clone()),100,80)?;
    store.sample_pressure()?;
    assert_eq!(store.readiness(),Some("memory_pressure"));
    std::fs::write(&sample,b"80")?;store.sample_pressure()?;
    assert_eq!(store.readiness(),None);
    std::fs::remove_file(sample)?;
    store.fail_commit();
    assert_eq!(store.readiness(),Some("storage_commit_uncertain"));
    assert!(store.inspect(b"k",|_,_|Ok(())).is_err());
    Ok(())
}
#[cfg(test)]
fn shard_failure_contract<B:Backend>(store:Store<B>,reopen:impl FnOnce()->Result<Store<B>>)->Result<()>{
    let a=b"panic-key";
    let other=(0u64..).map(|n|n.to_be_bytes()).find(|k|store.shard(k)!=store.shard(a)).unwrap();
    store.mset(&[a.as_slice(),b"old".as_slice(),other.as_slice(),b"stable".as_slice()])?;
    let before=store.db.verify()?;
    let attempts=store.metrics.commit_attempts.load(Ordering::Relaxed);
    // Stage a real transaction on an unrelated shard, then let another
    // shard panic before its writer gate. No durable commit has started.
    {
        let _shard=store.lock_shard(store.shard(&other))?;
        let _writer=store.lock_writer()?;
        let tx=store.db.begin()?;
        let change=Entry{value:Bytes::from_static(b"staged-not-committed"),expires_ms:None};
        assert_eq!(tx.stage_entry(store.quota,&other,&change)?,Stage::Applied);
        std::thread::scope(|scope|{
            scope.spawn(||{
                let panic=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||{
                    let _:Result<()>=store.apply(a,|_,_|panic!("injected callback panic before commit"));
                }));
                assert!(panic.is_err());
            }).join().unwrap();
        });
        assert_eq!(store.storage_failure_reason(),Some("storage_shard_failed"));
        assert!(store.commit_measured(tx).unwrap_err().to_string().contains("storage_shard_failed"));
        assert_eq!(store.metrics.commit_attempts.load(Ordering::Relaxed),attempts);
    }
    assert!(store.locks[store.shard(a)].is_poisoned());
    assert!(!store.commit_outcome_uncertain());
    assert_eq!(store.storage_failure_reason(),Some("storage_shard_failed"));
    assert_eq!(store.readiness(),Some("storage_shard_failed"));
    assert!(store.inspect(&other,|_,_|Ok(())).is_err());
    assert!(store.inspect_meta(&other,|_,_|Ok(())).is_err());
    assert!(store.mget(&[other.as_slice()]).is_err());
    assert!(store.mset(&[other.as_slice(),b"wrong".as_slice()]).is_err());
    assert!(store.group_set(&[(other.to_vec(),Bytes::from_static(b"wrong"))]).is_err());
    assert!(store.count_keys(&[other],true).is_err());
    assert!(store.cleanup_expired(8).is_err());
    assert_eq!(store.metrics.commit_attempts.load(Ordering::Relaxed),attempts);
    assert_eq!(store.db.verify()?,before);
    let info=String::from_utf8(store.info()?)?;
    assert!(info.lines().any(|x|x=="storage_shard_failed:1"));
    assert!(info.lines().any(|x|x=="storage_commit_uncertain:0"));
    assert!(store.prometheus()?.lines().any(|x|x=="rustcache_storage_shard_failed 1"));
    drop(store);
    let reopened=reopen()?;
    assert_eq!(reopened.storage_failure_reason(),None);
    assert_eq!(reopened.db.verify()?,before);
    assert_eq!(reopened.inspect(a,|e,_|Ok(e.unwrap().value.clone()))?.as_ref(),b"old");
    assert_eq!(reopened.inspect(&other,|e,_|Ok(e.unwrap().value.clone()))?.as_ref(),b"stable");
    reopened.mset(&[other.as_slice(),b"recovered".as_slice()])?;
    Ok(())
}
#[cfg(test)]
fn concurrent_read_failure_contract<B:Backend>(store:Store<B>,reopen:impl FnOnce()->Result<Store<B>>,metadata:bool,fault:u8)->Result<()>{
    let anchor=b"read-anchor";
    let other=(0u64..).map(|n|n.to_be_bytes()).find(|k|store.shard(k)!=store.shard(anchor)).unwrap();
    store.mset(&[anchor.as_slice(),b"stable".as_slice(),other.as_slice(),b"old".as_slice()])?;
    let before=store.db.verify()?;
    let trigger=||->Result<()>{
        store.commit_fault.store(fault,Ordering::Release);
        let result=std::thread::scope(|scope|{
            scope.spawn(||store.mset(&[other.as_slice(),b"new".as_slice()])).join().unwrap()
        });
        assert!(result.unwrap_err().to_string().contains("injected"));
        assert_eq!(store.storage_failure_reason(),Some("storage_commit_uncertain"));
        Ok(())
    };
    // Both read paths begin healthy. The unrelated write fails before or
    // after durable commit while the read callback still owns its shard.
    let read=if metadata{
        store.inspect_meta(anchor,|entry,_|{
            assert!(entry.is_some());trigger()?;Ok(())
        })
    }else{
        store.inspect(anchor,|entry,_|{
            assert_eq!(entry.unwrap().value.as_ref(),b"stable");trigger()?;Ok(())
        })
    };
    assert!(read.unwrap_err().to_string().contains("storage_commit_uncertain"));
    assert!(store.mget(&[anchor.as_slice()]).is_err());
    assert!(store.count_keys(&[anchor.as_slice()],false).is_err());
    drop(store);
    let reopened=reopen()?;
    assert_eq!(reopened.db.verify()?,before);
    assert_eq!(reopened.inspect(anchor,|e,_|Ok(e.unwrap().value.clone()))?.as_ref(),b"stable");
    let expected=if fault==2{b"new"}else{b"old"};
    assert_eq!(reopened.inspect(&other,|e,_|Ok(e.unwrap().value.clone()))?.as_ref(),expected);
    Ok(())
}
#[cfg(test)]
fn expired_payload_mutation_contract<B:Backend>(store:Store<B>,reopen:impl FnOnce()->Result<Store<B>>)->Result<()>{
    let payload=Bytes::from(vec![42;4*1024*1024]);
    let expired=Entry{value:payload.clone(),expires_ms:Some(1)};
    let live=Entry{value:Bytes::from_static(b"41"),expires_ms:Some(now_ms()+600000)};
    let tx=store.db.begin()?;
    for key in [b"expired".as_slice(),b"replace"]{
        assert_eq!(tx.stage_entry(store.quota,key,&expired)?,Stage::Applied);
    }
    assert_eq!(tx.stage_entry(store.quota,b"live",&live)?,Stage::Applied);
    tx.commit()?;
    let now=now_ms();
    assert_eq!(store.db.read_for_mutation(b"missing",now)?.0,None);
    let (meta,old)=store.db.read_for_mutation(b"expired",now)?;
    assert_eq!(meta,Some(EntryMeta{expires_ms:Some(1),logical_bytes:expired.size(b"expired")}));
    assert!(old.is_none());
    let (meta,old)=store.db.read_for_mutation(b"live",now)?;
    assert_eq!(meta,Some(EntryMeta{expires_ms:live.expires_ms,logical_bytes:live.size(b"live")}));
    assert_eq!(old.unwrap().value,live.value);
    let before=store.db.verify()?;
    let attempts=store.metrics.commit_attempts.load(Ordering::Relaxed);
    let result:Result<()>=store.apply(b"expired",|old,_|{
        assert!(old.is_none());bail!("injected callback rejection")
    });
    assert!(result.is_err());assert_eq!(store.db.verify()?,before);
    assert_eq!(store.metrics.commit_attempts.load(Ordering::Relaxed),attempts);
    store.apply(b"expired",|old,_|{assert!(old.is_none());Ok(Change::Keep(()))})?;
    assert!(store.db.read_meta(b"expired")?.is_none());
    store.apply(b"replace",|old,_|{
        assert!(old.is_none());
        Ok(Change::Put(Entry{value:Bytes::from_static(b"1"),expires_ms:None},()))
    })?;
    store.apply(b"live",|old,_|{
        let old=old.unwrap();assert_eq!(old.value.as_ref(),b"41");
        Ok(Change::Put(Entry{value:Bytes::from_static(b"42"),expires_ms:old.expires_ms},()))
    })?;
    let expected=store.db.verify()?;
    assert_eq!(expected.entries,2);assert_eq!(expected.ttl_entries,1);
    assert_eq!(expected.logical_bytes,(8+7+1+8+4+2) as u64);
    assert_eq!(store.metrics.commit_attempts.load(Ordering::Relaxed),attempts+3);
    drop(store);
    let reopened=reopen()?;
    assert_eq!(reopened.db.verify()?,expected);
    assert_eq!(reopened.db.read(b"replace")?.unwrap().value.as_ref(),b"1");
    let actual=reopened.db.read(b"live")?.unwrap();
    assert_eq!(actual.value.as_ref(),b"42");assert_eq!(actual.expires_ms,live.expires_ms);
    Ok(())
}
#[cfg(test)]
fn actual_commit_error_contract<B:Backend>(store:Store<B>,reopen:impl FnOnce()->Result<Store<B>>,operation:u8,fault:u8)->Result<()>{
    // Warm the old values in L1, and seed a real expired record for cleanup.
    let expiry=now_ms()+600000;
    store.apply(b"a",|_,_|Ok(Change::Put(Entry{value:Bytes::from_static(b"old-a"),expires_ms:Some(expiry)},())))?;
    store.mset(&[b"b".as_slice(),b"old-b".as_slice()])?;
    store.apply(b"expired",|_,_|Ok(Change::Put(Entry{value:Bytes::from_static(b"expired-value"),expires_ms:Some(1)},())))?;
    assert_eq!(store.inspect(b"a",|e,_|Ok(e.unwrap().value.clone()))?.as_ref(),b"old-a");
    assert_eq!(store.inspect(b"b",|e,_|Ok(e.unwrap().value.clone()))?.as_ref(),b"old-b");
    let cache=store.cache.as_ref().unwrap();
    assert!(cache.contains_key(b"a".as_slice())&&cache.contains_key(b"b".as_slice()));
    let before=store.db.verify()?;
    let attempts=store.metrics.commit_attempts.load(Ordering::Relaxed);
    let errors=store.metrics.commit_errors.load(Ordering::Relaxed);
    store.commit_fault.store(fault,Ordering::Release);
    let result=match operation{
        0=>store.mset(&[b"a".as_slice(),b"new-a".as_slice(),b"b".as_slice(),b"new-b".as_slice()]),
        1=>store.group_set(&[(b"a".to_vec(),Bytes::from_static(b"new-a")),(b"b".to_vec(),Bytes::from_static(b"new-b"))]).map(|_|()),
        2=>store.apply_meta(b"a",|_,_|Ok(Change::SetExpiry(None,()))),
        3=>store.cleanup_expired(8).map(|_|()),
        4=>store.mset(&[b"a".as_slice(),b"new-a".as_slice()]),
        5=>store.apply_meta(b"a",|_,_|Ok(Change::Put(Entry{value:Bytes::from_static(b"new-a"),expires_ms:Some(expiry)},()))),
        _=>unreachable!(),
    };
    assert!(result.unwrap_err().to_string().contains("injected"),"operation={operation} fault={fault}");
    assert!(store.commit_outcome_uncertain());
    assert_eq!(store.readiness(),Some("storage_commit_uncertain"));
    assert_eq!(store.metrics.commit_attempts.load(Ordering::Relaxed),attempts+1);
    assert_eq!(store.metrics.commit_errors.load(Ordering::Relaxed),errors+1);
    assert_eq!(store.metrics.precommit_errors.load(Ordering::Relaxed),0);
    assert!(!cache.contains_key(b"a".as_slice())&&!cache.contains_key(b"b".as_slice()));
    assert!(store.inspect(b"a",|_,_|Ok(())).is_err());
    assert!(store.inspect_meta(b"a",|_,_|Ok(())).is_err());
    assert!(store.mget(&[b"a",b"b"]).is_err());
    assert!(store.count_keys(&[b"a"],true).is_err());
    assert!(store.mset(&[b"a".as_slice(),b"wrong".as_slice()]).is_err());
    assert!(store.group_set(&[(b"a".to_vec(),Bytes::from_static(b"wrong"))]).is_err());
    assert!(store.cleanup_expired(8).is_err());
    let durable=store.db.verify()?;
    if fault==1{assert_eq!(durable,before);}
    drop(store);
    let reopened=reopen()?;
    assert!(!reopened.commit_outcome_uncertain());
    assert_eq!(reopened.db.verify()?,durable);
    let committed=fault==2;
    let pair_changed=committed&&operation<=1;
    let expected_a=if pair_changed||(committed&&matches!(operation,4|5)){b"new-a"}else{b"old-a"};
    let expected_b=if pair_changed{b"new-b"}else{b"old-b"};
    assert_eq!(reopened.inspect(b"a",|e,_|Ok(e.unwrap().value.clone()))?.as_ref(),expected_a);
    assert_eq!(reopened.inspect(b"b",|e,_|Ok(e.unwrap().value.clone()))?.as_ref(),expected_b);
    assert_eq!(reopened.db.read_meta(b"a")?.unwrap().expires_ms,if committed&&(operation<=2||operation==4){None}else{Some(expiry)});
    assert_eq!(reopened.db.read_meta(b"expired")?.is_none(),committed&&operation==3);
    reopened.mset(&[b"recovered".as_slice(),b"yes".as_slice()])?;
    assert_eq!(reopened.inspect(b"recovered",|e,_|Ok(e.unwrap().value.clone()))?.as_ref(),b"yes");
    assert_eq!(reopened.db.verify()?.entries,durable.entries+1);
    Ok(())
}
#[cfg(test)]
fn single_entry_stage_contract<B:Backend>(store:&mut Store<B>)->Result<()>{
    let expiry=now_ms()+600000;
    store.apply_meta(b"a",|_,_|Ok(Change::Put(Entry{value:Bytes::from_static(b"old"),expires_ms:Some(expiry)},())))?;
    store.mset(&[b"b".as_slice(),b"stable".as_slice()])?;
    let before=store.db.verify()?;
    let attempts=store.metrics.commit_attempts.load(Ordering::Relaxed);
    let rejected=store.metrics.rejected.load(Ordering::Relaxed);
    let errors=store.metrics.precommit_errors.load(Ordering::Relaxed);
    assert!(store.mset(&[b"a".as_slice(),&[7u8;128][..]]).is_err());
    assert_eq!(store.metrics.rejected.load(Ordering::Relaxed),rejected+1);
    assert_eq!(store.metrics.precommit_errors.load(Ordering::Relaxed),errors);
    assert_eq!(store.metrics.commit_attempts.load(Ordering::Relaxed),attempts);
    assert_eq!(store.db.verify()?,before);
    assert_eq!(store.inspect(b"a",|e,_|Ok(e.unwrap().value.clone()))?.as_ref(),b"old");
    assert_eq!(store.db.read_meta(b"a")?.unwrap().expires_ms,Some(expiry));
    // A malformed replacement must not consume quota or publish cache.
    assert!(store.apply_meta(b"a",|_,_|Ok(Change::Put(Entry{value:Bytes::from_static(b"x"),expires_ms:Some(0)},()))).is_err());
    assert_eq!(store.metrics.precommit_errors.load(Ordering::Relaxed),errors+1);
    assert_eq!(store.db.verify()?,before);
    assert_eq!(store.metrics.commit_attempts.load(Ordering::Relaxed),attempts);
    // Existing over-quota stores still admit non-growing replacement.
    store.quota=1;
    store.mset(&[b"a".as_slice(),b"x".as_slice()])?;
    assert_eq!(store.db.read_meta(b"a")?.unwrap().expires_ms,None);
    assert_eq!(store.inspect(b"a",|e,_|Ok(e.unwrap().value.clone()))?.as_ref(),b"x");
    assert_eq!(store.db.verify()?.logical_bytes,before.logical_bytes-2);
    assert_eq!(store.db.verify()?.ttl_entries,0);
    assert_eq!(store.metrics.commit_attempts.load(Ordering::Relaxed),attempts+1);
    assert_eq!(store.inspect(b"b",|e,_|Ok(e.unwrap().value.clone()))?.as_ref(),b"stable");
    assert!(!store.commit_outcome_uncertain());
    Ok(())
}
#[cfg(test)]
fn mset_prepares_payloads_before_shards_contract<B:Backend>(store:&Store<B>)->Result<()>{
    use std::cell::Cell;
    struct Arg<'a>{bytes:&'a [u8],reads:Cell<usize>,locks:Option<&'a [Mutex<()>]>}
    impl AsRef<[u8]> for Arg<'_>{
        fn as_ref(&self)->&[u8]{
            let n=self.reads.get()+1;self.reads.set(n);
            if n==2{
                if let Some(locks)=self.locks{
                    // This isolated test has no other workers. A payload's
                    // second access is its detached copy, not validation.
                    for lock in locks{assert!(lock.try_lock().is_ok(),"copy held a shard lock");}
                }
            }
            self.bytes
        }
    }
    let payload=vec![17u8;512*1024];
    for raw in [vec![b"a".as_slice(),payload.as_slice()],
                vec![b"a".as_slice(),b"old".as_slice(),b"b".as_slice(),payload.as_slice(),b"a".as_slice(),b"final".as_slice()]]{
        let pairs:Vec<_>=raw.iter().enumerate().map(|(i,bytes)|Arg{bytes:*bytes,reads:Cell::new(0),locks:(i%2==1).then_some(store.locks.as_slice())}).collect();
        store.mset(&pairs)?;
        for (i,arg) in pairs.iter().enumerate(){
            if i%2==1{assert_eq!(arg.reads.get(),if raw.len()==6&&i==1{1}else{2});}
        }
    }
    let entries=store.mget(&[b"a".as_slice(),b"b".as_slice()])?;
    assert_eq!(entries[0].as_ref().unwrap().as_ref(),b"final");
    assert_eq!(entries[1].as_ref().unwrap().as_ref(),payload.as_slice());
    assert_eq!(store.db.verify()?.entries,2);
    Ok(())
}
#[cfg(test)]
fn duplicate_mset_copy_contract<B:Backend>(store:&Store<B>)->Result<()>{
    use std::cell::Cell;
    struct Arg<'a>{bytes:&'a [u8],reads:Cell<usize>}
    impl AsRef<[u8]> for Arg<'_>{
        fn as_ref(&self)->&[u8]{self.reads.set(self.reads.get()+1);self.bytes}
    }
    let large=vec![7u8;4*1024*1024];
    let raw:[&[u8];8]=[b"dup",large.as_slice(),b"other",b"old",b"dup",b"final",b"other",b""];
    let pairs=raw.map(|bytes|Arg{bytes,reads:Cell::new(0)});
    store.apply_meta(b"dup",|_,now|Ok(Change::Put(Entry{
        value:Bytes::from_static(b"before"),expires_ms:Some(now+60000)
    },())))?;
    store.mset(&pairs)?;
    // Superseded payloads are accessed only for length validation, not
    // for copying. Final payloads are validated and copied once.
    assert_eq!(pairs[1].reads.get(),1);
    assert_eq!(pairs[3].reads.get(),1);
    assert_eq!(pairs[5].reads.get(),2);
    assert_eq!(pairs[7].reads.get(),2);
    let rows=store.mget(&[b"dup".as_slice(),b"other".as_slice(),b"dup".as_slice()])?;
    assert_eq!(rows[0].as_ref().unwrap().as_ref(),b"final");
    assert_eq!(rows[1].as_ref().unwrap().len(),0);
    assert_eq!(rows[2],rows[0]);
    assert!(store.db.read_meta(b"dup")?.unwrap().expires_ms.is_none());
    let integrity=store.db.verify()?;
    assert_eq!(integrity.entries,2);
    assert_eq!(integrity.ttl_entries,0);
    assert_eq!(integrity.logical_bytes,29);
    let too_big=vec![8u8;4*1024*1024+1];
    let too_long=vec![b'k';4097];
    let commits=store.metrics.commit_attempts.load(Ordering::Relaxed);
    let writers=store.metrics.writer_acquires.load(Ordering::Relaxed);
    for invalid in [
        vec![b"dup".as_slice(),too_big.as_slice(),b"dup".as_slice(),b"valid".as_slice()],
        vec![b"dup".as_slice(),too_big.as_slice()],
        vec![too_long.as_slice(),b"x".as_slice(),b"other".as_slice(),b"new".as_slice()],
    ]{
        assert!(store.mset(&invalid).unwrap_err().to_string().contains("key or value too large"));
        assert_eq!(store.db.verify()?,integrity);
        assert_eq!(store.metrics.commit_attempts.load(Ordering::Relaxed),commits);
        assert_eq!(store.metrics.writer_acquires.load(Ordering::Relaxed),writers);
        assert_eq!(store.mget(&[b"dup".as_slice(),b"other".as_slice()])?,vec![Some(Bytes::from_static(b"final")),Some(Bytes::new())]);
    }
    // A final value above the quota must still reject the whole MSET. Earlier
    // duplicates do not change the quota decision or the committed payload.
    let rejected=[b"other".as_slice(),b"new".as_slice(),b"dup".as_slice(),b"tiny".as_slice(),b"dup".as_slice(),large.as_slice()];
    assert!(store.mset(&rejected).is_err());
    assert_eq!(store.db.verify()?,integrity);
    assert_eq!(store.mget(&[b"dup".as_slice(),b"other".as_slice()])?,vec![Some(Bytes::from_static(b"final")),Some(Bytes::new())]);
    store.mset(&[b"dup".as_slice(),b"recovered".as_slice()])?;
    assert_eq!(store.db.read(b"dup")?.unwrap().value.as_ref(),b"recovered");
    Ok(())
}
#[cfg(test)]
fn hybrid_borrowed_read_and_inline_shards_contract<B:Backend>(store:&mut Store<B>)->Result<()>{
    store.configure_cache_entry_limit(1024);
    store.configure_cache_write_allocate(false);
    store.frequency=Some(Frequency::new());
    let big=vec![42;4096];
    store.mset(&[b"small".as_slice(),b"abc".as_slice(),b"large".as_slice(),big.as_slice()])?;
    let cache=store.cache.as_ref().unwrap();
    let before=store.metrics.l1_admission_skips.load(Ordering::Relaxed);
    let hits=store.metrics.hits.load(Ordering::Relaxed);
    let misses=store.metrics.misses.load(Ordering::Relaxed);
    let value=store.inspect(b"small",|e,_|Ok(e.unwrap().value.clone()))?;
    assert_eq!(value.as_ref(),b"abc");
    assert_eq!(cache.get(b"small".as_slice()).unwrap().value.as_ptr(),value.as_ptr());
    assert_eq!(store.inspect(b"small",|e,_|Ok(e.unwrap().value.as_ptr()))?,value.as_ptr());
    assert_eq!(store.inspect(b"large",|e,_|Ok(e.unwrap().value.clone()))?.as_ref(),big.as_slice());
    assert!(!cache.contains_key(b"large".as_slice()));
    assert!(store.inspect(b"missing",|e,_|Ok(e.is_none()))?);
    assert_eq!(store.metrics.hits.load(Ordering::Relaxed),hits+1);
    assert_eq!(store.metrics.misses.load(Ordering::Relaxed),misses+3);
    assert_eq!(store.metrics.l1_admission_skips.load(Ordering::Relaxed),before+1);
    assert_eq!(store.frequency.as_ref().unwrap().estimate(store.key_hash(b"small")),2);
    let id=store.shard(b"small");
    let other=(id+1)%SHARDS;
    {
        let empty=store.lock_mask(0)?;assert!(matches!(&empty,ShardGuards::Empty));
        let guard=store.lock_keys([b"small".as_slice(),b"small".as_slice()])?;
        assert!(matches!(&guard,ShardGuards::One{..}));
        assert!(store.locks[id].try_lock().is_err());
        assert!(store.locks[other].try_lock().is_ok());
    }
    assert!(store.locks[id].try_lock().is_ok());
    {
        let guard=store.lock_mask((1u64<<id)|(1u64<<other))?;
        assert!(matches!(&guard,ShardGuards::Many{..}));
        assert!(store.locks[id].try_lock().is_err()&&store.locks[other].try_lock().is_err());
    }
    assert!(store.locks[id].try_lock().is_ok()&&store.locks[other].try_lock().is_ok());
    assert_eq!(store.db.verify()?.entries,2);
    store.fail_commit();
    assert!(store.inspect(b"small",|_,_|Ok(())).is_err());
    assert!(!cache.contains_key(b"small".as_slice()));
    Ok(())
}
#[cfg(test)]
fn disk_read_fast_path_contract<B:Backend>(store:&mut Store<B>)->Result<()>{
    assert!(store.cache.is_none());
    store.frequency=Some(Frequency::new());
    let big=Bytes::from(vec![42;4*1024*1024]);
    let binary=b"key\x00\xff";
    store.mset(&[binary.as_slice(),big.as_ref(),b"empty".as_slice(),b"".as_slice()])?;
    let tx=store.db.begin()?;
    assert_eq!(tx.stage(store.quota,&BTreeMap::from([(b"expired".to_vec(),Some(Entry{value:big.clone(),expires_ms:Some(1)}))]))?,Stage::Applied);
    tx.commit()?;
    let frequency=store.frequency.as_ref().unwrap();
    let hash=store.key_hash(binary);
    let misses=store.metrics.misses.load(Ordering::Relaxed);
    let batches=store.metrics.mget_disk_batches.load(Ordering::Relaxed);
    let keys=store.metrics.mget_disk_keys.load(Ordering::Relaxed);
    assert!(store.mget(&[] as &[&[u8]])?.is_empty());
    assert_eq!(store.metrics.mget_disk_batches.load(Ordering::Relaxed),batches);
    assert_eq!(store.inspect(binary,|e,_|Ok(e.unwrap().value.clone()))?,big);
    assert!(store.inspect(b"expired",|e,_|Ok(e.is_none()))?);
    let one=store.mget(&[b"empty".as_slice()])?;
    assert_eq!(one[0].as_ref().unwrap().len(),0);
    let rows=store.mget(&[binary.as_slice(),b"missing".as_slice(),b"expired".as_slice(),binary.as_slice(),b"empty".as_slice()])?;
    assert_eq!(rows[0].as_ref().unwrap(),&big);
    assert_eq!(rows[0].as_ref().unwrap().as_ptr(),rows[3].as_ref().unwrap().as_ptr());
    assert!(rows[1].is_none()&&rows[2].is_none());
    assert_eq!(rows[4].as_ref().unwrap().len(),0);
    assert_eq!(frequency.estimate(hash),3);
    drop(rows);
    assert!(store.mget(&[binary,binary,binary]).is_err());
    // Failed budget admission counts attempted disk reads but must not
    // record any cold-key accesses or publish partial results.
    assert_eq!(frequency.estimate(hash),3);
    assert_eq!(store.metrics.misses.load(Ordering::Relaxed),misses+11);
    assert_eq!(store.metrics.mget_disk_batches.load(Ordering::Relaxed),batches+3);
    assert_eq!(store.metrics.mget_disk_keys.load(Ordering::Relaxed),keys+9);
    assert_eq!(store.metrics.hits.load(Ordering::Relaxed),0);
    assert_eq!(store.metrics.l1_admission_skips.load(Ordering::Relaxed),0);
    assert!(store.db.read_meta(b"expired")?.is_some());
    assert_eq!(store.db.verify()?.entries,3);
    store.fail_commit();
    assert!(store.inspect(binary,|_,_|Ok(())).is_err());
    assert!(store.mget(&[binary]).is_err());
    Ok(())
}
#[cfg(all(test,feature="experimental-v2"))]
mod v2_integration_tests{
    use super::*;
    use rustcache_disk::experimental_v2::ExperimentalDisk;
    struct Temp(std::path::PathBuf);
    impl Drop for Temp{fn drop(&mut self){let _=std::fs::remove_dir_all(&self.0);}}
    fn create(name:&str)->Result<(Temp,std::path::PathBuf)>{
        let root=Temp(std::env::temp_dir().join(format!("rustcache-hybrid-v2-{name}-{}-{}",std::process::id(),now_ms())));
        std::fs::create_dir(&root.0)?;
        let path=root.0.join("data.redb");
        drop(ExperimentalDisk::create(&path,8*1024*1024,60*1024)?);
        Ok((root,path))
    }
    #[test]
    fn v2_single_entry_stage_preserves_quota_ttl_and_cache()->Result<()>{
        for hot in [0,1024*1024]{
            let(_root,path)=create(&format!("single-entry-{hot}"))?;
            let mut store=Store::open_v2(path.to_str().unwrap(),8*1024*1024,hot,64,0,false)?;
            single_entry_stage_contract(&mut store)?;
            let expected=store.db.verify()?;drop(store);
            let reopened=Store::open_v2(path.to_str().unwrap(),8*1024*1024,hot,64,0,false)?;
            assert_eq!(reopened.db.verify()?,expected);
        }
        Ok(())
    }
    #[test]
    fn v2_mset_prepares_payloads_before_shards()->Result<()>{
        for eviction in [false,true]{
            let(_root,path)=create(&format!("mset-before-shards-{eviction}"))?;
            let store=Store::open_v2(path.to_str().unwrap(),8*1024*1024,1024*1024,16*1024*1024,0,eviction)?;
            mset_prepares_payloads_before_shards_contract(&store)?;
        }
        Ok(())
    }
    #[test]
    fn v2_duplicate_mset_copies_only_final_payload()->Result<()>{
        let(_root,path)=create("duplicate-mset-copy")?;
        let store=Store::open_v2(path.to_str().unwrap(),8*1024*1024,1024*1024,1024*1024,0,false)?;
        duplicate_mset_copy_contract(&store)
    }
    #[test]
    fn v2_hybrid_borrowed_read_and_inline_shards()->Result<()>{
        let(_root,path)=create("borrowed-read-inline-shards")?;
        let mut store=Store::open_v2(path.to_str().unwrap(),8*1024*1024,1024*1024,16*1024*1024,0,false)?;
        hybrid_borrowed_read_and_inline_shards_contract(&mut store)
    }
    #[cfg(unix)]
    #[test]
    fn v2_operational_readiness()->Result<()>{
        let(_root,path)=create("operational-readiness")?;
        let mut store=Store::open_v2(path.to_str().unwrap(),8*1024*1024,1024*1024,64*1024*1024,0,false)?;
        readiness_contract(&mut store,&path)?;
        drop(store);
        let reopened=Store::open_v2(path.to_str().unwrap(),8*1024*1024,0,64*1024*1024,0,false)?;
        assert_eq!(reopened.readiness(),None);
        Ok(())
    }
    #[test]
    fn v2_shard_panic_fails_closed_across_shards()->Result<()>{
        let(_root,path)=create("shard-panic")?;
        let open=||Store::open_v2(path.to_str().unwrap(),8*1024*1024,1024*1024,16*1024*1024,0,false);
        shard_failure_contract(open()?,open)
    }
    #[test]
    fn v2_concurrent_read_failure_requires_reopen()->Result<()>{
        for hot in [0,1024*1024]{
            for metadata in [false,true]{
                for fault in 1..=2{
                    let(_root,path)=create(&format!("read-failure-{hot}-{metadata}-{fault}"))?;
                    let open=||Store::open_v2(path.to_str().unwrap(),8*1024*1024,hot,16*1024*1024,0,false);
                    concurrent_read_failure_contract(open()?,open,metadata,fault)?;
                }
            }
        }
        Ok(())
    }
    #[test]
    fn v2_expired_mutation_snapshot_skips_payload()->Result<()>{
        for hot in [0,1024*1024]{
            let(_root,path)=create(&format!("expired-mutation-{hot}"))?;
            let open=||Store::open_v2(path.to_str().unwrap(),8*1024*1024,hot,16*1024*1024,0,false);
            expired_payload_mutation_contract(open()?,open)?;
        }
        Ok(())
    }
    #[test]
    fn v2_actual_commit_error_rolls_back_or_persists_and_fails_closed()->Result<()>{
        for operation in 0..6{
            for fault in 1..=2{
                let(_root,path)=create(&format!("commit-error-{operation}-{fault}"))?;
                let open=||Store::open_v2(path.to_str().unwrap(),8*1024*1024,1024*1024,16*1024*1024,0,false);
                actual_commit_error_contract(open()?,open,operation,fault)?;
            }
        }
        Ok(())
    }
    #[test]
    fn v2_online_ttl_cleanup_has_logical_byte_budget()->Result<()>{
        let(_root,path)=create("bounded-ttl-cleanup")?;
        let store=Store::open_v2(path.to_str().unwrap(),8*1024*1024,1024*1024,64*1024*1024,0,false)?;
        bounded_ttl_cleanup_contract(&store)?;
        let before=store.db.verify()?;drop(store);
        let reopened=Store::open_v2(path.to_str().unwrap(),8*1024*1024,0,64*1024*1024,0,false)?;
        assert_eq!(reopened.db.verify()?,before);
        Ok(())
    }
    #[test]
    fn v2_precommit_failure_is_distinct_from_quota_and_commit()->Result<()>{
        let(_root,path)=create("precommit-failure")?;
        let store=Store::open_v2(path.to_str().unwrap(),8*1024*1024,1024*1024,128,0,false)?;
        precommit_failure_contract(&store)
    }
    #[test]
    fn v2_page_cache_telemetry()->Result<()>{
        let(_root,path)=create("page-cache-telemetry")?;
        let store=Store::open_v2(path.to_str().unwrap(),1024*1024,0,16*1024*1024,0,false)?;
        page_cache_telemetry_contract(&store)
    }
    #[cfg(unix)]
    #[test]
    fn v2_commit_identity_boundary()->Result<()>{
        let(_root,path)=create("commit-identity-boundary")?;
        let open=||Store::open_v2(path.to_str().unwrap(),8*1024*1024,1024*1024,16*1024*1024,0,false);
        commit_identity_boundary_contract(open()?,&path,open)
    }
    #[cfg(unix)]
    #[test]
    fn v2_unguarded_growth_checks_database_identity()->Result<()>{
        let(_root,path)=create("unguarded-growth-identity")?;
        let store=Store::open_v2(path.to_str().unwrap(),8*1024*1024,1024*1024,16*1024*1024,0,false)?;
        unguarded_growth_identity_contract(&store,&path)?;
        drop(store);
        let reopened=Store::open_v2(path.to_str().unwrap(),8*1024*1024,0,16*1024*1024,0,false)?;
        assert_eq!(reopened.inspect(b"k",|e,_|Ok(e.unwrap().value.clone()))?.as_ref(),b"restored");
        assert_eq!(reopened.inspect(b"g",|e,_|Ok(e.unwrap().value.clone()))?.as_ref(),b"group");
        assert!(reopened.inspect(b"delete",|e,_|Ok(e.is_none()))?);
        assert_eq!(reopened.db.verify()?.ttl_entries,1);
        Ok(())
    }
    #[test]
    fn v2_disk_read_fast_path_preserves_snapshot_budget_and_metrics()->Result<()>{
        let(_root,path)=create("disk-read-fast-path")?;
        let mut store=Store::open_v2(path.to_str().unwrap(),8*1024*1024,0,16*1024*1024,0,false)?;
        disk_read_fast_path_contract(&mut store)
    }
    #[test]
    fn v2_writer_unwind_latches_uncertain_and_requires_reopen()->Result<()>{
        let(_root,path)=create("writer-panic")?;
        let name=path.to_str().unwrap();
        let store=Store::open_v2(name,8*1024*1024,1024*1024,16*1024*1024,0,false)?;
        store.mset(&[b"key".as_slice(),b"old".as_slice()])?;
        store.inspect(b"key",|_,_|Ok(()))?;
        let cache=store.cache.as_ref().unwrap();
        assert_eq!(cache.get(b"key".as_slice()).unwrap().value.as_ref(),b"old");
        // Deterministically emulate a panic after a durable commit, before
        // cache publication. The cache deliberately still holds old bytes.
        let failed=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||{
            let _writer=store.lock_writer().unwrap();
            let tx=store.db.begin().unwrap();
            let entry=Entry{value:Bytes::from_static(b"new"),expires_ms:None};
            assert_eq!(Transaction::stage(&tx,16*1024*1024,&BTreeMap::from([(b"key".to_vec(),Some(entry))])).unwrap(),Stage::Applied);
            tx.commit().unwrap();
            panic!("injected failure between commit and publication");
        }));
        assert!(failed.is_err());
        assert!(store.uncertain.load(Ordering::Acquire));
        assert!(store.inspect(b"key",|_,_|Ok(())).is_err());
        assert!(store.inspect_meta(b"key",|_,_|Ok(())).is_err());
        assert!(store.mget(&[b"key"]).is_err());
        assert!(store.mset(&[b"key".as_slice(),b"wrong".as_slice()]).is_err());
        assert!(store.count_keys(&[b"key"],false).is_err());
        assert!(store.cleanup_expired(8).is_err());
        assert!(store.group_set(&[(b"key".to_vec(),Bytes::from_static(b"wrong"))]).is_err());
        store.promote(b"late",&Arc::new(Entry{value:Bytes::from_static(b"late"),expires_ms:None}));
        assert!(!cache.contains_key(b"late".as_slice()));
        drop(store);
        let reopened=Store::open_v2(name,8*1024*1024,1024*1024,16*1024*1024,0,false)?;
        assert_eq!(reopened.inspect(b"key",|e,_|Ok(e.unwrap().value.clone()))?.as_ref(),b"new");
        assert_eq!(reopened.db.verify()?.entries,1);
        Ok(())
    }
    #[test]
    fn v2_sampler_failure_invalidates_l1_and_blocks_new_admission()->Result<()>{
        let(root,path)=create("sampler-failure")?;
        let sample=root.0.join("memory.current");
        std::fs::write(&sample,"1")?;
        let mut store=Store::open_v2(path.to_str().unwrap(),8*1024*1024,1024*1024,16*1024*1024,0,false)?;
        store.pressure=Pressure::new(Some(sample.clone()),100,80)?;
        store.sample_pressure()?;
        store.mset(&[b"key".as_slice(),b"old".as_slice()])?;
        let cache=store.cache.as_ref().unwrap();
        assert!(cache.contains_key(b"key".as_slice()));
        // Emulate a failed sampling task after the last healthy sample.
        store.invalidate_pressure_sample();
        assert!(store.pressure.rejects(b"GET"));
        assert!(!store.pressure.rejects(b"DEL"));
        assert!(!cache.contains_key(b"key".as_slice()));
        // Work already admitted may finish durably but must not refill L1.
        store.mset(&[b"key".as_slice(),b"new".as_slice()])?;
        assert_eq!(store.inspect(b"key",|e,_|Ok(e.unwrap().value.clone()))?.as_ref(),b"new");
        assert!(!cache.contains_key(b"key".as_slice()));
        std::fs::write(&sample,"80")?;store.sample_pressure()?;
        assert!(!store.pressure.under_pressure());
        store.inspect(b"key",|_,_|Ok(()))?;
        assert_eq!(cache.get(b"key".as_slice()).unwrap().value.as_ref(),b"new");
        assert_eq!(store.db.verify()?.entries,1);
        Ok(())
    }
    #[test]
    fn v2_pressure_transition_serializes_cache_publication()->Result<()>{
        let(root,path)=create("pressure-race")?;
        let sample=root.0.join("memory.current");
        std::fs::write(&sample,"1")?;
        let mut store=Store::open_v2(path.to_str().unwrap(),8*1024*1024,1024*1024,16*1024*1024,0,false)?;
        store.pressure=Pressure::new(Some(sample.clone()),100,80)?;
        store.sample_pressure()?;
        store.mset(&[b"key".as_slice(),b"old".as_slice()])?;
        // Model an admission that has already acquired its shared gate.
        // The sampler cannot finish its transition while that gate is held.
        std::fs::write(&sample,"101")?;
        std::thread::scope(|scope|->Result<()>{
            let held=store.cache_admission.read().unwrap();
            let (started_tx,started_rx)=std::sync::mpsc::channel();
            let (done_tx,done_rx)=std::sync::mpsc::channel();
            let shared=&store;
            let sampler=scope.spawn(move||->Result<()>{
                started_tx.send(())?;
                let result=shared.sample_pressure();
                done_tx.send(())?;
                result
            });
            started_rx.recv_timeout(std::time::Duration::from_secs(2))?;
            assert!(done_rx.recv_timeout(std::time::Duration::from_millis(30)).is_err());
            drop(held);
            done_rx.recv_timeout(std::time::Duration::from_secs(2))?;
            sampler.join().unwrap()?;
            Ok(())
        })?;
        assert!(store.pressure.under_pressure());
        let cache=store.cache.as_ref().unwrap();
        assert!(!cache.contains_key(b"key".as_slice()));
        // All writes remain durable and readable; no new L1 population
        // while blocked, including readers and writers on different shards.
        std::thread::scope(|scope|->Result<()>{
            let jobs:Vec<_>=(0..4).map(|worker|{
                let s=&store;
                scope.spawn(move||->Result<()>{
                    let key=format!("worker:{worker}");
                    for i in 0..16{
                        let value=i.to_string();
                        s.mset(&[key.as_bytes(),value.as_bytes()])?;
                        assert_eq!(s.inspect(key.as_bytes(),|e,_|Ok(e.unwrap().value.clone()))?.as_ref(),value.as_bytes());
                    }
                    Ok(())
                })
            }).collect();
            for job in jobs{job.join().unwrap()?;}
            Ok(())
        })?;
        for worker in 0..4{assert!(!cache.contains_key(format!("worker:{worker}").as_bytes()));}
        std::fs::write(&sample,"80")?;store.sample_pressure()?;
        store.inspect(b"key",|_,_|Ok(()))?;
        assert!(cache.contains_key(b"key".as_slice()));
        store.fail_commit();
        // A previously admitted cold reader must not repopulate L1 once
        // the uncertain-commit latch is set.
        let entry=Arc::new(Entry{value:Bytes::from_static(b"late"),expires_ms:None});
        store.promote(b"late",&entry);
        assert!(!cache.contains_key(b"late".as_slice()));
        assert!(!cache.contains_key(b"key".as_slice()));
        assert!(store.inspect(b"key",|_,_|Ok(())).is_err());
        assert_eq!(store.db.verify()?.entries,5);
        Ok(())
    }
    #[test]
    fn v2_mget_cold_duplicates_promote_once_and_keep_wire_and_lfu_counts()->Result<()>{
        let(_root,path)=create("mget-promotion")?;
        let name=path.to_str().unwrap();
        let mut store=Store::open_v2(name,8*1024*1024,1024*1024,16*1024*1024,0,false)?;
        store.configure_cache_entry_limit(1024);
        store.configure_cache_write_allocate(false);
        store.frequency=Some(Frequency::new());
        let big=vec![42;4*1024*1024];
        store.mset(&[b"big".as_slice(),big.as_slice(),b"small".as_slice(),b"abc".as_slice()])?;
        let before=store.metrics.l1_admission_skips.load(Ordering::Relaxed);
        let hash=store.key_hash(b"big");
        let frequency=store.frequency.as_ref().unwrap();
        assert_eq!(frequency.estimate(hash),0);
        let rows=store.mget(&[b"big",b"big"])?;
        assert_eq!(rows[0].as_ref().unwrap().as_ptr(),rows[1].as_ref().unwrap().as_ptr());
        assert_eq!(rows[0].as_ref().unwrap().as_ref(),big.as_slice());
        assert_eq!(frequency.estimate(hash),2);
        assert_eq!(store.metrics.l1_admission_skips.load(Ordering::Relaxed),before+1);
        assert!(!store.cache.as_ref().unwrap().contains_key(b"big".as_slice()));
        drop(rows);
        assert!(store.mget(&[b"big",b"big",b"big"]).is_err());
        assert_eq!(frequency.estimate(hash),2);
        assert_eq!(store.metrics.l1_admission_skips.load(Ordering::Relaxed),before+1);
        let rows=store.mget(&[b"small".as_slice(),b"missing".as_slice(),b"small".as_slice()])?;
        assert_eq!(rows[0].as_ref().unwrap().as_ref(),b"abc");
        assert!(rows[1].is_none());
        assert_eq!(rows[0].as_ref().unwrap().as_ptr(),rows[2].as_ref().unwrap().as_ptr());
        assert_eq!(store.cache.as_ref().unwrap().get(b"small".as_slice()).unwrap().value.as_ptr(),rows[0].as_ref().unwrap().as_ptr());
        assert_eq!(store.db.verify()?.entries,2);
        drop(rows);drop(store);
        let disk=Store::open_v2(name,8*1024*1024,0,16*1024*1024,0,false)?;
        let rows=disk.mget(&[b"big",b"big"])?;
        assert_eq!(rows[0].as_ref().unwrap().as_ptr(),rows[1].as_ref().unwrap().as_ptr());
        assert_eq!(rows[0].as_ref().unwrap().as_ref(),big.as_slice());
        assert_eq!(disk.metrics.l1_admission_skips.load(Ordering::Relaxed),0);
        Ok(())
    }
    #[test]
    fn v2_l1_pressure_and_response_budget()->Result<()>{
        let(root,path)=create("budget")?;
        let sample=root.0.join("memory.current");
        std::fs::write(&sample,"1")?;
        let mut store=Store::open_v2(path.to_str().unwrap(),8*1024*1024,1024*1024,16*1024*1024,0,false)?;
        store.configure_cache_entry_limit(1024);
        store.configure_cache_write_allocate(false);
        store.pressure=Pressure::new(Some(sample.clone()),100,80)?;
        store.sample_pressure()?;
        let big=vec![42;4*1024*1024];
        store.mset(&[b"small".as_slice(),b"first".as_slice(),b"big".as_slice(),big.as_slice()])?;
        let cache=store.cache.as_ref().unwrap();
        assert!(!cache.contains_key(b"small".as_slice()));
        assert_eq!(store.inspect(b"small",|e,_|Ok(e.unwrap().value.clone()))?.as_ref(),b"first");
        assert!(cache.contains_key(b"small".as_slice()));
        let rows=store.mget(&[b"big",b"big"])?;
        assert_eq!(rows[0].as_ref().unwrap().as_ref(),big.as_slice());
        assert_eq!(rows[0].as_ref().unwrap().as_ptr(),rows[1].as_ref().unwrap().as_ptr());
        assert!(store.mget(&[b"big",b"big",b"big"]).is_err());
        assert!(!cache.contains_key(b"big".as_slice()));
        drop(rows);
        std::fs::write(&sample,"101")?;store.sample_pressure()?;
        assert!(store.pressure.under_pressure());
        assert!(!cache.contains_key(b"small".as_slice()));
        // Already-admitted mutations may finish; cache must not retain them.
        store.mset(&[b"small".as_slice(),b"second".as_slice()])?;
        assert_eq!(store.inspect(b"small",|e,_|Ok(e.unwrap().value.clone()))?.as_ref(),b"second");
        assert!(!cache.contains_key(b"small".as_slice()));
        std::fs::write(&sample,"81")?;store.sample_pressure()?;
        assert!(store.pressure.under_pressure());
        std::fs::write(&sample,"80")?;store.sample_pressure()?;
        assert!(!store.pressure.under_pressure());
        store.inspect(b"small",|_,_|Ok(()))?;
        assert_eq!(cache.get(b"small".as_slice()).unwrap().value.as_ref(),b"second");
        store.mset(&[b"small".as_slice(),big.as_slice()])?;
        assert!(!cache.contains_key(b"small".as_slice()));
        assert_eq!(store.inspect_meta(b"small",|e,_|Ok(e.unwrap().logical_bytes))?,(8+5+big.len()) as u64);
        assert!(!cache.contains_key(b"small".as_slice()));
        assert_eq!(store.db.verify()?.entries,2);
        assert!(store.metrics.l1_admission_skips.load(Ordering::Relaxed)>0);
        drop(store);
        let reopened=Store::open_v2(path.to_str().unwrap(),8*1024*1024,0,16*1024*1024,0,false)?;
        assert_eq!(reopened.inspect(b"small",|e,_|Ok(e.unwrap().value.len()))?,big.len());
        Ok(())
    }
    #[test]
    fn v2_borrowed_group_stage_keeps_queue_order_and_quota()->Result<()>{
        let(_root,path)=create("borrowed-group")?;
        let name=path.to_str().unwrap();
        // Test disk-only and hot cache, including rejected replacement of
        // the same key and a later successful write in the same transaction.
        for hot in [0,1024*1024]{
            let store=Store::open_v2(name,8*1024*1024,hot,32,0,false)?;
            store.count_keys(&[b"a",b"b"],true)?;
            store.apply_meta(b"a",|_,now|Ok(Change::Put(Entry{value:Bytes::from_static(b"old"),expires_ms:Some(now+60000)},())))?;
            let writes=[(b"a".to_vec(),Bytes::from_static(b"first")),
                        (b"a".to_vec(),Bytes::from(vec![7;64])),
                        (b"b".to_vec(),Bytes::from_static(b"ok")),
                        (b"a".to_vec(),Bytes::from_static(b"last"))];
            assert_eq!(store.group_set(&writes)?,vec![true,false,true,true]);
            assert_eq!(store.inspect(b"a",|e,_|Ok(e.map(|x|(x.value.clone(),x.expires_ms))))?,Some((Bytes::from_static(b"last"),None)));
            assert_eq!(store.inspect(b"b",|e,_|Ok(e.unwrap().value.clone()))?.as_ref(),b"ok");
            let integrity=store.db.verify()?;
            assert_eq!(integrity.entries,2);assert_eq!(integrity.ttl_entries,0);assert_eq!(integrity.logical_bytes,24);
            let tx=store.db.begin()?;
            let valid=Entry{value:Bytes::from_static(b"new"),expires_ms:None};
            assert_eq!(tx.stage_entry(32,b"a",&valid)?,Stage::Applied);
            let invalid=Entry{value:Bytes::from_static(b"bad"),expires_ms:Some(0)};
            assert!(tx.stage_entry(32,b"a",&invalid).is_err());
            assert!(tx.commit().is_err());
            assert_eq!(Backend::read(&store.db,b"a")?.unwrap().value.as_ref(),b"last");
            assert_eq!(store.db.verify()?,integrity);
        }
        Ok(())
    }
    #[test]
    fn v2_group_quota_and_expiry_cleanup()->Result<()>{
        let(_root,path)=create("group")?;
        let store=Store::open_v2(path.to_str().unwrap(),8*1024*1024,1024*1024,128,0,false)?;
        let requests=[(b"k".to_vec(),Bytes::from_static(b"one")),(b"oversized".to_vec(),Bytes::from(vec![7;256])),(b"k".to_vec(),Bytes::from_static(b"last"))];
        assert_eq!(store.group_set(&requests)?,vec![true,false,true]);
        assert_eq!(store.inspect(b"k",|e,_|Ok(e.unwrap().value.clone()))?.as_ref(),b"last");
        assert!(store.db.read_meta(b"oversized")?.is_none());
        store.apply_meta(b"k",|_,_|Ok(Change::SetExpiry(Some(1),())))?;
        assert!(store.inspect(b"k",|e,_|Ok(e.is_none()))?);
        assert_eq!(store.cleanup_expired(16)?,1);
        assert_eq!(store.db.verify()?.logical_bytes,0);
        assert!(store.cache.as_ref().unwrap().get(b"k".as_slice()).is_none());
        Ok(())
    }
}

#[cfg(test)]
mod integrity_tests {
    use super::*;
    #[cfg(unix)]
    #[test]
    fn v1_commit_identity_boundary()->Result<()>{
        let path=std::env::temp_dir().join(format!("rustcache-commit-identity-{}-{}.redb",std::process::id(),now_ms()));
        let open=||Store::open(path.to_str().unwrap(),8*1024*1024,1024*1024,16*1024*1024,0,false);
        let result=(||->Result<()>{commit_identity_boundary_contract(open()?,&path,open)})();
        let _=std::fs::remove_file(&path);let _=std::fs::remove_file(path.with_extension("commit-original"));result
    }
    #[cfg(unix)]
    #[test]
    fn v1_unguarded_growth_checks_database_identity()->Result<()>{
        let root=std::env::temp_dir().join(format!("rustcache-unguarded-growth-{}-{}",std::process::id(),now_ms()));
        std::fs::create_dir(&root)?;
        let result=(||->Result<()>{
            let path=root.join("db.redb");
            let store=Store::open(path.to_str().unwrap(),8*1024*1024,1024*1024,16*1024*1024,0,false)?;
            unguarded_growth_identity_contract(&store,&path)?;
            drop(store);
            let reopened=Store::open(path.to_str().unwrap(),8*1024*1024,0,16*1024*1024,0,false)?;
            assert_eq!(reopened.inspect(b"k",|e,_|Ok(e.unwrap().value.clone()))?.as_ref(),b"restored");
            assert_eq!(reopened.inspect(b"g",|e,_|Ok(e.unwrap().value.clone()))?.as_ref(),b"group");
            assert!(reopened.inspect(b"delete",|e,_|Ok(e.is_none()))?);
            assert_eq!(reopened.db.verify()?.ttl_entries,1);
            Ok(())
        })();
        let _=std::fs::remove_dir_all(root);result
    }
    #[cfg(unix)]
    #[test]
    fn capacity_guard_rejects_replaced_database_path()->Result<()>{
        let root=std::env::temp_dir().join(format!("rustcache-capacity-identity-{}-{}",std::process::id(),now_ms()));
        std::fs::create_dir(&root)?;
        let result=(||->Result<()>{
            let path=root.join("db");let original=root.join("original");
            let mut store=Store::open(path.to_str().unwrap(),8*1024*1024,1024*1024,1024*1024,0,false)?;
            store.mset(&[b"k".as_slice(),b"old".as_slice(),b"d".as_slice(),b"delete".as_slice()])?;
            store.configure_disk_reserve(1)?;
            let commits=store.metrics.commit_attempts.load(Ordering::Relaxed);
            std::fs::rename(&path,&original)?;
            std::fs::write(&path,b"unrelated file")?;
            assert!(store.mset(&[b"k".as_slice(),b"new".as_slice()]).is_err());
            assert!(store.group_set(&[(b"k".to_vec(),Bytes::from_static(b"new"))]).is_err());
            assert!(store.apply_meta(b"k",|_,now|Ok(Change::SetExpiry(Some(now+60000),()))).is_err());
            assert_eq!(store.metrics.commit_attempts.load(Ordering::Relaxed),commits);
            assert_eq!(store.metrics.disk_sample_errors.load(Ordering::Relaxed),3);
            assert!(store.info().is_err());
            assert!(store.configure_disk_reserve(1).is_err());
            store.configure_disk_reserve(0)?;
            store.physical_high_water=u64::MAX;
            assert!(store.mset(&[b"k".as_slice(),b"new".as_slice()]).is_err());
            assert_eq!(store.metrics.commit_attempts.load(Ordering::Relaxed),commits);
            assert_eq!(store.metrics.disk_sample_errors.load(Ordering::Relaxed),4);
            assert_eq!(store.inspect(b"k",|e,_|Ok(e.unwrap().value.clone()))?.as_ref(),b"old");
            // Capacity recovery never bypasses identity, even under the
            // physical guard. Restore the original path before deleting.
            assert!(store.count_keys(&[b"d"],true).is_err());
            assert_eq!(store.metrics.commit_attempts.load(Ordering::Relaxed),commits);
            assert_eq!(store.metrics.disk_sample_errors.load(Ordering::Relaxed),5);
            assert_eq!(std::fs::read(&path)?,b"unrelated file");
            std::fs::remove_file(&path)?;
            std::fs::rename(&original,&path)?;
            assert_eq!(store.count_keys(&[b"d"],true)?,1);
            store.configure_disk_reserve(1)?;
            store.mset(&[b"k".as_slice(),b"new".as_slice()])?;
            assert_eq!(store.db.verify()?.entries,1);
            drop(store);
            let reopened=Store::open(path.to_str().unwrap(),8*1024*1024,0,1024*1024,0,false)?;
            assert_eq!(reopened.inspect(b"k",|e,_|Ok(e.unwrap().value.clone()))?.as_ref(),b"new");
            assert!(reopened.inspect(b"d",|e,_|Ok(e.is_none()))?);
            Ok(())
        })();
        let _=std::fs::remove_dir_all(root);result
    }
    #[cfg(unix)]
    #[test]
    fn disk_reserve_rejects_growth_but_allows_reads_and_delete()->Result<()> {
        let path=std::env::temp_dir().join(format!("rustcache-reserve-{}-{}.redb",std::process::id(),now_ms()));
        let result=(||->Result<()>{
            let mut store=Store::open(path.to_str().ok_or_else(||anyhow!("path"))?,8*1024*1024,1024,1024*1024,0,false)?;
            store.mset(&[b"key".as_slice(),b"old".as_slice()])?;
            store.configure_disk_reserve(u64::MAX)?;
            assert!(store.mset(&[b"key".as_slice(),b"new".as_slice()]).is_err());
            assert!(store.group_set(&[(b"key".to_vec(),Bytes::from_static(b"new"))]).is_err());
            assert_eq!(store.inspect(b"key",|e,_|Ok(e.unwrap().value.clone()))?.as_ref(),b"old");
            assert_eq!(store.count_keys(&[b"key"],true)?,1);
            assert!(store.inspect(b"key",|e,_|Ok(e.is_none()))?);
            assert_eq!(store.metrics.disk_reserve_rejections.load(Ordering::Relaxed),2);
            assert_eq!(store.db.verify()?.logical_bytes,0);
            store.configure_disk_reserve(0)?;
            store.mset(&[b"key".as_slice(),b"new".as_slice()])?;
            Ok(())
        })();
        let _=std::fs::remove_file(path);result
    }
    #[test]
    fn conditional_metadata_mutation_preserves_cold_admission_and_rollback()->Result<()>{
        let path=std::env::temp_dir().join(format!("rustcache-meta-write-{}-{}.redb",std::process::id(),now_ms()));
        let result=(||->Result<()>{
            let mut store=Store::open(path.to_str().ok_or_else(||anyhow!("path"))?,8*1024*1024,8*1024*1024,5*1024*1024,0,false)?;
            store.configure_cache_write_allocate(false);
            let expiry=now_ms()+600000;
            let big=Bytes::from(vec![42;4*1024*1024]);
            store.apply_meta(b"key",|old,_|{assert!(old.is_none());Ok(Change::Put(Entry{value:big.clone(),expires_ms:Some(expiry)},()))})?;
            let cache=store.cache.as_ref().unwrap();
            assert!(!cache.contains_key(b"key".as_slice()));
            let commits=store.metrics.commit_attempts.load(Ordering::Relaxed);
            store.apply_meta(b"key",|old,_|{assert_eq!(old.unwrap().expires_ms,Some(expiry));Ok(Change::Keep(()))})?;
            assert_eq!(store.metrics.commit_attempts.load(Ordering::Relaxed),commits);
            assert!(!cache.contains_key(b"key".as_slice()));
            assert!(store.apply_meta(b"other",|_,_|Ok(Change::Put(Entry{value:big.clone(),expires_ms:None},()))).is_err());
            assert!(store.db.read_meta(b"other")?.is_none());
            store.apply_meta(b"key",|old,_|Ok(Change::Put(Entry{value:Bytes::from_static(b"replacement"),expires_ms:old.unwrap().expires_ms},())))?;
            assert!(!cache.contains_key(b"key".as_slice()));
            let stored=store.db.read(b"key")?.unwrap();
            assert_eq!(stored.value.as_ref(),b"replacement");
            assert_eq!(stored.expires_ms,Some(expiry));
            assert_eq!(store.db.verify()?.ttl_entries,1);
            // Expired physical row with a failed XX decision still cleans up.
            let tx=store.db.begin()?;
            assert_eq!(tx.stage(store.quota,&BTreeMap::from([(b"expired".to_vec(),Some(Entry{value:big,expires_ms:Some(1)}))]))?,Stage::Applied);
            tx.commit()?;
            store.apply_meta(b"expired",|old,_|{assert!(old.is_none());Ok(Change::Keep(()))})?;
            assert!(store.db.read_meta(b"expired")?.is_none());
            assert_eq!(store.db.verify()?.entries,1);
            assert_eq!(store.metrics.metadata_mutations.load(Ordering::Relaxed),5);
            assert_eq!(store.metrics.misses.load(Ordering::Relaxed),0);
            Ok(())
        })();
        let _=std::fs::remove_file(path);result
    }
    #[test]
    fn v1_single_entry_stage_preserves_quota_ttl_and_cache()->Result<()>{
        for hot in [0,1024*1024]{
            let path=std::env::temp_dir().join(format!("rustcache-single-entry-{}-{}-{hot}.redb",std::process::id(),now_ms()));
            let result=(||->Result<()>{
                let mut store=Store::open(path.to_str().unwrap(),8*1024*1024,hot,64,0,false)?;
                single_entry_stage_contract(&mut store)?;
                let expected=store.db.verify()?;drop(store);
                let reopened=Store::open(path.to_str().unwrap(),8*1024*1024,hot,64,0,false)?;
                assert_eq!(reopened.db.verify()?,expected);
                Ok(())
            })();
            let _=std::fs::remove_file(path);result?;
        }
        Ok(())
    }
    #[test]
    fn v1_mset_prepares_payloads_before_shards()->Result<()>{
        for eviction in [false,true]{
            let path=std::env::temp_dir().join(format!("rustcache-mset-before-shards-{}-{}-{eviction}.redb",std::process::id(),now_ms()));
            let result=(||->Result<()>{
                let store=Store::open(path.to_str().unwrap(),8*1024*1024,1024*1024,16*1024*1024,0,eviction)?;
                mset_prepares_payloads_before_shards_contract(&store)
            })();
            let _=std::fs::remove_file(path);result?;
        }
        Ok(())
    }
    #[test]
    fn v1_duplicate_mset_copies_only_final_payload()->Result<()>{
        let path=std::env::temp_dir().join(format!("rustcache-duplicate-mset-copy-{}-{}.redb",std::process::id(),now_ms()));
        let result=(||->Result<()>{
            let store=Store::open(path.to_str().ok_or_else(||anyhow!("path"))?,8*1024*1024,1024*1024,1024*1024,0,false)?;
            duplicate_mset_copy_contract(&store)
        })();
        let _=std::fs::remove_file(path);result
    }
    #[test]
    fn v1_hybrid_borrowed_read_and_inline_shards()->Result<()>{
        let path=std::env::temp_dir().join(format!("rustcache-borrowed-read-inline-{}-{}.redb",std::process::id(),now_ms()));
        let result=(||->Result<()>{
            let mut store=Store::open(path.to_str().ok_or_else(||anyhow!("path"))?,8*1024*1024,1024*1024,16*1024*1024,0,false)?;
            hybrid_borrowed_read_and_inline_shards_contract(&mut store)
        })();
        let _=std::fs::remove_file(path);result
    }
    #[cfg(unix)]
    #[test]
    fn v1_operational_readiness()->Result<()>{
        let root=std::env::temp_dir().join(format!("rustcache-readiness-{}-{}",std::process::id(),now_ms()));
        std::fs::create_dir(&root)?;
        let result=(||->Result<()>{
            let path=root.join("db.redb");
            let mut store=Store::open(path.to_str().unwrap(),8*1024*1024,1024*1024,64*1024*1024,0,false)?;
            readiness_contract(&mut store,&path)?;
            drop(store);
            let reopened=Store::open(path.to_str().unwrap(),8*1024*1024,0,64*1024*1024,0,false)?;
            assert_eq!(reopened.readiness(),None);
            Ok(())
        })();
        let _=std::fs::remove_dir_all(root);result
    }
    #[test]
    fn v1_shard_panic_fails_closed_across_shards()->Result<()>{
        let path=std::env::temp_dir().join(format!("rustcache-shard-panic-{}-{}.redb",std::process::id(),now_ms()));
        let open=||Store::open(path.to_str().unwrap(),8*1024*1024,1024*1024,16*1024*1024,0,false);
        let result=(||->Result<()>{shard_failure_contract(open()?,open)})();
        let _=std::fs::remove_file(path);result
    }
    #[test]
    fn v1_concurrent_read_failure_requires_reopen()->Result<()>{
        for hot in [0,1024*1024]{
            for metadata in [false,true]{
                for fault in 1..=2{
                    let path=std::env::temp_dir().join(format!("rustcache-read-failure-{}-{}-{hot}-{metadata}-{fault}.redb",std::process::id(),now_ms()));
                    let open=||Store::open(path.to_str().unwrap(),8*1024*1024,hot,16*1024*1024,0,false);
                    let result=(||->Result<()>{concurrent_read_failure_contract(open()?,open,metadata,fault)})();
                    let _=std::fs::remove_file(path);result?;
                }
            }
        }
        Ok(())
    }
    #[test]
    fn v1_expired_mutation_snapshot_skips_payload()->Result<()>{
        for hot in [0,1024*1024]{
            let path=std::env::temp_dir().join(format!("rustcache-expired-mutation-{}-{}-{hot}.redb",std::process::id(),now_ms()));
            let open=||Store::open(path.to_str().unwrap(),8*1024*1024,hot,16*1024*1024,0,false);
            let result=(||->Result<()>{expired_payload_mutation_contract(open()?,open)})();
            let _=std::fs::remove_file(path);result?;
        }
        Ok(())
    }
    #[test]
    fn v1_actual_commit_error_rolls_back_or_persists_and_fails_closed()->Result<()>{
        let root=std::env::temp_dir().join(format!("rustcache-commit-error-{}-{}",std::process::id(),now_ms()));
        std::fs::create_dir(&root)?;
        let result=(||->Result<()>{
            for operation in 0..6{
                for fault in 1..=2{
                    let path=root.join(format!("{operation}-{fault}.redb"));
                    let open=||Store::open(path.to_str().unwrap(),8*1024*1024,1024*1024,16*1024*1024,0,false);
                    actual_commit_error_contract(open()?,open,operation,fault)?;
                }
            }
            Ok(())
        })();
        let _=std::fs::remove_dir_all(root);result
    }
    #[test]
    fn v1_online_ttl_cleanup_has_logical_byte_budget()->Result<()>{
        let path=std::env::temp_dir().join(format!("rustcache-bounded-ttl-{}-{}.redb",std::process::id(),now_ms()));
        let result=(||->Result<()>{
            let store=Store::open(path.to_str().unwrap(),8*1024*1024,1024*1024,64*1024*1024,0,false)?;
            bounded_ttl_cleanup_contract(&store)?;
            let before=store.db.verify()?;drop(store);
            let reopened=Store::open(path.to_str().unwrap(),8*1024*1024,0,64*1024*1024,0,false)?;
            assert_eq!(reopened.db.verify()?,before);
            Ok(())
        })();
        let _=std::fs::remove_file(path);result
    }
    #[test]
    fn v1_precommit_failure_is_distinct_from_quota_and_commit()->Result<()>{
        let path=std::env::temp_dir().join(format!("rustcache-precommit-{}-{}.redb",std::process::id(),now_ms()));
        let result=(||->Result<()>{
            let store=Store::open(path.to_str().unwrap(),8*1024*1024,1024*1024,128,0,false)?;
            precommit_failure_contract(&store)
        })();
        let _=std::fs::remove_file(path);result
    }
    #[test]
    fn v1_page_cache_telemetry()->Result<()>{
        let path=std::env::temp_dir().join(format!("rustcache-page-telemetry-{}-{}.redb",std::process::id(),now_ms()));
        let result=(||->Result<()>{
            let store=Store::open(path.to_str().unwrap(),1024*1024,0,16*1024*1024,0,false)?;
            page_cache_telemetry_contract(&store)
        })();
        let _=std::fs::remove_file(path);result
    }
    #[test]
    fn v1_disk_read_fast_path_preserves_snapshot_budget_and_metrics()->Result<()>{
        let path=std::env::temp_dir().join(format!("rustcache-disk-read-fast-path-{}-{}.redb",std::process::id(),now_ms()));
        let result=(||->Result<()>{
            let mut store=Store::open(path.to_str().ok_or_else(||anyhow!("path"))?,8*1024*1024,0,16*1024*1024,0,false)?;
            disk_read_fast_path_contract(&mut store)
        })();
        let _=std::fs::remove_file(path);result
    }
    #[test]
    fn duplicate_cold_reads_share_payload_and_keep_wire_budget()->Result<()>{
        let path=std::env::temp_dir().join(format!("rustcache-shared-mget-{}-{}.redb",std::process::id(),now_ms()));
        let result=(||->Result<()>{
            let store=Store::open(path.to_str().ok_or_else(||anyhow!("path"))?,8*1024*1024,0,16*1024*1024,0,false)?;
            let big=vec![42;4*1024*1024];
            store.mset(&[b"big".as_slice(),big.as_slice()])?;
            let replies=store.mget(&[b"big".as_slice(),b"missing".as_slice(),b"big".as_slice()])?;
            assert!(replies[1].is_none());
            assert_eq!(replies[0].as_ref().unwrap().as_ref(),big.as_slice());
            assert_eq!(replies[0].as_ref().unwrap().as_ptr(),replies[2].as_ref().unwrap().as_ptr());
            assert!(store.mget(&[b"big",b"big",b"big"]).is_err());
            let tx=store.db.begin()?;
            let expired=Entry{value:Bytes::from(big),expires_ms:Some(1)};
            assert_eq!(tx.stage(16*1024*1024,&BTreeMap::from([(b"expired".to_vec(),Some(expired))]))?,Stage::Applied);
            tx.commit()?;
            assert!(store.inspect(b"expired",|e,_|Ok(e.is_none()))?);
            // Pure read does not delete an expired on-disk row; mutation
            // path still sees it and retains its existing cleanup behavior.
            assert!(store.db.read_meta(b"expired")?.is_some());
            store.apply(b"expired",|e,_|{assert!(e.is_none());Ok(Change::Keep(()))})?;
            assert!(store.db.read_meta(b"expired")?.is_none());
            assert_eq!(store.db.verify()?.entries,1);
            Ok(())
        })();
        let _=std::fs::remove_file(path);result
    }
    #[test]
    fn read_fill_admission_preserves_hot_replacements_and_group_order()->Result<()> {
        let path=std::env::temp_dir().join(format!("rustcache-read-fill-{}-{}.redb",std::process::id(),now_ms()));
        let result=(||->Result<()>{
            let mut store=Store::open(path.to_str().ok_or_else(||anyhow!("path"))?,8*1024*1024,1024*1024,4*1024*1024,0,false)?;
            store.configure_cache_write_allocate(false);
            store.mset(&[b"hot".as_slice(),b"first".as_slice(),b"cold".as_slice(),b"first".as_slice()])?;
            let cache=store.cache.as_ref().unwrap();
            assert!(cache.get(b"hot".as_slice()).is_none());
            assert!(cache.get(b"cold".as_slice()).is_none());
            assert_eq!(store.inspect(b"hot",|e,_|Ok(e.unwrap().value.clone()))?.as_ref(),b"first");
            assert!(cache.get(b"hot".as_slice()).is_some());
            let writes=[(b"hot".to_vec(),Bytes::from_static(b"second")),(b"cold".to_vec(),Bytes::from_static(b"second")),(b"hot".to_vec(),Bytes::from_static(b"last"))];
            assert_eq!(store.group_set(&writes)?,vec![true,true,true]);
            assert_eq!(cache.get(b"hot".as_slice()).unwrap().value.as_ref(),b"last");
            assert!(cache.get(b"cold".as_slice()).is_none());
            assert_eq!(store.inspect(b"cold",|e,_|Ok(e.unwrap().value.clone()))?.as_ref(),b"second");
            assert_eq!(store.count_keys(&[b"hot"],true)?,1);
            assert!(cache.get(b"hot".as_slice()).is_none());
            assert_eq!(store.db.verify()?.entries,1);
            Ok(())
        })();
        let _=std::fs::remove_file(path);result
    }
    #[test]
    fn individual_cache_limit_keeps_oversized_replacement_off_l1()->Result<()> {
        let path=std::env::temp_dir().join(format!("rustcache-cache-limit-{}-{}.redb",std::process::id(),now_ms()));
        let result=(||->Result<()>{
            let mut store=Store::open(path.to_str().ok_or_else(||anyhow!("path"))?,8*1024*1024,1024*1024,4*1024*1024,0,false)?;
            store.configure_cache_entry_limit(1024);
            let small=b"small".as_slice();
            store.mset(&[b"key".as_slice(),small,b"other".as_slice(),small])?;
            let cache=store.cache.as_ref().unwrap();
            assert!(cache.get(b"key".as_slice()).is_some());
            let big=vec![42;2048];
            store.mset(&[b"key".as_slice(),big.as_slice()])?;
            assert!(cache.get(b"key".as_slice()).is_none());
            assert!(cache.get(b"other".as_slice()).is_some());
            assert_eq!(store.inspect(b"key",|e,_|Ok(e.unwrap().value.len()))?,2048);
            assert!(cache.get(b"key".as_slice()).is_none());
            assert_eq!(store.db.verify()?.entries,2);
            assert!(store.metrics.l1_admission_skips.load(Ordering::Relaxed)>=2);
            Ok(())
        })();
        let _=std::fs::remove_file(path);result
    }
    #[test]
    fn pressure_sweep_and_skipped_publication_preserve_coherence()->Result<()> {
        let root=std::env::temp_dir().join(format!("rustcache-pressure-{}-{}",std::process::id(),now_ms()));
        std::fs::create_dir(&root)?;
        let result=(||->Result<()>{
            let sample=root.join("memory.current");
            std::fs::write(&sample,"1")?;
            let path=root.join("data.redb");
            let mut store=Store::open(path.to_str().ok_or_else(||anyhow!("path"))?,8*1024*1024,1024,1024*1024,0,false)?;
            store.pressure=Pressure::new(Some(sample.clone()),100,80)?;
            store.sample_pressure()?;
            store.mset(&[b"key".as_slice(),b"old".as_slice()])?;
            let cache=store.cache.as_ref().unwrap();
            assert!(cache.get(b"key".as_slice()).is_some());
            std::fs::write(&sample,"101")?;store.sample_pressure()?;
            assert!(cache.get(b"key".as_slice()).is_none());
            // A previously admitted write can finish during pressure.
            store.mset(&[b"key".as_slice(),b"new".as_slice()])?;
            assert!(cache.get(b"key".as_slice()).is_none());
            assert_eq!(store.inspect(b"key",|e,_|Ok(e.unwrap().value.clone()))?.as_ref(),b"new");
            assert!(cache.get(b"key".as_slice()).is_none());
            std::fs::write(&sample,"80")?;store.sample_pressure()?;
            store.inspect(b"key",|_,_|Ok(()))?;
            assert_eq!(cache.get(b"key".as_slice()).unwrap().value.as_ref(),b"new");
            let large=vec![b'x';2048];store.mset(&[b"key".as_slice(),large.as_slice()])?;
            assert!(cache.get(b"key".as_slice()).is_none());
            assert_eq!(store.inspect(b"key",|e,_|Ok(e.unwrap().value.len()))?,2048);
            assert!(cache.get(b"key".as_slice()).is_none());
            assert!(store.metrics.l1_admission_skips.load(Ordering::Relaxed)>=3);
            std::fs::remove_file(&sample)?;
            assert!(store.sample_pressure().is_err());assert!(store.pressure.under_pressure());
            Ok(())
        })();
        let _=std::fs::remove_dir_all(root);result
    }
    #[test]
    fn shared_request_mset_detaches_retained_payload()->Result<()> {
        let path=std::env::temp_dir().join(format!("rustcache-owned-{}-{}.redb",std::process::id(),now_ms()));
        let result=(||->Result<()>{
            let store=Store::open(path.to_str().ok_or_else(||anyhow!("path"))?,8*1024*1024,1024*1024,1024*1024,0,false)?;
            let backing=Bytes::from(vec![b'x';1024*1024]);
            let value=backing.slice(100..103);
            let ptr=value.as_ptr();
            let keys=[Bytes::from_static(b"key"),value];
            store.mset(&keys)?;
            store.inspect(b"key",|e,_|{
                let e=e.expect("value");
                assert_eq!(e.value.as_ref(),b"xxx");
                assert_ne!(e.value.as_ptr(),ptr);Ok(())
            })?;
            assert_eq!(store.count_keys(&[Bytes::from_static(b"key"),Bytes::from_static(b"key")],false)?,2);
            assert_eq!(store.count_keys(&[Bytes::from_static(b"key"),Bytes::from_static(b"key")],true)?,1);
            Ok(())
        })();
        let _=std::fs::remove_file(path);result
    }
    #[test]
    fn storage_order_eviction_stops_at_required_victims_and_keeps_incoming_key()->Result<()>{
        let path=std::env::temp_dir().join(format!("rustcache-storage-order-stop-{}-{}.redb",std::process::id(),now_ms()));
        let result=(||->Result<()>{
            let store=Store::open(path.to_str().unwrap(),8*1024*1024,1024*1024,400,0,true)?;
            let payload=vec![1;32];
            for i in 0..8{
                let key=format!("k{i}");
                store.mset(&[key.as_bytes(),payload.as_slice()])?;
            }
            assert_eq!(store.db.verify()?.logical_bytes,336);
            // Updating the first key must not evict itself. Only k1 is
            // needed to cover the new value's net growth.
            let larger=vec![2;128];
            store.mset(&[b"k0".as_slice(),larger.as_slice()])?;
            assert_eq!(store.db.verify()?.logical_bytes,390);
            assert_eq!(store.inspect(b"k0",|e,_|Ok(e.unwrap().value.len()))?,128);
            assert!(store.inspect(b"k1",|e,_|Ok(e.is_none()))?);
            for i in 2..8{
                let key=format!("k{i}");
                assert_eq!(store.inspect(key.as_bytes(),|e,_|Ok(e.unwrap().value.len()))?,32);
            }
            assert_eq!(store.metrics.evicted.load(Ordering::Relaxed),1);
            let before=store.db.verify()?;
            let oversized=vec![0;401];
            assert!(store.mset(&[b"too-large".as_slice(),oversized.as_slice()]).is_err());
            assert_eq!(store.db.verify()?,before);
            Ok(())
        })();
        let _=std::fs::remove_file(path);result
    }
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
            assert_eq!(store.db.verify()?.entries,2);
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
            assert_eq!(store.db.verify()?.logical_bytes,23);
            assert_eq!(store.metrics.group_commits.load(Ordering::Relaxed),1);
            assert_eq!(store.metrics.group_writes.load(Ordering::Relaxed),3);
            Ok(())
        })();
        let _=std::fs::remove_file(path);
        result
    }
    #[test]
    fn fail_closed_preserves_storage_and_rejects_new_operations() -> Result<()> {
        let path=std::env::temp_dir().join(format!("rustcache-integrity-{}-{}.redb",std::process::id(),now_ms()));
        let name=path.to_str().ok_or_else(||anyhow!("invalid temporary path"))?;
        let result=(||->Result<()> {
            let store=Store::open(name,8*1024*1024,0,1024*1024,0,false)?;
            store.apply(b"key",|_,_|Ok(Change::Put(Entry{value:Bytes::from_static(b"value"),expires_ms:None},())))?;
            assert_eq!(store.db.verify()?.logical_bytes,16);
            assert_eq!(store.cleanup_expired(8)?,0);
            assert_eq!(store.inspect(b"key",|e,_|Ok(e.map(|x|x.value.clone())))?,Some(Bytes::from_static(b"value")));
            assert_eq!(store.db.verify()?.ttl_entries,0);
            store.fail_commit();
            assert!(store.inspect(b"key",|_,_|Ok(())).is_err());
            assert!(store.apply(b"key",|_,_|Ok(Change::Keep(()))).is_err());
            Ok(())
        })();
        let _=std::fs::remove_file(path);
        result
    }
}


impl<B:Backend> Engine for Store<B> {
 fn inspect<T>(&self,key:&[u8],f:impl FnOnce(Option<&Entry>,u64)->Result<T>)->Result<T>{Store::inspect(self,key,f)}
 fn inspect_meta<T>(&self,key:&[u8],f:impl FnOnce(Option<EntryMeta>,u64)->Result<T>)->Result<T>{Store::inspect_meta(self,key,f)}
 fn apply<T>(&self,key:&[u8],f:impl FnOnce(Option<&Entry>,u64)->Result<Change<T>>)->Result<T>{Store::apply(self,key,f)}
 fn apply_meta<T>(&self,key:&[u8],f:impl FnOnce(Option<EntryMeta>,u64)->Result<Change<T>>)->Result<T>{Store::apply_meta(self,key,f)}
 fn mget(&self,keys:&[impl AsRef<[u8]>])->Result<Vec<Option<Bytes>>>{Store::mget(self,keys)}
 fn mset(&self,pairs:&[impl AsRef<[u8]>])->Result<()>{Store::mset(self,pairs)}
 fn count_keys(&self,keys:&[impl AsRef<[u8]>],delete:bool)->Result<i64>{Store::count_keys(self,keys,delete)}
 fn info(&self)->Result<Vec<u8>>{Store::info(self)}
}
