#[cfg(feature="experimental-v2")]
pub mod experimental_v2;
use anyhow::{anyhow,bail,Result};
use std::{cell::Cell,collections::BTreeMap};
use redb::{Database,ReadableTable,ReadableTableMetadata,TableDefinition,WriteTransaction};
use rustcache_storage::{Backend,Entry,EntryMeta,ExpiryCandidate,Integrity,Mutations,Projection,Stage,Transaction};
use rustcache_expiration::expiry_key;
mod capacity;
pub use capacity::{space,Space};
const TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("entries_v1");
const EXPIRY: TableDefinition<&[u8], u8> = TableDefinition::new("expiry_v1");
const META: TableDefinition<&str, u64> = TableDefinition::new("meta_v1");
const USED: &str = "logical_bytes";
const MAX_KEY:usize=4096;
const MAX_VALUE:usize=4*1024*1024;
fn validate_key(key:&[u8])->Result<()>{
    anyhow::ensure!(key.len()<=MAX_KEY,"key too large");Ok(())
}
fn validate_change(key:&[u8],entry:Option<&Entry>)->Result<()>{
    validate_key(key)?;
    if let Some(e)=entry{
        anyhow::ensure!(e.value.len()<=MAX_VALUE,"value too large");
        anyhow::ensure!(e.expires_ms!=Some(0),"invalid expiry sentinel");
    }
    Ok(())
}
fn parse_expiry_key(raw:&[u8])->Result<(u64,&[u8])>{
    anyhow::ensure!((8..=8+MAX_KEY).contains(&raw.len()),"invalid expiry index key");
    let ts=u64::from_be_bytes(raw[..8].try_into()?);
    anyhow::ensure!(ts!=0,"invalid zero expiry index");
    Ok((ts,&raw[8..]))
}

// Never initialize V1 tables in an existing V2 (including partial V2) file.
fn reject_v2(db:&Database)->Result<()>{
    let tx=db.begin_read()?;
    for name in ["experimental_head","experimental_data","experimental_ttl","experimental_meta"]{
        use redb::TableHandle;
        if tx.list_tables()?.any(|table|table.name()==name){bail!("V2 database cannot be opened as V1");}
    }
    Ok(())
}
fn reject_v1(db:&Database)->Result<()>{
    use redb::TableHandle;
    let tx=db.begin_read()?;
    if tx.list_tables()?.any(|t|matches!(t.name(),"entries_v1"|"expiry_v1"|"meta_v1")){bail!("V1 database cannot be opened as V2");}
    Ok(())
}
fn open(path:&str,page_cache:usize)->Result<Database>{
    use redb::TableHandle;
    let db=Database::builder().set_cache_size(page_cache).create(path)?;
    reject_v2(&db)?;
    // Classify before opening any table in a write transaction: redb's
    // open_table on a writer creates missing tables. Only a fresh schema
    // or the original entries-only V1 schema may be initialized.
    let (entries,expiry,meta)={
        let tx=db.begin_read()?;
        anyhow::ensure!(tx.list_multimap_tables()?.next().is_none(),"unrecognized V1 multimap table");
        let mut flags=(false,false,false);
        for table in tx.list_tables()?{
            match table.name(){
                "entries_v1"=>flags.0=true,
                "expiry_v1"=>flags.1=true,
                "meta_v1"=>flags.2=true,
                _=>bail!("unrecognized V1 database table"),
            }
        }
        flags
    };
    if entries&&expiry&&meta{
        // A current schema must already have all typed tables and quota.
        // Do not recreate missing metadata or commit an empty writer on open.
        let tx=db.begin_read()?;
        tx.open_table(TABLE)?;
        tx.open_table(EXPIRY)?;
        let m=tx.open_table(META)?;
        anyhow::ensure!(m.get(USED)?.is_some(),"missing quota metadata; verify database");
        anyhow::ensure!(m.len()?==1,"unexpected V1 metadata row");
        drop(m);drop(tx);
        return Ok(db);
    }
    anyhow::ensure!(!expiry&&!meta,"incomplete V1 schema; verify database");
    // Empty database or original entries-only schema. Upgrade in one
    // transaction, streaming old entries without materializing payloads.
    let txn=db.begin_write()?;
    {
        let t=txn.open_table(TABLE)?;
        let mut index=txn.open_table(EXPIRY)?;
        let mut meta=txn.open_table(META)?;
        let mut total=0u64;
        for row in t.iter()?{
            let(k,v)=row?;
            let entry=metadata(k.value(),v.value())?;
            total=total.checked_add(entry.logical_bytes).ok_or_else(||anyhow!("size overflow"))?;
            if let Some(ts)=entry.expires_ms{
                let ik=expiry_key(ts,k.value());
                anyhow::ensure!(index.insert(ik.as_slice(),0u8)?.is_none(),"duplicate legacy expiry");
            }
        }
        meta.insert(USED,total)?;
    }
    txn.commit()?;
    Ok(db)
}
/// Read a single entry without exposing a read transaction to the caller.
fn read_entry(db:&Database,key:&[u8])->Result<Option<Entry>> {
    let tx=db.begin_read()?;
    let table=tx.open_table(TABLE)?;
    validate_key(key)?;
    let result=table.get(key)?.map(|v|{metadata(key,v.value())?;Entry::decode(v.value())}).transpose()?;
    Ok(result)
}
fn logical_bytes(db:&Database)->Result<u64> {
    let tx=db.begin_read()?;
    let table=tx.open_table(META)?;
    let value=table.get(USED)?.ok_or_else(||anyhow!("missing quota metadata"))?.value();
    Ok(value)
}
/// Walk a bounded cyclic window of ordered keys in one write snapshot.
/// The visitor sees only borrowed data, and at most one cursor key is retained.
/// Excluding the previous cursor on the first pass and including it only on
/// wrap guarantees no duplicate rows within a window, even if it was deleted.
fn visit_eviction_window<F>(tx:&WriteTransaction,cursor:Option<&[u8]>,limit:usize,mut visit:F)->Result<(Option<Vec<u8>>,usize)>
where F:FnMut(&[u8],&[u8])->Result<bool> {
    if limit==0{return Ok((None,0));}
    use std::ops::Bound::{Excluded,Included,Unbounded};
    let table=tx.open_table(TABLE)?;
    let mut last=None;let mut count=0;
    {
        let mut accept=|key:&[u8],value:&[u8]|->Result<bool>{
            let more=visit(key,value)?;
            let buf=last.get_or_insert_with(Vec::new);
            buf.clear();buf.extend_from_slice(key);
            Ok(more)
        };
        'window:{
            if let Some(start)=cursor{
                for row in table.range::<&[u8]>((Excluded(start),Unbounded))?.take(limit){
                    let(k,v)=row?;count+=1;
                    if !accept(k.value(),v.value())?{break 'window;}
                }
                if count<limit{
                    for row in table.range::<&[u8]>((Unbounded,Included(start)))?.take(limit-count){
                        let(k,v)=row?;count+=1;
                        if !accept(k.value(),v.value())?{break 'window;}
                    }
                }
            }else{
                for row in table.iter()?.take(limit){
                    let(k,v)=row?;count+=1;
                    if !accept(k.value(),v.value())?{break 'window;}
                }
            }
        }
    }
    Ok((last,count))
}
fn mutate(quota:u64, tx:&WriteTransaction, changes:&Mutations) -> Result<Stage> {
        mutate_borrowed(quota,tx,changes.iter().map(|(k,v)|(k.as_slice(),v.as_ref())))
    }
fn mutate_borrowed<'a>(quota:u64,tx:&WriteTransaction,changes:impl IntoIterator<Item=(&'a [u8],Option<&'a Entry>)>+Clone)->Result<Stage>{
        let mut table=tx.open_table(TABLE)?;
        let mut index=tx.open_table(EXPIRY)?;
        let mut meta=tx.open_table(META)?;
        let before=meta.get(USED)?.ok_or_else(||anyhow!("missing quota metadata"))?.value();
        let mut total=before;
        // Account for net change before mutating the database; updates are all-or-nothing.
        for (k,new) in changes.clone() {
            validate_change(k,new)?;
            if let Some(old)=table.get(k)? {
                total=total.checked_sub(metadata(k,old.value())?.logical_bytes).ok_or_else(||anyhow!("quota underflow"))?;
            }
            if let Some(e)=new { total=total.checked_add(e.size(k)).ok_or_else(||anyhow!("quota overflow"))?; }
        }
        if total>quota && total>before { return Ok(Stage::QuotaRejected); }
        for (k,new) in changes {
            // Compare against the current transaction snapshot, including prior
            // stages in a group. Avoid rewriting identical entries or unchanged
            // TTL index rows. Never skip a changed expiry or changed payload.
            let (old_expiry,unchanged,exists)={
                let old=table.get(k)?;
                match old {
                    Some(old)=>{
                        let bytes=old.value();
                        let expiry=Entry::expiry(bytes)?;
                        let same=new.is_some_and(|e|e.expires_ms==expiry && e.value.as_ref()==&bytes[8..]);
                        (expiry,same,true)
                    }
                    None=>(None,new.is_none(),false)
                }
            };
            let new_expiry=new.and_then(|e|e.expires_ms);
            anyhow::ensure!(new_expiry!=Some(0),"invalid expiry sentinel");
            if let Some(ts)=old_expiry{
                let ik=expiry_key(ts,k);
                if old_expiry==new_expiry{
                    anyhow::ensure!(index.get(ik.as_slice())?.is_some(),"missing expiry index");
                }else{
                    anyhow::ensure!(index.remove(ik.as_slice())?.is_some(),"missing expiry index");
                }
            }
            if old_expiry!=new_expiry{
                if let Some(ts)=new_expiry{
                    anyhow::ensure!(index.insert(expiry_key(ts,k).as_slice(),0u8)?.is_none(),"orphan destination expiry");
                }
            }
            if unchanged {continue;}
            if let Some(e)=new {
                // Write the existing v1 encoding directly into redb's reserved
                // value buffer. Every byte is initialized before the guard drops.
                // No extra encoded Vec proportional to the value is necessary.
                let len=u32::try_from(e.value.len().checked_add(8).ok_or_else(||anyhow!("entry length overflow"))?)?;
                let mut reserved=table.insert_reserve(k,len)?;
                let raw:&mut [u8]=reserved.as_mut();
                raw[..8].copy_from_slice(&e.expires_ms.unwrap_or(0).to_be_bytes());
                raw[8..].copy_from_slice(&e.value);
            } else if exists {table.remove(k)?;}
        }
        if total!=before {meta.insert(USED,total)?;}
        Ok(Stage::Applied)
    }

// Single-entry staging (including grouped SET) needs only one lookup of
// the old entry. Quota and equality observe the current write snapshot.
fn mutate_one(quota:u64,tx:&WriteTransaction,key:&[u8],entry:&Entry)->Result<Stage>{
    validate_change(key,Some(entry))?;
    let mut table=tx.open_table(TABLE)?;
    let mut index=tx.open_table(EXPIRY)?;
    let mut meta=tx.open_table(META)?;
    let before=meta.get(USED)?.ok_or_else(||anyhow!("missing quota metadata"))?.value();
    let (removed,old_expiry,unchanged)=match table.get(key)?{
        Some(row)=>{
            let raw=row.value();
            let meta=metadata(key,raw)?;let expiry=meta.expires_ms;
            (meta.logical_bytes,expiry,entry.expires_ms==expiry&&entry.value.as_ref()==&raw[8..])
        }
        None=>(0,None,false),
    };
    let after=before.checked_sub(removed).and_then(|n|n.checked_add(entry.size(key)))
        .ok_or_else(||anyhow!("invalid quota projection"))?;
    if !(Projection{before,after}).fits(quota){return Ok(Stage::QuotaRejected);}
    if let Some(ts)=old_expiry{
        let ik=expiry_key(ts,key);
        if old_expiry==entry.expires_ms{
            anyhow::ensure!(index.get(ik.as_slice())?.is_some(),"missing expiry index");
        }else{
            anyhow::ensure!(index.remove(ik.as_slice())?.is_some(),"missing expiry index");
        }
    }
    if old_expiry!=entry.expires_ms{
        if let Some(ts)=entry.expires_ms{
            anyhow::ensure!(ts!=0,"invalid expiry sentinel");
            anyhow::ensure!(index.insert(expiry_key(ts,key).as_slice(),0u8)?.is_none(),"orphan destination expiry");
        }
    }
    if !unchanged{
        let len=u32::try_from(entry.value.len().checked_add(8).ok_or_else(||anyhow!("entry length overflow"))?)?;
        let mut reserved=table.insert_reserve(key,len)?;
        let raw:&mut [u8]=reserved.as_mut();
        raw[..8].copy_from_slice(&entry.expires_ms.unwrap_or(0).to_be_bytes());
        raw[8..].copy_from_slice(&entry.value);
    }
    if after!=before{meta.insert(USED,after)?;}
    Ok(Stage::Applied)
}

fn verify_schema(db:&Database)->Result<Integrity> {
    Ok(verify_content(db,None)?.0)
}
/// Optional in-process fingerprint of the complete ordered logical records.
/// Reuse the same two seeds before and after compaction. Hashing borrows
/// redb row slices, requires no payload copies, and is not a cryptographic
/// or persistent checksum. Normal --check need not hash payload bytes.
fn verify_content(db:&Database,seeds:Option<&[std::collections::hash_map::RandomState;2]>)->Result<(Integrity,Option<[u64;2]>)>{
    use redb::TableHandle;
    use std::hash::{BuildHasher,Hash,Hasher};
    let mut hashes=seeds.map(|s|[s[0].build_hasher(),s[1].build_hasher()]);
    if let Some(hashes)=&mut hashes{for hash in hashes{1u8.hash(hash);}}
    let tx=db.begin_read()?;
    anyhow::ensure!(tx.list_multimap_tables()?.next().is_none(),"unrecognized V1 multimap table");
    for table in tx.list_tables()?{
        anyhow::ensure!(matches!(table.name(),"entries_v1"|"expiry_v1"|"meta_v1"),"unrecognized V1 database table");
    }
    let table=tx.open_table(TABLE)?;
    let index=tx.open_table(EXPIRY)?;
    let meta=tx.open_table(META)?;
    anyhow::ensure!(meta.len()?==1,"unexpected V1 metadata row count");
    let mut report=Integrity{entries:0,ttl_entries:0,logical_bytes:0};
    for row in table.iter()? {
        let (key,raw)=row?;
        let expires=metadata(key.value(),raw.value())?.expires_ms;
        if let Some(hashes)=&mut hashes{
            for hash in hashes{
                key.value().hash(hash);
                raw.value().hash(hash);
            }
        }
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
        let(ts,key)=parse_expiry_key(raw)?;
        let entry=table.get(key)?.ok_or_else(||anyhow!("orphan expiry index row"))?;
        if metadata(key,entry.value())?.expires_ms!=Some(ts) {bail!("stale expiry index row");}
        indexed+=1;
    }
    if indexed!=report.ttl_entries {bail!("expiry index count mismatch");}
    let recorded=meta.get(USED)?.ok_or_else(||anyhow!("missing quota metadata"))?.value();
    if recorded!=report.logical_bytes {bail!("logical quota metadata mismatch: recorded={recorded}, actual={}",report.logical_bytes);}
    Ok((report,hashes.map(|h|[h[0].finish(),h[1].finish()])))
}

/// Offline diagnostic: redb statistics are obtained without committing the
/// diagnostic transaction. Never call this on the live command/metrics path.
fn report_storage(db:&Database,path:&str,phase:&str)->Result<()> {
    let tx=db.begin_write()?;
    let stats=tx.stats()?;
    println!("storage_phase={phase} page_size={} allocated_pages={} leaf_pages={} branch_pages={} stored_bytes={} metadata_bytes={} fragmented_bytes={} tree_height={}",
        stats.page_size(),stats.allocated_pages(),stats.leaf_pages(),stats.branch_pages(),stats.stored_bytes(),stats.metadata_bytes(),stats.fragmented_bytes(),stats.tree_height());
    tx.abort()?;
    let meta=std::fs::metadata(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let allocated=meta.blocks().checked_mul(512).ok_or_else(||anyhow!("allocated file size overflow"))?;
        println!("storage_phase={phase} file_length_bytes={} allocated_file_bytes={allocated}",meta.len());
    }
    #[cfg(not(unix))]
    println!("storage_phase={phase} file_length_bytes={} allocated_file_bytes=unavailable",meta.len());
    Ok(())
}
pub fn storage_stats(path:&str,page_cache:usize)->Result<()> {
    let db=Database::builder().set_cache_size(page_cache).open(path)?;
    reject_v2(&db)?;
    // Match V2 offline inspection: statistics from an invalid schema,
    // quota or TTL index must not be treated as successful evidence.
    // This is a streaming integrity scan, not a cheap live metrics probe.
    let integrity=verify_schema(&db)?;
    println!("maintenance_page_cache_configured_bytes={page_cache}");
    report_storage(&db,path,"inspect")?;
    println!("integrity=ok entries={} ttl_entries={} logical_bytes={}",integrity.entries,integrity.ttl_entries,integrity.logical_bytes);
    Ok(())
}

// Maintenance is an offline operation on an existing file. redb owns its
// exclusive database lock for the entire verification / compaction session.
pub fn maintenance(path:&str,compact:bool,page_cache:usize)->Result<()> {
    let before=std::fs::metadata(path)?.len();
    let mut db=Database::builder().set_cache_size(page_cache).open(path)?;
    reject_v2(&db)?;
    println!("maintenance_page_cache_configured_bytes={page_cache}");
    let seeds=compact.then(||[std::collections::hash_map::RandomState::new(),std::collections::hash_map::RandomState::new()]);
    let (expected,before_content)=verify_content(&db,seeds.as_ref())?;
    if compact {
        report_storage(&db,path,"before")?;
        let changed=db.compact()?;
        let (actual,after_content)=verify_content(&db,seeds.as_ref())?;
        if actual!=expected {bail!("integrity summary changed during compaction");}
        if before_content!=after_content {bail!("logical content changed during compaction");}
        report_storage(&db,path,"after")?;
        println!("compacted={changed} content_verified=true");
    }
    let after=std::fs::metadata(path)?.len();
    println!("integrity=ok entries={} ttl_entries={} logical_bytes={} file_before_bytes={before} file_after_bytes={after}",
        expected.entries,expected.ttl_entries,expected.logical_bytes);
    Ok(())
}


fn metadata(key:&[u8],raw:&[u8])->Result<EntryMeta> {
    validate_key(key)?;
    anyhow::ensure!((8..=8+MAX_VALUE).contains(&raw.len()),"invalid stored value length");
    Ok(EntryMeta{expires_ms:Entry::expiry(raw)?,logical_bytes:(key.len()+raw.len()) as u64})
}
fn project<'a>(tx:&WriteTransaction,changes:impl IntoIterator<Item=(&'a [u8],Option<&'a Entry>)>)->Result<Projection> {
    let table=tx.open_table(TABLE)?;
    let meta=tx.open_table(META)?;
    let before=meta.get(USED)?.ok_or_else(||anyhow!("missing quota metadata"))?.value();
    let mut after=before;
    for (key,entry) in changes {
        validate_change(key,entry)?;
        if let Some(old)=table.get(key)? {
            after=after.checked_sub(metadata(key,old.value())?.logical_bytes).ok_or_else(||anyhow!("quota underflow"))?;
        }
        if let Some(e)=entry {
            after=after.checked_add(e.size(key)).ok_or_else(||anyhow!("quota overflow"))?;
        }
    }
    Ok(Projection{before,after})
}
/// Opaque redb adapter: table handles and encoded values never escape.
pub struct Disk { db:Database }
pub struct DiskTransaction { tx:WriteTransaction, failed:Cell<bool> }
impl DiskTransaction {
    fn ensure_usable(&self)->Result<()> {
        if self.failed.get(){bail!("transaction aborted by previous operation failure");}
        Ok(())
    }
    // A non-quota error may occur after partial staging. Latch failure inside
    // the adapter, so even a caller that mistakenly catches it cannot commit.
    fn checked<T>(&self,op:impl FnOnce()->Result<T>)->Result<T>{
        self.ensure_usable()?;
        // Mark failed before entering the operation so a caught panic cannot
        // turn a partially executed mutation into a committable transaction.
        self.failed.set(true);
        let result=op();
        if result.is_ok(){self.failed.set(false);}
        result
    }
}
impl Disk {
    pub fn open(path:&str,page_cache:usize)->Result<Self>{Ok(Self{db:open(path,page_cache)?})}
}
impl Backend for Disk {
    type Tx=DiskTransaction;
    fn page_cache_evictions(&self)->Option<u64>{
        #[cfg(feature="page-cache-metrics")]
        {Some(self.db.cache_stats().evictions())}
        #[cfg(not(feature="page-cache-metrics"))]
        {None}
    }
    fn begin(&self)->Result<Self::Tx>{Ok(DiskTransaction{tx:self.db.begin_write()?,failed:Cell::new(false)})}
    fn begin_expiry(&self,key:&[u8],expected:EntryMeta,expiry:Option<u64>)->Result<Self::Tx>{
        validate_key(key)?;
        if expiry==Some(0){bail!("invalid expiry sentinel");}
        // Take the exclusive writer first; this fresh transaction has no
        // preceding staged mutations. A concurrent committed read snapshot
        // therefore observes exactly its base state. The read guard keeps
        // the old bytes alive while the write table reserves new storage.
        let tx=self.begin()?;
        tx.checked(||{
            let read=self.db.begin_read()?;
            let source=read.open_table(TABLE)?;
            let raw=source.get(key)?.ok_or_else(||anyhow!("expiry target missing"))?;
            let bytes=raw.value();
            if metadata(key,bytes)?!=expected{bail!("expiry target metadata changed");}
            let mut index=tx.tx.open_table(EXPIRY)?;
            if let Some(ts)=expected.expires_ms{
                let ik=expiry_key(ts,key);
                if index.get(ik.as_slice())?.is_none(){bail!("missing expiry index row");}
            }
            if expected.expires_ms==expiry{return Ok(());}
            if let Some(ts)=expiry{
                let ik=expiry_key(ts,key);
                if index.get(ik.as_slice())?.is_some(){bail!("orphan destination expiry index");}
            }
            if let Some(ts)=expected.expires_ms{
                let ik=expiry_key(ts,key);
                if index.remove(ik.as_slice())?.is_none(){bail!("missing expiry index row");}
            }
            if let Some(ts)=expiry{
                let ik=expiry_key(ts,key);
                index.insert(ik.as_slice(),0u8)?;
            }
            let mut table=tx.tx.open_table(TABLE)?;
            let mut reserved=table.insert_reserve(key,u32::try_from(bytes.len())?)?;
            let dest:&mut [u8]=reserved.as_mut();
            dest[..8].copy_from_slice(&expiry.unwrap_or(0).to_be_bytes());
            dest[8..].copy_from_slice(&bytes[8..]);
            // Same key and encoded length: quota is unchanged. All handles
            // including the committed read snapshot drop before commit.
            Ok(())
        })?;
        Ok(tx)
    }
    fn read(&self,key:&[u8])->Result<Option<Entry>>{read_entry(&self.db,key)}
    fn read_live(&self,key:&[u8],now:u64)->Result<Option<Entry>>{
        validate_key(key)?;
        let tx=self.db.begin_read()?;
        let table=tx.open_table(TABLE)?;
        let Some(raw)=table.get(key)? else{return Ok(None);};
        let bytes=raw.value();
        if !metadata(key,bytes)?.live(now){return Ok(None);}
        Ok(Some(Entry::decode(bytes)?))
    }
    fn read_for_mutation(&self,key:&[u8],now:u64)->Result<(Option<EntryMeta>,Option<Entry>)>{
        validate_key(key)?;
        let tx=self.db.begin_read()?;
        let table=tx.open_table(TABLE)?;
        let Some(raw)=table.get(key)? else{return Ok((None,None));};
        let bytes=raw.value();
        let meta=metadata(key,bytes)?;
        let live=if meta.live(now){Some(Entry::decode(bytes)?)}else{None};
        Ok((Some(meta),live))
    }
    fn read_meta(&self,key:&[u8])->Result<Option<EntryMeta>>{
        validate_key(key)?;
        let tx=self.db.begin_read()?;
        let table=tx.open_table(TABLE)?;
        let result=table.get(key)?.map(|v|metadata(key,v.value())).transpose()?;
        Ok(result)
    }
    fn read_live_many(&self,keys:&[&[u8]],now:u64,max_bytes:usize)->Result<Vec<Option<Entry>>>{
        let tx=self.db.begin_read()?;
        let table=tx.open_table(TABLE)?;
        let mut remaining=max_bytes;
        let mut entries:Vec<Option<Entry>>=Vec::with_capacity(keys.len());
        // Keep only borrowed keys and result indices. Repeated cold keys
        // share decoded Bytes, including cached absence within this snapshot.
        let mut seen:BTreeMap<&[u8],usize>=BTreeMap::new();
        for &key in keys{
            validate_key(key)?;
            if let Some(&i)=seen.get(key){
                let entry=entries[i].clone();
                if let Some(e)=&entry{
                    remaining=remaining.checked_sub(e.value.len()).ok_or_else(||anyhow!("response too large"))?;
                }
                entries.push(entry);
                continue;
            }
            let entry=if let Some(raw)=table.get(key)?{
                let bytes=raw.value();
                if metadata(key,bytes)?.live(now){
                    remaining=remaining.checked_sub(bytes.len()-8).ok_or_else(||anyhow!("response too large"))?;
                    Some(Entry::decode(bytes)?)
                }else{None}
            }else{None};
            seen.insert(key,entries.len());
            entries.push(entry);
        }
        Ok(entries)
    }
    fn logical_bytes(&self)->Result<u64>{logical_bytes(&self.db)}
    fn verify(&self)->Result<Integrity>{verify_schema(&self.db)}
    fn count_keys(&self,keys:&[impl AsRef<[u8]>],delete:bool,now:u64)->Result<(i64,Mutations)> {
        let tx=self.db.begin_read()?;let table=tx.open_table(TABLE)?;
        let mut count=0;let mut changes=BTreeMap::new();
        for key in keys {
            let key=key.as_ref();validate_key(key)?;
            if delete && changes.contains_key(key){continue;}
            if let Some(raw)=table.get(key)? {
                if metadata(key,raw.value())?.live(now){count+=1;}
                if delete{changes.insert(key.to_vec(),None);}
            }
        }
        Ok((count,changes))
    }
    fn expiry_candidates(&self,now:u64,limit:usize)->Result<Vec<ExpiryCandidate>> {
        // Enforce the same bound as the write adapter before reading or
        // allocating candidate keys, including direct backend callers.
        anyhow::ensure!(limit<=4096,"expiry batch too large");
        if limit==0{return Ok(Vec::new());}
        let tx=self.db.begin_read()?;let table=tx.open_table(EXPIRY)?;let mut keys=Vec::new();
        for row in table.iter()?.take(limit) {
            let (key,_)=row?;let raw=key.value();
            let(ts,key)=parse_expiry_key(raw)?;
            if ts>now{break;}
            keys.push((ts,key.to_vec()));
        }
        Ok(keys)
    }
}
impl Transaction for DiskTransaction {
    fn project(&self,changes:&Mutations)->Result<Projection> {
        self.checked(||project(&self.tx,changes.iter().map(|(k,v)|(k.as_slice(),v.as_ref()))))
    }
    fn project_entry(&self,key:&[u8],entry:&Entry)->Result<Projection>{
        self.checked(||project(&self.tx,[(key,Some(entry))]))
    }
    fn visit_window_until(&self,cursor:Option<&[u8]>,limit:usize,mut visit:impl FnMut(&[u8],EntryMeta)->Result<bool>)->Result<(Option<Vec<u8>>,usize)>{
        self.checked(||{if let Some(key)=cursor{validate_key(key)?;}visit_eviction_window(&self.tx,cursor,limit,|k,v|visit(k,metadata(k,v)?))})
    }
    fn stage(&self,quota:u64,changes:&Mutations)->Result<Stage>{self.checked(||mutate(quota,&self.tx,changes))}
    fn stage_entry(&self,quota:u64,key:&[u8],entry:&Entry)->Result<Stage>{
        self.checked(||mutate_one(quota,&self.tx,key,entry))
    }
    fn prune_expired_bounded(&self,_quota:u64,candidates:&[ExpiryCandidate],now:u64,max_deleted_bytes:u64)->Result<(Vec<Vec<u8>>,bool)>{
        self.checked(||{
            anyhow::ensure!(candidates.len()<=4096,"expiry batch too large");
            if candidates.is_empty(){return Ok((Vec::new(),false));}
            let mut table=self.tx.open_table(TABLE)?;
            let mut index=self.tx.open_table(EXPIRY)?;
            let mut meta=self.tx.open_table(META)?;
            let before=meta.get(USED)?.ok_or_else(||anyhow!("missing quota metadata"))?.value();
            let mut used=before;
            let mut deleted=Vec::new();
            let mut dirty=false;
            let mut remaining=max_deleted_bytes;
            let mut index_key=Vec::new();
            for (candidate,key) in candidates{
                anyhow::ensure!(*candidate!=0&&key.len()<=4096,"invalid expiry candidate");
                let current=table.get(key.as_slice())?.map(|v|metadata(key,v.value())).transpose()?;
                index_key.clear();
                index_key.extend_from_slice(&candidate.to_be_bytes());
                index_key.extend_from_slice(key);
                if let Some(current)=current.filter(|m|m.expires_ms==Some(*candidate)){
                    if *candidate>now{continue;}
                    let charge=current.logical_bytes;
                    if !deleted.is_empty()&&charge>remaining{break;}
                    remaining=remaining.saturating_sub(charge);
                    used=used.checked_sub(charge).ok_or_else(||anyhow!("quota underflow"))?;
                    anyhow::ensure!(index.remove(index_key.as_slice())?.is_some(),"missing expiry index");
                    let old=table.remove(key.as_slice())?.ok_or_else(||anyhow!("missing expired entry"))?;
                    anyhow::ensure!((key.len()+old.value().len()) as u64==charge,"expired entry size changed");
                    deleted.push(key.clone());dirty=true;
                }else{
                    // A renewed/deleted key or duplicate candidate can only
                    // remove its stale index, never the replacement entry.
                    dirty|=index.remove(index_key.as_slice())?.is_some();
                }
            }
            if used!=before{meta.insert(USED,used)?;}
            deleted.sort_unstable();
            Ok((deleted,dirty))
        })
    }
    fn commit(self)->Result<()>{self.ensure_usable()?;self.tx.commit()?;Ok(())}
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn v1_offline_stats_rejects_invalid_quota_and_expiry_evidence()->Result<()>{
        let root=std::env::temp_dir().join(format!("rustcache-v1-stats-integrity-{}-{}",std::process::id(),rustcache_expiration::now_ms()));
        std::fs::create_dir(&root)?;
        let result=(||->Result<()>{
            let path=root.join("db.redb");let name=path.to_str().unwrap();
            let page=8*1024*1024;
            let disk=Disk::open(name,page)?;
            let entry=Entry{value:vec![42;1024].into(),expires_ms:Some(1000)};
            let tx=disk.begin()?;
            assert_eq!(tx.stage_entry(8*1024*1024,b"k",&entry)?,Stage::Applied);
            tx.commit()?;
            let expected=disk.verify()?;
            drop(disk);
            storage_stats(name,page)?;
            for fault in 0..2{
                let disk=Disk::open(name,page)?;
                let tx=disk.db.begin_write()?;
                if fault==0{
                    tx.open_table(META)?.insert(USED,expected.logical_bytes+1)?;
                }else{
                    tx.open_table(EXPIRY)?.remove(expiry_key(1000,b"k").as_slice())?;
                }
                tx.commit()?;drop(disk);
                let error=storage_stats(name,page).unwrap_err().to_string();
                assert!(error.contains(if fault==0{"logical quota metadata mismatch"}else{"missing expiry index row"}),"{error}");
                // Repair explicitly in this test fixture only. The stats
                // operation must not silently change quota or expiry rows.
                let disk=Disk::open(name,page)?;
                assert!(disk.verify().is_err());
                let tx=disk.db.begin_write()?;
                if fault==0{
                    tx.open_table(META)?.insert(USED,expected.logical_bytes)?;
                }else{
                    tx.open_table(EXPIRY)?.insert(expiry_key(1000,b"k").as_slice(),0u8)?;
                }
                tx.commit()?;
                assert_eq!(disk.verify()?,expected);
                assert_eq!(disk.read(b"k")?.unwrap().value,entry.value);
                drop(disk);
                storage_stats(name,page)?;
            }
            Ok(())
        })();
        let _=std::fs::remove_dir_all(root);result
    }
    #[test]
    fn v1_compaction_fingerprint_detects_equal_size_changes_and_preserves_content()->Result<()>{
        let root=std::env::temp_dir().join(format!("rustcache-v1-content-{}-{}",std::process::id(),rustcache_expiration::now_ms()));
        std::fs::create_dir(&root)?;
        let result=(||->Result<()>{
            let path=root.join("db.redb");let name=path.to_str().unwrap();
            let disk=Disk::open(name,8*1024*1024)?;
            let seeds=[std::collections::hash_map::RandomState::new(),std::collections::hash_map::RandomState::new()];
            let a=vec![0,255,1];let b=vec![0,255,2];
            let original=Entry{value:vec![42;1024*1024].into(),expires_ms:Some(1000)};
            let payload=original.value.clone();
            let stable=Entry{value:Vec::new().into(),expires_ms:None};
            let seed=Mutations::from([(a.clone(),Some(original.clone())),(b.clone(),Some(stable.clone()))]);
            let tx=disk.begin()?;assert_eq!(tx.stage(8*1024*1024,&seed)?,Stage::Applied);tx.commit()?;
            let before=verify_content(&disk.db,Some(&seeds))?;
            assert_eq!(verify_content(&disk.db,None)?,(before.0,None));
            assert_eq!(verify_content(&disk.db,Some(&seeds))?,before);
            for mode in 0..3{
                let changes=match mode{
                    0=>Mutations::from([(a.clone(),Some(Entry{value:vec![43;payload.len()].into(),expires_ms:Some(1000)}))]),
                    1=>Mutations::from([(a.clone(),Some(Entry{value:payload.clone(),expires_ms:Some(2000)}))]),
                    _=>Mutations::from([(a.clone(),None),(vec![0,255,3],Some(original.clone()))]),
                };
                let tx=disk.begin()?;assert_eq!(tx.stage(8*1024*1024,&changes)?,Stage::Applied);tx.commit()?;
                let changed=verify_content(&disk.db,Some(&seeds))?;
                assert_eq!(changed.0,before.0);
                assert_ne!(changed.1,before.1);
                let tx=disk.begin()?;
                let restore=Mutations::from([(a.clone(),Some(original.clone())),(vec![0,255,3],None)]);
                assert_eq!(tx.stage(8*1024*1024,&restore)?,Stage::Applied);tx.commit()?;
                assert_eq!(verify_content(&disk.db,Some(&seeds))?,before);
            }
            drop(disk);
            // The actual offline compaction path must preserve the fingerprint.
            maintenance(name,true,8*1024*1024)?;
            let disk=Disk::open(name,8*1024*1024)?;
            assert_eq!(verify_content(&disk.db,Some(&seeds))?,before);
            let entry=disk.read(&a)?.unwrap();
            assert_eq!(entry.value,payload);assert_eq!(entry.expires_ms,Some(1000));
            assert_eq!(disk.read(&b)?.unwrap().value.len(),0);
            drop(disk);
            maintenance(name,true,8*1024*1024)?;
            let reopened=Disk::open(name,8*1024*1024)?;
            assert_eq!(verify_content(&reopened.db,Some(&seeds))?,before);
            Ok(())
        })();
        let _=std::fs::remove_dir_all(root);result
    }
    #[test]
    fn v1_startup_and_integrity_reject_unknown_schema_rows()->Result<()>{
        let root=std::env::temp_dir().join(format!("rustcache-v1-schema-extra-{}-{}",std::process::id(),rustcache_expiration::now_ms()));
        std::fs::create_dir(&root)?;
        let result=(||->Result<()>{
            const EXTRA:TableDefinition<&str,u64>=TableDefinition::new("unexpected_table");
            for mode in 0..2{
                let path=root.join(format!("{mode}.redb"));
                let disk=Disk::open(path.to_str().unwrap(),8*1024*1024)?;
                assert_eq!(disk.verify()?.entries,0);
                let tx=disk.db.begin_write()?;
                if mode==0{tx.open_table(EXTRA)?.insert("marker",9u64)?;}
                else{tx.open_table(META)?.insert("unexpected_metadata",9u64)?;}
                tx.commit()?;
                assert!(disk.verify().is_err());
                drop(disk);
                assert!(Disk::open(path.to_str().unwrap(),8*1024*1024).is_err());
                let db=Database::open(&path)?;
                let tx=db.begin_read()?;
                if mode==0{assert_eq!(tx.open_table(EXTRA)?.get("marker")?.unwrap().value(),9);}
                else{assert_eq!(tx.open_table(META)?.get("unexpected_metadata")?.unwrap().value(),9);}
            }
            Ok(())
        })();
        let _=std::fs::remove_dir_all(root);result
    }
    #[test]
    fn v1_rejects_foreign_multimaps_without_initializing_or_repairing()->Result<()>{
        const EXTRA:redb::MultimapTableDefinition<&str,u64>=redb::MultimapTableDefinition::new("foreign_multimap");
        let root=std::env::temp_dir().join(format!("rustcache-v1-multimap-{}-{}",std::process::id(),rustcache_expiration::now_ms()));
        std::fs::create_dir(&root)?;
        let result=(||->Result<()>{
            let page=8*1024*1024;
            for initialized in [false,true]{
                let path=root.join(format!("{initialized}.redb"));let name=path.to_str().unwrap();
                if initialized{
                    let disk=Disk::open(name,page)?;
                    let tx=disk.db.begin_write()?;
                    tx.open_multimap_table(EXTRA)?.insert("marker",9u64)?;
                    tx.commit()?;
                    assert!(disk.verify().unwrap_err().to_string().contains("unrecognized V1 multimap table"));
                }else{
                    let db=Database::create(&path)?;
                    let tx=db.begin_write()?;
                    tx.open_multimap_table(EXTRA)?.insert("marker",9u64)?;
                    tx.commit()?;
                }
                assert!(Disk::open(name,page).err().unwrap().to_string().contains("unrecognized V1 multimap table"));
                assert!(storage_stats(name,page).unwrap_err().to_string().contains("unrecognized V1 multimap table"));
                assert!(maintenance(name,true,page).unwrap_err().to_string().contains("unrecognized V1 multimap table"));
                let db=Database::open(&path)?;
                let tx=db.begin_read()?;
                assert_eq!(tx.list_tables()?.count(),if initialized{3}else{0});
                assert_eq!(tx.list_multimap_tables()?.count(),1);
                let t=tx.open_multimap_table(EXTRA)?;
                use redb::ReadableMultimapTable;
                assert_eq!(t.get("marker")?.next().unwrap()?.value(),9);
            }
            Ok(())
        })();
        let _=std::fs::remove_dir_all(root);result
    }
    #[test]
    fn v1_open_distinguishes_legacy_and_corrupt_current_schema()->Result<()>{
        use redb::TableHandle;
        let root=std::env::temp_dir().join(format!("rustcache-schema-open-{}-{}",std::process::id(),rustcache_expiration::now_ms()));
        std::fs::create_dir(&root)?;
        let result=(||->Result<()>{
            let legacy=root.join("legacy.redb");
            {
                let db=Database::create(&legacy)?;
                let tx=db.begin_write()?;
                {
                    let mut t=tx.open_table(TABLE)?;
                    let mut raw=100u64.to_be_bytes().to_vec();raw.extend_from_slice(b"old");
                    t.insert(b"k".as_slice(),raw.as_slice())?;
                }
                tx.commit()?;
            }
            let disk=Disk::open(legacy.to_str().unwrap(),8*1024*1024)?;
            let expected=Integrity{entries:1,ttl_entries:1,logical_bytes:12};
            assert_eq!(disk.verify()?,expected);drop(disk);
            let disk=Disk::open(legacy.to_str().unwrap(),8*1024*1024)?;
            assert_eq!(disk.verify()?,expected);drop(disk);
            for mode in 0..4{
                let path=root.join(format!("corrupt-{mode}.redb"));
                let disk=Disk::open(path.to_str().unwrap(),8*1024*1024)?;
                let tx=disk.db.begin_write()?;
                match mode{
                    0=>{tx.delete_table(TABLE)?;}
                    1=>{tx.delete_table(EXPIRY)?;}
                    2=>{tx.delete_table(META)?;}
                    _=>{let mut m=tx.open_table(META)?;m.remove(USED)?;}
                }
                tx.commit()?;drop(disk);
                let table_names=|db:&Database|->Result<Vec<String>>{
                    let tx=db.begin_read()?;
                    let mut names:Vec<_>=tx.list_tables()?.map(|t|t.name().to_owned()).collect();
                    names.sort();Ok(names)
                };
                let db=Database::open(&path)?;
                let names=table_names(&db)?;drop(db);
                assert!(Disk::open(path.to_str().unwrap(),8*1024*1024).is_err(),"mode={mode}");
                let db=Database::open(&path)?;
                assert_eq!(table_names(&db)?,names);
                if mode==3{let tx=db.begin_read()?;assert!(tx.open_table(META)?.get(USED)?.is_none());}
            }
            Ok(())
        })();
        let _=std::fs::remove_dir_all(root);result
    }
    #[test]
    fn expiry_only_rejects_missing_and_orphan_index_rows()->Result<()>{
        let path=std::env::temp_dir().join(format!("rustcache-expiry-corrupt-{}-{}.redb",std::process::id(),rustcache_expiration::now_ms()));
        let result=(||->Result<()>{
            let db=Disk::open(path.to_str().unwrap(),8*1024*1024)?;
            let mut raw=100u64.to_be_bytes().to_vec();raw.extend_from_slice(b"payload");
            let entry=Entry::decode(&raw)?;
            let tx=db.begin()?;
            assert_eq!(tx.stage_entry(1024,b"k",&entry)?,Stage::Applied);tx.commit()?;
            let expected=db.read_meta(b"k")?.unwrap();
            let integrity=db.verify()?;
            let tx=db.db.begin_write()?;
            {let mut t=tx.open_table(EXPIRY)?;t.insert(expiry_key(200,b"k").as_slice(),0u8)?;}
            tx.commit()?;
            assert!(db.begin_expiry(b"k",expected,Some(200)).is_err());
            assert_eq!(db.read_meta(b"k")?,Some(expected));
            let tx=db.db.begin_write()?;
            {let mut t=tx.open_table(EXPIRY)?;
             assert!(t.remove(expiry_key(200,b"k").as_slice())?.is_some());
             assert!(t.remove(expiry_key(100,b"k").as_slice())?.is_some());}
            tx.commit()?;
            assert!(db.begin_expiry(b"k",expected,Some(100)).is_err());
            let tx=db.db.begin_write()?;
            {let mut t=tx.open_table(EXPIRY)?;t.insert(expiry_key(100,b"k").as_slice(),0u8)?;}
            tx.commit()?;
            assert_eq!(db.verify()?,integrity);
            assert_eq!(db.read(b"k")?.unwrap().value,entry.value);
            Ok(())
        })();let _=std::fs::remove_file(path);result
    }
    #[test]
    fn expiry_only_transaction_preserves_bytes_index_and_abort()->Result<()>{
        let path=std::env::temp_dir().join(format!("rustcache-expiry-stage-{}-{}.redb",std::process::id(),rustcache_expiration::now_ms()));
        let result=(||->Result<()>{
            let path=path.to_str().ok_or_else(||anyhow!("path"))?;
            let db=Disk::open(path,8*1024*1024)?;
            let mut raw=200u64.to_be_bytes().to_vec();raw.extend((0..4*1024*1024).map(|i|(i%251) as u8));
            let entry=Entry::decode(&raw)?;
            let tx=db.begin()?;
            assert_eq!(tx.stage(8*1024*1024,&Mutations::from([(b"key".to_vec(),Some(entry.clone()))]))?,Stage::Applied);
            tx.commit()?;
            let old=db.read_meta(b"key")?.unwrap();
            let integrity=db.verify()?;
            let staged=db.begin_expiry(b"key",old,Some(400))?;
            // A reader still sees the committed base during staging.
            assert_eq!(db.read_meta(b"key")?,Some(old));drop(staged);
            assert_eq!(db.read_meta(b"key")?,Some(old));
            assert_eq!(db.verify()?,integrity);
            db.begin_expiry(b"key",old,Some(400))?.commit()?;
            assert!(db.begin_expiry(b"key",old,None).is_err());
            let updated=db.read_meta(b"key")?.unwrap();
            assert_eq!(updated.expires_ms,Some(400));
            assert_eq!(db.read(b"key")?.unwrap().value,entry.value);
            assert_eq!(db.verify()?,integrity);
            db.begin_expiry(b"key",updated,None)?.commit()?;
            let expected=Integrity{ttl_entries:0,..integrity};
            assert_eq!(db.verify()?,expected);
            drop(db);let db=Disk::open(path,8*1024*1024)?;
            assert_eq!(db.read(b"key")?.unwrap().value,entry.value);
            assert_eq!(db.read_meta(b"key")?.unwrap().expires_ms,None);
            assert_eq!(db.verify()?,expected);
            Ok(())
        })();let _=std::fs::remove_file(path);result
    }
    #[test]
    fn metadata_and_live_batch_budget_handle_expiration_duplicates_and_empty_values()->Result<()>{
        let path=std::env::temp_dir().join(format!("rustcache-batch-read-{}-{}.redb",std::process::id(),rustcache_expiration::now_ms()));
        let result=(||->Result<()>{
            let db=Disk::open(path.to_str().ok_or_else(||anyhow!("path"))?,8*1024*1024)?;
            let make=|ts:u64,value:&[u8]|->Result<Entry>{
                let mut raw=ts.to_be_bytes().to_vec();raw.extend_from_slice(value);Entry::decode(&raw)
            };
            let large=vec![17;1024*1024];
            let changes=Mutations::from([
                (b"live".to_vec(),Some(make(200,&large)?)),
                (b"expired".to_vec(),Some(make(100,&large)?)),
                (b"empty".to_vec(),Some(make(0,b"")?)),
            ]);
            let tx=db.begin()?;
            assert_eq!(tx.stage(4*1024*1024,&changes)?,Stage::Applied);tx.commit()?;
            assert_eq!(db.read_meta(b"live")?,Some(EntryMeta{expires_ms:Some(200),logical_bytes:1024*1024+12}));
            assert_eq!(db.read_meta(b"missing")?,None);
            assert!(db.read_live(b"expired",100)?.is_none());
            assert!(db.read_live(b"missing",100)?.is_none());
            assert!(db.read_live(b"empty",100)?.unwrap().value.is_empty());
            assert_eq!(db.read_live(b"live",100)?.unwrap().value.as_ref(),large.as_slice());
            assert!(db.read_live(b"live",200)?.is_none());
            // Exact expiry boundary and empty values cost no response bytes.
            let keys:[&[u8];3]=[b"expired",b"missing",b"empty"];
            let entries=db.read_live_many(&keys,100,0)?;
            assert!(entries[0].is_none()&&entries[1].is_none());
            assert!(entries[2].as_ref().unwrap().value.is_empty());
            let keys:[&[u8];3]=[b"live",b"empty",b"live"];
            assert!(db.read_live_many(&keys,100,2*1024*1024-1).is_err());
            let entries=db.read_live_many(&keys,100,2*1024*1024)?;
            assert_eq!(entries[0].as_ref().unwrap().value.as_ref(),large.as_slice());
            assert!(entries[1].as_ref().unwrap().value.is_empty());
            assert_eq!(entries[2].as_ref().unwrap().value.as_ref(),large.as_slice());
            assert_eq!(entries[0].as_ref().unwrap().value.as_ptr(),entries[2].as_ref().unwrap().value.as_ptr());
            let missing:[&[u8];4]=[b"expired",b"missing",b"expired",b"missing"];
            assert!(db.read_live_many(&missing,100,0)?.iter().all(Option::is_none));
            assert!(db.read_live_many(&[b"live"],200,0)?[0].is_none());
            // Reads never mutate the persistent expiry index or quota.
            assert_eq!(db.verify()?,Integrity{entries:3,ttl_entries:2,logical_bytes:2*1024*1024+40});
            Ok(())
        })();
        let _=std::fs::remove_file(path);result
    }
    #[test]
    fn reserved_encoding_matches_v1_and_survives_reopen()->Result<()>{
        let path=std::env::temp_dir().join(format!("rustcache-reserve-encoding-{}-{}.redb",std::process::id(),rustcache_expiration::now_ms()));
        let result=(||->Result<()>{
            let path=path.to_str().ok_or_else(||anyhow!("path"))?;
            let db=Disk::open(path,8*1024*1024)?;
            let expiry=4_000_000_000_000u64;
            let mut raw=expiry.to_be_bytes().to_vec();
            raw.extend((0..1024*1024).map(|i|(i%251) as u8));
            let entry=Entry::decode(&raw)?;
            let empty=Entry::decode(&[0;8])?;
            let changes=Mutations::from([(b"large".to_vec(),Some(entry.clone())),(b"empty".to_vec(),Some(empty.clone()))]);
            let tx=db.begin()?;
            assert_eq!(tx.stage(4*1024*1024,&changes)?,Stage::Applied);
            tx.commit()?;
            {let read=db.db.begin_read()?;let table=read.open_table(TABLE)?;
                assert_eq!(table.get(b"large".as_slice())?.unwrap().value(),entry.encode().as_slice());
                assert_eq!(table.get(b"empty".as_slice())?.unwrap().value(),empty.encode().as_slice());}
            drop(db);
            let db=Disk::open(path,8*1024*1024)?;
            assert_eq!(db.read(b"large")?.unwrap().value,entry.value);
            assert_eq!(db.read(b"large")?.unwrap().expires_ms,Some(expiry));
            assert_eq!(db.read(b"empty")?.unwrap().value.len(),0);
            assert_eq!(db.verify()?,Integrity{entries:2,ttl_entries:1,logical_bytes:1024*1024+26});
            Ok(())
        })();
        let _=std::fs::remove_file(path);result
    }
    #[test]
    fn failed_stage_cannot_commit_preceding_or_partial_mutations()->Result<()> {
        let path=std::env::temp_dir().join(format!("rustcache-poison-{}-{}.redb",std::process::id(),rustcache_expiration::now_ms()));
        let result=(||->Result<()>{
            let db=Disk::open(path.to_str().ok_or_else(||anyhow!("path"))?,8*1024*1024)?;
            let entry=Entry::decode(b"\0\0\0\0\0\0\0\0value")?;
            let put=BTreeMap::from([(b"key".to_vec(),Some(entry))]);
            let tx=db.begin()?;
            assert_eq!(tx.stage(1,&put)?,Stage::QuotaRejected);
            assert_eq!(tx.stage(1024,&put)?,Stage::Applied);
            // Inject inconsistent metadata in the uncommitted transaction.
            {let mut meta=tx.tx.open_table(META)?;meta.insert(USED,0)?;}
            let del=BTreeMap::from([(b"key".to_vec(),None)]);
            assert!(tx.stage(1024,&del).is_err());
            assert!(tx.stage(1024,&put).is_err());
            assert!(tx.commit().is_err());
            assert!(db.read(b"key")?.is_none());
            assert_eq!(db.verify()?.logical_bytes,0);
            let tx=db.begin()?;assert_eq!(tx.stage(1024,&put)?,Stage::Applied);
            // Visitor failures also poison the transaction.
            assert!(tx.visit_window(None,1,|_,_|bail!("injected visitor failure")).is_err());
            assert!(tx.commit().is_err());
            assert!(db.read(b"key")?.is_none());
            let tx=db.begin()?;assert_eq!(tx.stage(1024,&put)?,Stage::Applied);tx.commit()?;
            assert_eq!(db.verify()?.entries,1);
            Ok(())
        })();
        let _=std::fs::remove_file(path);result
    }
    #[test]
    fn identical_writes_and_ttl_index_transitions()->Result<()> {
        let path=std::env::temp_dir().join(format!("rustcache-identical-{}-{}.redb",std::process::id(),rustcache_expiration::now_ms()));
        let result=(||->Result<()>{
            let db=Disk::open(path.to_str().ok_or_else(||anyhow!("path"))?,8*1024*1024)?;
            let now=rustcache_expiration::now_ms();
            let make=|ttl:u64,value:&[u8]|->Result<Entry>{
                let mut raw=ttl.to_be_bytes().to_vec();raw.extend_from_slice(value);Entry::decode(&raw)
            };
            let first=make(now+60000,b"same")?;
            let same= BTreeMap::from([(b"key".to_vec(),Some(first.clone()))]);
            let tx=db.begin()?;
            assert_eq!(tx.stage(1024,&same)?,Stage::Applied);
            assert_eq!(tx.stage(1024,&same)?,Stage::Applied);
            tx.commit()?;
            assert_eq!(db.verify()?,Integrity{entries:1,ttl_entries:1,logical_bytes:15});
            let tx=db.begin()?;
            let replace=BTreeMap::from([(b"key".to_vec(),Some(make(now+60000,b"diff")?))]);
            assert_eq!(tx.stage(1024,&replace)?,Stage::Applied);tx.commit()?;
            assert_eq!(db.read(b"key")?.unwrap().value.as_ref(),b"diff");
            assert_eq!(db.verify()?.ttl_entries,1);
            let tx=db.begin()?;
            let extend=BTreeMap::from([(b"key".to_vec(),Some(make(now+120000,b"diff")?))]);
            assert_eq!(tx.stage(1024,&extend)?,Stage::Applied);tx.commit()?;
            assert_eq!(db.read(b"key")?.unwrap().expires_ms,Some(now+120000));
            let tx=db.begin()?;
            let clear=BTreeMap::from([(b"key".to_vec(),Some(make(0,b"diff")?)),(b"absent".to_vec(),None)]);
            assert_eq!(tx.stage(1024,&clear)?,Stage::Applied);tx.commit()?;
            assert_eq!(db.verify()?.ttl_entries,0);
            assert_eq!(db.verify()?.logical_bytes,15);
            Ok(())
        })();
        let _=std::fs::remove_file(path);result
    }
    #[test]
    fn v1_storage_boundaries_and_malformed_rows_fail_closed()->Result<()>{
        let path=std::env::temp_dir().join(format!("rustcache-v1-limits-{}-{}.redb",std::process::id(),rustcache_expiration::now_ms()));
        let result=(||->Result<()>{
            let db=Disk::open(path.to_str().unwrap(),8*1024*1024)?;
            let make=|len:usize|->Result<Entry>{let mut raw=vec![0;8+len];raw[8..].fill(42);Entry::decode(&raw)};
            let key=vec![255;MAX_KEY];let valid=make(MAX_VALUE)?;
            let tx=db.begin()?;assert_eq!(tx.stage_entry(16*1024*1024,&key,&valid)?,Stage::Applied);tx.commit()?;
            let before=db.verify()?;assert_eq!(db.read(&key)?.unwrap().value.len(),MAX_VALUE);
            let too_long=vec![0;MAX_KEY+1];let big=make(MAX_VALUE+1)?;
            for (k,e) in [(&too_long,&valid),(&key,&big)]{
                let tx=db.begin()?;assert!(tx.project_entry(k,e).is_err());assert!(tx.commit().is_err());
                let tx=db.begin()?;assert!(tx.stage_entry(1,k,e).is_err());assert!(tx.commit().is_err());
                let tx=db.begin()?;assert!(tx.stage(1,&Mutations::from([(k.clone(),Some(e.clone()))])).is_err());assert!(tx.commit().is_err());
            }
            assert!(db.read(&too_long).is_err());
            assert!(db.read_meta(&too_long).is_err());
            assert!(db.read_live(&too_long,0).is_err());
            assert!(db.read_live_many(&[too_long.as_slice()],0,MAX_VALUE).is_err());
            assert!(db.count_keys(&[too_long.as_slice()],false,0).is_err());
            assert_eq!(db.verify()?,before);
            // Deliberate raw corruption (not reachable through the adapter).
            let tx=db.db.begin_write()?;
            {let mut table=tx.open_table(TABLE)?;let raw=vec![0;MAX_VALUE+9];table.insert(b"bad".as_slice(),raw.as_slice())?;}
            tx.commit()?;
            assert!(db.read(b"bad").is_err());assert!(db.read_meta(b"bad").is_err());
            assert!(db.read_live(b"bad",0).is_err());assert!(db.verify().is_err());
            let tx=db.db.begin_write()?;
            {let mut index=tx.open_table(EXPIRY)?;index.insert([0u8;8].as_slice(),0u8)?;}
            tx.commit()?;
            assert!(db.expiry_candidates(100,1).is_err());
            assert!(parse_expiry_key(&vec![1;MAX_KEY+9]).is_err());
            assert!(parse_expiry_key(&[0;7]).is_err());
            assert_eq!(parse_expiry_key(&1u64.to_be_bytes())?,(1,b"".as_slice()));
            Ok(())
        })();
        let _=std::fs::remove_file(path);result
    }
    #[test]
    fn batch_stage_rejects_invalid_expiry_and_index_inconsistency()->Result<()>{
        let path=std::env::temp_dir().join(format!("rustcache-batch-expiry-integrity-{}-{}.redb",std::process::id(),rustcache_expiration::now_ms()));
        let result=(||->Result<()>{
            let db=Disk::open(path.to_str().unwrap(),8*1024*1024)?;
            let make=|expiry:u64|->Result<Entry>{
                let mut bytes=expiry.to_be_bytes().to_vec();bytes.extend_from_slice(b"old");Entry::decode(&bytes)
            };
            let seed=Mutations::from([(b"z".to_vec(),Some(make(100)?))]);
            let tx=db.begin()?;assert_eq!(tx.stage(1024,&seed)?,Stage::Applied);tx.commit()?;
            let before=db.verify()?;
            for mode in 0..4{
                let tx=db.begin()?;
                if mode==1||mode==2{
                    let mut index=tx.tx.open_table(EXPIRY)?;
                    index.remove(expiry_key(100,b"z").as_slice())?;
                }
                if mode==3{
                    let mut index=tx.tx.open_table(EXPIRY)?;
                    index.insert(expiry_key(200,b"z").as_slice(),0u8)?;
                }
                let entry=match mode{
                    0=>{let mut e=make(0)?;e.expires_ms=Some(0);Some(e)}
                    1=>Some(make(100)?),
                    2=>None,
                    _=>Some(make(200)?),
                };
                // The first row is staged before the invalid final row.
                let changes=Mutations::from([(b"a".to_vec(),Some(make(0)?)),(b"z".to_vec(),entry)]);
                assert!(tx.stage(1024,&changes).is_err());
                assert!(tx.commit().is_err());
                assert!(db.read(b"a")?.is_none());assert_eq!(db.verify()?,before);
                assert_eq!(db.read(b"z")?.unwrap().expires_ms,Some(100));
            }
            Ok(())
        })();
        let _=std::fs::remove_file(path);result
    }
    #[test]
    fn single_entry_staging_preserves_order_quota_and_poison_contract()->Result<()>{
        let path=std::env::temp_dir().join(format!("rustcache-v1-stage-one-{}-{}.redb",std::process::id(),rustcache_expiration::now_ms()));
        let result=(||->Result<()>{
            let db=Disk::open(path.to_str().ok_or_else(||anyhow!("path"))?,8*1024*1024)?;
            let make=|len:usize,expiry:u64|->Result<Entry>{
                let mut raw=expiry.to_be_bytes().to_vec();raw.resize(8+len,7);Entry::decode(&raw)
            };
            let tx=db.begin()?;
            assert_eq!(tx.stage_entry(40,b"a",&make(10,100)?)?,Stage::Applied);
            assert_eq!(tx.stage_entry(40,b"b",&make(20,0)?)?,Stage::QuotaRejected);
            assert_eq!(tx.stage_entry(40,b"a",&make(1,0)?)?,Stage::Applied);
            assert_eq!(tx.stage_entry(40,b"b",&make(20,200)?)?,Stage::Applied);
            assert_eq!(tx.stage_entry(1,b"b",&make(20,200)?)?,Stage::Applied);
            tx.commit()?;
            let before=db.verify()?;
            assert_eq!(before.entries,2);assert_eq!(before.ttl_entries,1);assert_eq!(before.logical_bytes,39);
            assert_eq!(db.read(b"a")?.unwrap().value.len(),1);
            assert_eq!(db.read(b"b")?.unwrap().expires_ms,Some(200));
            for mode in 0..2{
                let tx=db.begin()?;
                assert_eq!(tx.stage_entry(100,b"prior",&make(1,0)?)?,Stage::Applied);
                {
                    let mut index=tx.tx.open_table(EXPIRY)?;
                    if mode==0{index.remove(expiry_key(200,b"b").as_slice())?;}
                    else{index.insert(expiry_key(300,b"b").as_slice(),0u8)?;}
                }
                let replacement=make(20,if mode==0{200}else{300})?;
                assert!(tx.stage_entry(100,b"b",&replacement).is_err());
                assert!(tx.commit().is_err());
                assert_eq!(db.verify()?,before);
                assert!(db.read(b"prior")?.is_none());
                assert_eq!(db.read(b"b")?.unwrap().expires_ms,Some(200));
            }
            drop(db);
            let db=Disk::open(path.to_str().unwrap(),8*1024*1024)?;
            assert_eq!(db.verify()?,before);
            Ok(())
        })();
        let _=std::fs::remove_file(path);result
    }
    #[test]
    fn single_pass_ttl_cleanup_validates_index_and_rolls_back()->Result<()>{
        let path=std::env::temp_dir().join(format!("rustcache-v1-prune-single-{}-{}.redb",std::process::id(),rustcache_expiration::now_ms()));
        let result=(||->Result<()>{
            let db=Disk::open(path.to_str().ok_or_else(||anyhow!("path"))?,8*1024*1024)?;
            let long=vec![255;4096];
            let make=|len:usize,expiry:u64|->Result<Entry>{
                let mut raw=expiry.to_be_bytes().to_vec();raw.resize(8+len,42);Entry::decode(&raw)
            };
            let changes=BTreeMap::from([
                (b"a".to_vec(),Some(make(0,100)?)),
                (long.clone(),Some(make(1024*1024,100)?)),
                (b"renewed".to_vec(),Some(make(7,300)?)),
                (b"persistent".to_vec(),Some(make(9,0)?)),
            ]);
            let tx=db.begin()?;assert_eq!(tx.stage(8*1024*1024,&changes)?,Stage::Applied);tx.commit()?;
            let before=db.verify()?;
            assert!(db.expiry_candidates(100,4097).is_err());
            assert!(db.expiry_candidates(100,usize::MAX).is_err());
            assert!(db.expiry_candidates(100,0)?.is_empty());
            assert_eq!(db.expiry_candidates(100,4096)?.len(),2);
            assert_eq!(db.verify()?,before);
            // Oversized prune must poison its writer even when a caller
            // staged another change before submitting the invalid batch.
            let oversized=vec![(100,b"a".to_vec());4097];
            let tx=db.begin()?;
            assert_eq!(tx.stage_entry(8*1024*1024,b"pending",&make(5,0)?)?,Stage::Applied);
            assert!(tx.prune_expired(8*1024*1024,&oversized,100).is_err());
            assert!(tx.commit().is_err());
            assert!(db.read(b"pending")?.is_none());
            assert_eq!(db.verify()?,before);
            let tx=db.db.begin_write()?;
            {let mut i=tx.open_table(EXPIRY)?;i.insert(expiry_key(100,b"renewed").as_slice(),0u8)?;}
            tx.commit()?;
            let candidates=vec![(100,b"renewed".to_vec()),(100,long.clone()),(100,b"a".to_vec()),(100,long.clone()),(300,b"renewed".to_vec()),(100,b"persistent".to_vec())];
            let tx=db.begin()?;
            let (deleted,dirty)=tx.prune_expired(1,&candidates,100)?;
            assert_eq!(deleted,vec![b"a".to_vec(),long.clone()]);assert!(dirty);tx.commit()?;
            let remaining=db.verify()?;
            assert_eq!(remaining.entries,2);assert_eq!(remaining.ttl_entries,1);
            assert_eq!(remaining.logical_bytes,before.logical_bytes-(8+1+8+long.len()+1024*1024) as u64);
            assert_eq!(db.read(b"renewed")?.unwrap().expires_ms,Some(300));
            assert_eq!(db.read(b"persistent")?.unwrap().expires_ms,None);
            let tx=db.begin()?;
            assert_eq!(tx.prune_expired(1,&candidates,100)?,(Vec::new(),false));tx.commit()?;
            let tx=db.begin()?;
            let expired=BTreeMap::from([(b"x".to_vec(),Some(make(3,200)?)),(b"y".to_vec(),Some(make(4,200)?))]);
            assert_eq!(tx.stage(8*1024*1024,&expired)?,Stage::Applied);tx.commit()?;
            let seeded=db.verify()?;
            for mode in 0..2{
                let tx=db.begin()?;
                assert_eq!(tx.stage(8*1024*1024,&BTreeMap::from([(b"prior".to_vec(),Some(make(1,0)?))]))?,Stage::Applied);
                if mode==0{let mut i=tx.tx.open_table(EXPIRY)?;i.remove(expiry_key(200,b"y").as_slice())?;}
                else{let mut m=tx.tx.open_table(META)?;m.insert(USED,12u64)?;}
                assert!(tx.prune_expired(1,&[(200,b"x".to_vec()),(200,b"y".to_vec())],200).is_err());
                assert!(tx.commit().is_err());
                assert_eq!(db.verify()?,seeded);assert!(db.read(b"prior")?.is_none());
                assert!(db.read(b"x")?.is_some()&&db.read(b"y")?.is_some());
            }
            for invalid in [vec![(0,b"x".to_vec())],vec![(200,vec![0;4097])],vec![(200,b"x".to_vec());4097]]{
                let tx=db.begin()?;assert!(tx.prune_expired(1,&invalid,200).is_err());assert!(tx.commit().is_err());
            }
            let tx=db.begin()?;assert_eq!(tx.prune_expired(1,&[(200,b"x".to_vec()),(200,b"y".to_vec())],200)?.0.len(),2);tx.commit()?;
            drop(db);
            let db=Disk::open(path.to_str().unwrap(),8*1024*1024)?;
            assert_eq!(db.verify()?,remaining);
            Ok(())
        })();
        let _=std::fs::remove_file(path);result
    }
    #[test]
    fn backend_staging_rollback_and_cleanup_contract()->Result<()> {
        let path=std::env::temp_dir().join(format!("rustcache-contract-{}-{}.redb",std::process::id(),rustcache_expiration::now_ms()));
        let result=(||->Result<()>{
            let db=Disk::open(path.to_str().ok_or_else(||anyhow!("path"))?,8*1024*1024)?;
            let now=rustcache_expiration::now_ms();
            let mut encoded=(now+60000).to_be_bytes().to_vec();encoded.extend_from_slice(b"value");
            let entry=Entry::decode(&encoded)?;
            let changes=BTreeMap::from([(b"key".to_vec(),Some(entry))]);
            let tx=db.begin()?;
            assert_eq!(tx.project(&changes)?,Projection{before:0,after:16});
            assert_eq!(tx.stage(15,&changes)?,Stage::QuotaRejected);
            assert_eq!(tx.project(&changes)?.before,0);
            assert_eq!(tx.stage(16,&changes)?,Stage::Applied);
            drop(tx);
            assert!(db.read(b"key")?.is_none());
            let tx=db.begin()?;assert_eq!(tx.stage(16,&changes)?,Stage::Applied);tx.commit()?;
            assert_eq!(db.verify()?.logical_bytes,16);
            // Inject stale index directly inside the adapter; no raw API exported.
            let tx=db.db.begin_write()?;
            {let mut i=tx.open_table(EXPIRY)?;let k=expiry_key(1,b"key");i.insert(k.as_slice(),0u8)?;}
            tx.commit()?;
            assert!(db.verify().is_err());
            let tx=db.begin()?;
            let candidates=db.expiry_candidates(now,8)?;
            let (keys,dirty)=tx.prune_expired(16,&candidates,now)?;
            assert!(keys.is_empty()&&dirty);tx.commit()?;
            assert_eq!(db.verify()?.ttl_entries,1);
            assert_eq!(db.read(b"key")?.unwrap().value.as_ref(),b"value");
            let tx=db.db.begin_write()?;
            {let mut m=tx.open_table(META)?;m.insert(USED,0)?;}
            tx.commit()?;
            assert!(db.verify().is_err());
            Ok(())
        })();
        let _=std::fs::remove_file(path);result
    }
    #[test]
    fn cyclic_window_covers_tail_wrap_and_deleted_cursor()->Result<()> {
        let path=std::env::temp_dir().join(format!("rustcache-window-{}-{}.redb",std::process::id(),rustcache_expiration::now_ms()));
        let result=(||->Result<()>{
            let db=open(path.to_str().ok_or_else(||anyhow!("path"))?,8*1024*1024)?;
            let tx=db.begin_write()?;
            {let mut table=tx.open_table(TABLE)?;for i in 0..5000 {
                let key=format!("{i:05}");table.insert(key.as_bytes(),b"12345678".as_slice())?;
            }}
            let mut first=Vec::new();
            let (cursor,n)=visit_eviction_window(&tx,None,4096,|k,_|{first.push(k.to_vec());Ok(true)})?;
            assert_eq!(n,4096);assert_eq!(cursor.as_deref(),Some(b"04095".as_slice()));
            {let mut table=tx.open_table(TABLE)?;table.remove(b"04095".as_slice())?;}
            let mut second=Vec::new();
            let (_,n)=visit_eviction_window(&tx,cursor.as_deref(),4096,|k,_|{second.push(k.to_vec());Ok(true)})?;
            assert_eq!(n,4096);assert_eq!(second[0],b"04096");assert_eq!(second[903],b"04999");assert_eq!(second[904],b"00000");
            let unique=second.iter().collect::<std::collections::BTreeSet<_>>();
            assert_eq!(unique.len(),second.len());
            let (_,n)=visit_eviction_window(&tx,Some(b"04095"),6000,|_,_|Ok(true))?;
            assert_eq!(n,4999); // no duplicates after wrap
            let mut stopped=Vec::new();
            let (cursor,n)=visit_eviction_window(&tx,Some(b"04998"),4096,|k,_|{
                stopped.push(k.to_vec());Ok(stopped.len()<2)
            })?;
            assert_eq!(stopped,vec![b"04999".to_vec(),b"00000".to_vec()]);
            assert_eq!((cursor,n),(Some(b"00000".to_vec()),2));
            let (cursor,n)=visit_eviction_window(&tx,None,4096,|_,_|Ok(false))?;
            assert_eq!((cursor,n),(Some(b"00000".to_vec()),1));
            let (cursor,n)=visit_eviction_window(&tx,None,0,|_,_|panic!("zero limit visited"))?;
            assert_eq!((cursor,n),(None,0));
            Ok(())
        })();
        let _=std::fs::remove_file(path);result
    }
}
