use anyhow::{anyhow,bail,Result};
use std::{collections::BTreeMap,sync::atomic::{AtomicU64,Ordering}};
pub use redb::{Database,ReadableTable,TableDefinition,WriteTransaction};
use rustcache_storage::Entry;
use rustcache_expiration::expiry_key;
pub const TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("entries_v1");
pub const EXPIRY: TableDefinition<&[u8], u8> = TableDefinition::new("expiry_v1");
pub const META: TableDefinition<&str, u64> = TableDefinition::new("meta_v1");
pub const USED: &str = "logical_bytes";

pub fn open(path:&str,page_cache:usize)->Result<Database>{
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
 Ok(db)
}
pub fn mutate(quota:u64, rejected:&AtomicU64, tx:&WriteTransaction, changes:&BTreeMap<Vec<u8>,Option<Entry>>) -> Result<()> {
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
        if total>quota && total>before { rejected.fetch_add(1,Ordering::Relaxed); bail!("logical disk quota exceeded"); }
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

#[derive(Debug,PartialEq,Eq)]
pub struct Integrity { pub entries:u64, pub ttl_entries:u64, pub logical_bytes:u64 }

pub fn verify_schema(db:&Database)->Result<Integrity> {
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

