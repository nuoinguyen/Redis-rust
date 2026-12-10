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
/// Read a single entry without exposing a read transaction to the caller.
pub fn read_entry(db:&Database,key:&[u8])->Result<Option<Entry>> {
    let tx=db.begin_read()?;
    let table=tx.open_table(TABLE)?;
    let result=table.get(key)?.map(|v|Entry::decode(v.value())).transpose()?;
    Ok(result)
}
pub fn logical_bytes(db:&Database)->Result<u64> {
    let tx=db.begin_read()?;
    let table=tx.open_table(META)?;
    let value=table.get(USED)?.ok_or_else(||anyhow!("missing quota metadata"))?.value();
    Ok(value)
}
/// Walk a bounded cyclic window of ordered keys in one write snapshot.
/// The visitor sees only borrowed data, and at most one cursor key is retained.
/// Excluding the previous cursor on the first pass and including it only on
/// wrap guarantees no duplicate rows within a window, even if it was deleted.
pub fn visit_eviction_window<F>(tx:&WriteTransaction,cursor:Option<&[u8]>,limit:usize,mut visit:F)->Result<(Option<Vec<u8>>,usize)>
where F:FnMut(&[u8],&[u8])->Result<()> {
    use std::ops::Bound::{Excluded,Included,Unbounded};
    let table=tx.open_table(TABLE)?;
    let mut last=None;let mut count=0;
    if limit==0 {return Ok((None,0));}
    {
        let mut accept=|key:&[u8],value:&[u8]|->Result<()> {
            visit(key,value)?;
            last.get_or_insert_with(Vec::new).clear();
            last.as_mut().expect("cursor allocated").extend_from_slice(key);
            Ok(())
        };
        if let Some(start)=cursor {
            for row in table.range::<&[u8]>((Excluded(start),Unbounded))?.take(limit) {
                let (k,v)=row?;accept(k.value(),v.value())?;count+=1;
            }
            if count<limit {
                for row in table.range::<&[u8]>((Unbounded,Included(start)))?.take(limit-count) {
                    let (k,v)=row?;accept(k.value(),v.value())?;count+=1;
                }
            }
        } else {
            for row in table.iter()?.take(limit) {
                let (k,v)=row?;accept(k.value(),v.value())?;count+=1;
            }
        }
    }
    Ok((last,count))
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


#[cfg(test)]
mod tests {
    use super::*;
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
            let (cursor,n)=visit_eviction_window(&tx,None,4096,|k,_|{first.push(k.to_vec());Ok(())})?;
            assert_eq!(n,4096);assert_eq!(cursor.as_deref(),Some(b"04095".as_slice()));
            {let mut table=tx.open_table(TABLE)?;table.remove(b"04095".as_slice())?;}
            let mut second=Vec::new();
            let (_,n)=visit_eviction_window(&tx,cursor.as_deref(),4096,|k,_|{second.push(k.to_vec());Ok(())})?;
            assert_eq!(n,4096);assert_eq!(second[0],b"04096");assert_eq!(second[903],b"04999");assert_eq!(second[904],b"00000");
            let unique=second.iter().collect::<std::collections::BTreeSet<_>>();
            assert_eq!(unique.len(),second.len());
            let (_,n)=visit_eviction_window(&tx,Some(b"04095"),6000,|_,_|Ok(()))?;
            assert_eq!(n,4999); // no duplicates after wrap
            Ok(())
        })();
        let _=std::fs::remove_file(path);result
    }
}
