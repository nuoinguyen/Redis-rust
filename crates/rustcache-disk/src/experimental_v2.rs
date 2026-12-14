//! Opt-in experimental adaptive storage. Not a stable disk format.
use anyhow::{ensure,Result};
use redb::{Database,ReadableTable,ReadableTableMetadata,TableDefinition,WriteTransaction};
use std::{cell::Cell,collections::BTreeMap,fs::{self,OpenOptions},path::Path,sync::Arc};
use rustcache_storage::{Backend,Entry,EntryMeta,ExpiryCandidate,Integrity,Mutations,Projection,Stage,Transaction};
const HEAD:TableDefinition<&[u8],&[u8]>=TableDefinition::new("experimental_head");
const DATA:TableDefinition<&[u8],&[u8]>=TableDefinition::new("experimental_data");
const TTL:TableDefinition<&[u8],u8>=TableDefinition::new("experimental_ttl");
const META:TableDefinition<&str,u64>=TableDefinition::new("experimental_meta");
const USED:&str="logical_bytes";
const MAX:usize=4*1024*1024;
const INLINE:usize=1024;
const FORMAT:&str="format_version";
const CHUNK_SIZE:&str="chunk_size";
const INLINE_LIMIT:&str="inline_limit";
const VERSION:u64=2;
#[derive(Clone,Debug,PartialEq,Eq)]
pub struct Value{pub bytes:Vec<u8>,pub expiry:u64}
pub type Changes=BTreeMap<Vec<u8>,Option<Value>>;
#[cfg(test)]
type Model=BTreeMap<Vec<u8>,Value>;
fn parts(len:usize,chunk:usize)->usize{if len<=INLINE{0}else{len.div_ceil(chunk)}}
fn part(id:&[u8],index:usize)->Vec<u8>{
    // Prefix length disambiguates variable binary keys and chunk ordinals.
    let mut k=Vec::with_capacity(6+id.len());k.extend_from_slice(&(id.len() as u16).to_be_bytes());
    k.extend_from_slice(id);k.extend_from_slice(&(index as u32).to_be_bytes());k
}
// Reusable chunk-key scratch, with no allocation per chunk. The encoding
// remains byte-for-byte compatible with the persisted V2 format.
struct PartKey(Vec<u8>);
impl PartKey{
    fn new(id:&[u8])->Self{Self(part(id,0))}
    fn reset(&mut self,id:&[u8]){
        self.0.clear();
        self.0.extend_from_slice(&(id.len() as u16).to_be_bytes());
        self.0.extend_from_slice(id);
        self.0.extend_from_slice(&0u32.to_be_bytes());
    }
    fn prepare<'a>(scratch:&'a mut Option<Self>,id:&[u8])->&'a mut Self{
        if let Some(key)=scratch.as_mut(){key.reset(id);}
        else{*scratch=Some(Self::new(id));}
        scratch.as_mut().expect("chunk key initialized")
    }
    fn at(&mut self,index:usize)->&[u8]{
        let end=self.0.len();
        self.0[end-4..].copy_from_slice(&(index as u32).to_be_bytes());
        &self.0
    }
}
fn ttl(id:&[u8],expiry:u64)->Vec<u8>{
    let mut k=Vec::with_capacity(8+id.len());k.extend_from_slice(&expiry.to_be_bytes());k.extend_from_slice(id);k
}
fn header(raw:&[u8])->Result<(u64,usize)>{
    ensure!(raw.len()>=16,"invalid header size");
    let expiry=u64::from_be_bytes(raw[..8].try_into()?);
    let len=usize::try_from(u64::from_be_bytes(raw[8..16].try_into()?))?;
    ensure!(len<=MAX,"invalid value length");
    ensure!(raw.len()==16+if len<=INLINE{len}else{0},"invalid inline length");
    Ok((expiry,len))
}
fn charge(id:&[u8],len:usize)->u64{(8+id.len()+len) as u64}
fn init(db:&Database,chunk:usize)->Result<()>{
    let tx=db.begin_write()?;
    {tx.open_table(HEAD)?;tx.open_table(DATA)?;tx.open_table(TTL)?;
     let mut m=tx.open_table(META)?;
     m.insert(USED,0)?;m.insert(FORMAT,VERSION)?;m.insert(CHUNK_SIZE,chunk as u64)?;m.insert(INLINE_LIMIT,INLINE as u64)?;}
    tx.commit()?;Ok(())
}
// Projection reads the current write snapshot, including earlier stages.
type BorrowedChange<'a>=(&'a [u8],Option<(&'a [u8],u64)>);
fn borrowed(changes:&Changes)->impl Iterator<Item=BorrowedChange<'_>>+Clone{
    changes.iter().map(|(k,v)|(k.as_slice(),v.as_ref().map(|v|(v.bytes.as_slice(),v.expiry))))
}
fn entries(changes:&Mutations)->impl Iterator<Item=BorrowedChange<'_>>+Clone{
    changes.iter().map(|(k,v)|(k.as_slice(),v.as_ref().map(|v|(v.value.as_ref(),v.expires_ms.unwrap_or(0)))))
}
fn project<'a>(tx:&WriteTransaction,changes:impl IntoIterator<Item=BorrowedChange<'a>>)->Result<Projection>{
    let h=tx.open_table(HEAD)?;let m=tx.open_table(META)?;
    let before=m.get(USED)?.ok_or_else(||anyhow::anyhow!("missing quota"))?.value();
    let(mut removed,mut added)=(0u64,0u64);
    for(id,new) in changes{
        ensure!(id.len()<=4096,"key too large");
        if let Some(old)=h.get(id)?{
            let(_,len)=header(old.value())?;
            removed=removed.checked_add(charge(id,len)).ok_or_else(||anyhow::anyhow!("quota overflow"))?;
        }
        if let Some((bytes,_))=new{
            ensure!(bytes.len()<=MAX,"value too large");
            added=added.checked_add(charge(id,bytes.len())).ok_or_else(||anyhow::anyhow!("quota overflow"))?;
        }
    }
    let after=before.checked_sub(removed).and_then(|v|v.checked_add(added))
        .ok_or_else(||anyhow::anyhow!("invalid quota projection"))?;
    Ok(Projection{before,after})
}
#[derive(Default,Debug,PartialEq,Eq)]
struct ChunkWrites{inserted:u64,replaced:u64,removed:u64,reused:u64}

fn stage<'a>(tx:&WriteTransaction,chunk:usize,quota:u64,changes:impl IntoIterator<Item=BorrowedChange<'a>>+Clone)->Result<Stage>{
    Ok(stage_counted(tx,chunk,quota,changes)?.0)
}
// Reuse unchanged chunks and metadata. Quota preflight still covers the
// whole batch; errors require the caller to abort the entire transaction.
fn stage_counted<'a>(tx:&WriteTransaction,chunk:usize,quota:u64,changes:impl IntoIterator<Item=BorrowedChange<'a>>+Clone)->Result<(Stage,ChunkWrites)>{
    ensure!(chunk>0,"invalid chunk size");
    let projection=project(tx,changes.clone())?;
    let mut stats=ChunkWrites::default();
    if !projection.fits(quota){return Ok((Stage::QuotaRejected,stats));}
    {
        let mut h=tx.open_table(HEAD)?;let mut d=tx.open_table(DATA)?;let mut t=tx.open_table(TTL)?;let mut m=tx.open_table(META)?;
        let mut scratch=None;
        for(id,new)in changes{
            // Reuse the first header lookup for equality as well as metadata.
            // A validated V2 header has a unique encoding for expiry/length;
            // inline values additionally require an exact payload comparison.
            let (old,head_unchanged)=match h.get(id)?{
                Some(row)=>{
                    let raw=row.value();let fields=header(raw)?;
                    let unchanged=new.is_some_and(|(bytes,expiry)|
                        fields==(expiry,bytes.len())&&(bytes.len()>INLINE||&raw[16..]==bytes));
                    (Some(fields),unchanged)
                }
                None=>(None,false),
            };
            let(old_expiry,old_len)=old.unwrap_or((0,0));
            let new_expiry=new.map_or(0,|(_,expiry)|expiry);
            let new_len=new.map_or(0,|(bytes,_)|bytes.len());
            let old_parts=parts(old_len,chunk);
            let new_parts=parts(new_len,chunk);
            // Verify each old chunk before replacing or deleting it. A
            // missing or malformed chunk is never silently overwritten.
            let count=old_parts.max(new_parts);
            if count!=0{
                let key=PartKey::prepare(&mut scratch,id);
                for j in 0..count{
                    let p=key.at(j);
                    if j>=new_parts{
                        // remove returns the previous value: validate without
                        // a separate lookup. Failure poisons the writer.
                        let previous=d.remove(p)?.ok_or_else(||anyhow::anyhow!("missing old chunk"))?;
                        ensure!(previous.value().len()==(old_len-j*chunk).min(chunk),"invalid old chunk length");
                        stats.removed+=1;
                        continue;
                    }
                    let bytes=new.expect("nonempty chunked value").0;
                    let offset=j*chunk;
                    let wanted=&bytes[offset..(offset+chunk).min(bytes.len())];
                    if j>=old_parts{
                        // No previous chunk may exist beyond the old header.
                        // A conflicting insert is rolled back on error.
                        ensure!(d.insert(p,wanted)?.is_none(),"orphan destination chunk");
                        stats.inserted+=1;
                        continue;
                    }
                    let same={
                        let previous=d.get(p)?.ok_or_else(||anyhow::anyhow!("missing old chunk"))?;
                        ensure!(previous.value().len()==(old_len-j*chunk).min(chunk),"invalid old chunk length");
                        wanted==previous.value()
                    };
                    if same{stats.reused+=1;}
                    else{d.insert(p,wanted)?;stats.replaced+=1;}
                }
            }
            if old_expiry!=0{
                let index=ttl(id,old_expiry);
                if old_expiry==new_expiry{
                    ensure!(t.get(index.as_slice())?.is_some(),"missing ttl row");
                }else{
                    // remove returns the previous row; no separate lookup.
                    ensure!(t.remove(index.as_slice())?.is_some(),"missing ttl row");
                }
            }
            if new_expiry!=0&&old_expiry!=new_expiry{
                ensure!(t.insert(ttl(id,new_expiry).as_slice(),0)?.is_none(),"orphan destination ttl");
            }
            if let Some((bytes,expiry))=new{
                // Skip encoding and table writes for unchanged headers, but
                // only after all chunk and expiry invariants were checked.
                if !head_unchanged{
                    let mut raw=[0u8;16+INLINE];
                    raw[..8].copy_from_slice(&expiry.to_be_bytes());
                    raw[8..16].copy_from_slice(&(bytes.len() as u64).to_be_bytes());
                    let end=if bytes.len()<=INLINE{
                        raw[16..16+bytes.len()].copy_from_slice(bytes);16+bytes.len()
                    }else{16};
                    h.insert(id,&raw[..end])?;
                }
            }else if old.is_some(){h.remove(id)?;}
        }
        if projection.after!=projection.before{m.insert(USED,projection.after)?;}
    }
    Ok((Stage::Applied,stats))
}
// Single inline SET without expiry, including repeated stages in a
// group. No chunk or TTL rows can change when both headers are inline
// and have zero expiry. Return None for the original general path.
// Keep the same quota preflight and checked() poisoning contract.
fn stage_inline_no_expiry(tx:&WriteTransaction,quota:u64,id:&[u8],bytes:&[u8])->Result<Option<Stage>>{
    ensure!(id.len()<=4096,"key too large");
    ensure!(bytes.len()<=INLINE,"invalid inline length");
    let mut h=tx.open_table(HEAD)?;
    let (old_charge,unchanged)=match h.get(id)?{
        Some(row)=>{
            let raw=row.value();
            let(expiry,len)=header(raw)?;
            if expiry!=0 || len>INLINE{return Ok(None);}
            (charge(id,len),len==bytes.len()&&&raw[16..]==bytes)
        }
        None=>(0,false),
    };
    let mut m=tx.open_table(META)?;
    let before=m.get(USED)?.ok_or_else(||anyhow::anyhow!("missing quota"))?.value();
    let after=before.checked_sub(old_charge).and_then(|v|v.checked_add(charge(id,bytes.len())))
        .ok_or_else(||anyhow::anyhow!("invalid quota projection"))?;
    if !(Projection{before,after}).fits(quota){return Ok(Some(Stage::QuotaRejected));}
    if !unchanged{
        let mut raw=[0u8;16+INLINE];
        raw[8..16].copy_from_slice(&(bytes.len() as u64).to_be_bytes());
        raw[16..16+bytes.len()].copy_from_slice(bytes);
        h.insert(id,&raw[..16+bytes.len()])?;
    }
    if before!=after{m.insert(USED,after)?;}
    Ok(Some(Stage::Applied))
}
fn apply(db:&Database,chunk:usize,quota:u64,changes:&Changes,commit:bool)->Result<bool>{
    let tx=ExperimentalTransaction{tx:db.begin_write()?,chunk,poisoned:Cell::new(false)};
    if tx.stage(quota,changes)?==Stage::QuotaRejected{return Ok(false);}
    if commit{tx.commit()?;}else{tx.abort()?;}
    Ok(true)
}

/// One writer snapshot; errors poison the whole transaction, quota
/// rejection is recoverable. Dropping or aborting rolls back all stages.
pub struct ExperimentalTransaction{
    tx:WriteTransaction,chunk:usize,poisoned:Cell<bool>,
}
impl ExperimentalTransaction{
    fn usable(&self)->Result<()>{ensure!(!self.poisoned.get(),"transaction poisoned");Ok(())}
    fn checked<T>(&self,op:impl FnOnce()->Result<T>)->Result<T>{
        self.usable()?;
        self.poisoned.set(true);
        let result=op();
        if result.is_ok(){self.poisoned.set(false);}
        result
    }
    pub fn project(&self,changes:&Changes)->Result<Projection>{self.checked(||project(&self.tx,borrowed(changes)))}
    pub fn stage(&self,quota:u64,changes:&Changes)->Result<Stage>{self.checked(||stage(&self.tx,self.chunk,quota,borrowed(changes)))}
    pub fn metadata(&self,id:&[u8])->Result<Option<EntryMeta>>{
        self.checked(||{
            ensure!(id.len()<=4096,"key too large");
            let h=self.tx.open_table(HEAD)?;
            let result=h.get(id)?.map(|row|->Result<EntryMeta>{
                let(expiry,len)=header(row.value())?;
                Ok(EntryMeta{expires_ms:(expiry!=0).then_some(expiry),logical_bytes:charge(id,len)})
            }).transpose()?;
            Ok(result)
        })
    }
    pub fn change_expiry(&self,id:&[u8],expected:(u64,usize),expiry:u64)->Result<bool>{
        self.checked(||{
            ensure!(id.len()<=4096,"key too large");
            let mut h=self.tx.open_table(HEAD)?;let mut t=self.tx.open_table(TTL)?;
            let mut raw=[0u8;16+INLINE];
            let len={
                let Some(old)=h.get(id)? else{return Ok(false);};
                if header(old.value())?!=expected{return Ok(false);}
                let bytes=old.value();
                if expected.0==expiry{
                    // A no-op still detects missing expiry metadata, without
                    // copying inline payload or encoding another header.
                    if expiry!=0{
                        ensure!(t.get(ttl(id,expiry).as_slice())?.is_some(),"missing expiry index");
                    }
                    return Ok(true);
                }
                raw[..bytes.len()].copy_from_slice(bytes);
                bytes.len()
            };
            // Mutation return values validate existence/absence in a single
            // tree operation. checked() poisons the whole writer on failure.
            if expected.0!=0{
                ensure!(t.remove(ttl(id,expected.0).as_slice())?.is_some(),"missing expiry index");
            }
            if expiry!=0{
                ensure!(t.insert(ttl(id,expiry).as_slice(),0)?.is_none(),"orphan destination ttl");
            }
            raw[..8].copy_from_slice(&expiry.to_be_bytes());h.insert(id,&raw[..len])?;
            Ok(true)
        })
    }
    pub fn abort(self)->Result<()>{self.tx.abort()?;Ok(())}
    /// A commit error may have an ambiguous durability outcome.
    pub fn commit(self)->Result<()>{self.usable()?;self.tx.commit()?;Ok(())}
}
#[cfg(test)]
fn verify(db:&Database,chunk:usize,model:&Model)->Result<()>{
    let tx=db.begin_read()?;
    let h=tx.open_table(HEAD)?;let d=tx.open_table(DATA)?;let t=tx.open_table(TTL)?;let m=tx.open_table(META)?;
    let mut bytes=0;let mut parts=0;let mut expiries=0;
    for (id,v) in model{
        let raw=h.get(id.as_slice())?.ok_or_else(||anyhow::anyhow!("missing header"))?;
        ensure!(header(raw.value())?==(v.expiry,v.bytes.len()),"header mismatch");
        bytes+=charge(id,v.bytes.len());
        if v.bytes.len()<=INLINE{ensure!(raw.value()[16..]==v.bytes[..],"inline mismatch");}
        else{for (j,b) in v.bytes.chunks(chunk).enumerate(){
            let got=d.get(part(id,j).as_slice())?.ok_or_else(||anyhow::anyhow!("missing part"))?;
            ensure!(got.value()==b,"payload mismatch");parts+=1;
        }}
        if v.expiry!=0{ensure!(t.get(ttl(id,v.expiry).as_slice())?.is_some(),"missing expiry");expiries+=1;}
    }
    ensure!(h.len()?==model.len() as u64,"extra headers");
    ensure!(d.len()?==parts,"orphan chunk");
    ensure!(t.len()?==expiries,"orphan ttl");
    ensure!(m.get(USED)?.unwrap().value()==bytes,"quota mismatch");
    Ok(())
}
#[cfg(test)]
fn value(len:usize,seed:u8,expiry:u64)->Value{
    Value{bytes:(0..len).map(|i|seed.wrapping_add((i%251) as u8)).collect(),expiry}
}
#[cfg(test)]
fn execute(db:&Database,chunk:usize,quota:u64,model:&mut Model,changes:Changes,accepted:bool,commit:bool)->Result<()>{
    ensure!(apply(db,chunk,quota,&changes,commit)?==accepted,"unexpected quota decision");
    if accepted&&commit{
        for (id,v) in changes{if let Some(v)=v{model.insert(id,v);}else{model.remove(&id);}}
    }
    verify(db,chunk,model)
}
pub type ReadResult=Vec<Option<Arc<Value>>>;
// One snapshot for metadata and chunks. Check response budget before
// allocating each distinct value; repeated keys share payload but count
// separately toward the logical response budget.
fn read_many(db:&Database,chunk:usize,keys:&[&[u8]],now:u64,budget:usize)->Result<ReadResult>{
    read_snapshot(db,chunk,keys,Some(now),budget,|bytes,expiry|Arc::new(Value{bytes,expiry}))
}
// Both single-key and batched reads use the same header, TTL, budget and
// chunk validation. The caller owns the read transaction and table handles.
fn read_payload(
    h:&redb::ReadOnlyTable<&'static [u8],&'static [u8]>,
    d:&redb::ReadOnlyTable<&'static [u8],&'static [u8]>,
    id:&[u8],chunk:usize,now:Option<u64>,remaining:&mut usize,scratch:&mut Option<PartKey>,
)->Result<(Option<EntryMeta>,Option<(Vec<u8>,u64)>)>{
    ensure!(id.len()<=4096,"key too large");
    let Some(raw)=h.get(id)? else{return Ok((None,None));};
    let (expiry,len)=header(raw.value())?;
    let meta=EntryMeta{expires_ms:(expiry!=0).then_some(expiry),logical_bytes:charge(id,len)};
    if expiry!=0&&now.is_some_and(|now|expiry<=now){return Ok((Some(meta),None));}
    *remaining=remaining.checked_sub(len).ok_or_else(||anyhow::anyhow!("response too large"))?;
    let mut bytes=Vec::with_capacity(len);
    if len<=INLINE{bytes.extend_from_slice(&raw.value()[16..]);}
    else{
        let key=PartKey::prepare(scratch,id);
        for j in 0..parts(len,chunk){
            let v=d.get(key.at(j))?.ok_or_else(||anyhow::anyhow!("missing chunk"))?;
            let expected=(len-j*chunk).min(chunk);
            ensure!(v.value().len()==expected,"invalid chunk length");
            bytes.extend_from_slice(v.value());
        }
    }
    Ok((Some(meta),Some((bytes,expiry))))
}
// GET returns the entry directly; no result Vec or duplicate-key map.
fn read_single(db:&Database,chunk:usize,id:&[u8],now:Option<u64>)->Result<Option<Entry>>{
    ensure!(chunk>0,"invalid chunk size");
    let tx=db.begin_read()?;
    let h=tx.open_table(HEAD)?;let d=tx.open_table(DATA)?;
    let mut remaining=MAX;
    let mut scratch=None;
    Ok(read_payload(&h,&d,id,chunk,now,&mut remaining,&mut scratch)?.1
        .map(|(bytes,expiry)|entry(bytes,expiry)))
}
fn read_snapshot<T:Clone>(db:&Database,chunk:usize,keys:&[&[u8]],now:Option<u64>,budget:usize,make:impl Fn(Vec<u8>,u64)->T)->Result<Vec<Option<T>>>{
    ensure!(chunk>0,"invalid chunk size");
    let tx=db.begin_read()?;
    let h=tx.open_table(HEAD)?;let d=tx.open_table(DATA)?;
    // MGET keeps borrowed keys and output indices, not extra payload owners.
    // One reusable chunk-key buffer grows only when a longer key needs it.
    let mut seen:BTreeMap<&[u8],(usize,usize)>=BTreeMap::new();
    let dedup=keys.len()>1;
    let mut out:Vec<Option<T>>=Vec::with_capacity(keys.len());let mut remaining=budget;
    let mut scratch=None;
    for &id in keys{
        if let Some(&(index,len))=seen.get(id){
            remaining=remaining.checked_sub(len).ok_or_else(||anyhow::anyhow!("response too large"))?;
            out.push(out[index].clone());continue;
        }
        let (_,payload)=read_payload(&h,&d,id,chunk,now,&mut remaining,&mut scratch)?;
        let charged=payload.as_ref().map_or(0,|(bytes,_)|bytes.len());
        let value=payload.map(|(bytes,expiry)|make(bytes,expiry));
        if dedup{seen.insert(id,(out.len(),charged));}
        out.push(value);
    }
    Ok(out)
}
// Test-only copy from real V1 tables. Source is an offline committed
// snapshot, destination is a fresh database, one value buffered at a time.
// A partial destination is never considered a migrated database.
const SOURCE:TableDefinition<&[u8],&[u8]>=TableDefinition::new("entries_v1");
#[cfg(test)]
fn copy_v1(source:&Database,dest:&Database,chunk:usize,quota:u64)->Result<()>{
    let tx=source.begin_read()?;let t=tx.open_table(SOURCE)?;
    for row in t.iter()?{
        let(k,v)=row?;let raw=v.value();
        ensure!(raw.len()>=8,"invalid v1 value");
        let expiry=u64::from_be_bytes(raw[..8].try_into()?);
        let change=BTreeMap::from([(k.value().to_vec(),Some(Value{bytes:raw[8..].to_vec(),expiry}))]);
        ensure!(apply(dest,chunk,quota,&change,true)?,"migration quota rejected");
    }Ok(())
}

/// Offline migration into a fresh destination (Unix only).
/// Stop every source writer first and use trusted directories. The source
/// redb handle remains exclusively open through publication. Opening redb
/// may perform recovery; no application-level writes are made to V1.
/// On an error after publication (e.g. directory fsync), a valid destination
/// may remain. Inspect it rather than retrying with overwrite.
#[cfg(unix)]
pub fn migrate_v1(source:&Path,destination:&Path,page_cache:usize,chunk:usize,quota:u64)->Result<Integrity>{
    migrate_v1_inner(source,destination,page_cache,chunk,quota,|_|Ok(()))
}
#[cfg(unix)]
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum MigrationPhase{CopiedBatch,Verified,Published}
#[cfg(unix)]
fn migrate_v1_inner(source:&Path,destination:&Path,page_cache:usize,chunk:usize,quota:u64,
    mut checkpoint:impl FnMut(MigrationPhase)->Result<()>)->Result<Integrity>{
    use anyhow::Context;
    use std::os::unix::fs::{DirBuilderExt,PermissionsExt};
    use std::sync::atomic::{AtomicU64,Ordering};
    static NEXT:AtomicU64=AtomicU64::new(0);
    // Resolve only the parent; the final component must not exist, even
    // as a dangling symlink. hard_link below is the definitive no-clobber.
    let name=destination.file_name().ok_or_else(||anyhow::anyhow!("missing destination filename"))?;
    let parent=destination.parent().filter(|p|!p.as_os_str().is_empty()).unwrap_or(Path::new(".")).canonicalize()?;
    let destination=parent.join(name);
    match fs::symlink_metadata(&destination){
        Ok(_)=>anyhow::bail!("destination already exists"),
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},
        Err(e)=>return Err(e.into()),
    }
    ensure!(fs::symlink_metadata(source)?.file_type().is_file(),"source must be a regular file");
    let source=Database::builder().set_cache_size(page_cache).open(source)?;
    crate::reject_v2(&source)?;
    let seeds=[std::collections::hash_map::RandomState::new(),std::collections::hash_map::RandomState::new()];
    let (expected,source_content)=crate::verify_content(&source,Some(&seeds))?;
    ensure!(expected.logical_bytes<=quota,"migration exceeds logical quota");
    let dir=parent.join(format!(".rustcache-migrate-{}-{}-{}",std::process::id(),rustcache_expiration::now_ms(),NEXT.fetch_add(1,Ordering::Relaxed)));
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    struct Staging(std::path::PathBuf);
    impl Drop for Staging{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
    let staging=Staging(dir);
    let path=staging.0.join("candidate.redb");
    let target=ExperimentalDisk::create(&path,page_cache,chunk)?;
    fs::set_permissions(&path,fs::Permissions::from_mode(0o600))?;
    // Stream borrowed V1 rows into bounded durable batches. The logical
    // byte budget limits staged payload work, not redb's actual RSS or I/O.
    // No intermediate dataset or value copy; an error discards the entire
    // private destination, even if earlier batches have committed.
    const BATCH_ROWS:usize=256;
    const BATCH_BYTES:u64=16*1024*1024;
    {
        let read=source.begin_read()?;let rows=read.open_table(SOURCE)?;
        let mut pending:Option<ExperimentalTransaction>=None;
        let(mut count,mut bytes)=(0usize,0u64);
        for row in rows.iter()?{
            let(k,v)=row?;let raw=v.value();
            let meta=crate::metadata(k.value(),raw)?;
            let charge=meta.logical_bytes;
            ensure!(charge<=BATCH_BYTES,"migration row exceeds batch budget");
            if count==BATCH_ROWS||charge>BATCH_BYTES-bytes{
                pending.take().expect("nonempty migration batch").commit()?;
                checkpoint(MigrationPhase::CopiedBatch)?;
                count=0;bytes=0;
            }
            if pending.is_none(){pending=Some(target.begin()?);}
            let tx=pending.as_ref().expect("migration transaction initialized");
            ensure!(tx.checked(||stage(&tx.tx,chunk,quota,[(k.value(),Some((&raw[8..],meta.expires_ms.unwrap_or(0))))]))?==Stage::Applied,"migration quota rejected");
            count+=1;bytes+=charge;
        }
        if let Some(tx)=pending{
            tx.commit()?;
            checkpoint(MigrationPhase::CopiedBatch)?;
        }
    }
    // Close/reopen before checking both structure and exact bytes, not
    // merely aggregate counts. Expired physical rows are preserved too.
    drop(target);
    let target=ExperimentalDisk::open(&path,page_cache)?;
    ensure!(target.verify()?==expected,"migration integrity mismatch");
    {
        let src=source.begin_read()?;let old=src.open_table(SOURCE)?;
        let dst=target.db.begin_read()?;let h=dst.open_table(HEAD)?;let d=dst.open_table(DATA)?;
        for row in old.iter()?{
            let(k,v)=row?;let id=k.value();let raw=v.value();
            let expiry=Entry::expiry(raw)?.unwrap_or(0);let bytes=&raw[8..];
            let head=h.get(id)?.ok_or_else(||anyhow::anyhow!("missing migrated key"))?;
            ensure!(header(head.value())?==(expiry,bytes.len()),"migrated metadata mismatch");
            if bytes.len()<=INLINE{
                ensure!(&head.value()[16..]==bytes,"migrated inline mismatch");
            }else{
                let mut key=PartKey::new(id);
                for(j,part_bytes)in bytes.chunks(chunk).enumerate(){
                    let got=d.get(key.at(j))?.ok_or_else(||anyhow::anyhow!("missing migrated chunk"))?;
                    ensure!(got.value()==part_bytes,"migrated chunk mismatch");
                }
            }
        }
    }
    ensure!(crate::verify_content(&source,Some(&seeds))?==(expected,source_content),"source logical content changed");
    fs::File::open(&path)?.sync_all()?;
    checkpoint(MigrationPhase::Verified)?;
    // Keep the verified database handle locked through publication so a
    // cooperating writer cannot open the destination during final sync.
    // A same-filesystem hard link publishes atomically without replacement.
    fs::hard_link(&path,&destination)?;
    let publication_result=(||->Result<()>{
        fs::File::open(&parent)?.sync_all()?;
        checkpoint(MigrationPhase::Published)?;
        // Remove only the private staging name, not the public destination.
        drop(staging);
        fs::File::open(&parent)?.sync_all()?;
        Ok(())
    })();
    drop(target);
    drop(source);
    publication_result.context("migration destination published; completion or directory durability uncertain; verify destination before activation")?;
    Ok(expected)
}

/// Snapshot of physical storage and redb allocator statistics.
/// File length, allocated filesystem blocks and internal fragmentation are
/// different measures; none is a measurement of physical SSD write traffic.
#[derive(Clone,Debug)]
pub struct StorageStats{
    pub integrity:Integrity,
    pub file_bytes:u64,
    pub allocated_file_bytes:Option<u64>,
    pub page_size:u64,
    pub allocated_pages:u64,
    pub stored_bytes:u64,
    pub metadata_bytes:u64,
    pub fragmented_bytes:u64,
}
#[derive(Clone,Debug)]
pub struct CompactionReport{
    pub before:StorageStats,
    pub after:StorageStats,
    pub compacted:bool,
    pub content_verified:bool,
}
fn storage_stats(disk:&ExperimentalDisk,path:&Path,integrity:Integrity)->Result<StorageStats>{
    let tx=disk.db.begin_write()?;
    let stats=tx.stats()?;
    let file=fs::metadata(path)?;
    #[cfg(unix)]
    let allocated_file_bytes={
        use std::os::unix::fs::MetadataExt;
        Some(file.blocks().checked_mul(512).ok_or_else(||anyhow::anyhow!("allocated bytes overflow"))?)
    };
    #[cfg(not(unix))]
    let allocated_file_bytes=None;
    let result=StorageStats{integrity,file_bytes:file.len(),allocated_file_bytes,
        page_size:stats.page_size() as u64,allocated_pages:stats.allocated_pages() as u64,
        stored_bytes:stats.stored_bytes() as u64,metadata_bytes:stats.metadata_bytes() as u64,
        fragmented_bytes:stats.fragmented_bytes() as u64};
    tx.abort()?;
    Ok(result)
}
/// Offline only. Opens the existing V2 file exclusively and validates its
/// format and structure before and after redb compaction. Does not promise
/// reduced file size, a hard space bound, or recovery from physical power
/// loss. Keep a verified backup; no live server should hold the file.
pub fn compact_offline(path:&Path,page_cache:usize)->Result<CompactionReport>{
    ensure!(fs::symlink_metadata(path)?.file_type().is_file(),"database must be a regular file");
    let mut disk=ExperimentalDisk::open(path,page_cache)?;
    // Compare content under the same process-local hash seeds. This is a
    // bounded-memory accidental-corruption check, not a cryptographic digest
    // or portable evidence of authenticity.
    let seeds=[std::collections::hash_map::RandomState::new(),std::collections::hash_map::RandomState::new()];
    let (integrity,before_content)=disk.verify_content(Some(&seeds))?;
    let before=storage_stats(&disk,path,integrity)?;
    let compacted=disk.db.compact()?;
    let (integrity,after_content)=disk.verify_content(Some(&seeds))?;
    let after=storage_stats(&disk,path,integrity)?;
    ensure!(after.integrity==before.integrity,"compaction integrity changed");
    ensure!(before_content==after_content,"compaction content changed");
    Ok(CompactionReport{before,after,compacted,content_verified:true})
}
/// Offline diagnostic only; does not compact or create a database.
pub fn inspect_storage(path:&Path,page_cache:usize)->Result<StorageStats>{
    ensure!(fs::symlink_metadata(path)?.file_type().is_file(),"database must be a regular file");
    let disk=ExperimentalDisk::open(path,page_cache)?;
    storage_stats(&disk,path,disk.verify()?)
}

/// Isolated experimental database. The marker binds chunk size and inline
/// threshold to disk; opening an existing file never creates tables.
/// Do not open this file with the legacy V1 server.
pub struct ExperimentalDisk{db:Database,chunk:usize}
 // Startup and offline verification must agree on the format contract.
fn validate_schema(tx:&redb::ReadTransaction)->Result<usize>{
    use redb::TableHandle;
    ensure!(tx.list_multimap_tables()?.next().is_none(),"unrecognized V2 multimap table");
    for table in tx.list_tables()?{
        ensure!(matches!(table.name(),"experimental_head"|"experimental_data"|"experimental_ttl"|"experimental_meta"),"unrecognized V2 database table");
    }
    let m=tx.open_table(META)?;
    ensure!(m.len()?==4,"unexpected V2 metadata row count");
    ensure!(m.get(FORMAT)?.map(|v|v.value())==Some(VERSION),"unsupported experimental format");
    ensure!(m.get(INLINE_LIMIT)?.map(|v|v.value())==Some(INLINE as u64),"inline limit mismatch");
    let chunk=usize::try_from(m.get(CHUNK_SIZE)?.ok_or_else(||anyhow::anyhow!("missing chunk size"))?.value())?;
    ensure!([60*1024,120*1024,240*1024].contains(&chunk),"unsupported chunk size");
    ensure!(m.get(USED)?.is_some(),"missing quota");
    tx.open_table(HEAD)?;tx.open_table(DATA)?;tx.open_table(TTL)?;
    Ok(chunk)
}
impl ExperimentalDisk{
    pub fn create(path:&Path,page_cache:usize,chunk:usize)->Result<Self>{
        ensure!([60*1024,120*1024,240*1024].contains(&chunk),"unsupported chunk size");
        // Exclusive reservation: never overwrite an existing file.
        let mut options=OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(path)?;
        let result=(||->Result<Self>{
            let db=Database::builder().set_cache_size(page_cache).create(path)?;
            init(&db,chunk)?;Ok(Self{db,chunk})
        })();
        if result.is_err(){let _=fs::remove_file(path);}
        result
    }
    pub fn open(path:&Path,page_cache:usize)->Result<Self>{
        ensure!(fs::symlink_metadata(path)?.file_type().is_file(),"V2 database must be a regular file");
        let db=Database::builder().set_cache_size(page_cache).open(path)?;
        crate::reject_v1(&db)?;
        let chunk={let tx=db.begin_read()?;validate_schema(&tx)?};
        Ok(Self{db,chunk})
    }
    pub fn chunk_size(&self)->usize{self.chunk}
    pub fn begin(&self)->Result<ExperimentalTransaction>{
        Ok(ExperimentalTransaction{tx:self.db.begin_write()?,chunk:self.chunk,poisoned:Cell::new(false)})
    }
    pub fn apply(&self,quota:u64,changes:&Changes)->Result<bool>{
        apply(&self.db,self.chunk,quota,changes,true)
    }
    pub fn read_many(&self,keys:&[&[u8]],now:u64,budget:usize)->Result<ReadResult>{
        read_many(&self.db,self.chunk,keys,now,budget)
    }
    /// Metadata CAS; expiry and length alone are not a unique value identity.
    /// For read/modify/write, inspect metadata inside begin() instead.
    pub fn change_expiry(&self,id:&[u8],expected:(u64,usize),expiry:u64)->Result<bool>{
        let tx=self.begin()?;
        if !tx.change_expiry(id,expected,expiry)?{return Ok(false);}
        tx.commit()?;Ok(true)
    }
    /// Remove at most limit expired records in one write transaction.
    /// Select and delete under the same writer lock: no stale candidate can
    /// remove a renewed key. Missing or inconsistent index/chunk rows abort
    /// the whole batch, rather than silently repairing a corrupted database.
    /// The count cap bounds the key list and transaction work, not disk I/O.
    pub fn prune_expired(&self,now:u64,limit:usize)->Result<usize>{
        ensure!(limit<=4096,"expiry batch too large");
        if limit==0{return Ok(0);}
        let tx=self.db.begin_write()?;
        let count;
        {
            let mut h=tx.open_table(HEAD)?;
            let mut d=tx.open_table(DATA)?;
            let mut t=tx.open_table(TTL)?;
            let mut m=tx.open_table(META)?;
            let mut used=m.get(USED)?.ok_or_else(||anyhow::anyhow!("missing quota"))?.value();
            let mut candidates=Vec::new();
            for row in t.iter()?.take(limit){
                let(k,_)=row?;
                let raw=k.value();
                ensure!((8..=4104).contains(&raw.len()),"invalid expiry index key");
                let expiry=u64::from_be_bytes(raw[..8].try_into()?);
                ensure!(expiry!=0,"invalid zero expiry index");
                if expiry>now{break;}
                candidates.push((expiry,raw[8..].to_vec()));
            }
            count=candidates.len();
            let mut scratch=None;
            let mut index_key=Vec::new();
            for (expiry,id) in candidates{
                let (actual,len)={
                    let row=h.get(id.as_slice())?.ok_or_else(||anyhow::anyhow!("orphan expiry index"))?;
                    header(row.value())?
                };
                ensure!(actual==expiry,"stale expiry index");
                let count=parts(len,self.chunk);
                if count!=0{
                    let key=PartKey::prepare(&mut scratch,&id);
                    for j in 0..count{
                        let removed=d.remove(key.at(j))?.ok_or_else(||anyhow::anyhow!("missing expired chunk"))?;
                        ensure!(removed.value().len()==(len-j*self.chunk).min(self.chunk),"invalid expired chunk length");
                    }
                }
                ensure!(h.remove(id.as_slice())?.is_some(),"missing expired header");
                index_key.clear();index_key.extend_from_slice(&expiry.to_be_bytes());index_key.extend_from_slice(&id);
                ensure!(t.remove(index_key.as_slice())?.is_some(),"missing expiry index");
                used=used.checked_sub(charge(&id,len)).ok_or_else(||anyhow::anyhow!("quota underflow"))?;
            }
            if count!=0{m.insert(USED,used)?;}
        }
        if count!=0{tx.commit()?;}else{tx.abort()?;}
        Ok(count)
    }
    /// Validate all expected chunk and index records and reject orphan rows.
    /// No payload materialization; checks structural integrity, not a
    /// cryptographic checksum of user payload bytes.
    pub fn verify(&self)->Result<Integrity>{
        Ok(self.verify_content(None)?.0)
    }
    // Hash the ordered logical record representation during structural
    // verification. Each key, header and chunk is length-delimited by Hash
    // for byte slices. No per-value materialization or additional disk pass.
    fn verify_content(&self,seeds:Option<&[std::collections::hash_map::RandomState;2]>)->Result<(Integrity,Option<[u64;2]>)>{
        use std::hash::{BuildHasher,Hash,Hasher};
        let mut hashes=seeds.map(|s|[s[0].build_hasher(),s[1].build_hasher()]);
        if let Some(hashes)=&mut hashes{
            for hash in hashes{VERSION.hash(hash);self.chunk.hash(hash);INLINE.hash(hash);}
        }
        let tx=self.db.begin_read()?;
        ensure!(validate_schema(&tx)?==self.chunk,"chunk size changed since open");
        let h=tx.open_table(HEAD)?;let d=tx.open_table(DATA)?;let t=tx.open_table(TTL)?;let m=tx.open_table(META)?;
        let(mut count,mut expiries,mut chunks,mut logical)=(0u64,0u64,0u64,0u64);
        for row in h.iter()?{
            let(k,v)=row?;let id=k.value();ensure!(id.len()<=4096,"oversized key");
            let(expiry,len)=header(v.value())?;
            if let Some(hashes)=&mut hashes{
                for hash in hashes{0u8.hash(hash);id.hash(hash);v.value().hash(hash);}
            }
            count=count.checked_add(1).ok_or_else(||anyhow::anyhow!("entry count overflow"))?;
            logical=logical.checked_add(charge(id,len)).ok_or_else(||anyhow::anyhow!("quota overflow"))?;
            let count_parts=parts(len,self.chunk);
            let mut key=(count_parts!=0).then(||PartKey::new(id));
            for j in 0..count_parts{
                let v=d.get(key.as_mut().expect("chunk key initialized").at(j))?.ok_or_else(||anyhow::anyhow!("missing chunk"))?;
                ensure!(v.value().len()==(len-j*self.chunk).min(self.chunk),"invalid chunk length");
                if let Some(hashes)=&mut hashes{
                    for hash in hashes{1u8.hash(hash);j.hash(hash);v.value().hash(hash);}
                }
                chunks+=1;
            }
            if expiry!=0{ensure!(t.get(ttl(id,expiry).as_slice())?.is_some(),"missing expiry index");expiries+=1;}
        }
        ensure!(h.len()?==count&&d.len()?==chunks&&t.len()?==expiries,"orphan record");
        ensure!(m.get(USED)?.map(|v|v.value())==Some(logical),"quota mismatch");
        let integrity=Integrity{entries:count,ttl_entries:expiries,logical_bytes:logical};
        Ok((integrity,hashes.map(|h|[h[0].finish(),h[1].finish()])))
    }
}
fn entry(bytes:Vec<u8>,expiry:u64)->Entry{
    Entry{value:bytes.into(),expires_ms:(expiry!=0).then_some(expiry)}
}
fn meta(id:&[u8],raw:&[u8])->Result<EntryMeta>{
    ensure!(id.len()<=4096,"key too large");
    let(expiry,len)=header(raw)?;
    Ok(EntryMeta{expires_ms:(expiry!=0).then_some(expiry),logical_bytes:charge(id,len)})
}
impl Backend for ExperimentalDisk{
    type Tx=ExperimentalTransaction;
    fn page_cache_evictions(&self)->Option<u64>{
        #[cfg(feature="page-cache-metrics")]
        {Some(self.db.cache_stats().evictions())}
        #[cfg(not(feature="page-cache-metrics"))]
        {None}
    }
    fn begin(&self)->Result<Self::Tx>{ExperimentalDisk::begin(self)}
    fn begin_expiry(&self,id:&[u8],expected:EntryMeta,expiry:Option<u64>)->Result<Self::Tx>{
        ensure!(expiry!=Some(0),"invalid expiry sentinel");
        let tx=self.begin()?;
        ensure!(tx.metadata(id)?==Some(expected),"expiry target metadata changed");
        let len=usize::try_from(expected.logical_bytes.checked_sub(charge(id,0)).ok_or_else(||anyhow::anyhow!("invalid metadata charge"))?)?;
        ensure!(tx.change_expiry(id,(expected.expires_ms.unwrap_or(0),len),expiry.unwrap_or(0))?,"expiry target missing");
        Ok(tx)
    }
    fn read(&self,id:&[u8])->Result<Option<Entry>>{
        read_single(&self.db,self.chunk,id,None)
    }
    fn read_live(&self,id:&[u8],now:u64)->Result<Option<Entry>>{
        read_single(&self.db,self.chunk,id,Some(now))
    }
    fn read_live_many(&self,keys:&[&[u8]],now:u64,max_bytes:usize)->Result<Vec<Option<Entry>>>{
        read_snapshot(&self.db,self.chunk,keys,Some(now),max_bytes,entry)
    }
    fn read_for_mutation(&self,id:&[u8],now:u64)->Result<(Option<EntryMeta>,Option<Entry>)>{
        let tx=self.db.begin_read()?;
        let h=tx.open_table(HEAD)?;let d=tx.open_table(DATA)?;
        let mut remaining=MAX;let mut scratch=None;
        let (meta,payload)=read_payload(&h,&d,id,self.chunk,Some(now),&mut remaining,&mut scratch)?;
        Ok((meta,payload.map(|(bytes,expiry)|entry(bytes,expiry))))
    }
    fn read_meta(&self,id:&[u8])->Result<Option<EntryMeta>>{
        ensure!(id.len()<=4096,"key too large");
        let tx=self.db.begin_read()?;let h=tx.open_table(HEAD)?;
        let result=h.get(id)?.map(|v|meta(id,v.value())).transpose()?;
        Ok(result)
    }
    fn logical_bytes(&self)->Result<u64>{
        let tx=self.db.begin_read()?;let m=tx.open_table(META)?;
        let used=m.get(USED)?.ok_or_else(||anyhow::anyhow!("missing quota"))?.value();
        Ok(used)
    }
    fn count_keys(&self,keys:&[impl AsRef<[u8]>],delete:bool,now:u64)->Result<(i64,Mutations)>{
        let tx=self.db.begin_read()?;let h=tx.open_table(HEAD)?;
        let mut count=0i64;let mut changes=Mutations::new();
        for id in keys{
            let id=id.as_ref();ensure!(id.len()<=4096,"key too large");
            if delete&&changes.contains_key(id){continue;}
            if let Some(row)=h.get(id)?{
                if meta(id,row.value())?.live(now){count=count.checked_add(1).ok_or_else(||anyhow::anyhow!("count overflow"))?;}
                if delete{changes.insert(id.to_vec(),None);}
            }
        }
        Ok((count,changes))
    }
    fn expiry_candidates(&self,now:u64,limit:usize)->Result<Vec<ExpiryCandidate>>{
        // Keep direct backend callers under the same candidate bound as
        // the transactional prune path, before allocating the key list.
        ensure!(limit<=4096,"expiry batch too large");
        if limit==0{return Ok(Vec::new());}
        let tx=self.db.begin_read()?;let t=tx.open_table(TTL)?;let mut out=Vec::new();
        for row in t.iter()?.take(limit){
            let(k,_)=row?;let raw=k.value();
            ensure!((8..=4104).contains(&raw.len()),"invalid expiry index key");
            let ts=u64::from_be_bytes(raw[..8].try_into()?);
            ensure!(ts!=0,"invalid zero expiry index");
            if ts>now{break;}
            out.push((ts,raw[8..].to_vec()));
        }
        Ok(out)
    }
    fn verify(&self)->Result<Integrity>{ExperimentalDisk::verify(self)}
}
impl Transaction for ExperimentalTransaction{
    fn project(&self,changes:&Mutations)->Result<Projection>{
        self.checked(||{
            ensure!(changes.values().flatten().all(|v|v.expires_ms!=Some(0)),"invalid expiry sentinel");
            project(&self.tx,entries(changes))
        })
    }
    fn project_entry(&self,id:&[u8],v:&Entry)->Result<Projection>{
        self.checked(||{
            ensure!(v.expires_ms!=Some(0),"invalid expiry sentinel");
            project(&self.tx,[(id,Some((v.value.as_ref(),v.expires_ms.unwrap_or(0))))])
        })
    }
    fn stage(&self,quota:u64,changes:&Mutations)->Result<Stage>{
        self.checked(||{
            ensure!(changes.values().flatten().all(|v|v.expires_ms!=Some(0)),"invalid expiry sentinel");
            stage(&self.tx,self.chunk,quota,entries(changes))
        })
    }
    fn stage_entry(&self,quota:u64,id:&[u8],v:&Entry)->Result<Stage>{
        self.checked(||{
            ensure!(v.expires_ms!=Some(0),"invalid expiry sentinel");
            if v.expires_ms.is_none() && v.value.len()<=INLINE{
                ensure!(self.chunk>0,"invalid chunk size");
                if let Some(result)=stage_inline_no_expiry(&self.tx,quota,id,v.value.as_ref())?{return Ok(result);}
            }
            stage(&self.tx,self.chunk,quota,[(id,Some((v.value.as_ref(),v.expires_ms.unwrap_or(0))))])
        })
    }
    fn visit_window_until(&self,cursor:Option<&[u8]>,limit:usize,mut visit:impl FnMut(&[u8],EntryMeta)->Result<bool>)->Result<(Option<Vec<u8>>,usize)>{
        self.checked(||{
            use std::ops::Bound::{Excluded,Included,Unbounded};
            if let Some(start)=cursor{ensure!(start.len()<=4096,"cursor too large");}
            if limit==0{return Ok((None,0));}
            let h=self.tx.open_table(HEAD)?;
            let mut last=None;let mut count=0;
            let mut accept=|id:&[u8],raw:&[u8]|->Result<bool>{
                let more=visit(id,meta(id,raw)?)?;
                let buf=last.get_or_insert_with(Vec::new);buf.clear();buf.extend_from_slice(id);
                Ok(more)
            };
            'window:{
                if let Some(start)=cursor{
                    for row in h.range::<&[u8]>((Excluded(start),Unbounded))?.take(limit){
                        let(k,v)=row?;count+=1;
                        if !accept(k.value(),v.value())?{break 'window;}
                    }
                    if count<limit{
                        for row in h.range::<&[u8]>((Unbounded,Included(start)))?.take(limit-count){
                            let(k,v)=row?;count+=1;
                            if !accept(k.value(),v.value())?{break 'window;}
                        }
                    }
                }else{
                    for row in h.iter()?.take(limit){
                        let(k,v)=row?;count+=1;
                        if !accept(k.value(),v.value())?{break 'window;}
                    }
                }
            }
            Ok((last,count))
        })
    }
    fn prune_expired_bounded(&self,_quota:u64,candidates:&[ExpiryCandidate],now:u64,max_deleted_bytes:u64)->Result<(Vec<Vec<u8>>,bool)>{
        self.checked(||{
            ensure!(candidates.len()<=4096,"expiry batch too large");
            if candidates.is_empty(){return Ok((Vec::new(),false));}
            let mut h=self.tx.open_table(HEAD)?;
            let mut d=self.tx.open_table(DATA)?;
            let mut t=self.tx.open_table(TTL)?;
            let mut m=self.tx.open_table(META)?;
            let before=m.get(USED)?.ok_or_else(||anyhow::anyhow!("missing quota"))?.value();
            let mut used=before;
            let mut deleted=Vec::new();
            let mut dirty=false;
            let mut remaining=max_deleted_bytes;
            let mut scratch=None;
            let mut index=Vec::new();
            for(ts,id)in candidates{
                ensure!(*ts!=0&&id.len()<=4096,"invalid expiry candidate");
                let current=h.get(id.as_slice())?.map(|v|header(v.value())).transpose()?;
                index.clear();index.extend_from_slice(&ts.to_be_bytes());index.extend_from_slice(id);
                match current{
                    Some((actual,len)) if actual==*ts=>{
                        if *ts>now{continue;}
                        // The current write snapshot still matches the
                        // candidate. Validate quota and index before deleting.
                        let logical=charge(id,len);
                        if !deleted.is_empty()&&logical>remaining{break;}
                        remaining=remaining.saturating_sub(logical);
                        used=used.checked_sub(logical).ok_or_else(||anyhow::anyhow!("quota underflow"))?;
                        ensure!(t.remove(index.as_slice())?.is_some(),"missing expiry index");
                        let count=parts(len,self.chunk);
                        if count!=0{
                            let key=PartKey::prepare(&mut scratch,id);
                            for j in 0..count{
                                let removed=d.remove(key.at(j))?.ok_or_else(||anyhow::anyhow!("missing expired chunk"))?;
                                ensure!(removed.value().len()==(len-j*self.chunk).min(self.chunk),"invalid expired chunk length");
                            }
                        }
                        ensure!(h.remove(id.as_slice())?.is_some(),"missing expired header");
                        deleted.push(id.clone());dirty=true;
                    }
                    _=>{
                        // Renewed, removed or duplicate candidate: remove
                        // only the stale index, never the replacement value.
                        dirty|=t.remove(index.as_slice())?.is_some();
                    }
                }
            }
            // Deletions always shrink quota, even above a lowered limit.
            if used!=before{m.insert(USED,used)?;}
            deleted.sort_unstable();
            Ok((deleted,dirty))
        })
    }
    fn commit(self)->Result<()>{ExperimentalTransaction::commit(self)}
}

#[cfg(test)]
mod tests{
use super::*;

#[test]
fn ttl_cleanup_reuses_scratch_across_binary_keys_and_rolls_back()->Result<()>{
    let root=Temp(std::env::temp_dir().join(format!("rustcache-v2-ttl-scratch-{}-{}",std::process::id(),rustcache_expiration::now_ms())));
    fs::create_dir(&root.0)?;
    for chunk in [60*1024,120*1024,240*1024]{
        let path=root.0.join(format!("{chunk}.redb"));
        let disk=ExperimentalDisk::create(&path,8*1024*1024,chunk)?;
        let long=vec![255;4096];let binary=b"\x00\xff";
        let changes=Changes::from([
            (Vec::new(),Some(value(chunk+1,1,100))),
            (long.clone(),Some(value(chunk*2+7,2,100))),
            (binary.to_vec(),Some(value(INLINE,3,100))),
            (b"renewed".to_vec(),Some(value(chunk+1,4,300))),
        ]);
        assert!(disk.apply(16*1024*1024,&changes)?);
        let before=disk.verify()?;
        assert!(disk.expiry_candidates(100,4097).is_err());
        assert!(disk.expiry_candidates(100,usize::MAX).is_err());
        assert!(disk.expiry_candidates(100,0)?.is_empty());
        assert_eq!(disk.expiry_candidates(100,4096)?.len(),3);
        assert_eq!(disk.verify()?,before);
        let oversized=vec![(100,Vec::new());4097];
        let tx=disk.begin()?;
        assert_eq!(Transaction::stage_entry(&tx,16*1024*1024,b"pending",&Entry{value:vec![42;chunk+1].into(),expires_ms:Some(100)})?,Stage::Applied);
        assert!(Transaction::prune_expired(&tx,16*1024*1024,&oversized,100).is_err());
        assert!(tx.commit().is_err());
        assert!(Backend::read(&disk,b"pending")?.is_none());
        assert_eq!(disk.verify()?,before);
        let candidates=disk.expiry_candidates(100,4)?;
        assert_eq!(candidates.len(),3);
        let tx=disk.begin()?;
        {let mut t=tx.tx.open_table(TTL)?;t.remove(ttl(&long,100).as_slice())?;}
        assert!(Transaction::prune_expired(&tx,1,&candidates,100).is_err());
        assert!(tx.commit().is_err());assert_eq!(disk.verify()?,before);
        let tx=disk.begin()?;
        let (deleted,dirty)=Transaction::prune_expired(&tx,1,&candidates,100)?;
        assert_eq!(deleted,vec![Vec::new(),binary.to_vec(),long.clone()]);assert!(dirty);
        tx.abort()?;assert_eq!(disk.verify()?,before);
        assert_eq!(disk.prune_expired(100,4)?,3);
        let after=disk.verify()?;
        assert_eq!(after.entries,1);assert_eq!(after.ttl_entries,1);
        assert_eq!(after.logical_bytes,charge(b"renewed",chunk+1));
        drop(disk);
        let disk=ExperimentalDisk::open(&path,8*1024*1024)?;
        assert_eq!(disk.verify()?,after);
        assert_eq!(disk.read_many(&[b"renewed"],100,MAX)?[0].as_deref(),changes.get(b"renewed".as_slice()).unwrap().as_ref());
    }
    Ok(())
}
#[test]
fn online_prune_single_pass_preserves_renewals_and_rolls_back_corruption()->Result<()>{
    let root=Temp(std::env::temp_dir().join(format!("rustcache-v2-online-prune-{}-{}",std::process::id(),rustcache_expiration::now_ms())));
    fs::create_dir(&root.0)?;
    let chunk=60*1024;
    let disk=ExperimentalDisk::create(&root.0.join("db"),8*1024*1024,chunk)?;
    let quota=8*1024*1024;
    let renewed=value(chunk+1,3,300);
    assert!(disk.apply(quota,&Changes::from([
        (b"a".to_vec(),Some(value(0,1,100))),
        (b"b".to_vec(),Some(value(chunk+1,2,100))),
        (b"r".to_vec(),Some(renewed.clone())),
    ]))?);
    let before=disk.verify()?;
    let tx=disk.db.begin_write()?;
    {let mut t=tx.open_table(TTL)?;t.insert(ttl(b"r",100).as_slice(),0)?;}
    tx.commit()?;
    // Mixed stale, duplicate, future and valid candidates. Lowered quota
    // cannot reject a deletion, and renewed payload remains untouched.
    let candidates=vec![(100,b"r".to_vec()),(100,b"b".to_vec()),(100,b"a".to_vec()),
                        (100,b"b".to_vec()),(300,b"r".to_vec())];
    let tx=disk.begin()?;
    let(deleted,dirty)=Transaction::prune_expired(&tx,1,&candidates,100)?;
    assert_eq!(deleted,vec![b"a".to_vec(),b"b".to_vec()]);assert!(dirty);
    tx.commit()?;
    assert_eq!(disk.read_many(&[b"r"],0,MAX)?[0].as_deref(),Some(&renewed));
    let remaining=disk.verify()?;
    assert_eq!(remaining.entries,1);assert_eq!(remaining.ttl_entries,1);
    assert_eq!(remaining.logical_bytes,before.logical_bytes-charge(b"a",0)-charge(b"b",chunk+1));
    let tx=disk.begin()?;
    assert_eq!(Transaction::prune_expired(&tx,quota,&candidates,100)?,(Vec::new(),false));
    tx.commit()?;
    // First candidate is valid; second has a missing chunk. Verify
    // poisoning prevents committing even the first staged deletion.
    assert!(disk.apply(quota,&Changes::from([
        (b"x".to_vec(),Some(value(1,4,200))),
        (b"y".to_vec(),Some(value(chunk+1,5,200))),
    ]))?);
    let before=disk.verify()?;
    let raw=disk.db.begin_write()?;
    {let mut d=raw.open_table(DATA)?;d.remove(part(b"y",1).as_slice())?;}
    raw.commit()?;
    let tx=disk.begin()?;
    assert!(Transaction::prune_expired(&tx,quota,&[(200,b"x".to_vec()),(200,b"y".to_vec())],200).is_err());
    assert!(tx.commit().is_err());
    assert_eq!(disk.logical_bytes()?,before.logical_bytes);
    assert!(disk.read_meta(b"x")?.is_some()&&disk.read_meta(b"y")?.is_some());
    assert_eq!(disk.expiry_candidates(200,8)?,vec![(200,b"x".to_vec()),(200,b"y".to_vec())]);
    Ok(())
}
#[test]
fn expiry_only_stack_header_and_corrupt_index_rollback()->Result<()>{
    let root=Temp(std::env::temp_dir().join(format!("rustcache-v2-expiry-index-{}-{}",std::process::id(),rustcache_expiration::now_ms())));
    fs::create_dir(&root.0)?;
    let disk=ExperimentalDisk::create(&root.0.join("db"),8*1024*1024,60*1024)?;
    for len in [0,INLINE,INLINE+1,60*1024+1]{
        let id=(len as u64).to_be_bytes();
        let original=value(len,7,100);
        assert!(disk.apply(8*1024*1024,&Changes::from([(id.to_vec(),Some(original.clone()))]))?);
        let integrity=disk.verify()?;
        let tx=disk.db.begin_write()?;
        {let mut t=tx.open_table(TTL)?;t.insert(ttl(&id,200).as_slice(),0)?;}
        tx.commit()?;
        let tx=disk.begin()?;
        assert!(tx.change_expiry(&id,(100,len),200).is_err());
        assert!(tx.commit().is_err());
        assert_eq!(disk.read_many(&[&id],0,MAX)?[0].as_deref(),Some(&original));
        let tx=disk.db.begin_write()?;
        {let mut t=tx.open_table(TTL)?;
         assert!(t.remove(ttl(&id,200).as_slice())?.is_some());
         assert!(t.remove(ttl(&id,100).as_slice())?.is_some());}
        tx.commit()?;
        assert!(disk.change_expiry(&id,(100,len),100).is_err());
        let tx=disk.db.begin_write()?;
        {let mut t=tx.open_table(TTL)?;t.insert(ttl(&id,100).as_slice(),0)?;}
        tx.commit()?;
        assert_eq!(disk.verify()?,integrity);
        assert!(disk.change_expiry(&id,(100,len),300)?);
        let renewed=Value{expiry:300,..original};
        assert_eq!(disk.read_many(&[&id],0,MAX)?[0].as_deref(),Some(&renewed));
        assert_eq!(disk.verify()?,integrity);
    }
    Ok(())
}
#[test]
fn metadata_write_fast_path_preserves_payload_quota_and_rollback()->Result<()>{
    let root=Temp(std::env::temp_dir().join(format!("rustcache-v2-meta-fast-{}-{}",std::process::id(),rustcache_expiration::now_ms())));
    fs::create_dir(&root.0)?;
    let path=root.0.join("db");let chunk=60*1024;let quota=16*1024*1024;
    let disk=ExperimentalDisk::create(&path,8*1024*1024,chunk)?;
    for len in [0,1,INLINE,INLINE+1,chunk+1]{
        let id=(len as u64).to_be_bytes();
        let original=value(len,7,100);
        let put=|v:Value|Changes::from([(id.to_vec(),Some(v))]);
        assert!(disk.apply(quota,&put(original.clone()))?);
        let before=disk.verify()?;
        assert!(disk.apply(quota,&put(original.clone()))?);
        assert!(disk.change_expiry(&id,(100,len),100)?);
        assert_eq!(disk.verify()?,before);
        // An equal-length inline replacement must not be mistaken for an
        // unchanged header. Chunked replacements still validate/write DATA.
        let changed=value(len,8,100);
        assert!(disk.apply(quota,&put(changed.clone()))?);
        assert_eq!(disk.read_many(&[&id],0,MAX)?[0].as_deref(),Some(&changed));
        // A conflicting destination expiry must roll back an earlier stage
        // and restoration of the original index in the same transaction.
        let tx=disk.begin()?;
        {let mut t=tx.tx.open_table(TTL)?;t.insert(ttl(&id,200).as_slice(),0)?;}
        assert_eq!(tx.stage(quota,&put(original.clone()))?,Stage::Applied);
        assert!(tx.change_expiry(&id,(100,len),200).is_err());
        assert!(tx.commit().is_err());
        assert_eq!(disk.read_many(&[&id],0,MAX)?[0].as_deref(),Some(&changed));
        assert_eq!(disk.verify()?,before);
        // Missing old index must also poison an otherwise unchanged write.
        let tx=disk.begin()?;
        {let mut t=tx.tx.open_table(TTL)?;t.remove(ttl(&id,100).as_slice())?;}
        assert!(tx.stage(quota,&put(changed.clone())).is_err());
        assert!(tx.commit().is_err());
        assert_eq!(disk.verify()?,before);
        // Move and remove expiry through the two metadata paths.
        assert!(disk.apply(quota,&put(Value{expiry:300,..changed.clone()}))?);
        assert!(disk.change_expiry(&id,(300,len),0)?);
        assert_eq!(disk.read_many(&[&id],0,MAX)?[0].as_deref(),Some(&Value{expiry:0,..changed}));
        assert_eq!(disk.verify()?.logical_bytes,before.logical_bytes);
    }
    let integrity=disk.verify()?;assert_eq!(integrity.entries,5);assert_eq!(integrity.ttl_entries,0);
    drop(disk);
    let disk=ExperimentalDisk::open(&path,8*1024*1024)?;
    assert_eq!(disk.verify()?,integrity);
    for len in [0,1,INLINE,INLINE+1,chunk+1]{
        let id=(len as u64).to_be_bytes();
        assert_eq!(disk.read_many(&[&id],0,MAX)?[0].as_deref(),Some(&value(len,8,0)));
    }
    Ok(())
}
#[test]
fn reusable_chunk_key_matches_persisted_encoding(){
    for id in [vec![],vec![0,255,0],vec![255;4096]]{
        let mut key=PartKey::new(&id);
        let ptr=key.0.as_ptr();
        for j in [0,1,255,256,69,0]{
            assert_eq!(key.at(j),part(&id,j).as_slice());
            assert_eq!(key.0.as_ptr(),ptr);
        }
    }
}

#[test]
fn single_and_batch_reads_share_validation_and_chunk_key_scratch()->Result<()>{
    let root=Temp(std::env::temp_dir().join(format!("rustcache-v2-read-scratch-{}-{}",std::process::id(),rustcache_expiration::now_ms())));
    fs::create_dir(&root.0)?;
    for chunk in [60*1024,120*1024,240*1024]{
        let disk=ExperimentalDisk::create(&root.0.join(format!("{chunk}.redb")),8*1024*1024,chunk)?;
        let long=vec![255;4096];
        let ids:[&[u8];5]=[&long,b"",b"\x00\xff",b"inline",b"expired"];
        let model=Model::from([
            (ids[0].to_vec(),value(chunk+1,1,0)),
            (ids[1].to_vec(),value(chunk*2+7,2,0)),
            (ids[2].to_vec(),value(INLINE+1,3,0)),
            (ids[3].to_vec(),value(INLINE,4,0)),
            (ids[4].to_vec(),value(chunk+1,5,100)),
        ]);
        let changes:Changes=model.iter().map(|(id,v)|(id.clone(),Some(v.clone()))).collect();
        assert!(disk.apply(16*1024*1024,&changes)?);
        let keys=[ids[0],ids[1],ids[2],ids[3],ids[4],ids[1],b"missing"];
        let budget=model[ids[0]].bytes.len()+2*model[ids[1]].bytes.len()+model[ids[2]].bytes.len()+model[ids[3]].bytes.len();
        let rows=disk.read_live_many(&keys,100,budget)?;
        for (i,id) in keys.iter().enumerate(){
            let single=disk.read_live(id,100)?;
            assert_eq!(single.as_ref().map(|v|(&v.value,v.expires_ms)),rows[i].as_ref().map(|v|(&v.value,v.expires_ms)));
            if let Some(v)=model.get(*id){
                assert_eq!(disk.read(id)?.unwrap().value.as_ref(),v.bytes.as_slice());
            }
        }
        assert!(rows[4].is_none()&&rows[6].is_none());
        assert_eq!(rows[1].as_ref().unwrap().value.as_ptr(),rows[5].as_ref().unwrap().value.as_ptr());
        assert!(disk.read_live_many(&keys,100,budget-1).is_err());
        let mut scratch=PartKey::new(&long);
        let ptr=scratch.0.as_ptr();
        for id in ids{
            scratch.reset(id);
            for index in [0,1,17,255]{assert_eq!(scratch.at(index),part(id,index).as_slice());}
            assert_eq!(scratch.0.as_ptr(),ptr);
        }
        let integrity=disk.verify()?;
        assert_eq!(integrity.entries,5);
        // Missing and malformed chunks must fail both live read paths.
        let tx=disk.db.begin_write()?;
        {let mut d=tx.open_table(DATA)?;d.remove(part(ids[0],1).as_slice())?;d.insert(part(ids[4],0).as_slice(),b"bad".as_slice())?;}
        tx.commit()?;
        assert!(disk.read(ids[0]).is_err());
        assert!(disk.read_live(ids[0],0).is_err());
        assert!(disk.read_live_many(&[ids[3],ids[0]],0,MAX).is_err());
        assert!(disk.read(ids[4]).is_err());
        assert!(disk.read_live(ids[4],99).is_err());
        assert!(disk.read_live(ids[4],100)?.is_none());
        assert!(disk.read_live_many(&[ids[4]],100,0)?[0].is_none());
        assert_eq!(disk.logical_bytes()?,integrity.logical_bytes);
    }
    Ok(())
}
#[test]
fn large_value_single_and_duplicate_read_paths()->Result<()>{
    let root=Temp(std::env::temp_dir().join(format!("rustcache-v2-readpath-{}-{}",std::process::id(),rustcache_expiration::now_ms())));
    fs::create_dir(&root.0)?;
    for chunk in [60*1024,120*1024,240*1024]{
        let path=root.0.join(format!("{chunk}.redb"));
        let disk=ExperimentalDisk::create(&path,8*1024*1024,chunk)?;
        let id=vec![255;4096];let v=value(MAX,7,100);
        assert!(disk.apply(16*1024*1024,&Changes::from([(id.clone(),Some(v.clone())),(b"empty".to_vec(),Some(value(0,1,0)))]))?);
        assert_eq!(disk.read_many(&[id.as_slice()],0,MAX)?[0].as_deref(),Some(&v));
        assert!(disk.read_many(&[id.as_slice()],0,MAX-1).is_err());
        let rows=disk.read_many(&[id.as_slice(),b"missing",b"empty",id.as_slice(),b"missing"],0,2*MAX)?;
        assert!(Arc::ptr_eq(rows[0].as_ref().unwrap(),rows[3].as_ref().unwrap()));
        assert!(rows[1].is_none()&&rows[4].is_none()&&rows[2].as_ref().unwrap().bytes.is_empty());
        assert!(disk.read_many(&[id.as_slice(),id.as_slice()],0,2*MAX-1).is_err());
        assert!(disk.read_many(&[id.as_slice()],100,0)?[0].is_none());
        assert_eq!(disk.read(&id)?.unwrap().value.as_ref(),v.bytes.as_slice());
        assert_eq!(disk.prune_expired(100,1)?,1);
        assert_eq!(disk.verify()?.entries,1);
    }
    Ok(())
}


#[test]
fn chunk_delta_writes_preserve_unchanged_pages()->Result<()>{
    let root=Temp(std::env::temp_dir().join(format!("rustcache-v2-delta-{}-{}",std::process::id(),rustcache_expiration::now_ms())));
    fs::create_dir(&root.0)?;
    for chunk in [60*1024,120*1024,240*1024]{
        let disk=ExperimentalDisk::create(&root.0.join(format!("{chunk}.redb")),8*1024*1024,chunk)?;
        let quota=8*1024*1024;
        let mut bytes=vec![17;2*chunk+7];
        let run=|bytes:&[u8],expiry:u64|->Result<ChunkWrites>{
            let tx=disk.begin()?;
            let (out,stats)=tx.checked(||stage_counted(&tx.tx,chunk,quota,[(b"k".as_slice(),Some((bytes,expiry)))]))?;
            assert_eq!(out,Stage::Applied);tx.commit()?;
            assert_eq!(disk.read(b"k")?.unwrap().value.as_ref(),bytes);
            assert_eq!(disk.verify()?.logical_bytes,charge(b"k",bytes.len()));
            Ok(stats)
        };
        assert_eq!(run(&bytes,100)?,ChunkWrites{inserted:3,..Default::default()});
        assert_eq!(run(&bytes,100)?,ChunkWrites{reused:3,..Default::default()});
        assert_eq!(run(&bytes,200)?,ChunkWrites{reused:3,..Default::default()});
        bytes[chunk+10]=18;
        assert_eq!(run(&bytes,200)?,ChunkWrites{replaced:1,reused:2,..Default::default()});
        bytes.truncate(chunk);
        assert_eq!(run(&bytes,200)?,ChunkWrites{removed:2,reused:1,..Default::default()});
        bytes.extend(vec![19;chunk+1]);
        assert_eq!(run(&bytes,0)?,ChunkWrites{inserted:2,reused:1,..Default::default()});
        bytes.truncate(INLINE);
        assert_eq!(run(&bytes,0)?,ChunkWrites{removed:3,..Default::default()});
        assert_eq!(disk.verify()?.ttl_entries,0);
        // Corrupt an old chunk length; a replacement must not hide it.
        bytes.resize(chunk+1,21);run(&bytes,0)?;
        let tx=disk.db.begin_write()?;
        {let mut d=tx.open_table(DATA)?;d.insert(part(b"k",1).as_slice(),b"bad".as_slice())?;}
        tx.commit()?;
        assert!(disk.apply(quota,&Changes::from([(b"k".to_vec(),Some(Value{bytes:vec![3],expiry:0}))])).is_err());
        assert!(disk.verify().is_err());
    }
    Ok(())
}

#[test]
fn chunk_insert_remove_validate_previous_rows_and_poison_batch()->Result<()>{
    let root=Temp(std::env::temp_dir().join(format!("rustcache-v2-chunk-mutation-{}-{}",std::process::id(),rustcache_expiration::now_ms())));
    fs::create_dir(&root.0)?;
    for chunk in [60*1024,120*1024,240*1024]{
        let path=root.0.join(format!("{chunk}.redb"));
        let disk=ExperimentalDisk::create(&path,8*1024*1024,chunk)?;
        let quota=16*1024*1024;
        let long=vec![255;4096];
        let original=value(chunk+1,1,100);
        let small=value(INLINE,2,200);
        let large=value(2*chunk+7,3,300);
        assert!(disk.apply(quota,&Changes::from([
            (b"a".to_vec(),Some(original.clone())),
            (long.clone(),Some(small.clone())),
        ]))?);
        let before=disk.verify()?;
        // Shrink one chunked value and grow a distinct inline value.
        // The same scratch must handle the short and maximum-length keys.
        let changes=Changes::from([(b"a".to_vec(),Some(small.clone())),(long.clone(),Some(large.clone()))]);
        let tx=disk.begin()?;
        let (stage,stats)=tx.checked(||stage_counted(&tx.tx,chunk,quota,borrowed(&changes)))?;
        assert_eq!(stage,Stage::Applied);
        assert_eq!(stats,ChunkWrites{inserted:3,removed:2,..Default::default()});
        tx.abort()?;
        assert_eq!(disk.verify()?,before);
        // Inject faults only inside the uncommitted writer. The failure
        // must poison all earlier stages, including the injection itself.
        for mode in 0..3{
            let tx=disk.begin()?;
            assert_eq!(tx.stage(quota,&Changes::from([(b"prior".to_vec(),Some(value(1,9,0)))]))?,Stage::Applied);
            {
                let mut d=tx.tx.open_table(DATA)?;
                match mode{
                    0=>{d.insert(part(&long,1).as_slice(),b"orphan".as_slice())?;}
                    1=>{d.remove(part(b"a",1).as_slice())?;}
                    _=>{d.insert(part(b"a",1).as_slice(),b"bad length".as_slice())?;}
                }
            }
            assert!(tx.stage(quota,&changes).is_err());
            assert!(tx.commit().is_err());
            assert_eq!(disk.verify()?,before);
            assert!(disk.read(b"prior")?.is_none());
            assert_eq!(disk.read_many(&[b"a",long.as_slice()],0,MAX)?,
                vec![Some(Arc::new(original.clone())),Some(Arc::new(small.clone()))]);
        }
        assert!(disk.apply(quota,&changes)?);
        let after=disk.verify()?;
        assert_eq!(after.entries,2);assert_eq!(after.ttl_entries,2);
        assert_eq!(after.logical_bytes,charge(b"a",small.bytes.len())+charge(&long,large.bytes.len()));
        drop(disk);
        let disk=ExperimentalDisk::open(&path,8*1024*1024)?;
        assert_eq!(disk.verify()?,after);
        assert_eq!(disk.read_many(&[b"a",long.as_slice()],0,MAX)?,
            vec![Some(Arc::new(small)),Some(Arc::new(large))]);
    }
    Ok(())
}
#[test]
fn content_verification_detects_equal_length_payload_and_expiry_changes()->Result<()>{
    let root=Temp(std::env::temp_dir().join(format!("rustcache-v2-content-{}-{}",std::process::id(),rustcache_expiration::now_ms())));
    fs::create_dir(&root.0)?;
    let chunk=60*1024;
    let disk=ExperimentalDisk::create(&root.0.join("db"),8*1024*1024,chunk)?;
    let quota=8*1024*1024;
    let seeds=[std::collections::hash_map::RandomState::new(),std::collections::hash_map::RandomState::new()];
    let original=value(chunk+1,3,100);
    let inline=value(INLINE,4,200);
    assert!(disk.apply(quota,&Changes::from([(b"a".to_vec(),Some(original.clone())),(b"b".to_vec(),Some(inline.clone()))]))?);
    let before=disk.verify_content(Some(&seeds))?;
    assert_eq!(disk.verify_content(Some(&seeds))?,before);
    assert_eq!(disk.verify_content(None)?,(before.0,None));
    let mut changed=original.clone();changed.bytes[chunk]^=1;
    assert!(disk.apply(quota,&Changes::from([(b"a".to_vec(),Some(changed))]))?);
    let after=disk.verify_content(Some(&seeds))?;
    assert_eq!(after.0,before.0);assert_ne!(after.1,before.1);
    assert!(disk.apply(quota,&Changes::from([(b"a".to_vec(),Some(original))]))?);
    assert_eq!(disk.verify_content(Some(&seeds))?,before);
    let mut changed=inline.clone();changed.bytes[0]^=1;
    assert!(disk.apply(quota,&Changes::from([(b"b".to_vec(),Some(changed))]))?);
    let after=disk.verify_content(Some(&seeds))?;
    assert_eq!(after.0,before.0);assert_ne!(after.1,before.1);
    assert!(disk.apply(quota,&Changes::from([(b"b".to_vec(),Some(inline))]))?);
    assert!(disk.change_expiry(b"b",(200,INLINE),201)?);
    let after=disk.verify_content(Some(&seeds))?;
    assert_eq!(after.0,before.0);assert_ne!(after.1,before.1);
    Ok(())
}

#[test]
fn offline_compaction_preserves_exact_payload_and_expiry()->Result<()>{
    let root=Temp(std::env::temp_dir().join(format!("rustcache-v2-compact-{}-{}",std::process::id(),rustcache_expiration::now_ms())));
    fs::create_dir(&root.0)?;
    let path=root.0.join("v2.redb");
    let page=8*1024*1024;let chunk=60*1024;let quota=32*1024*1024;
    let disk=ExperimentalDisk::create(&path,page,chunk)?;
    let mut model=Model::new();
    for round in 0..3{
        for i in 0..16{
            let id=key(i);
            let v=value(1024*1024,round*16+i as u8,if i%3==0{100}else{0});
            assert!(disk.apply(quota,&Changes::from([(id.clone(),Some(v.clone()))]))?);
            model.insert(id,v);
        }
    }
    assert!(disk.prune_expired(100,16)?>0);
    model.retain(|_,v|v.expiry!=100);
    for i in [1,2,4,5]{
        let id=key(i);
        assert!(disk.apply(quota,&Changes::from([(id.clone(),None)]))?);model.remove(&id);
    }
    let id=key(7);let small=value(1024,99,500);
    assert!(disk.apply(quota,&Changes::from([(id.clone(),Some(small.clone()))]))?);model.insert(id,small);
    verify(&disk.db,chunk,&model)?;
    let expected=disk.verify()?;
    drop(disk);
    let before=inspect_storage(&path,page)?;
    let report=compact_offline(&path,page)?;
    assert_eq!(report.before.integrity,before.integrity);
    assert_eq!(report.after.integrity,expected);
    assert!(report.content_verified);
    let reopened=ExperimentalDisk::open(&path,page)?;
    verify(&reopened.db,chunk,&model)?;
    println!("v2_compaction compacted={} logical_bytes={} file_before={} file_after={} allocated_before={:?} allocated_after={:?} fragmented_before={} fragmented_after={}",
        report.compacted,expected.logical_bytes,report.before.file_bytes,report.after.file_bytes,
        report.before.allocated_file_bytes,report.after.allocated_file_bytes,report.before.fragmented_bytes,report.after.fragmented_bytes);
    // A second compaction is valid even if redb cannot reclaim more space.
    drop(reopened);assert_eq!(compact_offline(&path,page)?.after.integrity,expected);
    let missing=root.0.join("missing.redb");
    assert!(compact_offline(&missing,page).is_err()&&!missing.exists());
    let v1=root.0.join("v1.redb");drop(Disk::open(v1.to_str().unwrap(),page)?);
    assert!(compact_offline(&v1,page).is_err());
    Ok(())
}

#[cfg(unix)]
#[test]
fn offline_migration_publish_and_failure_contract()->Result<()>{
    let root=Temp(std::env::temp_dir().join(format!("rustcache-v2-migrate-{}-{}",std::process::id(),rustcache_expiration::now_ms())));
    fs::create_dir(&root.0)?;
    let source=root.0.join("v1.redb");let dest=root.0.join("v2.redb");
    let page=8*1024*1024;let chunk=60*1024;let quota=8*1024*1024;
    let v1=Disk::open(source.to_str().unwrap(),page)?;
    let changes=Mutations::from([
        (vec![],Some(entry(vec![],0))),
        (vec![0,255],Some(entry(vec![7;1024],1))),
        (vec![0,255,0],Some(entry(vec![8;chunk+1],123))),
        (vec![255;4096],Some(entry(vec![9;MAX],0))),
    ]);
    let tx=v1.begin()?;assert_eq!(tx.stage(quota,&changes)?,Stage::Applied);tx.commit()?;
    let expected=v1.verify()?;drop(v1);
    assert!(migrate_v1(&source,&dest,page,chunk,expected.logical_bytes-1).is_err());
    assert!(!dest.exists());
    for failure in [MigrationPhase::CopiedBatch,MigrationPhase::Verified]{
        assert!(migrate_v1_inner(&source,&dest,page,chunk,quota,|phase|{
            ensure!(phase!=failure,"injected migration error");Ok(())
        }).is_err());
        assert!(!dest.exists());
        assert_eq!(fs::read_dir(&root.0)?.count(),1);
    }
    // Another file appearing after verification must never be overwritten.
    assert!(migrate_v1_inner(&source,&dest,page,chunk,quota,|phase|{
        if phase==MigrationPhase::Verified{fs::write(&dest,b"external file")?;}
        Ok(())
    }).is_err());
    assert_eq!(fs::read(&dest)?,b"external file");
    fs::remove_file(&dest)?;
    assert_eq!(migrate_v1(&source,&dest,page,chunk,quota)?,expected);
    assert!(migrate_v1(&source,&dest,page,chunk,quota).is_err());
    assert!(migrate_v1(&source,&source,page,chunk,quota).is_err());
    let v2=ExperimentalDisk::open(&dest,page)?;
    assert_eq!(v2.verify()?,expected);
    let v1=Disk::open(source.to_str().unwrap(),page)?;
    assert_eq!(v1.verify()?,expected);
    for (id,want) in &changes{
        let want=want.as_ref().unwrap();
        for got in [v1.read(id)?.unwrap(),v2.read(id)?.unwrap()]{
            assert_eq!(got.value,want.value);assert_eq!(got.expires_ms,want.expires_ms);
        }
    }
    assert!(v2.read_live(&[0,255],1)?.is_none());
    Ok(())
}

#[cfg(unix)]
#[test]
fn migration_bounded_batches_and_published_failure_recovery()->Result<()>{
    let root=Temp(std::env::temp_dir().join(format!("rustcache-migration-batches-{}-{}",std::process::id(),rustcache_expiration::now_ms())));
    fs::create_dir(&root.0)?;
    let source=root.0.join("v1.redb");let dest=root.0.join("v2.redb");
    let page=8*1024*1024;let quota=32*1024*1024;
    let v1=Disk::open(source.to_str().unwrap(),page)?;
    let mut changes=Mutations::new();
    for i in 0..257{changes.insert(format!("a:{i:04}").into_bytes(),Some(entry(vec![i as u8],100)));}
    let tx=v1.begin()?;assert_eq!(tx.stage(quota,&changes)?,Stage::Applied);tx.commit()?;
    for i in 0..5{
        let id=format!("z:{i}").into_bytes();
        let value=entry(vec![i as u8;MAX],0);
        let tx=v1.begin()?;assert_eq!(tx.stage_entry(quota,&id,&value)?,Stage::Applied);tx.commit()?;
        changes.insert(id,Some(value));
    }
    let expected=v1.verify()?;drop(v1);
    let mut batches=0;
    let result=migrate_v1_inner(&source,&dest,page,60*1024,quota,|phase|{
        if phase==MigrationPhase::CopiedBatch{batches+=1;}
        if phase==MigrationPhase::Published{anyhow::bail!("injected post-publication failure");}
        Ok(())
    });
    assert_eq!(batches,3);
    assert!(result.unwrap_err().to_string().contains("destination published"));
    assert!(dest.exists());
    assert_eq!(fs::read_dir(&root.0)?.count(),2);
    assert!(migrate_v1(&source,&dest,page,60*1024,quota).is_err());
    let v1=Disk::open(source.to_str().unwrap(),page)?;
    let v2=ExperimentalDisk::open(&dest,page)?;
    assert_eq!(v1.verify()?,expected);assert_eq!(v2.verify()?,expected);
    for (id,want) in changes{
        let want=want.unwrap();
        for got in [v1.read(&id)?.unwrap(),v2.read(&id)?.unwrap()]{
            assert_eq!(got.value,want.value);assert_eq!(got.expires_ms,want.expires_ms);
        }
    }
    Ok(())
}
#[cfg(unix)]
#[test]
fn migration_crash_child()->Result<()>{
    let Some(root)=std::env::var_os("RUSTCACHE_TEST_V2_MIGRATION_CRASH_ROOT") else{return Ok(());};
    let root=std::path::PathBuf::from(root);
    let after=std::env::var("RUSTCACHE_TEST_V2_MIGRATION_CRASH_PHASE")?=="published";
    migrate_v1_inner(&root.join("v1.redb"),&root.join("v2.redb"),8*1024*1024,60*1024,8*1024*1024,|phase|{
        if (!after&&phase==MigrationPhase::CopiedBatch)||(after&&phase==MigrationPhase::Published){
            // Exit without destructors, including staging cleanup.
            std::process::exit(77);
        }
        Ok(())
    })?;
    anyhow::bail!("crash checkpoint not reached")
}

#[cfg(unix)]
#[test]
fn migration_process_exit_before_and_after_publication()->Result<()>{
    let root=Temp(std::env::temp_dir().join(format!("rustcache-v2-crash-{}-{}",std::process::id(),rustcache_expiration::now_ms())));
    fs::create_dir(&root.0)?;
    for phase in ["copy","published"]{
        let folder=root.0.join(phase);fs::create_dir(&folder)?;
        let source=folder.join("v1.redb");let dest=folder.join("v2.redb");
        let v1=Disk::open(source.to_str().unwrap(),8*1024*1024)?;
        let changes=Mutations::from([(b"large".to_vec(),Some(entry(vec![11;1024*1024],100))),
            (b"small".to_vec(),Some(entry(vec![12],0)))]);
        let tx=v1.begin()?;assert_eq!(tx.stage(8*1024*1024,&changes)?,Stage::Applied);tx.commit()?;
        let expected=v1.verify()?;drop(v1);
        let status=std::process::Command::new(std::env::current_exe()?)
            .args(["--exact","experimental_v2::tests::migration_crash_child","--nocapture"])
            .env("RUSTCACHE_TEST_V2_MIGRATION_CRASH_ROOT",&folder)
            .env("RUSTCACHE_TEST_V2_MIGRATION_CRASH_PHASE",phase).status()?;
        assert_eq!(status.code(),Some(77));
        let v1=Disk::open(source.to_str().unwrap(),8*1024*1024)?;
        assert_eq!(v1.verify()?,expected);drop(v1);
        if phase=="copy"{
            assert!(!dest.exists());
            assert_eq!(migrate_v1(&source,&dest,8*1024*1024,60*1024,8*1024*1024)?,expected);
        }
        let v2=ExperimentalDisk::open(&dest,8*1024*1024)?;
        assert_eq!(v2.verify()?,expected);
        for(id,want)in &changes{
            let got=v2.read(id)?.unwrap();let want=want.as_ref().unwrap();
            assert_eq!(got.value,want.value);assert_eq!(got.expires_ms,want.expires_ms);
        }
    }
    Ok(())
}

#[test]
fn backend_trait_contract_v2()->Result<()>{
    fn exercise<B:Backend>(disk:&B)->Result<Integrity>{
        let large=vec![7;60*1024+1];
        let changes=Mutations::from([
            (b"a".to_vec(),Some(entry(large.clone(),100))),
            (b"b".to_vec(),Some(entry(vec![],0))),
            (b"c".to_vec(),Some(entry(vec![9],200))),
        ]);
        let tx=disk.begin()?;
        let p=tx.project(&changes)?;
        assert_eq!(p.before,0);
        assert_eq!(tx.stage(p.after-1,&changes)?,Stage::QuotaRejected);
        assert_eq!(tx.stage(p.after,&changes)?,Stage::Applied);
        tx.commit()?;
        assert_eq!(disk.logical_bytes()?,p.after);
        assert_eq!(disk.read(b"a")?.unwrap().value.as_ref(),large.as_slice());
        assert!(disk.read_live(b"a",100)?.is_none());
        assert!(disk.read_live_many(&[b"a",b"a"],0,2*large.len()-1).is_err());
        let rows=disk.read_live_many(&[b"a",b"b",b"a",b"missing"],0,2*large.len())?;
        assert_eq!(rows[0].as_ref().unwrap().value.as_ptr(),rows[2].as_ref().unwrap().value.as_ptr());
        assert!(rows[1].as_ref().unwrap().value.is_empty()&&rows[3].is_none());
        let keys=[b"a",b"a",b"b"];
        assert_eq!(disk.count_keys(&keys,false,0)?.0,3);
        assert_eq!(disk.count_keys(&keys,true,0)?.0,2);
        let old=disk.read_meta(b"a")?.unwrap();
        let tx=disk.begin_expiry(b"a",old,Some(300))?;
        assert_eq!(disk.read_meta(b"a")?,Some(old));
        drop(tx);
        disk.begin_expiry(b"a",old,Some(300))?.commit()?;
        assert!(disk.begin_expiry(b"a",old,None).is_err());
        let tx=disk.begin()?;
        let mut visited=Vec::new();
        let(cursor,n)=tx.visit_window(Some(b"b"),8,|k,_|{visited.push(k.to_vec());Ok(())})?;
        assert_eq!(visited,vec![b"c".to_vec(),b"a".to_vec(),b"b".to_vec()]);
        assert_eq!((cursor,n),(Some(b"b".to_vec()),3));
        let mut visited=Vec::new();
        let(cursor,n)=tx.visit_window_until(Some(b"b"),4096,|k,_|{
            visited.push(k.to_vec());Ok(visited.len()<2)
        })?;
        assert_eq!(visited,vec![b"c".to_vec(),b"a".to_vec()]);
        assert_eq!((cursor,n),(Some(b"a".to_vec()),2));
        assert_eq!(tx.visit_window_until(None,4096,|_,_|Ok(false))?,(Some(b"a".to_vec()),1));
        assert_eq!(tx.visit_window_until(None,0,|_,_|panic!("zero limit visited"))?,(None,0));
        let (deleted,dirty)=tx.prune_expired(p.after,&[(100,b"a".to_vec())],100)?;
        assert!(deleted.is_empty()&&!dirty);
        let candidates=disk.expiry_candidates(200,8)?;
        assert_eq!(candidates,vec![(200,b"c".to_vec())]);
        let (deleted,dirty)=tx.prune_expired(p.after,&candidates,200)?;
        assert_eq!(deleted,vec![b"c".to_vec()]);assert!(dirty);
        tx.commit()?;
        assert!(disk.read(b"c")?.is_none());
        let tx=disk.begin()?;
        assert!(tx.visit_window_until(None,1,|_,_|anyhow::bail!("visitor failure")).is_err());
        assert!(tx.commit().is_err());
        disk.verify()
    }
    let root=Temp(std::env::temp_dir().join(format!("rustcache-v2-backend-{}-{}",std::process::id(),rustcache_expiration::now_ms())));
    fs::create_dir(&root.0)?;
    let v1=Disk::open(root.0.join("v1.redb").to_str().unwrap(),8*1024*1024)?;
    let path=root.0.join("v2.redb");
    let v2=ExperimentalDisk::create(&path,8*1024*1024,60*1024)?;
    let expected=exercise(&v1)?;
    assert_eq!(exercise(&v2)?,expected);
    drop(v2);
    assert_eq!(ExperimentalDisk::open(&path,8*1024*1024)?.verify()?,expected);
    Ok(())
}

#[test]
fn inline_stage_preserves_quota_order_fallback_and_poisoning()->Result<()>{
    let root=Temp(std::env::temp_dir().join(format!("rustcache-v2-inline-{}-{}",std::process::id(),rustcache_expiration::now_ms())));
    fs::create_dir(&root.0)?;
    let path=root.0.join("v2.redb");
    let disk=ExperimentalDisk::create(&path,8*1024*1024,60*1024)?;
    let entry=|len:usize,byte:u8,expires_ms:Option<u64>|Entry{value:vec![byte;len].into(),expires_ms};
    let q=charge(b"a",INLINE);
    let tx=disk.begin()?;
    let put=|tx:&ExperimentalTransaction,quota:u64,key:&[u8],e:&Entry|Transaction::stage_entry(tx,quota,key,e);
    assert_eq!(put(&tx,q-1,b"a",&entry(INLINE,1,None))?,Stage::QuotaRejected);
    assert_eq!(put(&tx,q,b"a",&entry(INLINE,1,None))?,Stage::Applied);
    assert_eq!(put(&tx,q,b"a",&entry(INLINE,2,None))?,Stage::Applied);
    assert_eq!(put(&tx,q,b"a",&entry(INLINE,2,None))?,Stage::Applied);
    assert_eq!(put(&tx,q,b"b",&entry(0,0,None))?,Stage::QuotaRejected);
    assert_eq!(put(&tx,q,b"a",&entry(1,3,Some(100)))?,Stage::Applied);
    assert_eq!(put(&tx,q,b"a",&entry(1,4,None))?,Stage::Applied);
    assert_eq!(put(&tx,q+1,b"a",&entry(INLINE+1,5,None))?,Stage::Applied);
    assert_eq!(put(&tx,q,b"a",&entry(INLINE,6,None))?,Stage::Applied);
    assert_eq!(tx.metadata(b"a")?.unwrap().logical_bytes,q);
    tx.commit()?;
    assert_eq!(disk.verify()?.logical_bytes,q);
    assert_eq!(disk.verify()?.ttl_entries,0);
    assert_eq!(disk.read_many(&[b"a"],0,INLINE)?[0].as_ref().unwrap().bytes,vec![6;INLINE]);
    let tx=disk.begin()?;
    assert_eq!(put(&tx,q,b"a",&entry(INLINE,7,None))?,Stage::Applied);
    assert!(put(&tx,q,&vec![0;4097],&entry(0,0,None)).is_err());
    assert!(tx.commit().is_err());
    drop(disk);
    let disk=ExperimentalDisk::open(&path,8*1024*1024)?;
    assert_eq!(disk.verify()?.logical_bytes,q);
    assert_eq!(disk.read_many(&[b"a"],0,INLINE)?[0].as_ref().unwrap().bytes,vec![6;INLINE]);
    Ok(())
}
#[test]
fn staged_write_snapshot_quota_and_poisoning()->Result<()>{
    let root=Temp(std::env::temp_dir().join(format!("rustcache-v2-stage-{}-{}",std::process::id(),rustcache_expiration::now_ms())));
    fs::create_dir(&root.0)?;
    let path=root.0.join("v2.redb");
    let chunk=60*1024;
    let disk=ExperimentalDisk::create(&path,8*1024*1024,chunk)?;
    let put=Changes::from([(b"a".to_vec(),Some(value(chunk+1,1,100)))]);
    let quota=charge(b"a",chunk+1);
    let tx=disk.begin()?;
    assert_eq!(tx.project(&put)?,Projection{before:0,after:quota});
    assert_eq!(tx.stage(quota-1,&put)?,Stage::QuotaRejected);
    assert_eq!(tx.stage(quota,&put)?,Stage::Applied);
    assert_eq!(tx.project(&put)?,Projection{before:quota,after:quota});
    assert_eq!(tx.metadata(b"a")?,Some(EntryMeta{expires_ms:Some(100),logical_bytes:quota}));
    ensure!(tx.change_expiry(b"a",(100,chunk+1),200)?,"stage expiry");
    ensure!(!tx.change_expiry(b"a",(100,chunk+1),300)?,"stale metadata");
    ensure!(disk.read_many(&[b"a"],0,chunk+1)?[0].is_none(),"uncommitted visibility");
    tx.commit()?;
    ensure!(disk.read_many(&[b"a"],0,chunk+1)?[0].as_ref().unwrap().expiry==200,"commit visibility");
    let replace=Changes::from([(b"a".to_vec(),Some(value(1,2,0)))]);
    let tx=disk.begin()?;
    assert_eq!(tx.stage(quota,&replace)?,Stage::Applied);
    ensure!(tx.stage(quota,&Changes::from([(vec![0;4097],None)])).is_err(),"invalid stage accepted");
    ensure!(tx.project(&replace).is_err(),"poisoned projection");
    ensure!(tx.commit().is_err(),"poisoned commit");
    ensure!(disk.verify()?.logical_bytes==quota,"rollback quota");
    let tx=disk.begin()?;
    assert_eq!(tx.stage(quota,&replace)?,Stage::Applied);
    tx.abort()?;
    ensure!(disk.verify()?.logical_bytes==quota,"explicit abort");
    let tx=disk.begin()?;
    assert_eq!(tx.stage(quota,&replace)?,Stage::Applied);
    drop(tx);
    ensure!(disk.verify()?.logical_bytes==quota,"drop abort");
    let tx=disk.begin()?;
    assert_eq!(tx.stage(quota+32,&Changes::from([(b"b".to_vec(),Some(value(1,3,0)))]))?,Stage::Applied);
    {let mut d=tx.tx.open_table(DATA)?;d.remove(part(b"a",1).as_slice())?;}
    ensure!(tx.stage(quota,&replace).is_err(),"missing chunk accepted");
    ensure!(tx.commit().is_err(),"partial mutation committed");
    ensure!(disk.verify()?.entries==1,"earlier stage leaked");
    ensure!(disk.read_many(&[b"a"],0,chunk+1)?[0].as_ref().unwrap().bytes==put.get(b"a".as_slice()).unwrap().as_ref().unwrap().bytes,"rollback payload");
    Ok(())
}

#[test]
fn concurrent_writers_and_atomic_snapshot_reads()->Result<()>{
    let root=Temp(std::env::temp_dir().join(format!("rustcache-v2-concurrent-{}-{}",std::process::id(),rustcache_expiration::now_ms())));
    fs::create_dir(&root.0)?;
    let path=root.0.join("v2.redb");
    let disk=ExperimentalDisk::create(&path,8*1024*1024,60*1024)?;
    let quota=4*1024*1024;
    let make=|n:u64|Changes::from([
        (b"a".to_vec(),Some(value(65*1024,n as u8,n))),
        (b"b".to_vec(),Some(value(16,n as u8,n))),
    ]);
    ensure!(disk.apply(quota,&make(1))?,"seed");
    std::thread::scope(|scope|->Result<()>{
        let mut writers=Vec::new();
        for _ in 0..2{
            writers.push(scope.spawn(||->Result<()>{
                for _ in 0..16{
                    let tx=disk.begin()?;
                    let next=tx.metadata(b"a")?.unwrap().expires_ms.unwrap()+1;
                    assert_eq!(tx.stage(quota,&make(next))?,Stage::Applied);
                    tx.commit()?;
                }
                Ok(())
            }));
        }
        let reader=scope.spawn(||->Result<()>{
            for _ in 0..64{
                let rows=disk.read_many(&[b"a",b"b"],0,65*1024+16)?;
                let a=rows[0].as_ref().unwrap();let b=rows[1].as_ref().unwrap();
                ensure!(a.expiry==b.expiry&&a.bytes[..16]==b.bytes[..],"torn snapshot");
                ensure!(a.bytes[0]==a.expiry as u8,"payload and metadata mismatch");
                std::thread::yield_now();
            }
            Ok(())
        });
        for w in writers{w.join().map_err(|_|anyhow::anyhow!("writer panic"))??;}
        reader.join().map_err(|_|anyhow::anyhow!("reader panic"))??;
        Ok(())
    })?;
    ensure!(disk.verify()?.entries==2,"entry count");
    ensure!(disk.read_many(&[b"a",b"b"],0,65*1024+16)?.iter().all(|v|v.as_ref().unwrap().expiry==33),"lost update");
    drop(disk);
    let reopened=ExperimentalDisk::open(&path,8*1024*1024)?;
    ensure!(reopened.verify()?.logical_bytes==charge(b"a",65*1024)+charge(b"b",16),"reopened quota");
    ensure!(reopened.read_many(&[b"a",b"b"],0,65*1024+16)?.iter().all(|v|v.as_ref().unwrap().expiry==33),"reopened value");
    Ok(())
}

#[test]
fn inline_header_and_bounded_expiry_atomic_cleanup()->Result<()>{
    let root=Temp(std::env::temp_dir().join(format!("rustcache-v2-prune-{}-{}",std::process::id(),rustcache_expiration::now_ms())));
    fs::create_dir(&root.0)?;
    let path=root.0.join("v2.redb");
    let chunk=60*1024;
    let quota=8*1024*1024;
    let disk=ExperimentalDisk::create(&path,8*1024*1024,chunk)?;
    let changes=Changes::from([
        (b"a".to_vec(),Some(value(1,1,10))),
        (b"b".to_vec(),Some(value(chunk+1,2,10))),
        (b"c".to_vec(),Some(value(INLINE,3,20))),
        (b"d".to_vec(),Some(value(0,4,0))),
        (b"e".to_vec(),Some(value(INLINE+1,5,10))),
    ]);
    ensure!(disk.apply(quota,&changes)?,"seed");
    let before=disk.verify()?;
    ensure!(before.entries==5&&before.ttl_entries==4,"seed integrity");
    ensure!(disk.prune_expired(9,10)?==0&&disk.prune_expired(10,0)?==0,"early or empty cleanup");
    ensure!(disk.prune_expired(10,4097).is_err(),"unbounded cleanup");
    ensure!(disk.change_expiry(b"e",(10,INLINE+1),30)?,"renew");
    ensure!(disk.prune_expired(10,1)?==1,"first limited cleanup");
    ensure!(disk.verify()?.logical_bytes==before.logical_bytes-charge(b"a",1),"inline quota");
    ensure!(disk.prune_expired(10,10)?==1,"chunk cleanup");
    let after=disk.verify()?;
    ensure!(after.entries==3&&after.ttl_entries==2,"bounded count");
    ensure!(after.logical_bytes==before.logical_bytes-charge(b"a",1)-charge(b"b",chunk+1),"chunk quota");
    let live=disk.read_many(&[b"c",b"d",b"e"],10,2*INLINE+1)?;
    for (row,id) in live.iter().zip([b"c",b"d",b"e"]){
        let original=changes.get(id.as_slice()).unwrap().as_ref().unwrap();
        ensure!(row.as_ref().unwrap().bytes==original.bytes,"live payload changed");
    }
    drop(disk);
    let disk=ExperimentalDisk::open(&path,8*1024*1024)?;
    ensure!(disk.verify()?==after,"reopen integrity");
    ensure!(disk.prune_expired(20,10)?==1,"expiry equality");
    ensure!(disk.prune_expired(30,10)?==1,"renewed expiry");
    ensure!(disk.verify()?.entries==1&&disk.verify()?.ttl_entries==0&&disk.verify()?.logical_bytes==charge(b"d",0),"final accounting");
    // Inject a missing chunk in the second expired key. The first deletion
    // must roll back along with all quota and index mutations.
    ensure!(disk.apply(quota,&Changes::from([
        (b"x".to_vec(),Some(value(1,6,40))),
        (b"y".to_vec(),Some(value(chunk+1,7,40))),
    ]))?,"rollback seed");
    let tx=disk.db.begin_write()?;
    {let mut d=tx.open_table(DATA)?;d.remove(part(b"y",1).as_slice())?;}
    tx.commit()?;
    ensure!(disk.prune_expired(40,2).is_err(),"corruption accepted");
    let tx=disk.db.begin_read()?;
    let h=tx.open_table(HEAD)?;let t=tx.open_table(TTL)?;let m=tx.open_table(META)?;
    ensure!(h.get(b"x".as_slice())?.is_some()&&h.get(b"y".as_slice())?.is_some(),"partial header deletion");
    ensure!(t.len()?==2,"partial index deletion");
    ensure!(m.get(USED)?.unwrap().value()==charge(b"d",0)+charge(b"x",1)+charge(b"y",chunk+1),"partial quota mutation");
    Ok(())
}
use crate::Disk;

use std::path::PathBuf;
struct Temp(PathBuf);
impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
fn key(id:u64)->Vec<u8>{id.to_be_bytes().to_vec()}
#[test]
fn chunk_lifecycle_atomic_quota_and_index()->Result<()>{
    let root=Temp(std::env::temp_dir().join(format!("rustcache-chunk-lifecycle-{}-{}",std::process::id(),rustcache_expiration::now_ms())));
    fs::create_dir(&root.0)?;
    for chunk in [240*1024,120*1024,60*1024]{
        let path=root.0.join(format!("{chunk}.redb"));
        let db=Database::builder().set_cache_size(8*1024*1024).create(&path)?;
        init(&db,chunk)?;
        let mut model=Model::new();let quota=2*1024*1024;
        execute(&db,chunk,quota,&mut model,BTreeMap::from([(key(1),Some(value(1024*1024,1,600))),(key(2),Some(value(chunk+1,2,0)))]),true,true)?;
        // A multi-key rejection must preserve every existing row.
        execute(&db,chunk,quota,&mut model,BTreeMap::from([(key(1),Some(value(MAX,3,700))),(key(2),None)]),false,true)?;
        // Shrink, empty value, change TTL, and re-grow in one atomic batch.
        execute(&db,chunk,quota,&mut model,BTreeMap::from([(key(1),Some(value(chunk-1,4,800))),(key(2),Some(value(0,5,900)))]),true,true)?;
        execute(&db,chunk,quota,&mut model,BTreeMap::from([(key(1),Some(value(1024*1024,6,0))),(key(2),None)]),true,false)?;
        execute(&db,chunk,quota,&mut model,BTreeMap::from([(key(1),Some(value(1024*1024,6,0))),(key(2),None)]),true,true)?;
        // At a lowered logical quota, shrinking existing data is allowed.
        execute(&db,chunk,1,&mut model,BTreeMap::from([(key(1),Some(value(chunk,7,1000)))]),true,true)?;
        drop(db);
        let db=Database::builder().set_cache_size(8*1024*1024).open(&path)?;
        verify(&db,chunk,&model)?;
        execute(&db,chunk,quota,&mut model,BTreeMap::from([(key(1),None),(key(99),None)]),true,true)?;
        ensure!(model.is_empty(),"model should be empty");
        println!("chunk_lifecycle chunk_bytes={chunk} quota_rollback=ok shrink=ok empty=ok expiry_index=ok reopen=ok delete=ok");
    }
    Ok(())
}

#[test]
fn binary_key_snapshot_reads_and_v1_copy()->Result<()>{
    let root=Temp(std::env::temp_dir().join(format!("rustcache-chunk-copy-{}-{}",std::process::id(),rustcache_expiration::now_ms())));
    fs::create_dir(&root.0)?;
    let path=root.0.join("v1.redb");let destination=root.0.join("experimental.redb");
    let disk=Disk::open(path.to_str().unwrap(),8*1024*1024)?;
    let chunk=60*1024;let quota=16*1024*1024;
    let a=vec![0,255,0];let b=vec![0,255,0,0];let long=vec![255;4096];let empty=Vec::new();
    let model=Model::from([(a.clone(),value(1024*1024,1,0)),(b.clone(),value(chunk+1,2,100)),
        (long.clone(),value(chunk-1,3,200)),(empty.clone(),value(0,4,0))]);
    let changes:Mutations=model.iter().map(|(k,v)|(k.clone(),Some(Entry{value:v.bytes.clone().into(),expires_ms:(v.expiry!=0).then_some(v.expiry)}))).collect();
    let tx=disk.begin()?;ensure!(tx.stage(quota,&changes)?==Stage::Applied,"v1 seed");tx.commit()?;
    let original=disk.verify()?;drop(disk);
    let source=Database::builder().set_cache_size(8*1024*1024).open(&path)?;
    let dest=Database::builder().set_cache_size(8*1024*1024).create(&destination)?;
    init(&dest,chunk)?;copy_v1(&source,&dest,chunk,quota)?;verify(&dest,chunk,&model)?;
    drop(source);drop(dest);
    let dest=Database::builder().set_cache_size(8*1024*1024).open(&destination)?;
    verify(&dest,chunk,&model)?;
    let keys=[a.as_slice(),b.as_slice(),a.as_slice(),long.as_slice(),empty.as_slice(),b"missing".as_slice()];
    let budget=2*1024*1024+chunk-1;
    let rows=read_many(&dest,chunk,&keys,100,budget)?;
    ensure!(rows[1].is_none()&&rows[5].is_none(),"expired/missing read");
    ensure!(Arc::ptr_eq(rows[0].as_ref().unwrap(),rows[2].as_ref().unwrap()),"duplicate payload not shared");
    ensure!(rows[0].as_deref()==model.get(&a)&&rows[3].as_deref()==model.get(&long)&&rows[4].as_deref()==model.get(&empty),"read mismatch");
    ensure!(read_many(&dest,chunk,&keys,100,budget-1).is_err(),"response limit");
    // Corrupt an experimental chunk only. A live read must fail closed,
    // not return truncated bytes or hide the error as a missing key.
    let tx=dest.begin_write()?;
    {let mut d=tx.open_table(DATA)?;d.remove(part(&a,0).as_slice())?;}
    tx.commit()?;
    ensure!(read_many(&dest,chunk,&[a.as_slice()],100,2*1024*1024).is_err(),"missing chunk accepted");
    let original_again=Disk::open(path.to_str().unwrap(),8*1024*1024)?;
    ensure!(original_again.verify()?==original,"v1 source changed");
    for(k,v)in &model{let got=original_again.read(k)?.unwrap();ensure!(got.value.as_ref()==v.bytes.as_slice()&&got.expires_ms.unwrap_or(0)==v.expiry,"source payload changed");}
    println!("chunk_copy binary_keys=ok source_v1=ok quota=ok duplicate_budget=ok expiry=ok missing_chunk_rejected=ok");
    Ok(())
}

#[test]
fn v2_startup_and_verify_share_schema_contract()->Result<()>{
    const EXTRA:TableDefinition<&str,u64>=TableDefinition::new("unexpected_table");
    let root=Temp(std::env::temp_dir().join(format!("rustcache-v2-schema-contract-{}-{}",std::process::id(),rustcache_expiration::now_ms())));
    fs::create_dir(&root.0)?;
    const EXTRA_MULTI:redb::MultimapTableDefinition<&str,u64>=redb::MultimapTableDefinition::new("foreign_multimap");
    for mode in 0..8{
        let path=root.0.join(format!("{mode}.redb"));
        let disk=ExperimentalDisk::create(&path,8*1024*1024,60*1024)?;
        assert_eq!(disk.verify()?.entries,0);
        let tx=disk.db.begin_write()?;
        match mode{
            0=>{tx.open_table(EXTRA)?.insert("marker",9u64)?;}
            1=>{tx.open_table(META)?.insert("unexpected_metadata",9u64)?;}
            2=>{tx.open_table(META)?.insert(FORMAT,1u64)?;}
            3=>{tx.open_table(META)?.insert(INLINE_LIMIT,0u64)?;}
            4=>{tx.open_table(META)?.remove(USED)?;}
            5=>{tx.delete_table(TTL)?;}
            6=>{tx.open_table(META)?.insert(CHUNK_SIZE,120*1024u64)?;}
            _=>{tx.open_multimap_table(EXTRA_MULTI)?.insert("marker",9u64)?;}
        }
        tx.commit()?;
        assert!(disk.verify().is_err(),"mode={mode}");
        drop(disk);
        if mode==6{
            // A supported chunk marker is valid on a fresh open; an empty
            // database has no payload layout to contradict it. A live
            // adapter must nevertheless reject drift from its pinned chunk.
            let reopened=ExperimentalDisk::open(&path,8*1024*1024)?;
            assert_eq!(reopened.chunk_size(),120*1024);
        }else{
            assert!(ExperimentalDisk::open(&path,8*1024*1024).is_err(),"mode={mode}");
        }
        if mode==7{
            assert!(inspect_storage(&path,8*1024*1024).err().unwrap().to_string().contains("unrecognized V2 multimap table"));
            assert!(compact_offline(&path,8*1024*1024).err().unwrap().to_string().contains("unrecognized V2 multimap table"));
            let db=Database::open(&path)?;
            let tx=db.begin_read()?;
            assert_eq!(tx.list_tables()?.count(),4);
            assert_eq!(tx.list_multimap_tables()?.count(),1);
            let t=tx.open_multimap_table(EXTRA_MULTI)?;
            use redb::ReadableMultimapTable;
            assert_eq!(t.get("marker")?.next().unwrap()?.value(),9);
        }
    }
    Ok(())
}
#[test]
fn adaptive_layout_transitions_and_format_marker()->Result<()>{
    let root=Temp(std::env::temp_dir().join(format!("rustcache-adaptive-{}-{}",std::process::id(),rustcache_expiration::now_ms())));
    fs::create_dir(&root.0)?;
    let path=root.0.join("v2.redb");let chunk=60*1024;
    let disk=ExperimentalDisk::create(&path,8*1024*1024,chunk)?;
    ensure!(ExperimentalDisk::create(&path,8*1024*1024,chunk).is_err(),"overwrite accepted");
    let id=b"adaptive".to_vec();let mut model=Model::new();let quota=8*1024*1024;
    for (i,len) in [0,1,INLINE-1,INLINE,INLINE+1,chunk,chunk+1,MAX,INLINE,0].into_iter().enumerate(){
        let v=value(len,i as u8,1000+i as u64);
        ensure!(disk.apply(quota,&BTreeMap::from([(id.clone(),Some(v.clone()))]))?,"write rejected");
        model.insert(id.clone(),v.clone());verify(&disk.db,chunk,&model)?;
        ensure!(disk.verify()?.logical_bytes==charge(&id,len),"logical charge");
        ensure!(disk.read_many(&[id.as_slice()],0,len)?[0].as_deref()==Some(&v),"read mismatch");
        if len>0{ensure!(disk.read_many(&[id.as_slice()],0,len-1).is_err(),"budget bypass");}
        ensure!(!disk.change_expiry(&id,(v.expiry+1,len),0)?,"stale expiry accepted");
        ensure!(disk.change_expiry(&id,(v.expiry,len),0)?,"persist failed");
        model.get_mut(&id).unwrap().expiry=0;
        verify(&disk.db,chunk,&model)?;
    }
    drop(disk);
    let disk=ExperimentalDisk::open(&path,8*1024*1024)?;
    ensure!(disk.chunk==chunk,"layout marker not retained");verify(&disk.db,chunk,&model)?;
    ensure!(disk.apply(quota,&BTreeMap::from([(id,None)]))?,"delete rejected");
    ensure!(disk.verify()?.entries==0,"delete incomplete");
    drop(disk);
    let db=Database::builder().set_cache_size(8*1024*1024).open(&path)?;
    let tx=db.begin_write()?;{tx.open_table(META)?.insert(CHUNK_SIZE,123u64)?;}tx.commit()?;drop(db);
    ensure!(ExperimentalDisk::open(&path,8*1024*1024).is_err(),"invalid format accepted");
    println!("adaptive_layout inline_threshold={INLINE} chunk_bytes={chunk} transitions=10 expiry_cas=ok marker=ok no_overwrite=ok");
    Ok(())
}
}
