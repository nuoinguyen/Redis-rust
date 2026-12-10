//! Experimental chunk lifecycle, not a production format or migration.
#![cfg(unix)]
use anyhow::{ensure,Result};
use redb::{Database,ReadableTable,ReadableTableMetadata,TableDefinition};
use std::{collections::BTreeMap,fs,path::PathBuf};
const HEAD:TableDefinition<&[u8],&[u8]>=TableDefinition::new("experimental_head");
const DATA:TableDefinition<&[u8],&[u8]>=TableDefinition::new("experimental_data");
const TTL:TableDefinition<&[u8],u8>=TableDefinition::new("experimental_ttl");
const META:TableDefinition<&str,u64>=TableDefinition::new("experimental_meta");
const USED:&str="logical_bytes";
const MAX:usize=4*1024*1024;
#[derive(Clone,Debug,PartialEq,Eq)]
struct Value{bytes:Vec<u8>,expiry:u64}
type Changes=BTreeMap<u64,Option<Value>>;
type Model=BTreeMap<u64,Value>;
struct Temp(PathBuf);
impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
fn key(id:u64)->[u8;8]{id.to_be_bytes()}
fn part(id:u64,index:usize)->[u8;12]{
    let mut k=[0;12];k[..8].copy_from_slice(&key(id));k[8..].copy_from_slice(&(index as u32).to_be_bytes());k
}
fn ttl(id:u64,expiry:u64)->[u8;16]{
    let mut k=[0;16];k[..8].copy_from_slice(&expiry.to_be_bytes());k[8..].copy_from_slice(&key(id));k
}
fn header(raw:&[u8])->Result<(u64,usize)>{
    ensure!(raw.len()==16,"invalid header size");
    let expiry=u64::from_be_bytes(raw[..8].try_into()?);
    let len=usize::try_from(u64::from_be_bytes(raw[8..].try_into()?))?;
    ensure!(len<=MAX,"invalid value length");Ok((expiry,len))
}
fn charge(len:usize)->u64{(16+len) as u64}
fn init(db:&Database)->Result<()>{
    let tx=db.begin_write()?;
    {tx.open_table(HEAD)?;tx.open_table(DATA)?;tx.open_table(TTL)?;
     tx.open_table(META)?.insert(USED,0)?;}
    tx.commit()?;Ok(())
}
// Fresh transaction, net quota preflight before mutations. Each key is
// unique in Changes; abort on every error. No mixed V1/V2 support.
fn apply(db:&Database,chunk:usize,quota:u64,changes:&Changes,commit:bool)->Result<bool>{
    ensure!(chunk>0,"invalid chunk size");
    let tx=db.begin_write()?;
    {
        let mut h=tx.open_table(HEAD)?;let mut d=tx.open_table(DATA)?;
        let mut ttl_index=tx.open_table(TTL)?;let mut m=tx.open_table(META)?;
        let before=m.get(USED)?.unwrap().value();
        let mut after=before;
        for (&id,new) in changes{
            if let Some(old)=h.get(key(id).as_slice())?{
                let (_,len)=header(old.value())?;
                after=after.checked_sub(charge(len)).ok_or_else(||anyhow::anyhow!("quota underflow"))?;
            }
            if let Some(v)=new{
                ensure!(v.bytes.len()<=MAX,"value too large");
                after=after.checked_add(charge(v.bytes.len())).ok_or_else(||anyhow::anyhow!("quota overflow"))?;
            }
        }
        if after>quota&&after>before{return Ok(false);}
        for (&id,new) in changes{
            let old=h.get(key(id).as_slice())?.map(|v|header(v.value())).transpose()?;
            if let Some((expiry,len))=old{
                if expiry!=0{ensure!(ttl_index.remove(ttl(id,expiry).as_slice())?.is_some(),"missing ttl row");}
                // Remove all old parts on shrink/delete; no orphan tails.
                for j in 0..len.div_ceil(chunk){
                    ensure!(d.remove(part(id,j).as_slice())?.is_some(),"missing old chunk");
                }
                h.remove(key(id).as_slice())?;
            }
            if let Some(v)=new{
                let mut raw=[0;16];raw[..8].copy_from_slice(&v.expiry.to_be_bytes());
                raw[8..].copy_from_slice(&(v.bytes.len() as u64).to_be_bytes());
                h.insert(key(id).as_slice(),raw.as_slice())?;
                for (j,b) in v.bytes.chunks(chunk).enumerate(){d.insert(part(id,j).as_slice(),b)?;}
                if v.expiry!=0{ttl_index.insert(ttl(id,v.expiry).as_slice(),0)?;}
            }
        }
        m.insert(USED,after)?;
    }
    if commit{tx.commit()?;}else{tx.abort()?;}Ok(true)
}
fn verify(db:&Database,chunk:usize,model:&Model)->Result<()>{
    let tx=db.begin_read()?;
    let h=tx.open_table(HEAD)?;let d=tx.open_table(DATA)?;let t=tx.open_table(TTL)?;let m=tx.open_table(META)?;
    let mut bytes=0;let mut parts=0;let mut expiries=0;
    for (&id,v) in model{
        let raw=h.get(key(id).as_slice())?.ok_or_else(||anyhow::anyhow!("missing header"))?;
        ensure!(header(raw.value())?==(v.expiry,v.bytes.len()),"header mismatch");
        bytes+=charge(v.bytes.len());
        for (j,b) in v.bytes.chunks(chunk).enumerate(){
            let got=d.get(part(id,j).as_slice())?.ok_or_else(||anyhow::anyhow!("missing part"))?;
            ensure!(got.value()==b,"payload mismatch");parts+=1;
        }
        if v.expiry!=0{ensure!(t.get(ttl(id,v.expiry).as_slice())?.is_some(),"missing expiry");expiries+=1;}
    }
    ensure!(h.len()?==model.len() as u64,"extra headers");
    ensure!(d.len()?==parts,"orphan chunk");
    ensure!(t.len()?==expiries,"orphan ttl");
    ensure!(m.get(USED)?.unwrap().value()==bytes,"quota mismatch");
    Ok(())
}
fn value(len:usize,seed:u8,expiry:u64)->Value{
    Value{bytes:(0..len).map(|i|seed.wrapping_add((i%251) as u8)).collect(),expiry}
}
fn execute(db:&Database,chunk:usize,quota:u64,model:&mut Model,changes:Changes,accepted:bool,commit:bool)->Result<()>{
    ensure!(apply(db,chunk,quota,&changes,commit)?==accepted,"unexpected quota decision");
    if accepted&&commit{
        for (id,v) in changes{if let Some(v)=v{model.insert(id,v);}else{model.remove(&id);}}
    }
    verify(db,chunk,model)
}
#[test]
fn chunk_lifecycle_atomic_quota_and_index()->Result<()>{
    let root=Temp(std::env::temp_dir().join(format!("rustcache-chunk-lifecycle-{}-{}",std::process::id(),rustcache_expiration::now_ms())));
    fs::create_dir(&root.0)?;
    for chunk in [240*1024,120*1024,60*1024]{
        let path=root.0.join(format!("{chunk}.redb"));
        let db=Database::builder().set_cache_size(8*1024*1024).create(&path)?;
        init(&db)?;
        let mut model=Model::new();let quota=2*1024*1024;
        execute(&db,chunk,quota,&mut model,BTreeMap::from([(1,Some(value(1024*1024,1,600))),(2,Some(value(chunk+1,2,0)))]),true,true)?;
        // A multi-key rejection must preserve every existing row.
        execute(&db,chunk,quota,&mut model,BTreeMap::from([(1,Some(value(MAX,3,700))),(2,None)]),false,true)?;
        // Shrink, empty value, change TTL, and re-grow in one atomic batch.
        execute(&db,chunk,quota,&mut model,BTreeMap::from([(1,Some(value(chunk-1,4,800))),(2,Some(value(0,5,900)))]),true,true)?;
        execute(&db,chunk,quota,&mut model,BTreeMap::from([(1,Some(value(1024*1024,6,0))),(2,None)]),true,false)?;
        execute(&db,chunk,quota,&mut model,BTreeMap::from([(1,Some(value(1024*1024,6,0))),(2,None)]),true,true)?;
        // At a lowered logical quota, shrinking existing data is allowed.
        execute(&db,chunk,1,&mut model,BTreeMap::from([(1,Some(value(chunk,7,1000)))]),true,true)?;
        drop(db);
        let db=Database::builder().set_cache_size(8*1024*1024).open(&path)?;
        verify(&db,chunk,&model)?;
        execute(&db,chunk,quota,&mut model,BTreeMap::from([(1,None),(99,None)]),true,true)?;
        ensure!(model.is_empty(),"model should be empty");
        println!("chunk_lifecycle chunk_bytes={chunk} quota_rollback=ok shrink=ok empty=ok expiry_index=ok reopen=ok delete=ok");
    }
    Ok(())
}
