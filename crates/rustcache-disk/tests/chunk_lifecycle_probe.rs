//! Experimental chunk lifecycle, not a production format or migration.
#![cfg(unix)]
use anyhow::{ensure,Result};
use redb::{Database,ReadableTable,ReadableTableMetadata,TableDefinition};
use std::{collections::BTreeMap,fs,path::PathBuf,sync::Arc};
use rustcache_storage::{Backend,Entry,Mutations,Stage,Transaction};
use rustcache_disk::Disk;
const HEAD:TableDefinition<&[u8],&[u8]>=TableDefinition::new("experimental_head");
const DATA:TableDefinition<&[u8],&[u8]>=TableDefinition::new("experimental_data");
const TTL:TableDefinition<&[u8],u8>=TableDefinition::new("experimental_ttl");
const META:TableDefinition<&str,u64>=TableDefinition::new("experimental_meta");
const USED:&str="logical_bytes";
const MAX:usize=4*1024*1024;
#[derive(Clone,Debug,PartialEq,Eq)]
struct Value{bytes:Vec<u8>,expiry:u64}
type Changes=BTreeMap<Vec<u8>,Option<Value>>;
type Model=BTreeMap<Vec<u8>,Value>;
struct Temp(PathBuf);
impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
fn key(id:u64)->Vec<u8>{id.to_be_bytes().to_vec()}
fn part(id:&[u8],index:usize)->Vec<u8>{
    // Prefix length disambiguates variable binary keys and chunk ordinals.
    let mut k=Vec::with_capacity(6+id.len());k.extend_from_slice(&(id.len() as u16).to_be_bytes());
    k.extend_from_slice(id);k.extend_from_slice(&(index as u32).to_be_bytes());k
}
fn ttl(id:&[u8],expiry:u64)->Vec<u8>{
    let mut k=Vec::with_capacity(8+id.len());k.extend_from_slice(&expiry.to_be_bytes());k.extend_from_slice(id);k
}
fn header(raw:&[u8])->Result<(u64,usize)>{
    ensure!(raw.len()==16,"invalid header size");
    let expiry=u64::from_be_bytes(raw[..8].try_into()?);
    let len=usize::try_from(u64::from_be_bytes(raw[8..].try_into()?))?;
    ensure!(len<=MAX,"invalid value length");Ok((expiry,len))
}
fn charge(id:&[u8],len:usize)->u64{(8+id.len()+len) as u64}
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
        for (id,new) in changes{
            ensure!(id.len()<=4096,"key too large");
            if let Some(old)=h.get(id.as_slice())?{
                let (_,len)=header(old.value())?;
                after=after.checked_sub(charge(id,len)).ok_or_else(||anyhow::anyhow!("quota underflow"))?;
            }
            if let Some(v)=new{
                ensure!(v.bytes.len()<=MAX,"value too large");
                after=after.checked_add(charge(id,v.bytes.len())).ok_or_else(||anyhow::anyhow!("quota overflow"))?;
            }
        }
        if after>quota&&after>before{return Ok(false);}
        for (id,new) in changes{
            let old=h.get(id.as_slice())?.map(|v|header(v.value())).transpose()?;
            if let Some((expiry,len))=old{
                if expiry!=0{ensure!(ttl_index.remove(ttl(id,expiry).as_slice())?.is_some(),"missing ttl row");}
                // Remove all old parts on shrink/delete; no orphan tails.
                for j in 0..len.div_ceil(chunk){
                    ensure!(d.remove(part(id,j).as_slice())?.is_some(),"missing old chunk");
                }
                h.remove(id.as_slice())?;
            }
            if let Some(v)=new{
                let mut raw=[0;16];raw[..8].copy_from_slice(&v.expiry.to_be_bytes());
                raw[8..].copy_from_slice(&(v.bytes.len() as u64).to_be_bytes());
                h.insert(id.as_slice(),raw.as_slice())?;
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
    for (id,v) in model{
        let raw=h.get(id.as_slice())?.ok_or_else(||anyhow::anyhow!("missing header"))?;
        ensure!(header(raw.value())?==(v.expiry,v.bytes.len()),"header mismatch");
        bytes+=charge(id,v.bytes.len());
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

type ReadResult=Vec<Option<Arc<Value>>>;
// One snapshot for metadata and chunks. Check response budget before
// allocating each distinct value; repeated keys share payload but count
// separately toward the logical response budget.
fn read_many(db:&Database,chunk:usize,keys:&[&[u8]],now:u64,budget:usize)->Result<ReadResult>{
    ensure!(chunk>0,"invalid chunk size");
    let tx=db.begin_read()?;
    let h=tx.open_table(HEAD)?;let d=tx.open_table(DATA)?;
    let mut seen:BTreeMap<&[u8],Option<Arc<Value>>>=BTreeMap::new();
    let mut out=Vec::with_capacity(keys.len());let mut remaining=budget;
    for &id in keys{
        ensure!(id.len()<=4096,"key too large");
        if let Some(v)=seen.get(id){
            if let Some(v)=v{remaining=remaining.checked_sub(v.bytes.len()).ok_or_else(||anyhow::anyhow!("response too large"))?;}
            out.push(v.clone());continue;
        }
        let value=if let Some(raw)=h.get(id)?{
            let (expiry,len)=header(raw.value())?;
            if expiry!=0&&expiry<=now{None}else{
                remaining=remaining.checked_sub(len).ok_or_else(||anyhow::anyhow!("response too large"))?;
                let mut bytes=Vec::with_capacity(len);
                for j in 0..len.div_ceil(chunk){
                    let p=part(id,j);let v=d.get(p.as_slice())?.ok_or_else(||anyhow::anyhow!("missing chunk"))?;
                    let expected=(len-j*chunk).min(chunk);
                    ensure!(v.value().len()==expected,"invalid chunk length");
                    bytes.extend_from_slice(v.value());
                }
                Some(Arc::new(Value{bytes,expiry}))
            }
        }else{None};
        seen.insert(id,value.clone());out.push(value);
    }
    Ok(out)
}
// Test-only copy from real V1 tables. Source is an offline committed
// snapshot, destination is a fresh database, one value buffered at a time.
// A partial destination is never considered a migrated database.
const SOURCE:TableDefinition<&[u8],&[u8]>=TableDefinition::new("entries_v1");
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
    init(&dest)?;copy_v1(&source,&dest,chunk,quota)?;verify(&dest,chunk,&model)?;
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
