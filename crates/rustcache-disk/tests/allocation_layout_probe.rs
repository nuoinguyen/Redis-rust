//! Experimental layout only: no production schema or migration changes.
#![cfg(unix)]
use anyhow::{ensure,Result};
use redb::{Database,ReadableTable,ReadableTableMetadata,TableDefinition};
use std::{fs,path::{Path,PathBuf},os::unix::fs::MetadataExt,time::Instant};
const V1:TableDefinition<&[u8],&[u8]>=TableDefinition::new("probe_v1");
const HEADER:TableDefinition<&[u8],&[u8]>=TableDefinition::new("probe_header");
const CHUNKS:TableDefinition<&[u8],&[u8]>=TableDefinition::new("probe_chunks");
const N:usize=16;
const SIZE:usize=1024*1024;
struct Temp(PathBuf);
impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
fn key(i:usize)->[u8;8]{(i as u64).to_be_bytes()}
fn chunk_key(i:usize,j:usize)->[u8;12]{let mut k=[0;12];k[..8].copy_from_slice(&key(i));k[8..].copy_from_slice(&(j as u32).to_be_bytes());k}
fn payload(i:usize,revision:usize)->Vec<u8>{
    let mut state=(i as u64+1)*9179+(revision as u64+1)*65537;
    (0..SIZE).map(|_|{state^=state<<13;state^=state>>7;state^=state<<17;state as u8}).collect()
}
fn write(db:&Database,chunk:usize,i:usize,revision:usize,commit:bool)->Result<()>{
    let value=payload(i,revision);
    let expiry=123456789u64+revision as u64;
    let tx=db.begin_write()?;
    if chunk==0{
        let mut table=tx.open_table(V1)?;
        let mut r=table.insert_reserve(key(i).as_slice(),(SIZE+8) as u32)?;
        let out:&mut [u8]=r.as_mut();out[..8].copy_from_slice(&expiry.to_be_bytes());out[8..].copy_from_slice(&value);
    }else{
        let mut header=tx.open_table(HEADER)?;
        let mut chunks=tx.open_table(CHUNKS)?;
        let mut meta=[0;16];meta[..8].copy_from_slice(&expiry.to_be_bytes());meta[8..].copy_from_slice(&(SIZE as u64).to_be_bytes());
        header.insert(key(i).as_slice(),meta.as_slice())?;
        for (j,part) in value.chunks(chunk).enumerate(){chunks.insert(chunk_key(i,j).as_slice(),part)?;}
    }
    if commit{tx.commit()?;}else{tx.abort()?;} Ok(())
}
fn verify(db:&Database,chunk:usize,revision:usize,expiry_revision:usize)->Result<()>{
    let tx=db.begin_read()?;
    for i in 0..N{
        let expected=payload(i,revision);let expiry=123456789u64+expiry_revision as u64;
        if chunk==0{
            let t=tx.open_table(V1)?;let v=t.get(key(i).as_slice())?.unwrap();let v=v.value();
            ensure!(&v[..8]==expiry.to_be_bytes().as_slice()&&v[8..]==expected[..],"v1 mismatch");
        }else{
            let h=tx.open_table(HEADER)?;let v=h.get(key(i).as_slice())?.unwrap();let v=v.value();
            ensure!(&v[..8]==expiry.to_be_bytes().as_slice()&&v[8..]==(SIZE as u64).to_be_bytes(),"header mismatch");
            let t=tx.open_table(CHUNKS)?;
            for(j,part)in expected.chunks(chunk).enumerate(){
                let k=chunk_key(i,j);ensure!(t.get(k.as_slice())?.unwrap().value()==part,"chunk mismatch");
            }
            ensure!(t.get(chunk_key(i,expected.len().div_ceil(chunk)).as_slice())?.is_none(),"unexpected chunk");
        }
    }
    if chunk==0{ensure!(tx.open_table(V1)?.len()?==N as u64,"v1 count");}
    else{ensure!(tx.open_table(HEADER)?.len()?==N as u64,"header count");ensure!(tx.open_table(CHUNKS)?.len()?==(N*SIZE.div_ceil(chunk)) as u64,"chunk count");}
    Ok(())
}
// V1 must rewrite the whole entry; separated metadata only rewrites its
// header. Both use the same transaction durability and keep payload intact.
fn update_expiry(db:&Database,chunk:usize,i:usize,expiry:u64,commit:bool)->Result<()>{
    let tx=db.begin_write()?;
    if chunk==0{
        let read=db.begin_read()?;let source=read.open_table(V1)?;
        let old=source.get(key(i).as_slice())?.unwrap();let bytes=old.value();
        let mut table=tx.open_table(V1)?;
        let mut r=table.insert_reserve(key(i).as_slice(),bytes.len() as u32)?;
        let out:&mut [u8]=r.as_mut();out[..8].copy_from_slice(&expiry.to_be_bytes());out[8..].copy_from_slice(&bytes[8..]);
    }else{
        let mut table=tx.open_table(HEADER)?;
        let mut meta=[0;16];
        {let old=table.get(key(i).as_slice())?.unwrap();meta.copy_from_slice(old.value());}
        meta[..8].copy_from_slice(&expiry.to_be_bytes());
        table.insert(key(i).as_slice(),meta.as_slice())?;
    }
    if commit{tx.commit()?;}else{tx.abort()?;} Ok(())
}
fn read_value(db:&Database,chunk:usize,i:usize)->Result<Vec<u8>>{
    let tx=db.begin_read()?;
    if chunk==0{
        let t=tx.open_table(V1)?;let v=t.get(key(i).as_slice())?.unwrap();
        return Ok(v.value()[8..].to_vec());
    }
    let h=tx.open_table(HEADER)?;let meta=h.get(key(i).as_slice())?.unwrap();
    let len=usize::try_from(u64::from_be_bytes(meta.value()[8..].try_into()?))?;
    ensure!(len==SIZE,"unexpected value size");
    let t=tx.open_table(CHUNKS)?;let mut out=Vec::with_capacity(len);
    for j in 0..len.div_ceil(chunk){
        let v=t.get(chunk_key(i,j).as_slice())?.unwrap();
        ensure!(v.value().len()==(len-j*chunk).min(chunk),"chunk length mismatch");
        out.extend_from_slice(v.value());
    }
    Ok(out)
}
fn read_probe(db:&Database,chunk:usize)->Result<()>{
    let mut times=Vec::new();
    // 128 sequential snapshot reads, deterministic cyclic access, payload
    // reconstruction included; validation/generation outside timed span.
    for j in 0..128{
        let i=(j*7)%N;
        let expected=payload(i,1);
        let start=Instant::now();
        let actual=read_value(db,chunk,i)?;
        times.push(start.elapsed().as_secs_f64()*1000.0);
        ensure!(actual==expected,"read probe mismatch");
    }
    times.sort_by(f64::total_cmp);
    let mean=times.iter().sum::<f64>()/times.len() as f64;
    println!("layout_read chunk_bytes={chunk} count=128 mean_ms={mean:.6} p50_ms={:.6} p99_ms={:.6} max_ms={:.6}",times[63],times[126],times[127]);
    Ok(())
}
fn measure(path:&Path,chunk:usize,phase:&str,elapsed:f64)->Result<()>{
    let meta=fs::metadata(path)?;let allocated=meta.blocks()*512;
    let logical=(N*(SIZE+16)) as u64;
    println!("layout_probe chunk_bytes={chunk} phase={phase} records={N} logical_bytes={logical} allocated_bytes={allocated} apparent_bytes={} allocated_ratio={:.6} seconds={elapsed:.6}",meta.len(),allocated as f64/logical as f64);
    Ok(())
}
#[test]
fn compare_single_entry_and_chunked_layout()->Result<()>{
    let root=Temp(std::env::temp_dir().join(format!("rustcache-layout-probe-{}-{}",std::process::id(),rustcache_expiration::now_ms())));
    fs::create_dir(&root.0)?;
    for chunk in [0,240*1024,120*1024,60*1024]{
        let path=root.0.join(format!("layout-{chunk}.redb"));
        let db=Database::builder().set_cache_size(8*1024*1024).create(&path)?;
        let started=Instant::now();
        for i in 0..N{write(&db,chunk,i,0,true)?;}
        measure(&path,chunk,"initial",started.elapsed().as_secs_f64())?;
        verify(&db,chunk,0,0)?;
        let started=Instant::now();
        for i in 0..N{write(&db,chunk,i,1,true)?;}
        measure(&path,chunk,"overwrite",started.elapsed().as_secs_f64())?;
        write(&db,chunk,0,2,false)?;verify(&db,chunk,1,1)?;
        let started=Instant::now();
        for i in 0..N{update_expiry(&db,chunk,i,123456791,true)?;}
        measure(&path,chunk,"ttl_update",started.elapsed().as_secs_f64())?;
        verify(&db,chunk,1,2)?;
        update_expiry(&db,chunk,0,123456792,false)?;
        verify(&db,chunk,1,2)?;
        drop(db);
        let db=Database::builder().set_cache_size(8*1024*1024).open(&path)?;
        verify(&db,chunk,1,2)?;
        measure(&path,chunk,"reopen",0.0)?;
        read_probe(&db,chunk)?;
    } Ok(())
}
