//! Controlled V2 process-kill tests. Not a power-loss or mid-fsync claim.
#![cfg(all(unix,feature="experimental-v2"))]
use anyhow::{bail,Result};
use rustcache_disk::experimental_v2::ExperimentalDisk;
use rustcache_storage::{Backend,Entry,Integrity,Mutations,Stage,Transaction};
use std::{collections::BTreeMap,path::{Path,PathBuf},process::{Child,Command,Stdio},
    time::{Duration,Instant,SystemTime,UNIX_EPOCH}};
const QUOTA:u64=16*1024*1024;
const CACHE:usize=8*1024*1024;
const OLD:u64=4_000_000_000_000;
const NEW:u64=OLD+60_000;
const BINARY:&[u8]=b"\x00\xffbinary\x00";
type Model=BTreeMap<Vec<u8>,Entry>;

fn entry(size:usize,byte:u8,expiry:u64)->Result<Entry>{
    let mut raw=expiry.to_be_bytes().to_vec();raw.resize(8+size,byte);Entry::decode(&raw)
}
fn original(chunk:usize)->Result<Model>{
    Ok(Model::from([
        (BINARY.to_vec(),entry(2*chunk+7,17,OLD)?),
        (b"grow".to_vec(),entry(1024,18,0)?),
        (b"renew".to_vec(),entry(chunk+1,19,OLD)?),
        (b"expired".to_vec(),entry(chunk+3,20,OLD)?),
        (b"anchor".to_vec(),entry(11,21,0)?),
        (b"inline".to_vec(),entry(1024,31,0)?),
    ]))
}
fn final_model(chunk:usize)->Result<Model>{
    let mut model=original(chunk)?;
    model.insert(BINARY.to_vec(),entry(1024,22,NEW)?);
    model.insert(b"grow".to_vec(),entry(chunk*2+1,23,NEW)?);
    model.insert(b"renew".to_vec(),entry(chunk+1,19,NEW)?);
    model.remove(b"expired".as_slice());
    model.insert(b"new".to_vec(),entry(0,0,0)?);
    model.insert(b"inline".to_vec(),entry(1024,33,0)?);
    model.insert(b"inline-new".to_vec(),entry(0,0,0)?);
    Ok(model)
}
fn assert_model(db:&ExperimentalDisk,model:&Model)->Result<()>{
    let logical=model.iter().map(|(k,v)|v.size(k)).sum::<u64>();
    let mut expiries=model.iter().filter_map(|(k,v)|v.expires_ms.map(|ts|(ts,k.clone())))
        .collect::<Vec<_>>();
    expiries.sort();
    assert_eq!(db.verify()?,Integrity{entries:model.len() as u64,
        ttl_entries:expiries.len() as u64,logical_bytes:logical});
    assert_eq!(db.logical_bytes()?,logical);
    assert_eq!(db.expiry_candidates(NEW,4096)?,expiries);
    for (k,want) in model{
        let got=db.read(k)?.expect("expected entry");
        assert_eq!(got.value,want.value);
        assert_eq!(got.expires_ms,want.expires_ms);
        let meta=db.read_meta(k)?.expect("expected metadata");
        assert_eq!(meta.logical_bytes,want.size(k));
        assert_eq!(meta.expires_ms,want.expires_ms);
        if let Some(ts)=want.expires_ms{
            assert_eq!(db.read_live(k,ts-1)?.unwrap().value,want.value);
            assert!(db.read_live(k,ts)?.is_none());
        }
    }
    for k in [BINARY,b"grow",b"renew",b"expired",b"anchor",b"new",b"reject",b"inline",b"inline-new",b"inline-reject"]{
        assert_eq!(db.read(k)?.is_some(),model.contains_key(k));
    }
    let keys=[BINARY,b"grow",BINARY,b"reject"];
    let rows=db.read_live_many(&keys,OLD-1,QUOTA as usize)?;
    for (key,got) in keys.iter().zip(rows){
        match (model.get(*key),got){
            (Some(want),Some(got))=>{assert_eq!(got.value,want.value);assert_eq!(got.expires_ms,want.expires_ms);}
            (None,None)=>(),
            _=>bail!("inconsistent snapshot"),
        }
    }
    Ok(())
}

// This test-only child is never invoked by production code. The marker is
// emitted only after the selected deterministic transaction boundary.
#[test]
fn v2_crash_child_fixture()->Result<()>{
    let Some(root)=std::env::var_os("RUSTCACHE_TEST_V2_TX_ROOT") else{return Ok(());};
    let root=PathBuf::from(root);
    let phase=std::env::var("RUSTCACHE_TEST_V2_TX_PHASE")?;
    let db=ExperimentalDisk::open(&root.join("db.redb"),CACHE)?;
    let chunk=db.chunk_size();
    let tx=db.begin()?;
    let first=Mutations::from([
        (BINARY.to_vec(),Some(entry(1024,22,NEW)?)),
        (b"grow".to_vec(),Some(entry(2*chunk+1,23,NEW)?)),
        (b"new".to_vec(),Some(entry(0,0,0)?)),
    ]);
    assert_eq!(Transaction::stage(&tx,QUOTA,&first)?,Stage::Applied);
    // Exercise the new stage_entry path, not only general batch staging.
    assert_eq!(Transaction::stage_entry(&tx,QUOTA,b"inline",&entry(1024,32,0)?)?,Stage::Applied);
    assert_eq!(Transaction::stage_entry(&tx,QUOTA,b"inline",&entry(1024,33,0)?)?,Stage::Applied);
    assert_eq!(Transaction::stage_entry(&tx,QUOTA,b"inline-new",&entry(0,0,0)?)?,Stage::Applied);
    assert_eq!(Transaction::stage_entry(&tx,1,b"inline-reject",&entry(1,34,0)?)?,Stage::QuotaRejected);
    let reject=Mutations::from([(b"reject".to_vec(),Some(entry(4096,24,0)?))]);
    assert_eq!(Transaction::stage(&tx,1,&reject)?,Stage::QuotaRejected);
    assert!(tx.change_expiry(b"renew",(OLD,chunk+1),NEW)?);
    // Repeated stale candidates may not delete renewed values. Prune a
    // different expired chunked record and verify the writer result.
    let (deleted,dirty)=Transaction::prune_expired(&tx,QUOTA,
        &[(OLD,b"renew".to_vec()),(OLD,b"expired".to_vec()),(OLD,b"expired".to_vec())],OLD)?;
    assert!(dirty);assert_eq!(deleted,vec![b"expired".to_vec()]);
    // Readers must not see any staged payload or TTL changes.
    assert_model(&db,&original(chunk)?)?;
    let _live=match phase.as_str(){
        "staged"=>Some(tx),
        "committed"=>{tx.commit()?;None},
        "poisoned"=>{
            assert!(Transaction::stage_entry(&tx,QUOTA,&vec![0;4097],&entry(1,35,0)?).is_err());
            assert!(tx.commit().is_err());None
        }
        _=>bail!("unknown V2 crash phase"),
    };
    std::fs::write(root.join("ready"),phase.as_bytes())?;
    loop{std::thread::sleep(Duration::from_secs(1));}
}

struct Scratch(PathBuf);
impl Drop for Scratch{fn drop(&mut self){let _=std::fs::remove_dir_all(&self.0);}}
struct ChildGuard(Child);
impl Drop for ChildGuard{fn drop(&mut self){
    // Never signal a reaped child or a reused PID.
    if matches!(self.0.try_wait(),Ok(None)){let _=self.0.kill();let _=self.0.wait();}
}}
fn run(chunk:usize,phase:&str)->Result<()>{
    let stamp=SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let root=Scratch(std::env::temp_dir().join(format!("rustcache-v2-tx-{}-{stamp}-{chunk}-{phase}",std::process::id())));
    std::fs::create_dir(&root.0)?;
    let path=root.0.join("db.redb");
    let initial=original(chunk)?;
    {
        let db=ExperimentalDisk::create(&path,CACHE,chunk)?;
        let tx=db.begin()?;
        let changes=initial.iter().map(|(k,v)|(k.clone(),Some(v.clone()))).collect::<Mutations>();
        assert_eq!(Transaction::stage(&tx,QUOTA,&changes)?,Stage::Applied);
        tx.commit()?;
        assert_model(&db,&initial)?;
    }
    let mut child=ChildGuard(Command::new(std::env::current_exe()?)
        .args(["--exact","v2_crash_child_fixture","--nocapture"])
        .env("RUSTCACHE_TEST_V2_TX_ROOT",&root.0)
        .env("RUSTCACHE_TEST_V2_TX_PHASE",phase)
        .stdout(Stdio::null()).stderr(Stdio::inherit()).spawn()?);
    let deadline=Instant::now()+Duration::from_secs(30);
    loop{
        if let Some(status)=child.0.try_wait()?{bail!("V2 child exited before checkpoint: {status}");}
        if std::fs::read(root.0.join("ready")).ok().as_deref()==Some(phase.as_bytes()){break;}
        if Instant::now()>=deadline{bail!("V2 crash checkpoint timeout");}
        std::thread::sleep(Duration::from_millis(10));
    }
    child.0.kill()?;
    use std::os::unix::process::ExitStatusExt;
    assert_eq!(child.0.wait()?.signal(),Some(9));
    let mut expected=if phase=="committed"{final_model(chunk)?}else{initial};
    {
        let db=ExperimentalDisk::open(&path,CACHE)?;
        assert_eq!(db.chunk_size(),chunk);
        assert_model(&db,&expected)?;
        // Ensure the recovered writer is usable and that a subsequent
        // durable write does not resurrect a torn header/chunk/TTL index.
        let recovered=entry(chunk+11,25,NEW)?;
        let tx=db.begin()?;
        assert_eq!(Transaction::stage_entry(&tx,QUOTA,b"recovered",&recovered)?,Stage::Applied);
        tx.commit()?;
        expected.insert(b"recovered".to_vec(),recovered);
        assert_model(&db,&expected)?;
    }
    let db=ExperimentalDisk::open(&path,CACHE)?;
    assert_model(&db,&expected)?;
    println!("v2_crash_boundary={phase} chunk_bytes={chunk} signal=9 integrity=ok recovery_write=ok");
    Ok(())
}
#[test]
fn v2_staged_transaction_rolls_back()->Result<()>{
    for chunk in [60*1024,120*1024,240*1024]{run(chunk,"staged")?;}Ok(())
}
#[test]
fn v2_committed_transaction_survives_before_ack()->Result<()>{
    for chunk in [60*1024,120*1024,240*1024]{run(chunk,"committed")?;}Ok(())
}
#[test]
fn v2_poisoned_transaction_cannot_commit()->Result<()>{
    for chunk in [60*1024,120*1024,240*1024]{run(chunk,"poisoned")?;}Ok(())
}
