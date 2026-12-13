//! Real subprocess crashes at controlled transaction boundaries. No production
//! fault hooks, sleeps or environment-based crash switches in the server.
#![cfg(unix)]
use anyhow::{anyhow,bail,Result};
use rustcache_disk::Disk;
use rustcache_storage::{Backend,Entry,Integrity,Stage,Transaction,Mutations};
use std::{path::{Path,PathBuf},process::{Command,Stdio,Child},time::{Duration,Instant,SystemTime,UNIX_EPOCH}};
const OLD_TTL:u64=4_000_000_000_000;
const NEW_TTL:u64=4_000_000_060_000;
const QUOTA:u64=16*1024*1024;
fn entry(value:&[u8],ttl:u64)->Result<Entry>{
    let mut raw=ttl.to_be_bytes().to_vec();raw.extend_from_slice(value);Entry::decode(&raw)
}
fn open(path:&Path)->Result<Disk>{Disk::open(path.to_str().ok_or_else(||anyhow!("invalid path"))?,8*1024*1024)}
fn seed(path:&Path)->Result<()> {
    let db=open(path)?;
    let tx=db.begin()?;
    let changes=Mutations::from([(b"a".to_vec(),Some(entry(b"old-a",OLD_TTL)?)),
        (b"b".to_vec(),Some(entry(b"old-b",0)?)),(b"delete".to_vec(),Some(entry(b"old",OLD_TTL)?))]);
    assert_eq!(tx.stage(QUOTA,&changes)?,Stage::Applied);tx.commit()?;
    assert_eq!(db.verify()?,Integrity{entries:3,ttl_entries:2,logical_bytes:45});Ok(())
}
// Only the test executable recognizes these env vars. Running this test
// normally is a no-op; parent invokes the exact child fixture in isolation.
#[test]
fn crash_child_fixture()->Result<()> {
    let Some(root)=std::env::var_os("RUSTCACHE_TEST_CRASH_ROOT") else{return Ok(());};
    let root=PathBuf::from(root);
    let mode=std::env::var("RUSTCACHE_TEST_CRASH_MODE")?;
    let db=open(&root.join("db.redb"))?;
    let tx=db.begin()?;
    let large=vec![0xa5;1024*1024];
    let first=Mutations::from([(b"a".to_vec(),Some(entry(&large,0)?)),
        (b"b".to_vec(),Some(entry(b"new-b",NEW_TTL)?)),(b"delete".to_vec(),None)]);
    assert_eq!(tx.stage(QUOTA,&first)?,Stage::Applied);
    // Mimic a group with repeated keys and an independently rejected request.
    let reject=Mutations::from([(b"reject".to_vec(),Some(entry(b"no",0)?))]);
    assert_eq!(tx.stage(1,&reject)?,Stage::QuotaRejected);
    let last=Mutations::from([(b"b".to_vec(),Some(entry(b"last-b",NEW_TTL)?)),
        (b"new".to_vec(),Some(entry(b"new",0)?))]);
    assert_eq!(tx.stage(QUOTA,&last)?,Stage::Applied);
    let _uncommitted=match mode.as_str(){
        "staged"=>Some(tx),
        "committed"=>{tx.commit()?;None},
        _=>bail!("unknown crash phase")
    };
    // The staged branch must retain the live transaction until killed.
    // Publish a phase marker only after all prior work completed.
    std::fs::write(root.join("ready"),mode.as_bytes())?;
    loop {std::thread::sleep(Duration::from_secs(1));}
}
struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self){let _=self.0.kill();let _=self.0.wait();}
}
struct Scratch(PathBuf);
impl Drop for Scratch{fn drop(&mut self){let _=std::fs::remove_dir_all(&self.0);}}
fn run(mode:&str)->Result<()>{
    let stamp=SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let root=Scratch(std::env::temp_dir().join(format!("rustcache-crash-{}-{stamp}-{mode}",std::process::id())));
    std::fs::create_dir(&root.0)?;
    let path=root.0.join("db.redb");seed(&path)?;
    let mut child=ChildGuard(Command::new(std::env::current_exe()?)
        .args(["--exact","crash_child_fixture","--nocapture"])
        .env("RUSTCACHE_TEST_CRASH_ROOT",&root.0).env("RUSTCACHE_TEST_CRASH_MODE",mode)
        .stdout(Stdio::null()).stderr(Stdio::inherit()).spawn()?);
    let deadline=Instant::now()+Duration::from_secs(30);
    loop{
        if let Some(status)=child.0.try_wait()?{bail!("child exited before crash boundary: {status}");}
        if std::fs::read(root.0.join("ready")).ok().as_deref()==Some(mode.as_bytes()){break;}
        if Instant::now()>=deadline{bail!("child crash boundary timeout");}
        std::thread::sleep(Duration::from_millis(10));
    }
    child.0.kill()?;
    let status=child.0.wait()?;
    use std::os::unix::process::ExitStatusExt;
    assert_eq!(status.signal(),Some(9));
    let db=open(&path)?;
    let a=db.read(b"a")?.expect("a retained");
    let b=db.read(b"b")?.expect("b retained");
    assert!(db.read(b"reject")?.is_none());
    if mode=="staged"{
        assert_eq!(a.value.as_ref(),b"old-a");assert_eq!(a.expires_ms,Some(OLD_TTL));
        assert_eq!(b.value.as_ref(),b"old-b");assert_eq!(b.expires_ms,None);
        assert!(db.read(b"delete")?.is_some());assert!(db.read(b"new")?.is_none());
        assert_eq!(db.verify()?,Integrity{entries:3,ttl_entries:2,logical_bytes:45});
    }else{
        assert_eq!(a.value.as_ref(),vec![0xa5;1024*1024].as_slice());assert_eq!(a.expires_ms,None);
        assert_eq!(b.value.as_ref(),b"last-b");assert_eq!(b.expires_ms,Some(NEW_TTL));
        assert!(db.read(b"delete")?.is_none());assert_eq!(db.read(b"new")?.unwrap().value.as_ref(),b"new");
        assert_eq!(db.verify()?,Integrity{entries:3,ttl_entries:1,logical_bytes:1024*1024+38});
    }
    drop(db);
    println!("crash_boundary={mode} signal=9 integrity=ok");
    Ok(())
}
#[test]
fn staged_transaction_is_rolled_back_after_sigkill()->Result<()>{run("staged")}
#[test]
fn committed_transaction_survives_sigkill_before_ack()->Result<()>{run("committed")}
