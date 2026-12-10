mod command;
mod protocol;
mod storage;
mod metrics;
mod pressure;
mod frequency;
mod group;

use anyhow::{bail, Context, Result};
use bytes::BytesMut;
use protocol::{decode, Reply, MAX_FRAME};
use std::{env, sync::Arc, time::Duration};
use subtle::ConstantTimeEq;
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::{TcpListener, TcpStream}, sync::Semaphore, time::{timeout,timeout_at,Instant}};

const IO_TIMEOUT: Duration = Duration::from_secs(30);
// Admission reservation, not an RSS guarantee: includes frame, decoded payload and reply.
const CONNECTION_RESERVATION_MB: usize = 32;

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut term) => { tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {} } }
            Err(_) => { let _ = tokio::signal::ctrl_c().await; }
        }
    }
    #[cfg(not(unix))]
    { let _ = tokio::signal::ctrl_c().await; }
}

fn setting<T: std::str::FromStr>(name: &str, fallback: &str) -> Result<T> {
    env::var(name).unwrap_or_else(|_| fallback.to_owned()).parse().map_err(|_| anyhow::anyhow!("invalid {name}"))
}
async fn connection(mut socket: TcpStream, store: Arc<storage::Store>, work: Arc<Semaphore>, password: Option<Arc<Vec<u8>>>, frame_timeout:Duration, group:Option<group::Group>) -> Result<()> {
    socket.set_nodelay(true)?;
    let mut buffer = BytesMut::with_capacity(8192);
    let mut input = [0u8; 8192];
    let mut authorized = password.is_none();
    let mut frame_started:Option<Instant>=None;
    let mut client_name: Option<Vec<u8>> = None;
    let mut client_info: [Option<Vec<u8>>; 2] = [None,None];
    loop {
        let args = match decode(&mut buffer) {
            Ok(Some(a)) => {frame_started=None;a},
            Ok(None) => {
                if buffer.len() >= MAX_FRAME { bail!("frame limit exceeded"); }
                let limit = (MAX_FRAME-buffer.len()).min(input.len());
                let idle=Instant::now()+IO_TIMEOUT;
                let deadline=if buffer.is_empty(){idle}else{(*frame_started.get_or_insert_with(Instant::now)+frame_timeout).min(idle)};
                let n = timeout_at(deadline, socket.read(&mut input[..limit])).await??;
                if n == 0 { return Ok(()); }
                if buffer.is_empty(){frame_started=Some(Instant::now());}
                buffer.extend_from_slice(&input[..n]); continue;
            }
            Err(_) => { timeout(IO_TIMEOUT, socket.write_all(b"-ERR Protocol error\r\n")).await??; return Ok(()); }
        };
        let cmd = args[0].to_ascii_uppercase();
        let mut quit = false;
        let reply = if cmd == b"QUIT" && args.len()==1 { quit=true; Reply::Simple("OK".into()) }
        else if cmd == b"AUTH" {
            match (&password,args.as_slice()) {
                (Some(p), [_,candidate]) if candidate.len() <= 4096 && bool::from(p.as_slice().ct_eq(candidate.as_slice())) => { authorized=true; Reply::Simple("OK".into()) }
                (Some(_), [_,_]) => { authorized=false; Reply::Error("WRONGPASS invalid username-password pair".into()) }
                (None, [_,_]) => Reply::Error("ERR AUTH called without configured password".into()),
                _ => Reply::Error("ERR wrong number of arguments for AUTH".into()),
            }
        } else if !authorized { Reply::Error("NOAUTH Authentication required".into()) }
        else if cmd == b"CLIENT" {
            match args.as_slice() {
                [_,sub,name] if sub.eq_ignore_ascii_case(b"SETNAME") && name.len()<=256 && name.iter().all(|b| (33..=126).contains(b)) => { client_name=(!name.is_empty()).then(|| name.clone()); Reply::Simple("OK".into()) }
                [_,sub] if sub.eq_ignore_ascii_case(b"GETNAME") => Reply::Bulk(client_name.clone()),
                [_,sub,kind,value] if sub.eq_ignore_ascii_case(b"SETINFO") && value.len()<=256 && kind.eq_ignore_ascii_case(b"LIB-NAME") => {client_info[0]=Some(value.clone()); Reply::Simple("OK".into())},
                [_,sub,kind,value] if sub.eq_ignore_ascii_case(b"SETINFO") && value.len()<=256 && kind.eq_ignore_ascii_case(b"LIB-VER") => {client_info[1]=Some(value.clone()); Reply::Simple("OK".into())},
                _ => Reply::Error("ERR unsupported CLIENT subcommand or argument".into()),
            }
        } else if store.pressure.rejects(if cmd==b"PING" && args.len()>1 && args[1].len()>4096 {b"ECHO"} else {cmd.as_slice()}) {
            Reply::Error("BUSY memory pressure; retry later".into())
        } else if group.as_ref().is_some_and(|_|group::Group::eligible(&args)) {
            group.as_ref().expect("group enabled").submit(args).await
        } else {
            match work.clone().try_acquire_owned() {
                Ok(permit) => { let store=store.clone(); tokio::task::spawn_blocking(move || { let _permit=permit; command::execute(&store,&args) }).await? }
                Err(_) => Reply::Error("BUSY server overloaded".into()),
            }
        };
        timeout(IO_TIMEOUT,socket.write_all(&reply.encode())).await??;
        if quit { return Ok(()); }
        if buffer.is_empty() && buffer.capacity() > 64 * 1024 { buffer = BytesMut::with_capacity(8192); }
    }
}
#[tokio::main]
async fn main() -> Result<()> {
    let addr: std::net::SocketAddr=setting("RUSTCACHE_ADDR","127.0.0.1:6380")?;
    let path=env::var("RUSTCACHE_DB").unwrap_or_else(|_| "rustcache.redb".into());
    let args:Vec<_>=env::args().skip(1).collect();
    match args.as_slice() {
        []=>{},
        [flag] if flag=="--check"=>return storage::maintenance(&path,false),
        [flag] if flag=="--compact"=>return storage::maintenance(&path,true),
        _=>bail!("usage: rustcache [--check | --compact]"),
    }
    let page:usize=setting("RUSTCACHE_PAGE_CACHE_MB","64")?;
    let hot:u64=setting("RUSTCACHE_HOT_CACHE_MB","128")?;
    let mode=env::var("RUSTCACHE_MODE").unwrap_or_else(|_| "hybrid".into());
    let quota_mb:u64=setting("RUSTCACHE_LOGICAL_QUOTA_MB","102400")?;
    let physical_mb:u64=setting("RUSTCACHE_PHYSICAL_HIGH_WATER_MB","0")?;
    if physical_mb>u64::MAX/(1024*1024) {bail!("invalid physical high-water mark");}
    let (eviction,lfu)=match env::var("RUSTCACHE_DISK_EVICTION").unwrap_or_else(|_| "noeviction".into()).as_str() {
        "noeviction"=>(false,false), "allkeys-storage-order"=>(true,false),
        "allkeys-lfu-approx"=>(true,true), _=>bail!("invalid disk eviction policy")
    };
    let metrics_addr=env::var("RUSTCACHE_METRICS_ADDR").ok().filter(|s|!s.is_empty())
        .map(|s| s.parse::<std::net::SocketAddr>()).transpose()?;
    if metrics_addr.is_some_and(|a|!a.ip().is_loopback()) {bail!("metrics address must be loopback");}
    let cleanup_ms:u64=setting("RUSTCACHE_CLEANUP_MS","1000")?;
    let cleanup_batch:usize=setting("RUSTCACHE_CLEANUP_BATCH","256")?;
    if quota_mb==0 || quota_mb>u64::MAX/(1024*1024) || !(10..=60000).contains(&cleanup_ms) || !(1..=4096).contains(&cleanup_batch) {bail!("invalid storage limits");}
    let max_conn:usize=setting("RUSTCACHE_MAX_CONNECTIONS","128")?;
    let max_work:usize=setting("RUSTCACHE_MAX_WORK","32")?;
    let connection_budget:usize=setting("RUSTCACHE_CONNECTION_BUDGET_MB","4096")?;
    if connection_budget < CONNECTION_RESERVATION_MB || max_conn > connection_budget / CONNECTION_RESERVATION_MB {
        bail!("max connections exceed connection admission budget");
    }
    if !(1..=4096).contains(&max_conn) || !(1..=256).contains(&max_work) || !(1..=16384).contains(&page) || hot>16384 {bail!("invalid resource limits");}
    let hot=match mode.as_str(){"disk"=>0,"hybrid"=>hot,_=>bail!("mode must be disk or hybrid")};
    let password=env::var("RUSTCACHE_PASSWORD").ok().filter(|s| !s.is_empty()).map(|s| Arc::new(s.into_bytes()));
    if password.as_ref().is_some_and(|p| p.len()>4096) {bail!("password too long");}
    if !addr.ip().is_loopback() && password.is_none() {bail!("password required for non-loopback bind");}
    let frame_ms:u64=setting("RUSTCACHE_FRAME_TIMEOUT_MS","30000")?;
    if !(100..=120000).contains(&frame_ms) {bail!("invalid frame timeout");}
    let frame_timeout=Duration::from_millis(frame_ms);
    let high_mb:u64=setting("RUSTCACHE_MEMORY_HIGH_MB","0")?;
    let low_mb:u64=setting("RUSTCACHE_MEMORY_LOW_MB","0")?;
    let source=env::var_os("RUSTCACHE_MEMORY_SAMPLE_FILE").filter(|p|!p.is_empty()).map(std::path::PathBuf::from);
    let high=high_mb.checked_mul(1024*1024).context("invalid memory high threshold")?;
    let low=low_mb.checked_mul(1024*1024).context("invalid memory low threshold")?;
    let mut storage=storage::Store::open(&path,page*1024*1024,hot*1024*1024,quota_mb*1024*1024,physical_mb*1024*1024,eviction).context("open storage")?;
    if lfu {storage.frequency=Some(frequency::Frequency::new());}
    storage.pressure=pressure::Pressure::new(source,high,low)?;
    storage.pressure.sample().context("initial memory sample")?;
    let group_us:u64=setting("RUSTCACHE_GROUP_COMMIT_US","0")?;
    if group_us>10000 || (group_us>0 && (eviction || physical_mb!=0)) {bail!("group commit requires 1–10000 us, noeviction and disabled physical high-water");}
    let store=Arc::new(storage);
    let (group,group_task)=if group_us>0 {let (g,t)=group::Group::start(store.clone(),Duration::from_micros(group_us));(Some(g),Some(t))}else{(None,None)};
    let pressure_task=if store.pressure.enabled(){
        let store=store.clone();
        Some(tokio::spawn(async move{
            let mut tick=tokio::time::interval(Duration::from_millis(250));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {tick.tick().await;let s=store.clone();
                if let Err(e)=tokio::task::spawn_blocking(move||s.pressure.sample()).await {eprintln!("memory sampling task failed: {e}");break;}
            }
        }))
    }else{None};
    let work=Arc::new(Semaphore::new(max_work)); let slots=Arc::new(Semaphore::new(max_conn));
    let listener=TcpListener::bind(addr).await?;
    let metrics_task=if let Some(addr)=metrics_addr {
        let listener=TcpListener::bind(addr).await.context("bind metrics")?;
        Some(tokio::spawn(metrics::serve(listener,store.clone(),work.clone())))
    } else {None};
    let cleanup_store=store.clone(); let cleanup_work=work.clone();
    let cleaner=tokio::spawn(async move {
        let mut ticker=tokio::time::interval(Duration::from_millis(cleanup_ms));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop { ticker.tick().await; if let Ok(permit)=cleanup_work.clone().try_acquire_owned() {
            let db=cleanup_store.clone();
            match tokio::task::spawn_blocking(move || {let _permit=permit; db.cleanup_expired(cleanup_batch)}).await {
                Ok(Ok(_))=>{}, Ok(Err(e))=>eprintln!("ttl cleanup failed: {e}"), Err(e)=>eprintln!("ttl task failed: {e}")
            }
        }}
    });
    let mut clients=tokio::task::JoinSet::new();
    eprintln!("rustcache listening on {addr} ({mode})");
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            result=listener.accept()=>{
                let (socket,_)=result?;
                if let Ok(slot)=slots.clone().try_acquire_owned(){
                    let (store,work,password,group)=(store.clone(),work.clone(),password.clone(),group.clone());
                    clients.spawn(async move {let _slot=slot; if let Err(e)=connection(socket,store,work,password,frame_timeout,group).await {eprintln!("connection closed: {e}");}});
                }
            }
            _=clients.join_next(), if !clients.is_empty()=>{},
            _=&mut shutdown=>break,
        }
    }
    if let Some(task)=pressure_task {task.abort();let _=task.await;}
    if let Some(task)=metrics_task {task.abort(); let _=task.await;}
    cleaner.abort();
    let _ = cleaner.await;
    drop(listener);
    if timeout(Duration::from_secs(5),async {while clients.join_next().await.is_some() {}}).await.is_err() {clients.abort_all(); while clients.join_next().await.is_some() {}}
    // Closing the last sender drains admitted writes before exiting.
    drop(group);
    if let Some(task)=group_task {task.await?;}
    Ok(())
}
