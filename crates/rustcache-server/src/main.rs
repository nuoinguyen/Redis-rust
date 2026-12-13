use anyhow::{bail,Context,Result};
use std::{env,sync::Arc,time::Duration};
use tokio::{net::TcpListener,sync::{Semaphore,watch,OwnedSemaphorePermit},time::timeout};
use rustcache_hybrid::{Backend,Store};
use rustcache_memory::{Frequency,Pressure};
use rustcache_core::{Group,Collection};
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

#[cfg(all(target_os="linux",feature="experimental-v2"))]
mod runtime_probe;

mod healthcheck;

fn main() -> Result<()> {
    // The probe must not load service configuration, open the database,
    // read authentication secrets or start the normal server runtime.
    let mut probe_args=env::args_os().skip(1);
    if probe_args.next().as_deref()==Some(std::ffi::OsStr::new("--healthcheck")){
        let kind=probe_args.next().context("healthcheck requires live or ready")?;
        let addr=probe_args.next().context("healthcheck requires loopback address")?;
        if probe_args.next().is_some(){bail!("healthcheck accepts exactly two arguments");}
        return healthcheck::run(kind.to_str().context("invalid healthcheck kind")?,addr.to_str().context("invalid healthcheck address")?);
    }
    #[cfg(all(target_os="linux",feature="experimental-v2"))]
    {
        let mut args=env::args_os().skip(1);
        if args.next().as_deref()==Some(std::ffi::OsStr::new("--runtime-probe")){
            let probe=args.next().context("runtime probe requires one operation")?;
            if args.next().is_some(){bail!("runtime probe accepts one operation");}
            return runtime_probe::run(probe.to_str().context("invalid probe operation")?);
        }
    }
    app()
}

#[tokio::main]
async fn app() -> Result<()> {
    let loader=rustcache_config::Loader::load()?;
    let path=loader.path()?;
    let format=loader.storage_format()?;
    let page_bytes=loader.page_cache_mb()?*1024*1024;
    let args:Vec<_>=env::args().skip(1).collect();
    #[cfg(not(feature="experimental-v2"))]
    if format=="v2"{bail!("V2 requires an experimental-v2 build");}
    if !args.is_empty(){
        if format=="v1"{
            match args.as_slice(){
                [flag] if flag=="--check"=>return rustcache_disk::maintenance(&path,false,page_bytes),
                [flag] if flag=="--compact"=>return rustcache_disk::maintenance(&path,true,page_bytes),
                [flag] if flag=="--storage-stats"=>return rustcache_disk::storage_stats(&path,page_bytes),
                _=>bail!("V1 usage: rustcache [--check | --compact | --storage-stats]"),
            }
        }
        #[cfg(feature="experimental-v2")]
        {
            use rustcache_disk::experimental_v2 as v2;
            use std::path::Path;
            let db=Path::new(&path);
            match args.as_slice(){
                [flag] if flag=="--init-v2"=>{drop(v2::ExperimentalDisk::create(db,page_bytes,loader.v2_chunk_bytes()?)?);return Ok(());}
                [flag] if flag=="--check"||flag=="--storage-stats"=>{
                    let s=v2::inspect_storage(db,page_bytes)?;
                    println!("storage_format_version=2 maintenance_page_cache_configured_bytes={page_bytes}");
                    println!("integrity=ok entries={} ttl_entries={} logical_bytes={} file_bytes={} allocated_file_bytes={:?} fragmented_bytes={}",s.integrity.entries,s.integrity.ttl_entries,s.integrity.logical_bytes,s.file_bytes,s.allocated_file_bytes,s.fragmented_bytes);
                    return Ok(());
                }
                [flag] if flag=="--compact"=>{
                    let r=v2::compact_offline(db,page_bytes)?;
                    println!("integrity=ok compacted={} content_verified={} file_before_bytes={} file_after_bytes={} allocated_before={:?} allocated_after={:?}",r.compacted,r.content_verified,r.before.file_bytes,r.after.file_bytes,r.before.allocated_file_bytes,r.after.allocated_file_bytes);
                    return Ok(());
                }
                #[cfg(unix)]
                [flag,destination] if flag=="--migrate-v2"=>{
                    let r=v2::migrate_v1(db,Path::new(destination),page_bytes,loader.v2_chunk_bytes()?,loader.logical_quota_bytes()?)?;
                    println!("migration=ok entries={} ttl_entries={} logical_bytes={}",r.entries,r.ttl_entries,r.logical_bytes);
                    return Ok(());
                }
                _=>bail!("V2 usage: rustcache [--init-v2 | --migrate-v2 DEST | --check | --compact | --storage-stats]"),
            }
        }
    }
    let settings=loader.settings()?;
    let args=(&settings.path,settings.page*1024*1024,settings.hot*1024*1024,settings.quota_mb*1024*1024,settings.physical_mb*1024*1024,settings.eviction);
    if format=="v1"{
        let storage=Store::open(args.0,args.1,args.2,args.3,args.4,args.5).context("open V1 storage")?;
        return serve(settings,storage,"v1").await;
    }
    #[cfg(feature="experimental-v2")]
    {
        let storage=Store::open_v2(args.0,args.1,args.2,args.3,args.4,args.5).context("open V2 storage")?;
        return serve(settings,storage,"v2").await;
    }
    #[cfg(not(feature="experimental-v2"))]
    bail!("V2 requires an experimental-v2 build")
}

// Poll a configured background task without consuming its handle on
// cancellation of this select branch. Disabled services never wake it.
async fn wait_worker<T>(task:&mut Option<tokio::task::JoinHandle<T>>)->std::result::Result<T,tokio::task::JoinError>{
    match task{Some(task)=>task.await,None=>std::future::pending().await}
}
fn unexpected_worker_exit(name:&str,result:std::result::Result<(),tokio::task::JoinError>)->anyhow::Error{
    match result{
        Ok(())=>anyhow::anyhow!("{name} worker exited unexpectedly; restart and verify service"),
        Err(e)=>anyhow::anyhow!("{name} worker failed: {e}; restart and verify service"),
    }
}

// Non-cooperative service workers are deliberately cancelled during
// shutdown. A previously completed worker or panic is NOT cancellation.
// Check the join result even when abort races a natural exit.
async fn stop_service_worker(name:&str,task:Option<tokio::task::JoinHandle<()>>)->Result<()>{
    let Some(task)=task else{return Ok(());};
    task.abort();
    match task.await{
        Err(e) if e.is_cancelled()=>Ok(()),
        result=>Err(unexpected_worker_exit(name,result)),
    }
}

// Own the connection slot and its accounting together. Construct before
// spawning so even cancellation before the task's first poll is counted.
struct ConnectionLease<B:Backend>{
    store:Arc<Store<B>>,
    _permit:OwnedSemaphorePermit,
}
impl<B:Backend> ConnectionLease<B>{
    fn acquire(store:Arc<Store<B>>,slots:&Arc<Semaphore>)->Option<Self>{
        match slots.clone().try_acquire_owned(){
            Ok(permit)=>{store.note_connection_acquire();Some(Self{store,_permit:permit})}
            Err(_)=>{store.note_connection_rejection();None}
        }
    }
}
impl<B:Backend> Drop for ConnectionLease<B>{
    fn drop(&mut self){
        // Update before permit field drops and another connection can enter.
        self.store.note_connection_release();
    }
}

fn group_worker_result(result:std::result::Result<std::result::Result<(),&'static str>,tokio::task::JoinError>)->Result<()>{
    result.map_err(anyhow::Error::from)?.map_err(|reason|anyhow::anyhow!("{reason}"))
}

// Keep the future pinned across select iterations. Even an idle service
// with no clients and group commit disabled must notice fatal storage state.
async fn wait_storage_failure<B:Backend>(store:&Store<B>)->&'static str{
    let mut tick=tokio::time::interval(Duration::from_millis(250));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop{
        tick.tick().await;
        if let Some(reason)=store.storage_failure_reason(){return reason;}
    }
}

async fn serve<B:Backend+'static>(settings:rustcache_config::Settings,mut storage:Store<B>,format:&str)->Result<()>{
    let rustcache_config::Settings{addr,cache_entry_limit,cache_write_allocate,mode,disk_reserve_bytes,lfu,metrics_addr,cleanup_ms,cleanup_batch,max_conn,max_work,password,frame_timeout,response_timeout,source,high,low,group_us,group_adaptive,active_slots,planned_memory_mb,memory_budget_mb,auth_max_failures,..}=settings;
    storage.configure_disk_reserve(disk_reserve_bytes)?;
    storage.configure_cache_entry_limit(cache_entry_limit);
    storage.configure_cache_write_allocate(cache_write_allocate);
    if lfu {storage.frequency=Some(Frequency::new());}
    storage.pressure=Pressure::new(source,high,low)?;
    storage.sample_pressure().context("initial memory sample")?;
    storage.configure_request_budget(active_slots,planned_memory_mb,memory_budget_mb);
    storage.configure_connection_limit(max_conn);
    // Bind all listeners before spawning workers; a failed bind must not
    // leave a partially started service behind.
    let listener=TcpListener::bind(addr).await?;
    let monitoring=if let Some(addr)=metrics_addr{
        Some(TcpListener::bind(addr).await.context("bind metrics")?)
    }else{None};
    let (stop,stop_rx)=watch::channel(false);
    let store=Arc::new(storage);
    let request_budget=Arc::new(rustcache_network::RequestBudget::new(store.clone(),active_slots));
    let (group,mut group_task)=if group_us>0 {let (g,t)=Group::start(store.clone(),if group_adaptive{Collection::Adaptive}else{Collection::Fixed(Duration::from_micros(group_us))});(Some(g),Some(t))}else{(None,None)};
    let mut pressure_task=if store.pressure.enabled(){
        let store=store.clone();let mut stopping=stop_rx.clone();
        Some(tokio::spawn(async move{
            let mut tick=tokio::time::interval(Duration::from_millis(250));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select!{biased;
                    _=stopping.wait_for(|v|*v)=>break,
                    _=tick.tick()=>{},
                }
                let s=store.clone();
                match tokio::task::spawn_blocking(move||s.sample_pressure()).await {
                    Ok(Ok(()))=>{},
                    Ok(Err(e))=>eprintln!("memory sample failed: {e}"),
                    Err(e)=>{
                        // A panic/cancellation must not leave the last healthy
                        // reading active indefinitely. Fail closed until restart.
                        // Run cache invalidation off the async executor as usual.
                        let failed=store.clone();
                        if let Err(err)=tokio::task::spawn_blocking(move||failed.invalidate_pressure_sample()).await{
                            // Even if the L1 sweep panics, refuse admissions.
                            store.pressure.invalidate_sample();
                            eprintln!("memory pressure invalidation failed: {err}");
                        }
                        eprintln!("memory sampling task failed; restart required: {e}");
                        return Err("memory sampling task failed");
                    }
                }
            }
            Ok(())
        }))
    }else{None};
    let work=Arc::new(Semaphore::new(max_work)); let slots=Arc::new(Semaphore::new(max_conn));
    let mut metrics_task=if let Some(listener)=monitoring {
        Some(tokio::spawn(rustcache_metrics::serve(listener,{let store=store.clone(); Arc::new(move||store.prometheus())},{let store=store.clone();Arc::new(move||store.readiness())},work.clone())))
    } else {None};
    let mut cleaner=Some(rustcache_expiration::start_cleaner_with_shutdown({let store=store.clone();move |limit|store.cleanup_expired(limit)},work.clone(),Duration::from_millis(cleanup_ms),cleanup_batch,stop_rx.clone()));
    let mut clients=tokio::task::JoinSet::new();
    eprintln!("rustcache listening on {addr} ({mode}, storage={format})");
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    let storage_failure=wait_storage_failure(store.as_ref());
    tokio::pin!(storage_failure);
    let accept_result:Result<()>=loop {
        // Avoid accepting another connection after an observed failure,
        // while the independent tick wakes a completely idle accept loop.
        if let Some(reason)=store.storage_failure_reason(){break Err(anyhow::anyhow!("{reason}; restart and verify database"));}
        tokio::select! {
            biased;
            reason=&mut storage_failure=>break Err(anyhow::anyhow!("{reason}; restart and verify database")),
            // A configured worker is part of the service contract. A
            // completed handle is consumed exactly once; shutdown must not
            // poll it again. Prioritize failures over accepting new clients.
            r=wait_worker(&mut group_task)=>{
                group_task=None;
                break Err(match group_worker_result(r){
                    Ok(())=>unexpected_worker_exit("group commit",Ok(())),
                    Err(e)=>e.context("group commit worker failed"),
                });
            }
            r=wait_worker(&mut pressure_task)=>{
                pressure_task=None;
                break Err(match group_worker_result(r){
                    Ok(())=>unexpected_worker_exit("memory pressure",Ok(())),
                    Err(e)=>e.context("memory pressure worker failed"),
                });
            }
            r=wait_worker(&mut metrics_task)=>{metrics_task=None;break Err(unexpected_worker_exit("monitoring",r));}
            r=wait_worker(&mut cleaner)=>{
                cleaner=None;
                break Err(match group_worker_result(r){
                    Ok(())=>unexpected_worker_exit("TTL cleanup",Ok(())),
                    Err(e)=>e.context("TTL cleanup worker failed"),
                });
            }
            // Do not turn a simultaneously ready fatal worker exit into
            // a successful operator shutdown.
            _=&mut shutdown=>break Ok(()),
            result=clients.join_next(), if !clients.is_empty()=>{
                if let Some(Err(e))=result{eprintln!("client task failed: {e}");}
            }
            result=listener.accept()=>{
                let (socket,_)=match result{Ok(v)=>v,Err(e)=>break Err(e.into())};
                if let Some(slot)=ConnectionLease::acquire(store.clone(),&slots){
                    let (store,work,password,group,budget)=(store.clone(),work.clone(),password.clone(),group.clone(),request_budget.clone());
                    let stopping=stop_rx.clone();
                    clients.spawn(async move {let _slot=slot; if let Err(e)=rustcache_network::connection_with_shutdown(socket,store,work,password,frame_timeout,response_timeout,group,budget,auth_max_failures,stopping).await {eprintln!("connection closed: {e}");}});
                }
            }
        }
    };
    drop(listener);
    // Publish shutdown before waiting for any work. Idle clients wake up;
    // admitted commands may finish, but buffered new frames are discarded.
    stop.send_replace(true);
    let monitoring_result=stop_service_worker("monitoring",metrics_task).await;
    // Unlike the HTTP listener, the cleaner owns a blocking transaction
    // result. Join cooperatively so shutdown cannot hide a late panic.
    let cleaner_result=if let Some(task)=cleaner{group_worker_result(task.await)}else{Ok(())};
    if timeout(Duration::from_secs(5),async {while clients.join_next().await.is_some() {}}).await.is_err() {clients.abort_all(); while clients.join_next().await.is_some() {}}
    // Closing the last sender drains admitted writes before exiting.
    drop(group);
    let group_result=if let Some(task)=group_task {group_worker_result(task.await)}else{Ok(())};
    // Dropping an async waiter cannot cancel started spawn_blocking work.
    // Wait for every command/cleaner/metrics permit after producers stop.
    // No arbitrary timeout can safely promise those writes have finished.
    let _drained=work.acquire_many(max_work as u32).await.context("drain storage workers")?;
    // Pressure sampling has no shared work permit: stop cooperatively and
    // join after its current blocking sample/invalidation has finished.
    let pressure_result=if let Some(task)=pressure_task {group_worker_result(task.await)}else{Ok(())};
    // Preserve the original service failure even if draining also fails.
    accept_result?;
    group_result?;
    pressure_result?;
    monitoring_result?;
    cleaner_result?;
    if let Some(reason)=store.storage_failure_reason(){bail!("{reason} at shutdown; verify database before restart");}
    Ok(())
}

#[cfg(test)]
mod lifecycle_tests{
    use super::*;
    // Exercise the real store and scheduler together, not a mock cleanup.
    async fn saturated_ttl_quota_contract<B:Backend+'static>(open:impl Fn()->Result<Store<B>>)->Result<()>{
        let old=vec![42u8;180];
        let new=vec![91u8;180];
        let store=Arc::new(open()?);
        store.mset(&[b"expired".as_slice(),old.as_slice()])?;
        store.mset(&[b"live".as_slice(),b"keep".as_slice()])?;
        store.apply_meta(b"expired",|_,_|Ok(rustcache_hybrid::Change::SetExpiry(Some(1),())))?;
        assert!(store.inspect(b"expired",|e,_|Ok(e.is_none()))?);
        assert!(store.mset(&[b"new".as_slice(),new.as_slice()]).unwrap_err().to_string().contains("quota"));
        let work=Arc::new(Semaphore::new(1));
        let busy=work.clone().acquire_owned().await?;
        let (stop,rx)=watch::channel(false);
        let (done_tx,mut done)=tokio::sync::mpsc::unbounded_channel();
        let cleaner=rustcache_expiration::start_cleaner_with_shutdown({
            let store=store.clone();
            move |batch|{
                let removed=store.cleanup_expired(batch)?;
                let _=done_tx.send(removed);
                Ok(removed)
            }
        },work.clone(),Duration::from_secs(60),16,rx);
        // A full worker budget during the immediate tick must not defer
        // cleanup until the next 60-second period.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(done.try_recv().is_err());
        assert!(store.mset(&[b"new".as_slice(),new.as_slice()]).is_err());
        drop(busy);
        assert_eq!(timeout(Duration::from_secs(3),done.recv()).await?,Some(1));
        stop.send(true)?;
        group_worker_result(timeout(Duration::from_secs(3),cleaner).await?)?;
        assert_eq!(work.available_permits(),1);
        store.mset(&[b"new".as_slice(),new.as_slice()])?;
        drop(store);
        let reopened=open()?;
        assert!(reopened.inspect(b"expired",|e,_|Ok(e.is_none()))?);
        assert_eq!(reopened.inspect(b"live",|e,_|Ok(e.unwrap().value.clone()))?.as_ref(),b"keep");
        assert_eq!(reopened.inspect(b"new",|e,_|Ok(e.unwrap().value.clone()))?.as_ref(),new.as_slice());
        let info=String::from_utf8(reopened.info()?)?;
        assert!(info.lines().any(|l|l=="storage_commit_uncertain:0"));
        Ok(())
    }
    #[tokio::test]
    async fn v1_saturated_ttl_cleanup_reclaims_quota_and_survives_reopen()->Result<()>{
        let path=std::env::temp_dir().join(format!("rustcache-ttl-quota-v1-{}-{}.redb",std::process::id(),rustcache_expiration::now_ms()));
        let result=saturated_ttl_quota_contract(||Store::open(path.to_str().unwrap(),8*1024*1024,1024*1024,256,0,false)).await;
        let _=std::fs::remove_file(path);result
    }
    #[cfg(feature="experimental-v2")]
    #[tokio::test]
    async fn v2_saturated_ttl_cleanup_reclaims_quota_and_survives_reopen()->Result<()>{
        let path=std::env::temp_dir().join(format!("rustcache-ttl-quota-v2-{}-{}.redb",std::process::id(),rustcache_expiration::now_ms()));
        let result=async{
            drop(rustcache_disk::experimental_v2::ExperimentalDisk::create(&path,8*1024*1024,60*1024)?);
            saturated_ttl_quota_contract(||Store::open_v2(path.to_str().unwrap(),8*1024*1024,1024*1024,256,0,false)).await
        }.await;
        let _=std::fs::remove_file(path);result
    }
    #[tokio::test]
    async fn configured_worker_exit_is_failure_and_disabled_worker_stays_pending()->Result<()>{
        let mut disabled:Option<tokio::task::JoinHandle<()>>=None;
        assert!(timeout(Duration::from_millis(20),wait_worker(&mut disabled)).await.is_err());
        let mut normal=Some(tokio::spawn(async{}));
        let result=wait_worker(&mut normal).await;
        assert!(result.is_ok());
        normal=None;
        assert!(unexpected_worker_exit("group commit",result).to_string().contains("group commit worker exited unexpectedly"));
        assert!(timeout(Duration::from_millis(20),wait_worker(&mut normal)).await.is_err());
        let mut failed=Some(tokio::spawn(async{panic!("injected worker panic")}));
        let result=wait_worker(&mut failed).await;
        assert!(result.as_ref().err().is_some_and(|e|e.is_panic()));
        assert!(unexpected_worker_exit("TTL cleanup",result).to_string().contains("TTL cleanup worker failed"));
        Ok(())
    }
    #[tokio::test]
    async fn shutdown_distinguishes_cancelled_workers_from_completed_failures()->Result<()>{
        stop_service_worker("disabled",None).await?;
        let running=tokio::spawn(std::future::pending::<()>());
        stop_service_worker("monitoring",Some(running)).await?;
        let normal=tokio::spawn(async{});
        timeout(Duration::from_secs(2),async{
            while !normal.is_finished(){tokio::task::yield_now().await;}
        }).await?;
        assert!(stop_service_worker("TTL cleanup",Some(normal)).await.unwrap_err().to_string().contains("exited unexpectedly"));
        let panic=tokio::spawn(async{panic!("injected worker failure")});
        timeout(Duration::from_secs(2),async{
            while !panic.is_finished(){tokio::task::yield_now().await;}
        }).await?;
        assert!(stop_service_worker("monitoring",Some(panic)).await.unwrap_err().to_string().contains("worker failed"));
        let pressure=tokio::spawn(async{Err("memory sampling task failed")});
        assert!(group_worker_result(pressure.await).unwrap_err().to_string().contains("memory sampling task failed"));
        Ok(())
    }
    #[tokio::test]
    async fn connection_lease_counts_saturation_and_cancelled_task()->Result<()>{
        let path=std::env::temp_dir().join(format!("rustcache-connection-lease-{}-{}.redb",std::process::id(),rustcache_expiration::now_ms()));
        let result=async{
            let store=Arc::new(Store::open(path.to_str().unwrap(),8*1024*1024,0,1024*1024,0,false)?);
            store.configure_connection_limit(1);
            let slots=Arc::new(Semaphore::new(1));
            let lease=ConnectionLease::acquire(store.clone(),&slots).unwrap();
            assert!(ConnectionLease::acquire(store.clone(),&slots).is_none());
            let task=tokio::spawn(async move{let _lease=lease;std::future::pending::<()>().await;});
            task.abort();let _=task.await;
            assert_eq!(slots.available_permits(),1);
            let next=ConnectionLease::acquire(store.clone(),&slots).unwrap();
            drop(next);
            let info=String::from_utf8(store.info()?)?;
            for line in ["active_connections:0","connection_peak:1","connection_limit:1","connection_admission_rejections:1"]{
                assert!(info.lines().any(|v|v==line),"{line}");
            }
            Ok(())
        }.await;
        let _=std::fs::remove_file(path);result
    }
    #[tokio::test]
    async fn idle_storage_supervision_detects_fatal_shard_failure()->Result<()>{
        let path=std::env::temp_dir().join(format!("rustcache-idle-supervisor-{}-{}.redb",std::process::id(),rustcache_expiration::now_ms()));
        let result=async{
            let store=Arc::new(Store::open(path.to_str().unwrap(),8*1024*1024,0,1024*1024,0,false)?);
            let observed=store.clone();
            let supervisor=tokio::spawn(async move{wait_storage_failure(observed.as_ref()).await});
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert!(!supervisor.is_finished());
            let panic=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||{
                let _:Result<()>=store.inspect(b"key",|_,_|panic!("injected read callback panic"));
            }));
            assert!(panic.is_err());
            assert_eq!(timeout(Duration::from_secs(2),supervisor).await??,"storage_shard_failed");
            assert!(!store.commit_outcome_uncertain());
            Ok(())
        }.await;
        let _=std::fs::remove_file(path);result
    }
    #[tokio::test]
    async fn group_drain_preserves_worker_failure_instead_of_clean_exit()->Result<()>{
        let clean=tokio::spawn(async{Ok(())});
        group_worker_result(clean.await)?;
        let failed=tokio::spawn(async{Err("injected group worker failure")});
        assert!(group_worker_result(failed.await).unwrap_err().to_string().contains("injected group worker failure"));
        let panicked=tokio::spawn(async{panic!("injected group panic");#[allow(unreachable_code)] Ok(())});
        assert!(group_worker_result(panicked.await).is_err());
        Ok(())
    }
    #[tokio::test]
    async fn cancelled_supervisor_poll_does_not_cancel_worker()->Result<()>{
        let (tx,rx)=tokio::sync::oneshot::channel();
        let mut task=Some(tokio::spawn(async{let _=rx.await;}));
        assert!(timeout(Duration::from_millis(20),wait_worker(&mut task)).await.is_err());
        assert!(!task.as_ref().unwrap().is_finished());
        tx.send(()).map_err(|_|anyhow::anyhow!("worker lost"))?;
        wait_worker(&mut task).await?;
        Ok(())
    }
}
