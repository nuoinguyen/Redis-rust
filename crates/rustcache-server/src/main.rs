use anyhow::{bail,Context,Result};
use std::{env,sync::Arc,time::Duration};
use tokio::{net::TcpListener,sync::Semaphore,time::timeout};
use rustcache_hybrid::Store;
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

#[tokio::main]
async fn main() -> Result<()> {
    let loader=rustcache_config::Loader::load()?;
    let path=loader.path()?;
    let args:Vec<_>=env::args().skip(1).collect();
    match args.as_slice() {
        []=>{},
        [flag] if flag=="--check"=>return rustcache_disk::maintenance(&path,false,loader.page_cache_mb()?*1024*1024),
        [flag] if flag=="--compact"=>return rustcache_disk::maintenance(&path,true,loader.page_cache_mb()?*1024*1024),
        [flag] if flag=="--storage-stats"=>return rustcache_disk::storage_stats(&path,loader.page_cache_mb()?*1024*1024),
        _=>bail!("usage: rustcache [--check | --compact | --storage-stats]"),
    }
    let rustcache_config::Settings{addr,path,page,hot,cache_entry_limit,cache_write_allocate,mode,quota_mb,physical_mb,disk_reserve_bytes,eviction,lfu,metrics_addr,cleanup_ms,cleanup_batch,max_conn,max_work,password,frame_timeout,response_timeout,source,high,low,group_us,group_adaptive,active_slots,planned_memory_mb,memory_budget_mb,auth_max_failures}=loader.settings()?;
    let mut storage=Store::open(&path,page*1024*1024,hot*1024*1024,quota_mb*1024*1024,physical_mb*1024*1024,eviction).context("open storage")?;
    storage.configure_disk_reserve(disk_reserve_bytes)?;
    storage.configure_cache_entry_limit(cache_entry_limit);
    storage.configure_cache_write_allocate(cache_write_allocate);
    if lfu {storage.frequency=Some(Frequency::new());}
    storage.pressure=Pressure::new(source,high,low)?;
    storage.sample_pressure().context("initial memory sample")?;
    storage.configure_request_budget(active_slots,planned_memory_mb,memory_budget_mb);
    let store=Arc::new(storage);
    let request_budget=Arc::new(rustcache_network::RequestBudget::new(store.clone(),active_slots));
    let (group,group_task)=if group_us>0 {let (g,t)=Group::start(store.clone(),if group_adaptive{Collection::Adaptive}else{Collection::Fixed(Duration::from_micros(group_us))});(Some(g),Some(t))}else{(None,None)};
    let pressure_task=if store.pressure.enabled(){
        let store=store.clone();
        Some(tokio::spawn(async move{
            let mut tick=tokio::time::interval(Duration::from_millis(250));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {tick.tick().await;let s=store.clone();
                match tokio::task::spawn_blocking(move||s.sample_pressure()).await {
                    Ok(Ok(()))=>{},Ok(Err(e))=>eprintln!("memory sample failed: {e}"),Err(e)=>{eprintln!("memory sampling task failed: {e}");break;}
                }
            }
        }))
    }else{None};
    let work=Arc::new(Semaphore::new(max_work)); let slots=Arc::new(Semaphore::new(max_conn));
    let listener=TcpListener::bind(addr).await?;
    let metrics_task=if let Some(addr)=metrics_addr {
        let listener=TcpListener::bind(addr).await.context("bind metrics")?;
        Some(tokio::spawn(rustcache_metrics::serve(listener,{let store=store.clone(); Arc::new(move||store.prometheus())},work.clone())))
    } else {None};
    let cleaner=rustcache_expiration::start_cleaner({let store=store.clone();move |limit|store.cleanup_expired(limit)},work.clone(),Duration::from_millis(cleanup_ms),cleanup_batch);
    let mut clients=tokio::task::JoinSet::new();
    eprintln!("rustcache listening on {addr} ({mode})");
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            result=listener.accept()=>{
                let (socket,_)=result?;
                if let Ok(slot)=slots.clone().try_acquire_owned(){
                    let (store,work,password,group,budget)=(store.clone(),work.clone(),password.clone(),group.clone(),request_budget.clone());
                    clients.spawn(async move {let _slot=slot; if let Err(e)=rustcache_network::connection(socket,store,work,password,frame_timeout,response_timeout,group,budget,auth_max_failures).await {eprintln!("connection closed: {e}");}});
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
