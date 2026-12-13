use std::{sync::Arc,time::{SystemTime,UNIX_EPOCH,Duration}};
use tokio::sync::{Semaphore,watch};
pub fn now_ms() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis().min(u64::MAX as u128) as u64 }
pub fn expiry_key(ts: u64, key: &[u8]) -> Vec<u8> { let mut b=ts.to_be_bytes().to_vec(); b.extend_from_slice(key); b }

pub fn start_cleaner<F>(cleanup:F,work:Arc<Semaphore>,period:Duration,batch:usize)->tokio::task::JoinHandle<()> where F:Fn(usize)->anyhow::Result<usize>+Send+Sync+'static {
    tokio::spawn(async move{
        let _=run_cleaner(cleanup,work,period,batch,None).await;
    })
}
/// Stop scheduling new cleanup work, but retain the result of any already
/// dispatched blocking cleanup. Aborting its async waiter loses that result
/// while the underlying transaction may still be running.
pub fn start_cleaner_with_shutdown<F>(cleanup:F,work:Arc<Semaphore>,period:Duration,batch:usize,stop:watch::Receiver<bool>)->tokio::task::JoinHandle<Result<(),&'static str>> where F:Fn(usize)->anyhow::Result<usize>+Send+Sync+'static {
    tokio::spawn(run_cleaner(cleanup,work,period,batch,Some(stop)))
}
async fn wait_stop(stop:&mut Option<watch::Receiver<bool>>){
    match stop{
        Some(rx)=>{let _=rx.wait_for(|v|*v).await;}
        None=>std::future::pending::<()>().await,
    }
}
async fn run_cleaner<F>(cleanup:F,work:Arc<Semaphore>,period:Duration,batch:usize,mut stop:Option<watch::Receiver<bool>>)->Result<(),&'static str> where F:Fn(usize)->anyhow::Result<usize>+Send+Sync+'static {
    let cleanup=Arc::new(cleanup);
    let mut ticker=tokio::time::interval(period);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop{
        tokio::select!{biased;
            _=wait_stop(&mut stop)=>return Ok(()),
            _=ticker.tick()=>{},
        }
        if let Ok(permit)=work.clone().try_acquire_owned(){
            let f=cleanup.clone();
            match tokio::task::spawn_blocking(move||{let _permit=permit;f(batch)}).await{
                Ok(Ok(_))=>{},
                Ok(Err(e))=>eprintln!("ttl cleanup failed: {e}"),
                Err(e)=>{eprintln!("ttl task failed: {e}");return Err("TTL cleanup blocking task failed");}
            }
        }
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[tokio::test]
    async fn cleaner_blocking_panic_stops_worker_and_returns_permit(){
        let work=Arc::new(Semaphore::new(1));
        let task=start_cleaner(|_|panic!("injected cleanup panic"),work.clone(),Duration::from_millis(10),1);
        tokio::time::timeout(Duration::from_secs(2),task).await.unwrap().unwrap();
        assert_eq!(work.available_permits(),1);
    }
    #[tokio::test]
    async fn cooperative_shutdown_joins_inflight_cleanup_and_preserves_panic(){
        use std::sync::atomic::{AtomicUsize,Ordering};
        for panic_after_stop in [false,true]{
            let work=Arc::new(Semaphore::new(1));
            let calls=Arc::new(AtomicUsize::new(0));
            let (stop,rx)=watch::channel(false);
            let (started_tx,started_rx)=std::sync::mpsc::channel();
            let (release_tx,release_rx)=std::sync::mpsc::channel();
            let release_rx=std::sync::Mutex::new(release_rx);
            let task=start_cleaner_with_shutdown({let calls=calls.clone();move |_|{
                calls.fetch_add(1,Ordering::SeqCst);
                started_tx.send(()).unwrap();
                release_rx.lock().unwrap().recv_timeout(Duration::from_secs(5)).unwrap();
                if panic_after_stop{panic!("injected in-flight cleanup failure");}
                Ok(0)
            }},work.clone(),Duration::from_millis(10),1,rx);
            tokio::time::timeout(Duration::from_secs(2),async{
                while started_rx.try_recv().is_err(){tokio::task::yield_now().await;}
            }).await.unwrap();
            stop.send(true).unwrap();
            assert_eq!(work.available_permits(),0);
            assert!(!task.is_finished());
            release_tx.send(()).unwrap();
            let result=tokio::time::timeout(Duration::from_secs(2),task).await.unwrap().unwrap();
            assert_eq!(result,if panic_after_stop{Err("TTL cleanup blocking task failed")}else{Ok(())});
            assert_eq!(calls.load(Ordering::SeqCst),1);
            assert_eq!(work.available_permits(),1);
        }
    }
    #[tokio::test]
    async fn recoverable_cleanup_error_does_not_stop_worker(){
        use std::sync::atomic::{AtomicUsize,Ordering};
        let calls=Arc::new(AtomicUsize::new(0));
        let work=Arc::new(Semaphore::new(1));
        let task=start_cleaner({let calls=calls.clone();move |_|{
            if calls.fetch_add(1,Ordering::SeqCst)==0{anyhow::bail!("injected recoverable error");}
            Ok(0)
        }},work.clone(),Duration::from_millis(10),1);
        tokio::time::timeout(Duration::from_secs(2),async{
            while calls.load(Ordering::SeqCst)<2{tokio::time::sleep(Duration::from_millis(5)).await;}
        }).await.unwrap();
        assert!(!task.is_finished());task.abort();let _=task.await;
        let permit=tokio::time::timeout(Duration::from_secs(2),work.acquire()).await.unwrap().unwrap();
        drop(permit);
    }
}
