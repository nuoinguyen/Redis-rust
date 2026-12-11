use std::{sync::Arc,time::{SystemTime,UNIX_EPOCH,Duration}};
use tokio::sync::Semaphore;
pub fn now_ms() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis().min(u64::MAX as u128) as u64 }
pub fn expiry_key(ts: u64, key: &[u8]) -> Vec<u8> { let mut b=ts.to_be_bytes().to_vec(); b.extend_from_slice(key); b }

pub fn start_cleaner<F>(cleanup:F,work:Arc<Semaphore>,period:Duration,batch:usize)->tokio::task::JoinHandle<()> where F:Fn(usize)->anyhow::Result<usize>+Send+Sync+'static {
 let cleanup=Arc::new(cleanup);
 tokio::spawn(async move {
 let mut ticker=tokio::time::interval(period);
 ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
 loop {ticker.tick().await;if let Ok(permit)=work.clone().try_acquire_owned(){
 let f=cleanup.clone();match tokio::task::spawn_blocking(move||{let _permit=permit;f(batch)}).await {
 Ok(Ok(_))=>{},Ok(Err(e))=>eprintln!("ttl cleanup failed: {e}"),Err(e)=>{eprintln!("ttl task failed: {e}");break;} }
 }} })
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
