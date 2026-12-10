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
 Ok(Ok(_))=>{},Ok(Err(e))=>eprintln!("ttl cleanup failed: {e}"),Err(e)=>eprintln!("ttl task failed: {e}") }
 }} })
}
