use std::sync::atomic::AtomicU64;
#[derive(Default)]
pub struct Metrics { pub hits: AtomicU64, pub misses: AtomicU64, pub expired: AtomicU64, pub rejected: AtomicU64, pub evicted: AtomicU64, pub physical_rejected: AtomicU64, pub writer_acquires: AtomicU64, pub writer_wait_ns: AtomicU64, pub writer_wait_max_ns: AtomicU64, pub commit_attempts: AtomicU64, pub commit_errors: AtomicU64, pub precommit_errors: AtomicU64, pub commit_ns: AtomicU64, pub commit_max_ns: AtomicU64, pub group_commits: AtomicU64, pub group_writes: AtomicU64, pub group_rejections: AtomicU64, pub lfu_scanned: AtomicU64, pub lfu_windows: AtomicU64, pub group_admission_rejections: AtomicU64, pub group_dispatched: AtomicU64, pub group_dispatch_requests: AtomicU64, pub group_singletons: AtomicU64, pub group_queue_wait_ns: AtomicU64, pub group_queue_wait_max_ns: AtomicU64, pub l1_pressure_sweeps: AtomicU64, pub l1_admission_skips: AtomicU64, pub disk_reserve_rejections: AtomicU64, pub disk_sample_errors: AtomicU64, pub active_connections:AtomicU64,pub connection_peak:AtomicU64,pub connection_limit:AtomicU64,pub connection_admission_rejections:AtomicU64,pub worker_admission_rejections:AtomicU64,pub active_request_slots:AtomicU64,pub active_request_peak:AtomicU64,pub request_admission_rejections:AtomicU64,pub request_slot_limit:AtomicU64,pub planned_memory_mb:AtomicU64,pub memory_budget_mb:AtomicU64,pub response_timeouts:AtomicU64,pub auth_failures:AtomicU64,pub auth_limit_disconnects:AtomicU64,pub auth_timeout_disconnects:AtomicU64,pub metadata_reads:AtomicU64,pub metadata_disk_reads:AtomicU64,pub metadata_mutations:AtomicU64,pub expiry_only_commits:AtomicU64,pub mget_disk_batches:AtomicU64,pub mget_disk_keys:AtomicU64 }
pub type Snapshot=Arc<dyn Fn()->anyhow::Result<String>+Send+Sync>;
/// None means ready; Some is a fixed, non-sensitive reason code.
pub type Readiness=Arc<dyn Fn()->Option<&'static str>+Send+Sync>;
use std::{sync::Arc,time::Duration};
use tokio::{io::{AsyncReadExt,AsyncWriteExt},net::{TcpListener,TcpStream},sync::Semaphore,time::timeout};

const LIMIT:usize=4096;
const HTTP_SLOTS:usize=4;
const IO_TIMEOUT:Duration=Duration::from_secs(2);
async fn respond(mut socket:TcpStream,store:Snapshot,ready:Readiness,work:Arc<Semaphore>,sample:Arc<Semaphore>)->anyhow::Result<()> {
    let mut buf=Vec::with_capacity(1024);
    let mut chunk=[0u8;1024];
    let complete=timeout(IO_TIMEOUT,async {
        loop {
            if buf.windows(4).any(|w|w==b"\r\n\r\n") {return Ok::<bool,std::io::Error>(true);}
            if buf.len()>=LIMIT {return Ok(false);}
            let nmax=(LIMIT-buf.len()).min(chunk.len());
            let n=socket.read(&mut chunk[..nmax]).await?;
            if n==0 {return Ok(false);}
            buf.extend_from_slice(&chunk[..n]);
        }
    }).await??;
    let first=buf.split(|b|*b==b'\n').next().unwrap_or_default();
    let (status,body)=if !complete {
        ("400 Bad Request","invalid request\n".to_owned())
    } else if matches!(first,b"GET /livez HTTP/1.1\r"|b"GET /livez HTTP/1.0\r") {
        ("200 OK","alive\n".into())
    } else if matches!(first,b"GET /readyz HTTP/1.1\r"|b"GET /readyz HTTP/1.0\r") {
        if let (Ok(sample_permit),Ok(permit))=(sample.try_acquire_owned(),work.try_acquire_owned()){
            // Keep both permits until the actual blocking call returns,
            // even if the HTTP task times out or is cancelled.
            match timeout(IO_TIMEOUT,tokio::task::spawn_blocking(move||{let _sample=sample_permit;let _permit=permit;ready()})).await{
                Ok(Ok(None))=>("200 OK","ready\n".into()),
                Ok(Ok(Some(reason)))=>("503 Service Unavailable",format!("{reason}\n")),
                _=>("503 Service Unavailable","readiness_unavailable\n".into()),
            }
        }else{("503 Service Unavailable","server busy\n".into())}
    } else if first!=b"GET /metrics HTTP/1.1\r" && first!=b"GET /metrics HTTP/1.0\r" {
        ("404 Not Found","not found\n".to_owned())
    } else if let (Ok(sample_permit),Ok(permit))=(sample.try_acquire_owned(),work.try_acquire_owned()) {
        match timeout(IO_TIMEOUT,tokio::task::spawn_blocking(move||{let _sample=sample_permit;let _permit=permit;store()})).await {
            Ok(Ok(Ok(body)))=>("200 OK",body),
            _=>("503 Service Unavailable","metrics unavailable\n".into()),
        }
    } else {("503 Service Unavailable","server busy\n".into())};
    let response=format!("HTTP/1.1 {status}\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len());
    timeout(IO_TIMEOUT,socket.write_all(response.as_bytes())).await??;
    Ok(())
}
// The caller binds loopback. Separate bounded HTTP admission from storage
// sampling: a slow scrape must not serialize all health probes, and repeated
// scrapes must never fill the command worker pool with detached sampling jobs.
pub async fn serve(listener:TcpListener,store:Snapshot,ready:Readiness,work:Arc<Semaphore>) {
    let slots=Arc::new(Semaphore::new(HTTP_SLOTS));
    let sample=Arc::new(Semaphore::new(1));
    let mut clients=tokio::task::JoinSet::new();
    loop {
        tokio::select!{
            biased;
            result=clients.join_next(),if !clients.is_empty()=>{
                if let Some(Err(e))=result{eprintln!("monitoring connection failed: {e}");}
            }
            result=listener.accept()=>match result{
                Ok((socket,_))=>{
                    // Reject excess sockets without allocating another
                    // task. JoinSet owns every admitted HTTP task and
                    // aborts them when the service future is dropped.
                    if let Ok(slot)=slots.clone().try_acquire_owned(){
                        let(store,ready,work,sample)=(store.clone(),ready.clone(),work.clone(),sample.clone());
                        clients.spawn(async move{
                            let _slot=slot;
                            let _=respond(socket,store,ready,work,sample).await;
                        });
                    }
                }
                Err(e)=>{eprintln!("metrics accept failed: {e}");break;}
            }
        }
    }
}


#[cfg(test)]
mod tests{
    use super::*;
    async fn request(addr:std::net::SocketAddr,path:&str)->anyhow::Result<String>{
        let mut s=TcpStream::connect(addr).await?;
        s.write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes()).await?;
        let mut result=String::new();
        timeout(Duration::from_secs(5),s.read_to_string(&mut result)).await??;
        Ok(result)
    }
    #[tokio::test]
    async fn health_endpoints_distinguish_liveness_readiness_and_overload()->anyhow::Result<()>{
        use std::sync::atomic::{AtomicBool,Ordering};
        let state=Arc::new(AtomicBool::new(true));
        let work=Arc::new(Semaphore::new(1));
        let listener=TcpListener::bind("127.0.0.1:0").await?;
        let addr=listener.local_addr()?;
        let ready:Readiness={let state=state.clone();Arc::new(move||(!state.load(Ordering::Acquire)).then_some("storage_commit_uncertain"))};
        let snapshot:Snapshot=Arc::new(||Ok("sample 1\n".into()));
        let task=tokio::spawn(serve(listener,snapshot,ready,work.clone()));
        assert!(request(addr,"/readyz").await?.starts_with("HTTP/1.1 200"));
        state.store(false,Ordering::Release);
        let result=request(addr,"/readyz").await?;
        assert!(result.starts_with("HTTP/1.1 503")&&result.ends_with("storage_commit_uncertain\n"));
        assert!(request(addr,"/livez").await?.starts_with("HTTP/1.1 200"));
        assert!(request(addr,"/metrics").await?.ends_with("sample 1\n"));
        assert!(request(addr,"/unknown").await?.starts_with("HTTP/1.1 404"));
        let permit=work.clone().try_acquire_owned()?;
        assert!(request(addr,"/readyz").await?.starts_with("HTTP/1.1 503"));
        assert!(request(addr,"/livez").await?.starts_with("HTTP/1.1 200"));
        drop(permit);state.store(true,Ordering::Release);
        assert!(request(addr,"/readyz").await?.starts_with("HTTP/1.1 200"));
        task.abort();let _=task.await;
        Ok(())
    }
    #[tokio::test]
    async fn slow_scrape_does_not_serialize_liveness_or_consume_worker_pool()->anyhow::Result<()>{
        use std::sync::atomic::{AtomicUsize,Ordering};
        let work=Arc::new(Semaphore::new(3));
        let listener=TcpListener::bind("127.0.0.1:0").await?;
        let addr=listener.local_addr()?;
        let (release_tx,release_rx)=std::sync::mpsc::channel();
        let release_rx=std::sync::Mutex::new(release_rx);
        let calls=Arc::new(AtomicUsize::new(0));
        let snapshot:Snapshot={let calls=calls.clone();Arc::new(move||{
            calls.fetch_add(1,Ordering::SeqCst);
            release_rx.lock().unwrap().recv_timeout(Duration::from_secs(10))?;
            Ok("sample 1\n".into())
        })};
        let task=tokio::spawn(serve(listener,snapshot,Arc::new(||None),work.clone()));
        let slow=tokio::spawn(request(addr,"/metrics"));
        timeout(Duration::from_secs(3),async{
            while calls.load(Ordering::SeqCst)==0{tokio::task::yield_now().await;}
        }).await?;
        // The first scrape is still blocked. Liveness must not wait for
        // its two-second timeout or consume a command worker.
        assert!(timeout(Duration::from_secs(1),request(addr,"/livez")).await??.starts_with("HTTP/1.1 200"));
        assert!(request(addr,"/readyz").await?.starts_with("HTTP/1.1 503"));
        for _ in 0..4{assert!(request(addr,"/metrics").await?.starts_with("HTTP/1.1 503"));}
        assert_eq!(calls.load(Ordering::SeqCst),1);
        assert_eq!(work.available_permits(),2);
        assert!(slow.await??.starts_with("HTTP/1.1 503"));
        // A timed-out scrape must still own the single sampling slot.
        assert!(request(addr,"/metrics").await?.starts_with("HTTP/1.1 503"));
        assert_eq!(calls.load(Ordering::SeqCst),1);
        release_tx.send(())?;
        let permits=timeout(Duration::from_secs(2),work.acquire_many(3)).await??;
        drop(permits);
        timeout(Duration::from_secs(2),async{
            loop{
                if request(addr,"/readyz").await?.starts_with("HTTP/1.1 200"){return Ok::<(),anyhow::Error>(());}
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }).await??;
        task.abort();let _=task.await;
        Ok(())
    }
    #[tokio::test]
    async fn stalled_snapshot_times_out_without_releasing_work_early()->anyhow::Result<()>{
        let work=Arc::new(Semaphore::new(1));
        let listener=TcpListener::bind("127.0.0.1:0").await?;
        let addr=listener.local_addr()?;
        let (release_tx,release_rx)=std::sync::mpsc::channel();
        let release_rx=std::sync::Mutex::new(release_rx);
        let snapshot:Snapshot=Arc::new(move||{
            release_rx.lock().unwrap().recv_timeout(Duration::from_secs(10))?;
            Ok("sample 1\n".into())
        });
        let task=tokio::spawn(serve(listener,snapshot,Arc::new(||None),work.clone()));
        assert!(request(addr,"/metrics").await?.starts_with("HTTP/1.1 503"));
        assert_eq!(work.available_permits(),0);
        assert!(request(addr,"/livez").await?.starts_with("HTTP/1.1 200"));
        assert!(request(addr,"/readyz").await?.starts_with("HTTP/1.1 503"));
        release_tx.send(())?;
        let permit=timeout(Duration::from_secs(2),work.acquire()).await??;
        drop(permit);
        assert!(request(addr,"/readyz").await?.starts_with("HTTP/1.1 200"));
        task.abort();let _=task.await;
        Ok(())
    }
}
