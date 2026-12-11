use std::sync::atomic::AtomicU64;
#[derive(Default)]
pub struct Metrics { pub hits: AtomicU64, pub misses: AtomicU64, pub expired: AtomicU64, pub rejected: AtomicU64, pub evicted: AtomicU64, pub physical_rejected: AtomicU64, pub writer_acquires: AtomicU64, pub writer_wait_ns: AtomicU64, pub writer_wait_max_ns: AtomicU64, pub commit_attempts: AtomicU64, pub commit_errors: AtomicU64, pub precommit_errors: AtomicU64, pub commit_ns: AtomicU64, pub commit_max_ns: AtomicU64, pub group_commits: AtomicU64, pub group_writes: AtomicU64, pub group_rejections: AtomicU64, pub lfu_scanned: AtomicU64, pub lfu_windows: AtomicU64, pub group_admission_rejections: AtomicU64, pub group_dispatched: AtomicU64, pub group_dispatch_requests: AtomicU64, pub group_singletons: AtomicU64, pub group_queue_wait_ns: AtomicU64, pub group_queue_wait_max_ns: AtomicU64, pub l1_pressure_sweeps: AtomicU64, pub l1_admission_skips: AtomicU64, pub disk_reserve_rejections: AtomicU64, pub disk_sample_errors: AtomicU64, pub active_request_slots:AtomicU64,pub active_request_peak:AtomicU64,pub request_admission_rejections:AtomicU64,pub request_slot_limit:AtomicU64,pub planned_memory_mb:AtomicU64,pub memory_budget_mb:AtomicU64,pub response_timeouts:AtomicU64,pub auth_failures:AtomicU64,pub auth_limit_disconnects:AtomicU64,pub auth_timeout_disconnects:AtomicU64,pub metadata_reads:AtomicU64,pub metadata_disk_reads:AtomicU64,pub metadata_mutations:AtomicU64,pub expiry_only_commits:AtomicU64,pub mget_disk_batches:AtomicU64,pub mget_disk_keys:AtomicU64 }
pub type Snapshot=Arc<dyn Fn()->anyhow::Result<String>+Send+Sync>;
use std::{sync::Arc,time::Duration};
use tokio::{io::{AsyncReadExt,AsyncWriteExt},net::{TcpListener,TcpStream},sync::Semaphore,time::timeout};

const LIMIT:usize=4096;
const IO_TIMEOUT:Duration=Duration::from_secs(2);
async fn respond(mut socket:TcpStream,store:Snapshot,work:Arc<Semaphore>)->anyhow::Result<()> {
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
    } else if first!=b"GET /metrics HTTP/1.1\r" && first!=b"GET /metrics HTTP/1.0\r" {
        ("404 Not Found","not found\n".to_owned())
    } else if let Ok(permit)=work.try_acquire_owned() {
        match tokio::task::spawn_blocking(move||{let _permit=permit;store()}).await {
            Ok(Ok(body))=>("200 OK",body),
            _=>("503 Service Unavailable","metrics unavailable\n".into()),
        }
    } else {("503 Service Unavailable","server busy\n".into())};
    let response=format!("HTTP/1.1 {status}\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len());
    timeout(IO_TIMEOUT,socket.write_all(response.as_bytes())).await??;
    Ok(())
}
// Loopback-only, one request in flight, bounded HTTP parsing.
pub async fn serve(listener:TcpListener,store:Snapshot,work:Arc<Semaphore>) {
    loop {
        match listener.accept().await {
            Ok((socket,_))=>{let _=respond(socket,store.clone(),work.clone()).await;},
            Err(e)=>{eprintln!("metrics accept failed: {e}");break;}
        }
    }
}
