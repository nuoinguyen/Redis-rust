//! Local deployment probe. No DB access, authentication or shell dependency.
use anyhow::{bail,ensure,Context,Result};
use std::{net::SocketAddr,time::Duration};
use tokio::{io::{AsyncReadExt,AsyncWriteExt},net::TcpStream,time::timeout};

const LIMIT:usize=1024;
const DEADLINE:Duration=Duration::from_secs(4);
fn endpoint(kind:&str)->Result<(&'static str,&'static [u8])>{
    match kind{
        "live"=>Ok(("/livez",b"alive\n")),
        "ready"=>Ok(("/readyz",b"ready\n")),
        _=>bail!("healthcheck kind must be live or ready"),
    }
}
pub fn run(kind:&str,address:&str)->Result<()>{
    let (path,expected)=endpoint(kind)?;
    let addr:SocketAddr=address.parse().context("invalid healthcheck socket address")?;
    ensure!(addr.ip().is_loopback()&&addr.port()!=0,"healthcheck requires a nonzero loopback socket address");
    // A single-threaded runtime avoids spawning server worker threads for
    // every container probe. One absolute deadline covers connect/read/write.
    tokio::runtime::Builder::new_current_thread().enable_all().build()?
        .block_on(probe(addr,path,expected,DEADLINE))
}
async fn probe(addr:SocketAddr,path:&str,expected:&[u8],deadline:Duration)->Result<()>{
    timeout(deadline,async{
        let mut socket=TcpStream::connect(addr).await?;
        socket.write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes()).await?;
        let mut response=[0u8;LIMIT];
        let mut used=0;
        loop{
            ensure!(used<LIMIT,"healthcheck response too large");
            let n=socket.read(&mut response[used..]).await?;
            if n==0{break;}
            used+=n;
        }
        validate(&response[..used],expected)
    }).await.context("healthcheck deadline exceeded")?
}
fn validate(response:&[u8],expected:&[u8])->Result<()>{
    let end=response.windows(4).position(|w|w==b"\r\n\r\n").context("incomplete healthcheck headers")?;
    let headers=std::str::from_utf8(&response[..end])?;
    let mut lines=headers.split("\r\n");
    ensure!(lines.next()==Some("HTTP/1.1 200 OK"),"healthcheck not healthy");
    let mut length=None;
    for line in lines{
        let(name,value)=line.split_once(':').context("invalid healthcheck header")?;
        if name.eq_ignore_ascii_case("content-length"){
            ensure!(length.is_none(),"duplicate healthcheck content length");
            length=Some(value.trim().parse::<usize>()?);
        }
        ensure!(!name.eq_ignore_ascii_case("transfer-encoding"),"unsupported healthcheck transfer encoding");
    }
    let body=&response[end+4..];
    ensure!(length==Some(body.len())&&body==expected,"invalid healthcheck body");
    Ok(())
}
#[cfg(test)]
mod tests{
    use super::*;
    use std::sync::{Arc,atomic::{AtomicBool,Ordering}};
    use tokio::{net::TcpListener,sync::Semaphore};
    #[tokio::test]
    async fn real_monitoring_listener_handles_ready_live_and_busy()->Result<()>{
        let listener=TcpListener::bind("127.0.0.1:0").await?;
        let addr=listener.local_addr()?;
        let healthy=Arc::new(AtomicBool::new(true));
        let readiness:rustcache_metrics::Readiness={let h=healthy.clone();Arc::new(move||(!h.load(Ordering::Acquire)).then_some("storage_commit_uncertain"))};
        let work=Arc::new(Semaphore::new(1));
        let server=tokio::spawn(rustcache_metrics::serve(listener,Arc::new(||Ok(String::new())),readiness,work.clone()));
        probe(addr,"/readyz",b"ready\n",DEADLINE).await?;
        healthy.store(false,Ordering::Release);
        assert!(probe(addr,"/readyz",b"ready\n",DEADLINE).await.is_err());
        probe(addr,"/livez",b"alive\n",DEADLINE).await?;
        healthy.store(true,Ordering::Release);
        let permit=work.clone().try_acquire_owned()?;
        assert!(probe(addr,"/readyz",b"ready\n",DEADLINE).await.is_err());
        drop(permit);
        probe(addr,"/readyz",b"ready\n",DEADLINE).await?;
        server.abort();let _=server.await;
        Ok(())
    }
    #[test]
    fn rejects_nonlocal_and_invalid_probe_without_network(){
        assert!(run("ready","192.0.2.1:8081").is_err());
        assert!(run("ready","127.0.0.1:0").is_err());
        assert!(run("unknown","127.0.0.1:8081").is_err());
        assert!(run("ready","localhost:8081").is_err());
        assert!(validate(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nready\n",b"ready\n").is_ok());
        for raw in [
            b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nready".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nContent-Length: 6\r\n\r\nready\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nalive\n",
            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 6\r\n\r\nready\n",
        ]{assert!(validate(raw,b"ready\n").is_err());}
    }
    #[tokio::test]
    async fn stalled_peer_is_bounded_by_absolute_deadline()->Result<()>{
        let listener=TcpListener::bind("127.0.0.1:0").await?;
        let addr=listener.local_addr()?;
        let server=tokio::spawn(async move{
            let (_socket,_)=listener.accept().await.unwrap();
            std::future::pending::<()>().await;
        });
        assert!(probe(addr,"/readyz",b"ready\n",Duration::from_millis(50)).await.unwrap_err().to_string().contains("deadline"));
        server.abort();let _=server.await;
        Ok(())
    }
}
