use anyhow::{bail,Result};
use bytes::{Bytes,BytesMut};
use std::io::{self,IoSlice};
use rustcache_protocol::{Decoder,Reply,MAX_FRAME,uppercase_token,MAX_COMMAND_TOKEN};
use rustcache_hybrid::{Backend,Disk,Store};
use rustcache_core::Group;
use std::{sync::Arc,time::Duration};
use tokio::{io::{AsyncReadExt,AsyncWriteExt,AsyncWrite},net::TcpStream,sync::{Semaphore,OwnedSemaphorePermit},time::{timeout,timeout_at,Instant}};
const IO_TIMEOUT: Duration = Duration::from_secs(30);
/// Handle short vectored writes and fallback writers. At most 64 slices per call.
async fn write_segments<W:AsyncWrite+Unpin>(writer:&mut W,segments:&[Bytes])->io::Result<()> {
    let mut index=0;let mut offset=0;
    while index<segments.len(){
        if offset==segments[index].len(){index+=1;offset=0;continue;}
        let mut slices=[IoSlice::new(&[]);64];
        slices[0]=IoSlice::new(&segments[index][offset..]);
        let mut count=1;
        for part in segments.iter().skip(index+1).take(63){
            slices[count]=IoSlice::new(part);count+=1;
        }
        let written=writer.write_vectored(&slices[..count]).await?;
        if written==0 {return Err(io::Error::new(io::ErrorKind::WriteZero,"response write stalled"));}
        let mut left=written;
        while index<segments.len(){
            let available=segments[index].len()-offset;
            if left<available {offset+=left;break;}
            left-=available;index+=1;offset=0;
            if left==0 {break;}
        }
    }
    Ok(())
}
/// One lease covers an active receive allocation and response, including
/// detached blocking work. Arc ownership prevents premature release if the
/// connection future is cancelled. Idle connections hold no lease.
pub struct RequestBudget<B:Backend=Disk> {slots:Arc<Semaphore>,store:Arc<Store<B>>}
struct RequestLease<B:Backend> {permit:Option<OwnedSemaphorePermit>,store:Arc<Store<B>>}
impl<B:Backend> Drop for RequestLease<B> {
    fn drop(&mut self){
        self.store.note_request_release();
        // Update the gauge before returning the permit to another request.
        drop(self.permit.take());
    }
}
// Field declaration order is intentional: payload before admission lease.
// Keep the lease in the detached task's output until that output is consumed
// or discarded, including cancellation after computation but before delivery.
struct BlockingRequest<B:Backend>{
    args:Vec<Bytes>,
    lease:Option<Arc<RequestLease<B>>>,
}
struct LeasedReply<B:Backend>{
    reply:Reply,
    lease:Option<Arc<RequestLease<B>>>,
}
impl<B:Backend> BlockingRequest<B>{
    fn execute(mut self,store:&Store<B>)->LeasedReply<B>{
        let reply=rustcache_command::execute(store,&self.args);
        drop(std::mem::take(&mut self.args));
        LeasedReply{reply,lease:self.lease.take()}
    }
}
impl<B:Backend> LeasedReply<B>{
    // The live connection already owns the same lease until the wire reply
    // and receive tail are dropped. No other callers may detach this reply.
    fn into_connection_reply(self,connection_lease:&Option<Arc<RequestLease<B>>>)->Reply{
        debug_assert!(match (&self.lease,connection_lease){
            (Some(a),Some(b))=>Arc::ptr_eq(a,b),
            (None,None)=>true,
            _=>false,
        });
        self.reply
    }
}
impl<B:Backend> RequestBudget<B> {
    pub fn new(store:Arc<Store<B>>,slots:usize)->Self {
        Self{slots:Arc::new(Semaphore::new(slots)),store}
    }
    fn acquire(&self)->Option<Arc<RequestLease<B>>> {
        match self.slots.clone().try_acquire_owned(){
            Ok(permit)=>{
                self.store.note_request_acquire();
                Some(Arc::new(RequestLease{permit:Some(permit),store:self.store.clone()}))
            }
            Err(_)=>{self.store.note_request_rejection();None}
        }
    }
}
pub async fn connection<B:Backend+'static>(mut socket: TcpStream, store: Arc<Store<B>>, work: Arc<Semaphore>, password: Option<Arc<Vec<u8>>>, frame_timeout:Duration,response_timeout:Duration, group:Option<Group<B>>, budget:Arc<RequestBudget<B>>,auth_max_failures:u32) -> Result<()> {
    socket.set_nodelay(true)?;
    // On cancellation, drop receive allocation before the connection lease.
    let mut lease:Option<Arc<RequestLease<B>>>=None;
    let mut buffer = BytesMut::new();
    let mut decoder=Decoder::default();
    let mut input = [0u8; 8192];
    let mut authorized = password.is_none();
    let mut auth_failures=0u32;
    let mut frame_started:Option<Instant>=None;
    let mut client_name: Option<Vec<u8>> = None;
    let mut client_info: [Option<Vec<u8>>; 2] = [None,None];
    loop {
        let args = match decoder.decode_shared(&mut buffer) {
            Ok(Some(a)) => {frame_started=None;a},
            Ok(None) => {
                if buffer.len() >= MAX_FRAME { bail!("frame limit exceeded"); }
                let limit = (MAX_FRAME-buffer.len()).min(input.len());
                let idle=Instant::now()+IO_TIMEOUT;
                let deadline=if buffer.is_empty(){idle}else{(*frame_started.get_or_insert_with(Instant::now)+frame_timeout).min(idle)};
                let n = timeout_at(deadline, socket.read(&mut input[..limit])).await??;
                if n == 0 { return Ok(()); }
                if lease.is_none(){
                    lease=budget.acquire();
                    if lease.is_none(){
                        // The stream may contain a partial command. Do not
                        // attempt to resynchronize or execute any of its bytes.
                        timeout(IO_TIMEOUT,socket.write_all(b"-BUSY active request memory budget exhausted\r\n")).await??;
                        return Ok(());
                    }
                }
                if buffer.is_empty(){frame_started=Some(Instant::now());}
                buffer.extend_from_slice(&input[..n]); continue;
            }
            Err(_) => { timeout(IO_TIMEOUT, socket.write_all(b"-ERR Protocol error\r\n")).await??; return Ok(()); }
        };
        // Keep transient argument ownership inside the dispatch scope.
        // AUTH/CLIENT/pressure rejection may leave args unmoved; dropping
        // them here prevents releasing a lease while they still pin a frame.
        let (reply,quit) = {
        let args=args;
        let mut token=[0;MAX_COMMAND_TOKEN];
        let cmd=uppercase_token(&args[0],&mut token);
        let mut quit = false;
        let reply = if cmd == b"QUIT" && args.len()==1 { quit=true; Reply::Simple("OK".into()) }
        else if cmd == b"AUTH" {
            let reply=rustcache_security::authenticate(password.as_deref().map(Vec::as_slice),&args,&mut authorized);
            if password.is_some(){
                if matches!(&reply,Reply::Simple(_)){auth_failures=0;}
                else{
                    auth_failures=auth_failures.saturating_add(1);
                    let close=auth_max_failures>0 && auth_failures>=auth_max_failures;
                    store.note_auth_failure(close);
                    if close {quit=true;}
                }
            }
            reply
        } else if !authorized { Reply::Error("NOAUTH Authentication required".into()) }
        else if cmd == b"CLIENT" {
            match args.as_slice() {
                [_,sub,name] if sub.eq_ignore_ascii_case(b"SETNAME") && name.len()<=256 && name.iter().all(|b| (33..=126).contains(b)) => { client_name=(!name.is_empty()).then(|| name.to_vec()); Reply::Simple("OK".into()) }
                [_,sub] if sub.eq_ignore_ascii_case(b"GETNAME") => Reply::Bulk(client_name.clone()),
                [_,sub,kind,value] if sub.eq_ignore_ascii_case(b"SETINFO") && value.len()<=256 && kind.eq_ignore_ascii_case(b"LIB-NAME") => {client_info[0]=Some(value.to_vec()); Reply::Simple("OK".into())},
                [_,sub,kind,value] if sub.eq_ignore_ascii_case(b"SETINFO") && value.len()<=256 && kind.eq_ignore_ascii_case(b"LIB-VER") => {client_info[1]=Some(value.to_vec()); Reply::Simple("OK".into())},
                _ => Reply::Error("ERR unsupported CLIENT subcommand or argument".into()),
            }
        } else if store.pressure.rejects(if cmd==b"PING" && args.len()>1 && args[1].len()>4096 {b"ECHO"} else {cmd}) {
            Reply::Error("BUSY memory pressure; retry later".into())
        } else if group.as_ref().is_some_and(|_|Group::<B>::eligible(&args)) {
            group.as_ref().expect("group enabled").submit(args).await
        } else {
            match work.clone().try_acquire_owned() {
                Ok(permit) => {
                    let store=store.clone();
                    let request=BlockingRequest{args,lease:lease.clone()};
                    let result=tokio::task::spawn_blocking(move || {
                        let _permit=permit;
                        request.execute(store.as_ref())
                    }).await?;
                    result.into_connection_reply(&lease)
                }
                Err(_) => Reply::Error("BUSY server overloaded".into()),
            }
        };
        (reply,quit)
        };
        let segments=reply.wire_segments();
        // One deadline for the entire reply, not a renewed timeout per slice.
        match timeout(response_timeout,write_segments(&mut socket,&segments)).await {
            Ok(result)=>result?,
            Err(_)=>{
                store.note_response_timeout();
                // A partial RESP reply is not recoverable on this stream.
                return Ok(());
            }
        }
        if quit { return Ok(()); }
        if buffer.is_empty() {
            // split/freeze may leave a small tail of a large backing allocation.
            // Drop both response slices and the receive tail before admission release.
            // wire_segments consumes Reply; segments own the remaining payload.
            drop(segments);
            buffer=BytesMut::new();
            lease=None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn detached_blocking_work_retains_request_slot()->Result<()>{
        use std::time::{SystemTime,UNIX_EPOCH};
        let stamp=SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let path=std::env::temp_dir().join(format!("rustcache-request-lease-{}-{stamp}.redb",std::process::id()));
        let result=async{
            let store=Arc::new(Store::open(path.to_str().ok_or_else(||anyhow::anyhow!("invalid path"))?,8*1024*1024,0,1024*1024,0,false)?);
            let budget=RequestBudget::new(store,1);
            let lease=budget.acquire().expect("first lease");
            let retained=lease.clone();
            let (started_tx,started_rx)=tokio::sync::oneshot::channel();
            let (release_tx,release_rx)=std::sync::mpsc::channel();
            let task=tokio::task::spawn_blocking(move||{
                let _retained=retained;
                let _=started_tx.send(());
                let _=release_rx.recv();
            });
            started_rx.await?;
            // Aborting an already-started blocking task cannot stop it.
            task.abort();drop(lease);
            assert!(budget.acquire().is_none());
            release_tx.send(())?;
            task.await?;
            assert!(budget.acquire().is_some());
            Ok(())
        }.await;
        let _=std::fs::remove_file(path);
        result
    }
    #[tokio::test]
    async fn completed_blocking_reply_keeps_admission_until_discarded()->Result<()>{
        use std::time::{SystemTime,UNIX_EPOCH};
        let stamp=SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let path=std::env::temp_dir().join(format!("rustcache-reply-lease-{}-{stamp}.redb",std::process::id()));
        let result=async{
            let store=Arc::new(Store::open(path.to_str().ok_or_else(||anyhow::anyhow!("invalid path"))?,8*1024*1024,0,8*1024*1024,0,false)?);
            let budget=RequestBudget::new(store.clone(),1);
            let lease=budget.acquire().unwrap();
            let payload=Bytes::from(vec![42;1024*1024]);
            let request=BlockingRequest{args:vec![Bytes::from_static(b"ECHO"),payload],lease:Some(lease.clone())};
            let task=tokio::task::spawn_blocking(move||request.execute(store.as_ref()));
            let reply=task.await?;
            // Simulate disconnect after execution but before delivery.
            drop(lease);
            assert!(budget.acquire().is_none());
            drop(reply);
            assert!(budget.acquire().is_some());
            Ok(())
        }.await;
        let _=std::fs::remove_file(path);
        result
    }
    #[tokio::test]
    async fn stalled_response_has_absolute_deadline(){
        let (mut tx,_rx)=tokio::io::duplex(7);
        let parts=vec![Bytes::from_static(b"header"),Bytes::from(vec![42;32768])];
        assert!(timeout(Duration::from_millis(100),write_segments(&mut tx,&parts)).await.is_err());
    }
    #[tokio::test]
    async fn partial_and_nonvectored_writes_preserve_order(){
        // Tiny duplex capacity forces repeated short writes; DuplexStream can
        // use the default non-vectored fallback.
        let (mut tx,mut rx)=tokio::io::duplex(7);
        let parts=vec![Bytes::from_static(b"header"),Bytes::from(vec![42;32768]),Bytes::from_static(b"\r\n")];
        let expected:Vec<u8>=parts.iter().flat_map(|s|s.iter().copied()).collect();
        let task=tokio::spawn(async move {write_segments(&mut tx,&parts).await.unwrap();});
        let mut received=Vec::new();rx.read_to_end(&mut received).await.unwrap();
        task.await.unwrap();assert_eq!(received,expected);
    }
}
