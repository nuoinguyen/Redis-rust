use anyhow::{bail,Result};
use bytes::{Bytes,BytesMut};
use std::io::{self,IoSlice};
use rustcache_protocol::{Decoder,Reply,MAX_FRAME,uppercase_token,MAX_COMMAND_TOKEN};
use rustcache_hybrid::{Backend,Disk,Store};
use rustcache_core::Group;
use std::{sync::Arc,time::Duration};
use tokio::{io::{AsyncReadExt,AsyncWriteExt,AsyncWrite},net::TcpStream,sync::{Semaphore,OwnedSemaphorePermit,watch},time::{timeout,timeout_at,Instant}};
const IO_TIMEOUT: Duration = Duration::from_secs(30);
const AUTH_TIMEOUT: Duration = Duration::from_secs(30);
const RECEIVE_CHUNK:usize=8192;
const LARGE_RECEIVE_FRAME:usize=64*1024;
// Called only at a completed-frame boundary, after the response and
// transient arguments have dropped. A split BytesMut can have tiny visible
// capacity while retaining a much larger shared backing allocation.
fn compact_receive_tail(buffer:&mut BytesMut,consumed:usize){
    if buffer.is_empty(){*buffer=BytesMut::new();}
    else if consumed>=LARGE_RECEIVE_FRAME && buffer.len()<=RECEIVE_CHUNK{
        // Copy only the unread tail, not the processed frame. The active
        // lease remains held until the remaining pipeline is drained.
        *buffer=BytesMut::from(buffer.as_ref());
    }
}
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
pub async fn connection<B:Backend+'static>(socket: TcpStream, store: Arc<Store<B>>, work: Arc<Semaphore>, password: Option<Arc<Vec<u8>>>, frame_timeout:Duration,response_timeout:Duration, group:Option<Group<B>>, budget:Arc<RequestBudget<B>>,auth_max_failures:u32) -> Result<()> {
    connection_with_auth_timeout(socket,store,work,password,frame_timeout,response_timeout,group,budget,auth_max_failures,AUTH_TIMEOUT,None).await
}
/// Stop admitting new frames during graceful shutdown; an already dispatched
/// command keeps its existing durability and response semantics.
pub async fn connection_with_shutdown<B:Backend+'static>(socket:TcpStream,store:Arc<Store<B>>,work:Arc<Semaphore>,password:Option<Arc<Vec<u8>>>,frame_timeout:Duration,response_timeout:Duration,group:Option<Group<B>>,budget:Arc<RequestBudget<B>>,auth_max_failures:u32,stop:watch::Receiver<bool>)->Result<()>{
    connection_with_auth_timeout(socket,store,work,password,frame_timeout,response_timeout,group,budget,auth_max_failures,AUTH_TIMEOUT,Some(stop)).await
}
fn stopping(stop:&Option<watch::Receiver<bool>>)->bool{
    stop.as_ref().is_some_and(|s|*s.borrow()||s.has_changed().is_err())
}
// An incomplete frame must not become executable after its absolute
// deadline just because the socket and timer are both ready in one poll.
fn frame_expired(start:Option<Instant>,limit:Duration,now:Instant)->bool{
    start.is_some_and(|start|now>=start+limit)
}
async fn wait_for_stop(stop:&mut Option<watch::Receiver<bool>>){
    match stop{
        Some(s)=>{let _=s.wait_for(|v|*v).await;}
        None=>std::future::pending::<()>().await,
    }
}
// An absolute unauthenticated interval, independent of per-frame and idle
// deadlines. Successful AUTH clears it; a later failed reauthentication
// starts a new interval. Rejected commands never extend an interval.
async fn connection_with_auth_timeout<B:Backend+'static>(mut socket: TcpStream, store: Arc<Store<B>>, work: Arc<Semaphore>, password: Option<Arc<Vec<u8>>>, frame_timeout:Duration,response_timeout:Duration, group:Option<Group<B>>, budget:Arc<RequestBudget<B>>,auth_max_failures:u32,auth_timeout:Duration,mut stop:Option<watch::Receiver<bool>>) -> Result<()> {
    socket.set_nodelay(true)?;
    // On cancellation, drop receive allocation before the connection lease.
    let mut lease:Option<Arc<RequestLease<B>>>=None;
    let mut buffer = BytesMut::new();
    let mut decoder=Decoder::default();
    let mut input = [0u8; RECEIVE_CHUNK];
    let mut authorized = password.is_none();
    let mut auth_deadline=(!authorized).then(||Instant::now()+auth_timeout);
    let mut auth_failures=0u32;
    let mut frame_started:Option<Instant>=None;
    let mut client_name: Option<Vec<u8>> = None;
    let mut client_info: [Option<Vec<u8>>; 2] = [None,None];
    loop {
        if stopping(&stop){return Ok(());}
        if auth_deadline.is_some_and(|d|Instant::now()>=d){store.note_auth_timeout();return Ok(());}
        // timeout_at bounds waiting for input; enforce the deadline again
        // before decoding bytes returned by a ready socket at the boundary.
        if frame_expired(frame_started,frame_timeout,Instant::now()){
            bail!("incomplete frame deadline exceeded");
        }
        let before_decode=buffer.len();
        let (args,consumed) = match decoder.decode_shared(&mut buffer) {
            Ok(Some(a)) => {
                // Parsing a large frame also consumes time. Do not dispatch
                // it if its tracked receive deadline expired during decode.
                if frame_expired(frame_started,frame_timeout,Instant::now()){
                    bail!("incomplete frame deadline exceeded");
                }
                frame_started=None;(a,before_decode-buffer.len())
            },
            Ok(None) => {
                if buffer.len() >= MAX_FRAME { bail!("frame limit exceeded"); }
                let limit = (MAX_FRAME-buffer.len()).min(input.len());
                let idle=Instant::now()+IO_TIMEOUT;
                let deadline=if buffer.is_empty(){idle}else{(*frame_started.get_or_insert_with(Instant::now)+frame_timeout).min(idle)};
                let deadline=auth_deadline.map_or(deadline,|d|d.min(deadline));
                let read=tokio::select!{
                    biased;
                    _=wait_for_stop(&mut stop)=>return Ok(()),
                    result=timeout_at(deadline,socket.read(&mut input[..limit]))=>result,
                };
                let n=match read{
                    Ok(result)=>result?,
                    Err(_) if auth_deadline.is_some_and(|d|Instant::now()>=d)=>{store.note_auth_timeout();return Ok(());}
                    Err(e)=>return Err(e.into()),
                };
                if n == 0 { return Ok(()); }
                if lease.is_none(){
                    lease=budget.acquire();
                    if lease.is_none(){
                        // The stream may contain a partial command. Do not
                        // attempt to resynchronize or execute any of its bytes.
                        let deadline=Instant::now()+response_timeout;
                        timeout_at(auth_deadline.map_or(deadline,|d|d.min(deadline)),socket.write_all(b"-BUSY active request memory budget exhausted\r\n")).await??;
                        return Ok(());
                    }
                }
                if buffer.is_empty(){frame_started=Some(Instant::now());}
                buffer.extend_from_slice(&input[..n]); continue;
            }
            Err(_) => {
                let deadline=Instant::now()+response_timeout;
                timeout_at(auth_deadline.map_or(deadline,|d|d.min(deadline)),socket.write_all(b"-ERR Protocol error\r\n")).await??;
                return Ok(());
            }
        };
        // A buffered pipeline cannot bypass shutdown admission.
        if stopping(&stop){return Ok(());}
        // A complete buffered frame must not bypass an expired AUTH deadline.
        if auth_deadline.is_some_and(|d|Instant::now()>=d){store.note_auth_timeout();return Ok(());}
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
                if authorized{auth_deadline=None;}else{auth_deadline.get_or_insert_with(||Instant::now()+auth_timeout);}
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
                Err(_) => {store.note_worker_rejection();Reply::Error("BUSY server overloaded".into())},
            }
        };
        (reply,quit)
        };
        let segments=reply.wire_segments();
        // One deadline for the entire reply, not a renewed timeout per slice.
        let deadline=Instant::now()+response_timeout;
        match timeout_at(auth_deadline.map_or(deadline,|d|d.min(deadline)),write_segments(&mut socket,&segments)).await {
            Ok(result)=>result?,
            Err(_)=>{
                if auth_deadline.is_some_and(|d|Instant::now()>=d){store.note_auth_timeout();}
                else{store.note_response_timeout();}
                // A partial RESP reply is not recoverable on this stream.
                return Ok(());
            }
        }
        if quit { return Ok(()); }
        // wire_segments consumes Reply; dropping it releases any shared
        // frame slices before compacting the unread pipeline tail.
        drop(segments);
        compact_receive_tail(&mut buffer,consumed);
        if buffer.is_empty(){lease=None;}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn large_frame_tail_compaction_preserves_decoder_and_payload(){
        let payload=vec![42u8;4*1024*1024];
        let mut buffer=BytesMut::from(format!("*2\r\n$4\r\nECHO\r\n${}\r\n",payload.len()).as_bytes());
        buffer.extend_from_slice(&payload);
        buffer.extend_from_slice(b"\r\n*2\r\n$4\r\nECHO\r\n$4\r\n\x00");
        let mut decoder=Decoder::default();
        let before=buffer.len();
        let args=decoder.decode_shared(&mut buffer).unwrap().unwrap();
        assert_eq!(args[1].as_ref(),payload.as_slice());
        let consumed=before-buffer.len();
        let tail=buffer.to_vec();
        let old_tail=buffer.as_ptr();
        // Keep an old owner deliberately alive: compaction must detach,
        // not merely shrink the visible view of the same allocation.
        compact_receive_tail(&mut buffer,consumed);
        assert_ne!(buffer.as_ptr(),old_tail);
        assert_eq!(buffer.as_ref(),tail.as_slice());
        assert_eq!(args[1].as_ref(),payload.as_slice());
        drop(args);
        assert!(decoder.decode_shared(&mut buffer).unwrap().is_none());
        buffer.extend_from_slice(b"\xff\r\n\r\n*1\r\n$4\r\nPING\r\n");
        let echo=decoder.decode_shared(&mut buffer).unwrap().unwrap();
        assert_eq!(echo[1].as_ref(),b"\x00\xff\r\n");
        drop(echo);
        let before=buffer.len();
        let ping=decoder.decode_shared(&mut buffer).unwrap().unwrap();
        assert_eq!(ping[0].as_ref(),b"PING");drop(ping);
        compact_receive_tail(&mut buffer,before);
        assert!(buffer.is_empty());assert_eq!(buffer.capacity(),0);
    }
    #[test]
    fn compaction_skips_small_frames_and_large_tails(){
        for (consumed,len) in [(LARGE_RECEIVE_FRAME-1,1),(LARGE_RECEIVE_FRAME,RECEIVE_CHUNK+1)]{
            let mut buffer=BytesMut::from(vec![7u8;len].as_slice());
            let ptr=buffer.as_ptr();
            compact_receive_tail(&mut buffer,consumed);
            assert_eq!(buffer.as_ptr(),ptr);
            assert_eq!(buffer.len(),len);
        }
    }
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
    async fn unauthenticated_deadline_is_absolute_and_reauth_rearms()->Result<()>{
        use tokio::{net::TcpListener,io::{BufReader,AsyncBufReadExt}};
        use std::time::{SystemTime,UNIX_EPOCH};
        let stamp=SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let path=std::env::temp_dir().join(format!("rustcache-auth-deadline-{}-{stamp}.redb",std::process::id()));
        let result=async{
            let store=Arc::new(Store::open(path.to_str().unwrap(),8*1024*1024,0,1024*1024,0,false)?);
            let budget=Arc::new(RequestBudget::new(store.clone(),1));
            let work=Arc::new(Semaphore::new(1));
            let password=Arc::new(b"secret".to_vec());
            let auth=Duration::from_millis(400);
            let listener=TcpListener::bind("127.0.0.1:0").await?;
            let address=listener.local_addr()?;
            let run=|socket,store:Arc<Store>,budget:Arc<RequestBudget>,work:Arc<Semaphore>,password:Arc<Vec<u8>>|{
                tokio::spawn(connection_with_auth_timeout(socket,store,work,Some(password),Duration::from_secs(5),Duration::from_secs(5),None,budget,5,auth,None))
            };
            let mut client=BufReader::new(TcpStream::connect(address).await?);
            let (socket,_)=listener.accept().await?;
            let task=run(socket,store.clone(),budget.clone(),work.clone(),password.clone());
            let mut line=String::new();
            for _ in 0..3{
                client.get_mut().write_all(b"*1\r\n$4\r\nPING\r\n").await?;
                line.clear();timeout(Duration::from_secs(2),client.read_line(&mut line)).await??;
                assert!(line.starts_with("-NOAUTH"));
            }
            // A nonempty partial frame retains the active request slot.
            client.get_mut().write_all(b"*2\r\n$4\r\nAUTH\r\n$6\r\nsec").await?;
            timeout(Duration::from_secs(2),task).await???;
            line.clear();assert_eq!(timeout(Duration::from_secs(2),client.read_line(&mut line)).await??,0);
            assert_eq!(budget.slots.available_permits(),1);
            let mut client=BufReader::new(TcpStream::connect(address).await?);
            let (socket,_)=listener.accept().await?;
            let task=run(socket,store.clone(),budget.clone(),work,password);
            client.get_mut().write_all(b"*2\r\n$4\r\nAUTH\r\n$6\r\nsecret\r\n").await?;
            line.clear();timeout(Duration::from_secs(2),client.read_line(&mut line)).await??;assert_eq!(line,"+OK\r\n");
            tokio::time::sleep(auth+Duration::from_millis(100)).await;
            client.get_mut().write_all(b"*1\r\n$4\r\nPING\r\n").await?;
            line.clear();timeout(Duration::from_secs(2),client.read_line(&mut line)).await??;assert_eq!(line,"+PONG\r\n");
            client.get_mut().write_all(b"*2\r\n$4\r\nAUTH\r\n$3\r\nbad\r\n").await?;
            line.clear();timeout(Duration::from_secs(2),client.read_line(&mut line)).await??;assert!(line.starts_with("-WRONGPASS"));
            timeout(Duration::from_secs(2),task).await???;
            line.clear();assert_eq!(timeout(Duration::from_secs(2),client.read_line(&mut line)).await??,0);
            assert_eq!(budget.slots.available_permits(),1);
            assert!(String::from_utf8(store.info()?)?.contains("auth_timeout_disconnects:2\r\n"));
            assert!(store.prometheus()?.contains("rustcache_auth_timeout_disconnects_total 2\n"));
            Ok(())
        }.await;
        let _=std::fs::remove_file(path);result
    }
    #[tokio::test]
    async fn shutdown_discards_partial_frame_and_releases_request_slot()->Result<()>{
        use tokio::net::TcpListener;
        use std::time::{SystemTime,UNIX_EPOCH};
        let stamp=SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let path=std::env::temp_dir().join(format!("rustcache-shutdown-{}-{stamp}.redb",std::process::id()));
        let result=async{
            let store=Arc::new(Store::open(path.to_str().unwrap(),8*1024*1024,0,1024*1024,0,false)?);
            let budget=Arc::new(RequestBudget::new(store.clone(),1));
            let listener=TcpListener::bind("127.0.0.1:0").await?;
            let mut client=TcpStream::connect(listener.local_addr()?).await?;
            let (socket,_)=listener.accept().await?;
            let (stop,rx)=watch::channel(false);
            let task=tokio::spawn(connection_with_shutdown(socket,store.clone(),Arc::new(Semaphore::new(1)),None,Duration::from_secs(30),Duration::from_secs(30),None,budget.clone(),5,rx));
            client.write_all(b"*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$3\r\nva").await?;
            timeout(Duration::from_secs(3),async{
                while budget.slots.available_permits()!=0{tokio::task::yield_now().await;}
            }).await?;
            stop.send(true)?;
            timeout(Duration::from_secs(3),task).await???;
            assert_eq!(budget.slots.available_permits(),1);
            let mut byte=[0;1];assert_eq!(timeout(Duration::from_secs(2),client.read(&mut byte)).await??,0);
            assert!(store.inspect(b"k",|e,_|Ok(e.is_none()))?);
            Ok(())
        }.await;
        let _=std::fs::remove_file(path);result
    }
    #[test]
    fn frame_deadline_rejects_at_boundary_even_with_ready_bytes(){
        let start=Instant::now();
        let limit=Duration::from_millis(100);
        assert!(!frame_expired(None,limit,start+Duration::from_secs(1)));
        assert!(!frame_expired(Some(start),limit,start+Duration::from_millis(99)));
        assert!(frame_expired(Some(start),limit,start+limit));
        assert!(frame_expired(Some(start),limit,start+Duration::from_millis(101)));
        // Complete frames buffered behind a prior reply have no inherited
        // deadline; the next incomplete frame starts its own interval.
        assert!(!frame_expired(None,limit,start+limit));
    }
    #[tokio::test]
    async fn incomplete_write_deadline_releases_lease_and_preserves_database()->Result<()>{
        use tokio::net::TcpListener;
        use std::time::{SystemTime,UNIX_EPOCH};
        let stamp=SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let path=std::env::temp_dir().join(format!("rustcache-frame-deadline-{}-{stamp}.redb",std::process::id()));
        let result=async{
            let open=||Store::open(path.to_str().unwrap(),8*1024*1024,1024*1024,1024*1024,0,false);
            let store=Arc::new(open()?);
            store.mset(&[b"k".as_slice(),b"old".as_slice()])?;
            let budget=Arc::new(RequestBudget::new(store.clone(),1));
            let listener=TcpListener::bind("127.0.0.1:0").await?;
            let mut client=TcpStream::connect(listener.local_addr()?).await?;
            let (socket,_)=listener.accept().await?;
            let task=tokio::spawn(connection(socket,store.clone(),Arc::new(Semaphore::new(1)),None,Duration::from_millis(100),Duration::from_secs(2),None,budget.clone(),5));
            client.write_all(b"*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$3\r\nne").await?;
            // The write remains incomplete until the absolute deadline.
            assert!(timeout(Duration::from_secs(3),task).await??.is_err());
            assert_eq!(budget.slots.available_permits(),1);
            let mut byte=[0;1];
            assert_eq!(timeout(Duration::from_secs(2),client.read(&mut byte)).await??,0);
            assert_eq!(store.inspect(b"k",|e,_|Ok(e.unwrap().value.clone()))?.as_ref(),b"old");
            drop(budget);drop(store);
            let reopened=open()?;
            assert_eq!(reopened.inspect(b"k",|e,_|Ok(e.unwrap().value.clone()))?.as_ref(),b"old");
            reopened.mset(&[b"k".as_slice(),b"recovered".as_slice()])?;
            Ok(())
        }.await;
        let _=std::fs::remove_file(path);result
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
